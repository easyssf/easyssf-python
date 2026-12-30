"""The tables of the stores: their DDL, the upgrades of older releases, the check that they
compare identifiers exactly, the migrations, and the scripts that ship for a migration tool. The
tables are those of the Java library easyssf, byte for byte: an application of any of the five
libraries can share them.

The tables keep identifiers: the issuer and the ``jti`` of a SET, the id of a session, a subject.
These are compared exactly, a ``jti`` is case-sensitive (RFC 7519, section 4.1.7). The default
collations of MySQL and MariaDB compare without regard to case or accents and would take two of
them for one, so the stores refuse such a table (:func:`require_exact_identifiers`);
:func:`migrate` and the scripts ``schema-mysql.sql`` and ``schema-mariadb.sql`` change it.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import secrets
import time
from collections.abc import Sequence
from dataclasses import dataclass
from importlib import resources
from typing import ClassVar, Final

from easyssf.core.sql import (
    COMPONENT_RECEIVER,
    DEFAULT_TABLE_PREFIX,
    Database,
    Migration,
    Migrator,
    Operations,
    SqlError,
    character_count,
    first_int,
    in_clause,
    migrations_from_scripts,
    prefix_statement,
    utf16_length,
)

from .statements import (
    POLL_ACK,
    PROCESSED_SET,
    REVOCATION,
    poll_ack_table,
    processed_set_table,
    revocation_table,
    schema_version_table,
)

__all__ = [
    "MARIADB_SCHEMA_LOCATION",
    "MARIADB_SCHEMA_SQL",
    "MAX_IDENTIFIER_LENGTH",
    "MIGRATION_LOCATION",
    "MIGRATION_SCRIPTS",
    "MYSQL_SCHEMA_LOCATION",
    "MYSQL_SCHEMA_SQL",
    "ORACLE_SCHEMA_SQL",
    "SCHEMA_LOCATION",
    "SCHEMA_SQL",
    "SQLSERVER_SCHEMA_SQL",
    "IdentifierError",
    "Identifiers",
    "MigrationScript",
    "SchemaUpgrade",
    "compares_identifiers_exactly",
    "create_poll_ack_table",
    "create_processed_set_table",
    "create_revocation_table",
    "exact_identifier_statements",
    "for_database",
    "identifiers",
    "migrate",
    "migrations",
    "mismatch",
    "missing_upgrades",
    "prepare_table",
    "processed_set_upgrades",
    "require_exact_identifiers",
    "require_storable_issuer",
]

_FILES: Final = resources.files("easyssf.sqlalchemy")


def _read(name: str) -> str:
    return (_FILES / name).read_text(encoding="utf-8")


SCHEMA_SQL: Final = _read("schema.sql")
"""The statements that create the tables of this release, with the default table prefix, as a
script: ``schema.sql`` of this package."""
MYSQL_SCHEMA_SQL: Final = _read("schema-mysql.sql")
"""The statements that make MySQL compare the identifiers exactly, to run after those of
:data:`SCHEMA_SQL` and on the tables of an installation that exists. See
:func:`exact_identifier_statements` for another table prefix."""
MARIADB_SCHEMA_SQL: Final = _read("schema-mariadb.sql")
"""The statements that make MariaDB compare the identifiers exactly, to run after those of
:data:`SCHEMA_SQL` and on the tables of an installation that exists."""


ORACLE_SCHEMA_SQL: Final = _read("schema-oracle.sql")
"""The schema for Oracle Database, in place of :data:`SCHEMA_SQL`: ``VARCHAR2`` with its length
in characters and ``NUMBER(19)`` for the times."""
SQLSERVER_SCHEMA_SQL: Final = _read("schema-sqlserver.sql")
"""The schema for Microsoft SQL Server, in place of :data:`SCHEMA_SQL`: ``NVARCHAR``, a binary
collation for the identifiers, which hold a character more, see :class:`Identifiers`."""


@dataclass(frozen=True)
class MigrationScript:
    """A migration script as it ships, for a migration tool."""

    name: str
    """The file name, as Flyway expects it: ``V<number>__<topic>.sql``, with a variant for a
    database where its SQL differs (``V2__exact_identifiers.mysql.sql``), and
    ``V<release>__<topic>.sql`` for the scripts of the releases before the schema had versions."""
    sql: str
    """The script."""


MIGRATION_SCRIPTS: Final = tuple(
    MigrationScript(entry.name, entry.read_text(encoding="utf-8"))
    for entry in sorted((_FILES / "migration").iterdir(), key=lambda entry: entry.name)
    if entry.name.endswith(".sql")
)
"""The migration scripts of ``migration/`` in the order of their names. ``V1__baseline.sql`` is
the schema of release 0.9.0, where the schema got its versions, and every change since is a
numbered script; :func:`migrate` applies them, and an installation with a migration tool of its
own runs them from V2 on. The scripts named by a release (``V0_1_0`` to ``V0_4_0``) are the way
from the first release of the Java library to that baseline."""

_MIGRATION_NAMES: Final = ("V1__baseline", "V2__exact_identifiers")
"""The migrations in their order, by the name of their script without the suffix. A new one is
added at the end and never changed after its release."""

SCHEMA_LOCATION: Final = "schema.sql of easyssf.sqlalchemy (easyssf.sqlalchemy.SCHEMA_SQL)"
MIGRATION_LOCATION: Final = "migration/ of easyssf.sqlalchemy (easyssf.sqlalchemy.MIGRATION_SCRIPTS)"
MYSQL_SCHEMA_LOCATION: Final = "schema-mysql.sql of easyssf.sqlalchemy (easyssf.sqlalchemy.MYSQL_SCHEMA_SQL)"
MARIADB_SCHEMA_LOCATION: Final = "schema-mariadb.sql of easyssf.sqlalchemy (easyssf.sqlalchemy.MARIADB_SCHEMA_SQL)"

MAX_IDENTIFIER_LENGTH: Final = 255
"""The most characters the columns ISSUER, JTI and ID keep, in UTF-16 code units as the Java
library counts them."""

_COUNTS_CHARACTERS: Final = (Database.POSTGRESQL, Database.MYSQL, Database.MARIADB, Database.ORACLE)
"""The databases that count the length of a ``VARCHAR`` in characters, and not in the units of
UTF-16 Java has them in."""


@dataclass(frozen=True)
class SchemaUpgrade:
    """A column a current table has and the statement that adds it to a table of an older
    release."""

    column: str
    """The name of the column."""
    statement: str
    """The ``ALTER TABLE`` that adds it, with a default for the rows that exist."""


@dataclass(frozen=True)
class Identifiers:
    """How the stores write the identifiers they keep (issuer, ``jti``, the id of a session or a
    subject) into a column: as they are, on every database but Microsoft SQL Server
    (``JdbcSsfIdentifiers`` in Java).

    SQL Server compares text without its trailing spaces in every collation, a binary one as
    well, so ``"a"`` and ``"a "`` would be one key: the second of two SETs whose ``jti`` differ
    in that way would be taken for the first. There an identifier is written with ``|`` behind
    it. Two identifiers that differ in trailing spaces then differ in front of the last
    character, which is compared. What is read back has it taken off again. Whoever reads or
    writes the tables by other means has to do the same."""

    ended: bool = False
    """Whether an identifier is written with :attr:`END` behind it."""

    END: ClassVar[str] = "|"
    """What ends an identifier in a column of Microsoft SQL Server."""

    def stored(self, identifier: str) -> str:
        """What a column keeps for an identifier and what it is looked up by."""
        return identifier + self.END if self.ended else identifier

    def read(self, stored: str) -> str:
        """The identifier a column keeps something for."""
        return stored.removesuffix(self.END) if self.ended else stored


async def identifiers(operations: Operations) -> Identifiers:
    """How identifiers are written on the database of the operations."""
    return Identifiers(Database.of(await operations.database_product_name()) is Database.SQLSERVER)


def for_database(statements: Sequence[str], product_name: str) -> list[str]:
    """The statements that create a table, with the types of a database that has others than the
    ones the statements are written with.

    - Oracle Database: ``VARCHAR2`` with its length in characters, as a ``VARCHAR2`` counts bytes
      otherwise, and ``NUMBER(19)`` for a ``BIGINT``. It compares a ``VARCHAR2`` exactly.
    - Microsoft SQL Server: ``NVARCHAR``, which keeps all of Unicode. The identifiers have a
      binary collation, as the default one takes ``A`` for ``a``, and a character more, for what
      :class:`Identifiers` puts behind each so that trailing spaces count. The primary key is
      not clustered: a clustered one may be 900 bytes long, which two identifiers exceed.
    """
    database = Database.of(product_name)
    if database is Database.ORACLE:
        return [
            re.sub(r"VARCHAR\((\d+)\)", r"VARCHAR2(\1 CHAR)", statement).replace("BIGINT", "NUMBER(19)")
            for statement in statements
        ]
    if database is Database.SQLSERVER:
        changed = []
        for statement in statements:
            exact = re.sub(
                r"\b(ISSUER|JTI|ID) VARCHAR\(255\)", r"\1 NVARCHAR(256) COLLATE Latin1_General_100_BIN2", statement
            )
            unicode = re.sub(r"(?<!N)VARCHAR\((\d+)\)", r"NVARCHAR(\1)", exact)
            changed.append(unicode.replace("PRIMARY KEY (", "PRIMARY KEY NONCLUSTERED ("))
        return changed
    return list(statements)


def _store_tables(prefix: str) -> list[str]:
    return [processed_set_table(prefix), revocation_table(prefix), poll_ack_table(prefix)]


def create_processed_set_table(prefix: str = DEFAULT_TABLE_PREFIX) -> list[str]:
    """The statements that create the table of the dedup store."""
    table = processed_set_table(prefix)
    name = table.replace(".", "_")
    return [
        f"CREATE TABLE {table} (\n    ISSUER VARCHAR(255) NOT NULL,\n    JTI VARCHAR(255) NOT NULL,\n"
        "    STATE VARCHAR(16) NOT NULL,\n    STATE_CHANGED_AT BIGINT NOT NULL,\n"
        f"    CONSTRAINT {name}_PK PRIMARY KEY (ISSUER, JTI)\n)",
        f"CREATE INDEX {name}_IX1 ON {table} (STATE_CHANGED_AT)",
    ]


def processed_set_upgrades(prefix: str = DEFAULT_TABLE_PREFIX) -> list[SchemaUpgrade]:
    """The columns later releases added to the table of the dedup store: STATE in 0.3.0, and
    STATE_CHANGED_AT in 0.4.0, which is PROCESSED_AT renamed because it records the claim as well
    as the completion."""
    table = processed_set_table(prefix)
    return [
        SchemaUpgrade("STATE", f"ALTER TABLE {table} ADD STATE VARCHAR(16) DEFAULT 'PROCESSED' NOT NULL"),
        SchemaUpgrade("STATE_CHANGED_AT", f"ALTER TABLE {table} RENAME COLUMN PROCESSED_AT TO STATE_CHANGED_AT"),
    ]


def create_revocation_table(prefix: str = DEFAULT_TABLE_PREFIX) -> list[str]:
    """The statements that create the table of the revocation store."""
    table = revocation_table(prefix)
    name = table.replace(".", "_")
    return [
        f"CREATE TABLE {table} (\n    KIND VARCHAR(16) NOT NULL,\n    ISSUER VARCHAR(255) NOT NULL,\n"
        "    ID VARCHAR(255) NOT NULL,\n    REVOKED_AT BIGINT NOT NULL,\n    EXPIRES_AT BIGINT NOT NULL,\n"
        f"    CONSTRAINT {name}_PK PRIMARY KEY (KIND, ISSUER, ID)\n)",
        f"CREATE INDEX {name}_IX1 ON {table} (EXPIRES_AT)",
    ]


def create_poll_ack_table(prefix: str = DEFAULT_TABLE_PREFIX) -> list[str]:
    """The statements that create the table of the poll acknowledgement store."""
    table = poll_ack_table(prefix)
    name = table.replace(".", "_")
    return [
        f"CREATE TABLE {table} (\n    ISSUER VARCHAR(255) NOT NULL,\n    JTI VARCHAR(255) NOT NULL,\n"
        "    ERROR_CODE VARCHAR(64),\n    ERROR_DESCRIPTION VARCHAR(1024),\n    RECORDED_AT BIGINT NOT NULL,\n"
        f"    CONSTRAINT {name}_PK PRIMARY KEY (ISSUER, JTI)\n)",
        f"CREATE INDEX {name}_IX1 ON {table} (RECORDED_AT)",
    ]


async def prepare_table(
    operations: Operations,
    table: str,
    create_statements: Sequence[str],
    upgrades: Sequence[SchemaUpgrade] = (),
    *,
    create: bool,
    hint: str = "",
) -> None:
    """Makes sure a table exists, has the columns of this release and compares its identifiers
    exactly. A table it creates gets the statements of :func:`exact_identifier_statements` as
    well; one that exists is not rebuilt, whatever ``create`` says: it is reported, see
    :func:`require_exact_identifiers`, and :func:`migrate` is what rebuilds it.

    Args:
        operations: what runs the statements, on an engine.
        table: the name of the table.
        create_statements: what creates it.
        upgrades: the columns later releases added.
        create: whether to create a missing table and to add missing columns to an existing one.
        hint: what else the application could do, appended to the message of the error.

    Raises:
        SqlError: the table does not exist or lacks a column and is not to be changed; the
            message carries the statements to run.
        IdentifierError: it takes two identifiers for one.
    """
    await _prepare_table(operations, table, create_statements, upgrades, create=create, hint=hint)
    await require_exact_identifiers(operations, table)


async def _prepare_table(
    operations: Operations,
    table: str,
    create_statements: Sequence[str],
    upgrades: Sequence[SchemaUpgrade],
    *,
    create: bool,
    hint: str = "",
) -> None:
    """:func:`prepare_table` without the check of the identifiers: the migration that brings the
    tables of an earlier release to the baseline runs before the one that makes them exact."""
    or_else = f", {hint}" if hint.strip() else ""
    if not await operations.table_exists(table):
        if not create:
            raise SqlError(
                f"The table {table} of the easyssf receiver does not exist. Create it with the statements in "
                f"{SCHEMA_LOCATION}{or_else}."
            )
        product = await operations.database_product_name()
        for statement in for_database(create_statements, product):
            await operations.execute(statement)
        for statement in exact_identifier_statements(table, product):
            await operations.execute(statement)
        return
    missing = await missing_upgrades(operations, table, upgrades)
    if not missing:
        return
    if not create:
        raise SqlError(_predates_message(table, missing) + or_else + ".")
    for upgrade in missing:
        try:
            await operations.execute(upgrade.statement)
        except SqlError:
            # another instance starting at the same time may have added the column
            if not await operations.column_exists(table, upgrade.column):
                raise


def _id_column(table: str) -> str:
    """The column that holds the identifier next to the issuer; ``""`` if the table is not one of
    the stores."""
    if table.endswith(REVOCATION):
        return "ID"
    if table.endswith((PROCESSED_SET, POLL_ACK)):
        return "JTI"
    return ""


def _identifier_collation(product_name: str) -> str:
    database = Database.of(product_name)
    if database is Database.MYSQL:
        return "utf8mb4_0900_bin"
    if database is Database.MARIADB:
        return "utf8mb4_nopad_bin"
    return ""


def exact_identifier_statements(table: str, product_name: str) -> list[str]:
    """The statements that make a table compare its identifiers exactly, for a database that does
    not by default.

    The statement gives the identifier columns the character set ``utf8mb4``, which keeps all of
    Unicode, and a collation that compares by code point and does not ignore trailing spaces, and
    the description of an error in the table of the acknowledgements the same character set; it
    rebuilds the table. For MySQL the collation is ``utf8mb4_0900_bin`` (MySQL 8.0 or newer), for
    MariaDB ``utf8mb4_nopad_bin`` (MariaDB 10.2 or newer). None for any other database, and none
    for a table that is not one of the stores.

    Args:
        table: the name of a table of the stores.
        product_name: what ``Operations.database_product_name`` returns.
    """
    collation, identifier = _identifier_collation(product_name), _id_column(table)
    if not collation or not identifier:
        return []
    characters = f" CHARACTER SET utf8mb4 COLLATE {collation}"
    column_type = f"VARCHAR(255){characters} NOT NULL"
    # a table of an installation whose default character set is not Unicode keeps neither a jti
    # outside of it nor a description that quotes one
    description = f", MODIFY ERROR_DESCRIPTION VARCHAR(1024){characters}" if table.endswith(POLL_ACK) else ""
    return [f"ALTER TABLE {table} MODIFY ISSUER {column_type}, MODIFY {identifier} {column_type}{description}"]


class IdentifierError(SqlError):
    """A table of the stores takes two identifiers for one: its columns compare without regard to
    case, accents or trailing spaces, as the default collations of MySQL and MariaDB do. A ``jti``
    is case-sensitive (RFC 7519, section 4.1.7): on such a table the second of two SETs would be
    skipped as a duplicate, and a revocation would apply to another session."""

    def __init__(self, table: str, statements: Sequence[str]) -> None:
        run = "Run: " + "; ".join(statements) + "; " if statements else ""
        super().__init__(
            f"The table {table} must compare ISSUER and {_id_column(table)} exactly, including case, accents and "
            f"trailing spaces. {run}See {MYSQL_SCHEMA_LOCATION} or {MARIADB_SCHEMA_LOCATION}."
        )
        self.table = table
        """The name of the table."""
        self.statements = tuple(statements)
        """The statements that change the table on MySQL and MariaDB; they rebuild it. None for
        another database."""


async def require_exact_identifiers(operations: Operations, table: str) -> None:
    """Checks that a table tells two identifiers apart, see :func:`compares_identifiers_exactly`.
    :func:`prepare_table` calls it; an application that does not prepare the tables calls it on
    startup for each of the three. A table is never rebuilt on the way: an installation that
    exists schedules that itself, or has :func:`migrate` do it.

    Raises:
        IdentifierError: the table treats distinct identifiers as equal, with the statements that
            change it on MySQL and MariaDB.
        SqlError: the probe failed, as it does on a character set that does not keep its
            characters.
    """
    try:
        exact = await compares_identifiers_exactly(operations, table)
    except SqlError as error:
        raise SqlError(
            f"Could not check Unicode support in {table}. {error} For character set errors see "
            f"{MYSQL_SCHEMA_LOCATION} or {MARIADB_SCHEMA_LOCATION}."
        ) from error
    if not exact:
        # the statements for this table, which the scripts hold for the default prefix
        raise IdentifierError(table, exact_identifier_statements(table, await operations.database_product_name()))


async def compares_identifiers_exactly(operations: Operations, table: str) -> bool:
    """Inserts a temporary row to find out how the database compares both keys of a table. A
    ``jti`` is case-sensitive (RFC 7519, section 4.1.7) and compared code point for code point,
    without Unicode Normalization (section 7.1): the probe is looked for under names that differ
    in case, in an accent, in the way the accent is written, in a trailing space and in a
    zero-width space. It holds a character outside of the Basic Multilingual Plane, to check that
    the columns keep it, the description of an error included.

    Returns:
        Whether the database tells the probe from every variant.

    Raises:
        SqlError: the table is not one of the stores, or the probe cannot be stored or queried.
    """
    identifier = _id_column(table)
    if not identifier:
        raise SqlError(f"Not a table of the easyssf receiver: {table}")
    # with an accent, written as one character, and a character outside of the Basic Multilingual
    # Plane, which utf8mb3 of MySQL and MariaDB does not keep
    # as the stores write them: on Microsoft SQL Server with what makes trailing spaces count
    written = await identifiers(operations)
    tail = "-\U0001f511-" + secrets.token_hex(16)
    probe = written.stored("easyssf-prob\u00e9" + tail)
    others = [written.stored(other) for other in _probe_variants(tail)]
    count = f"SELECT COUNT(*) FROM {table} WHERE "
    try:
        await _insert_probe(operations, table, probe)
        found = first_int(await operations.query(f"{count}ISSUER = ? AND {identifier} = ?", 1, probe, probe))
        if found != 1:
            raise SqlError(
                f"Could not tell how the table {table} of the easyssf receiver compares identifiers: the row "
                "inserted to find out is gone"
            )
        among = f" IN ({in_clause(len(others))})"
        taken = first_int(
            await operations.query(
                f"{count}(ISSUER = ? AND {identifier}{among}) OR (ISSUER{among} AND {identifier} = ?)",
                1,
                probe,
                *others,
                *others,
                probe,
            )
        )
        return taken == 0
    finally:
        # the probe leaves no row behind, whatever became of it and of the caller
        cleanup = operations.update(f"DELETE FROM {table} WHERE ISSUER = ? AND {identifier} = ?", probe, probe)
        with contextlib.suppress(SqlError, TimeoutError):
            await asyncio.shield(asyncio.wait_for(cleanup, 10))


async def _insert_probe(operations: Operations, table: str, probe: str) -> None:
    now = int(time.time() * 1000)
    if table.endswith(PROCESSED_SET):
        await operations.update(
            f"INSERT INTO {table} (ISSUER, JTI, STATE, STATE_CHANGED_AT) VALUES (?, ?, 'PROCESSED', ?)",
            probe,
            probe,
            now,
        )
    elif table.endswith(REVOCATION):
        await operations.update(
            f"INSERT INTO {table} (KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT) VALUES ('PROBE', ?, ?, ?, ?)",
            probe,
            probe,
            now,
            now + 60_000,
        )
    else:
        await operations.update(
            f"INSERT INTO {table} (ISSUER, JTI, ERROR_CODE, ERROR_DESCRIPTION, RECORDED_AT) "
            "VALUES (?, ?, 'invalid_request', ?, ?)",
            probe,
            probe,
            probe,
            now,
        )


def _probe_variants(tail: str) -> list[str]:
    """What a database that compares exactly tells from the probe ``easyssf-probé`` with the
    given tail: the probe in upper case; in upper case but for the accented letter, as a collation
    that folds the case of ASCII letters only takes it, NOCASE of SQLite for instance, which the
    first variant alone does not find; with only that letter in upper case; without the accent;
    with the accent as a character of its own; with a trailing space; and with a zero-width space
    (``JdbcSsfSchema.probeVariants`` in Java)."""
    probe = "easyssf-prob\u00e9" + tail
    ascii_upper = "".join(character.upper() if "a" <= character <= "z" else character for character in probe)
    return [
        probe.upper(),
        ascii_upper,
        "easyssf-prob\u00c9" + tail,
        "easyssf-probe" + tail,
        "easyssf-probe\u0301" + tail,
        probe + " ",
        "easyssf-\u200bprob\u00e9" + tail,
    ]


async def require_storable_issuer(operations: Operations, issuer: str, table: str) -> None:
    """Refuses an issuer, or what a poller is known by in its place, that the column ISSUER
    cannot keep, and says so: the database would refuse the row with an error that names neither
    the limit nor the table, or keep the start of it only, as MySQL does outside of its strict
    mode, which would be the issuer of another row; SQLite would keep all of it, in a row the
    other libraries that share the table cannot write (``JdbcSsfSchema.requireStorableIssuer`` in
    Java).

    PostgreSQL, MySQL and MariaDB count a character outside of the Basic Multilingual Plane as
    one for a ``VARCHAR``, which Java has as two: an issuer of :data:`MAX_IDENTIFIER_LENGTH`
    characters with such a character is kept by them and not refused. Any other database is held
    to the count of Java, UTF-16 code units, as the Java library holds it.

    The message does not quote the issuer: for a poller it may be its poll endpoint, a URL that
    may hold a secret in its query, and the message is logged and kept as the last error of the
    poller.

    Raises:
        SqlError: the issuer is too long for the table.
    """
    units = utf16_length(issuer)
    if units <= MAX_IDENTIFIER_LENGTH:
        return
    characters = character_count(issuer)
    if characters <= MAX_IDENTIFIER_LENGTH:
        database = Database.of(await operations.database_product_name())
        if database in _COUNTS_CHARACTERS:
            return
    counted = f", {units} as Java counts them," if characters != units else ""
    raise SqlError(
        f"An issuer of {characters} characters{counted} cannot be kept in the table {table}, which keeps "
        f"{MAX_IDENTIFIER_LENGTH}: a transmitter with such an issuer, or a poller that is known by such a poll "
        "endpoint, cannot use the database stores of the receiver"
    )


async def missing_upgrades(
    operations: Operations, table: str, upgrades: Sequence[SchemaUpgrade]
) -> list[SchemaUpgrade]:
    """The upgrades whose column the existing table lacks."""
    return [upgrade for upgrade in upgrades if not await operations.column_exists(table, upgrade.column)]


def _predates_message(table: str, missing: Sequence[SchemaUpgrade]) -> str:
    columns = ", ".join(upgrade.column for upgrade in missing)
    run = ", ".join(upgrade.statement for upgrade in missing)
    return (
        f"The table {table} of the easyssf receiver predates this release and lacks the column(s) [{columns}]. "
        f"Run [{run}] or the migration scripts in {MIGRATION_LOCATION}"
    )


# -- migrations ---------------------------------------------------------------------------------------


def _migration_script(name: str) -> str | None:
    for script in MIGRATION_SCRIPTS:
        if script.name == name:
            return script.sql
    return None


def migrations(table_prefix: str, product_name: str) -> list[Migration]:
    """The migrations of the receiver for a table prefix and a database, from the scripts of
    ``migration/``.

    Raises:
        ValueError: the prefix is not letters, digits, ``_`` and ``.``.
    """
    _store_tables(table_prefix)
    return migrations_from_scripts(
        _MIGRATION_NAMES,
        product_name,
        _migration_script,
        lambda statement: prefix_statement(statement, DEFAULT_TABLE_PREFIX, table_prefix),
    )


def _migrator(operations: Operations, table_prefix: str) -> Migrator:
    return Migrator(operations, schema_version_table(table_prefix), COMPONENT_RECEIVER)


async def migrate(operations: Operations, table_prefix: str = DEFAULT_TABLE_PREFIX) -> list[Migration]:
    """Brings the tables of the receiver to the schema of this release by its numbered
    migrations, each applied once and noted in the version table. Tables of a release before the
    schema had versions are brought to the baseline by adding what they lack. On MySQL and
    MariaDB the second migration rebuilds the tables once, so that identifiers are compared
    exactly.

    Returns:
        The migrations whose statements this call ran.

    Raises:
        SqlError: a migration failed or did not finish, see
            :class:`~easyssf.core.sql.Migrator`.
    """
    product = await operations.database_product_name()

    async def baseline(migration: Migration) -> bool:
        if migration.version != 1:
            return False
        old = False
        for table in _store_tables(table_prefix):
            old = await operations.table_exists(table) or old
        if not old:
            return False
        # tables of an earlier release: what they lack, and the ones that are missing
        await _prepare_table(
            operations,
            processed_set_table(table_prefix),
            create_processed_set_table(table_prefix),
            processed_set_upgrades(table_prefix),
            create=True,
        )
        await _prepare_table(
            operations, revocation_table(table_prefix), create_revocation_table(table_prefix), (), create=True
        )
        await _prepare_table(
            operations, poll_ack_table(table_prefix), create_poll_ack_table(table_prefix), (), create=True
        )
        return True

    return await _migrator(operations, table_prefix).migrate(migrations(table_prefix, product), baseline)


async def mismatch(operations: Operations, table_prefix: str = DEFAULT_TABLE_PREFIX) -> str:
    """Whether tables the library versioned are at the version of this release, without changing
    anything: what is wrong, in a sentence, ``""`` if nothing is. An installation with a
    migration tool has no rows of the receiver in the version table and is taken at its word."""
    migrator = _migrator(operations, table_prefix)
    if not await migrator.started():
        return ""
    return await migrator.mismatch(migrations(table_prefix, await operations.database_product_name()))
