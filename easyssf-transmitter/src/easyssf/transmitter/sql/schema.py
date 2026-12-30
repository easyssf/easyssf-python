"""The tables of the stores of a transmitter and their versions. The tables are those of
``easyssf-transmitter-jdbc`` of the Java library, whose scripts ship with this package:
``EASYSSF_OUTBOX``, ``EASYSSF_LOCK``, ``EASYSSF_STREAM``, ``EASYSSF_STREAM_SUBJECT`` and
``EASYSSF_RECEIVER``.

Everything that is looked up is looked up by a column ending in ``_KEY``, the SHA-256 of what it
stands for in lower-case hex (:func:`easyssf.core.sql.key`): an issuer is a URL of any length, and
the default collations of MySQL and MariaDB take ``A`` for ``a``, which a ``jti`` or a receiver
name must not be. The readable columns next to them are for whoever looks at the tables.
"""

from __future__ import annotations

from dataclasses import dataclass
from importlib import resources
from typing import Final

from easyssf.core.sql import (
    COMPONENT_TRANSMITTER,
    DEFAULT_TABLE_PREFIX,
    SCHEMA_VERSION_TABLE_NAME,
    Database,
    Migration,
    Migrator,
    Operations,
    SqlError,
    migrations_from_scripts,
    prefix_statement,
    prefixed,
)

__all__ = [
    "MIGRATION_SCRIPTS",
    "ORACLE_SCHEMA_SQL",
    "SCHEMA_SQL",
    "SQLSERVER_SCHEMA_SQL",
    "MigrationScript",
    "Tables",
    "migrate",
    "migrations",
    "mismatch",
    "require_tables",
    "schema_sql",
]

_FILES: Final = resources.files("easyssf.transmitter.sql")

SCHEMA_SQL: Final = (_FILES / "schema.sql").read_text(encoding="utf-8")
"""The statements that create the tables of this release, with the default table prefix, as a
script: ``schema.sql`` of this package, for PostgreSQL, MySQL, MariaDB and SQLite alike; see
:func:`schema_sql` for the one of a database."""


ORACLE_SCHEMA_SQL: Final = (_FILES / "schema-oracle.sql").read_text(encoding="utf-8")
"""The schema for Oracle Database, 23ai or newer: ``VARCHAR2`` with lengths in characters,
``NUMBER`` for the times and counts, ``CLOB`` for the SETs and the JSON."""
SQLSERVER_SCHEMA_SQL: Final = (_FILES / "schema-sqlserver.sql").read_text(encoding="utf-8")
"""The schema for Microsoft SQL Server."""


def schema_sql(product_name: str) -> str:
    """The script that creates the tables on a database, by its product name
    (``Operations.database_product_name``): the one of its own for Oracle Database and Microsoft
    SQL Server, :data:`SCHEMA_SQL` for any other."""
    database = Database.of(product_name)
    if database is Database.ORACLE:
        return ORACLE_SCHEMA_SQL
    return SQLSERVER_SCHEMA_SQL if database is Database.SQLSERVER else SCHEMA_SQL


@dataclass(frozen=True)
class MigrationScript:
    """A migration script as it ships, for a migration tool."""

    name: str
    """The file name, as Flyway expects it: ``V<number>__<topic>.sql``."""
    sql: str
    """The script."""


MIGRATION_SCRIPTS: Final = tuple(
    MigrationScript(entry.name, entry.read_text(encoding="utf-8"))
    for entry in sorted((_FILES / "migration").iterdir(), key=lambda entry: entry.name)
    if entry.name.endswith(".sql")
)
"""The migration scripts of ``migration/`` in the order of their names; :func:`migrate` applies
them, and an installation with a migration tool of its own runs them."""

_MIGRATION_NAMES: Final = (
    "V1__baseline",
    "V2__stream_generation",
    "V3__outbox_settled_index",
    "V4__outbox_issuer_index",
)
"""The migrations in their order. A new one is added at the end and never changed after its
release."""


@dataclass(frozen=True)
class Tables:
    """The names of the tables for a prefix.

    Raises:
        ValueError: the prefix is not letters, digits, ``_`` and ``.``.
    """

    prefix: str = DEFAULT_TABLE_PREFIX

    def __post_init__(self) -> None:
        prefixed(self.prefix, "")

    @property
    def outbox(self) -> str:
        """The table of the outbox."""
        return self.prefix + "OUTBOX"

    @property
    def stream(self) -> str:
        """The table of the streams."""
        return self.prefix + "STREAM"

    @property
    def stream_subject(self) -> str:
        """The table of the subjects of streams."""
        return self.prefix + "STREAM_SUBJECT"

    @property
    def receiver(self) -> str:
        """The table of the receiver registrations."""
        return self.prefix + "RECEIVER"

    @property
    def lock(self) -> str:
        """The table of the locks; the Java library keeps the work only one node does with it."""
        return self.prefix + "LOCK"

    @property
    def schema_version(self) -> str:
        """The table that says which migrations a database has seen, shared with the receiver."""
        return self.prefix + SCHEMA_VERSION_TABLE_NAME

    @property
    def all(self) -> tuple[str, ...]:
        """The five tables of the stores."""
        return (self.outbox, self.lock, self.stream, self.stream_subject, self.receiver)


def _script(name: str) -> str | None:
    for script in MIGRATION_SCRIPTS:
        if script.name == name:
            return script.sql
    return None


def migrations(table_prefix: str, product_name: str) -> list[Migration]:
    """The migrations of the transmitter for a table prefix and a database."""
    Tables(table_prefix)
    return migrations_from_scripts(
        _MIGRATION_NAMES,
        product_name,
        _script,
        lambda statement: prefix_statement(statement, DEFAULT_TABLE_PREFIX, table_prefix),
    )


def _migrator(operations: Operations, table_prefix: str) -> Migrator:
    return Migrator(operations, Tables(table_prefix).schema_version, COMPONENT_TRANSMITTER)


async def migrate(operations: Operations, table_prefix: str = DEFAULT_TABLE_PREFIX) -> list[Migration]:
    """Brings the tables of the transmitter to the schema of this release by its numbered
    migrations, each applied once and noted in the version table as the component
    ``transmitter``; a receiver in the same database has its own rows there. Of several nodes
    that start together one applies a migration and the others wait.

    Returns:
        The migrations whose statements this call ran.

    Raises:
        SqlError: a migration failed or did not finish, see
            :class:`~easyssf.core.sql.Migrator`.
    """
    product = await operations.database_product_name()
    return await _migrator(operations, table_prefix).migrate(migrations(table_prefix, product))


async def mismatch(operations: Operations, table_prefix: str = DEFAULT_TABLE_PREFIX) -> str:
    """Whether tables the library versioned are at the version of this release, without changing
    anything: what is wrong, in a sentence, ``""`` if nothing is. An installation with a
    migration tool has no rows of the transmitter in the version table and is taken at its
    word."""
    migrator = _migrator(operations, table_prefix)
    if not await migrator.started():
        return ""
    return await migrator.mismatch(migrations(table_prefix, await operations.database_product_name()))


async def require_tables(operations: Operations, table_prefix: str = DEFAULT_TABLE_PREFIX) -> None:
    """Checks that the tables are there and at the version of this release, for an application
    that changes its schema by other means and wants to know at startup that it did.

    Raises:
        SqlError: a table is missing or the tables are behind, with what to run.
    """
    wrong = await mismatch(operations, table_prefix)
    if wrong:
        raise SqlError(
            f"The tables of the easyssf transmitter are not at the schema of this release: {wrong}. Apply the "
            "scripts in migration/ of easyssf.transmitter.sql (MIGRATION_SCRIPTS), or call migrate()"
        )
    tables = Tables(table_prefix)
    for table in tables.all:
        if not await operations.table_exists(table):
            raise SqlError(
                f"The table {table} of the easyssf transmitter does not exist. Create it with the statements in "
                "schema.sql of easyssf.transmitter.sql (SCHEMA_SQL), or call migrate()"
            )
    # the column the second migration added
    if not await operations.column_exists(tables.stream, "GENERATION"):
        raise SqlError(
            f"The table {tables.stream} of the easyssf transmitter predates this release and lacks the column "
            "GENERATION. Apply the scripts in migration/ of easyssf.transmitter.sql, or call migrate()"
        )
