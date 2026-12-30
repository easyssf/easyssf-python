"""The names of tables and the scripts of a schema.

The scripts of migrations are named as Flyway names them: ``V2__what_it_does.sql``, with a variant
for a database where its SQL differs, ``V2__what_it_does.mysql.sql`` (``SsfJdbcScripts`` in Java).
"""

from __future__ import annotations

import re
from collections.abc import Callable, Sequence
from datetime import timedelta
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from .migrator import Migration

__all__ = [
    "DEFAULT_TABLE_PREFIX",
    "SCHEMA_VERSION_TABLE_NAME",
    "is_valid_table_prefix",
    "migrations_from_scripts",
    "prefix_statement",
    "prefixed",
    "script_variant",
    "statements",
]

DEFAULT_TABLE_PREFIX: Final = "EASYSSF_"
"""The default prefix of the table names."""
SCHEMA_VERSION_TABLE_NAME: Final = "SCHEMA_VERSION"
"""The name of the table that says which migrations a database has seen, without its prefix: one
table for the components of a receiver and of a transmitter, which keep their rows apart."""

_TABLE_PREFIX: Final = re.compile(r"[A-Za-z0-9_.]*")
_SCRIPT_PATIENCE: Final = re.compile(r"^--\s*patience:\s*(\S+)\s*$", re.MULTILINE)
_SCRIPT_NAME: Final = re.compile(r"V(\d+)__(\w+)", re.ASCII)
_ISO_DURATION: Final = re.compile(r"PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+)S)?")


def is_valid_table_prefix(prefix: str) -> bool:
    """Whether a table prefix consists of ASCII letters, digits, ``_`` and ``.`` only."""
    return _TABLE_PREFIX.fullmatch(prefix) is not None


def prefixed(prefix: str, table: str) -> str:
    """The name of a table with the prefix of an installation.

    Raises:
        ValueError: the prefix is not valid, see :func:`is_valid_table_prefix`: a prefix is part
            of every statement.
    """
    if not is_valid_table_prefix(prefix):
        raise ValueError("the table prefix may only consist of letters, digits, '_' and '.'")
    return prefix + table


def statements(script: str) -> list[str]:
    """The statements of a script (a schema, a migration script): the comment lines removed,
    separated at ``;``, whitespace normalised. A script holds statements that end with a semicolon
    and comments on lines of their own that start with ``--``; no statement holds a semicolon."""
    lines = [line for line in script.split("\n") if not line.strip().startswith("--")]
    found = (" ".join(statement.split()) for statement in "\n".join(lines).split(";"))
    return [statement for statement in found if statement]


def script_variant(product_name: str) -> str:
    """The name the variant of a script carries for a database: ``h2``, ``postgresql``,
    ``mysql``, ``mariadb``, ``oracle`` or ``sqlserver``, as in the Java library, and ``unknown``
    for any other, SQLite among them, which runs the script for all."""
    name = product_name.lower()
    if "sql server" in name:
        return "sqlserver"
    for known in ("oracle", "postgresql", "mariadb", "mysql", "h2"):
        if known in name:
            return known
    return "unknown"


def prefix_statement(statement: str, default_prefix: str, table_prefix: str) -> str:
    """A statement of a script with the prefix of an installation in its names. A script names
    everything with the default prefix; a prefix may carry a schema (``ssf.EASYSSF_``), which a
    table takes and the name of a constraint or an index does not: PostgreSQL and others refuse a
    qualified name there, and an index is in the schema of its table anyway. Such a name gets the
    prefix with ``_`` in place of the dot, which keeps it apart from the same name in another
    schema where the database wants that."""
    if not default_prefix:
        return statement
    name_prefix = table_prefix.replace(".", "_")
    names = re.compile(
        r"(\b(?:CONSTRAINT|INDEX)(?:\s+IF\s+(?:NOT\s+)?EXISTS)?\s+)?" + re.escape(default_prefix), re.IGNORECASE
    )
    return names.sub(lambda match: match.group(1) + name_prefix if match.group(1) else table_prefix, statement)


def migrations_from_scripts(
    names: Sequence[str],
    product_name: str,
    read: Callable[[str], str | None],
    statement: Callable[[str], str] | None = None,
) -> list[Migration]:
    """The migrations of a schema from SQL scripts.

    A migration is the number and the words of the name, and the statements of the variant for
    the database or else of the script for all, see :func:`statements`. A script that takes long
    says how long other nodes wait for it (``Migration.patience``) in a comment line with an ISO
    8601 duration of hours, minutes and seconds: ``-- patience: PT30M``.

    Args:
        names: the migrations in their order, by the name of their script without the suffix:
            ``V1__baseline``.
        product_name: the name of the database (``Operations.database_product_name``), which
            chooses the variant of a script where there is one, see :func:`script_variant`.
        read: the text of a script by its file name (``V1__baseline.mysql.sql``), ``None`` if
            there is none.
        statement: what becomes of each statement, to put a table prefix in for instance.

    Raises:
        ValueError: a name is not one of a migration, a migration has no script or a patience is
            not such a duration.
    """
    from .migrator import Migration

    variant = script_variant(product_name)
    migrations: list[Migration] = []
    for name in names:
        parts = _SCRIPT_NAME.fullmatch(name)
        if parts is None:
            raise ValueError(f"not the name of a migration: {name}")
        # the script for this database, or the one for all
        script = read(f"{name}.{variant}.sql")
        if script is None:
            script = read(f"{name}.sql")
        if script is None:
            raise ValueError(f"the script is missing: {name}.sql")
        found = statements(script)
        patience = _SCRIPT_PATIENCE.search(script)
        migrations.append(
            Migration(
                version=int(parts.group(1)),
                description=parts.group(2).replace("_", " "),
                statements=tuple(statement(sql) if statement is not None else sql for sql in found),
                patience=_iso_duration(name, patience.group(1)) if patience is not None else timedelta(0),
            )
        )
    return migrations


def _iso_duration(name: str, text: str) -> timedelta:
    parts = _ISO_DURATION.fullmatch(text)
    if parts is None or text == "PT":
        raise ValueError(
            f"the patience of {name} is not a duration: {text}, expected hours, minutes and seconds as in PT1H30M"
        )
    hours, minutes, seconds = (int(part) if part else 0 for part in parts.groups())
    return timedelta(hours=hours, minutes=minutes, seconds=seconds)
