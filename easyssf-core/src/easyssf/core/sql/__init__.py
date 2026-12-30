"""The database code a receiver and a transmitter share, on SQLAlchemy 2: :class:`Operations` runs
statements and reads rows, the :class:`Migrator` applies numbered schema migrations and notes
them in a version table, and :func:`key` makes the key of a row. Needs the extra
``easyssf-core[sql]``. A port of ``org.easyssf.core.jdbc`` of easyssf for Java and of ``sqlcore``
of the Go port; the stores are in ``easyssf-receiver-sqlalchemy``.
"""

from .keys import character_count, cut, key, key_of_text, utf16_length, utf16_units
from .migrator import (
    COMPONENT_COMMON,
    COMPONENT_RECEIVER,
    COMPONENT_TRANSMITTER,
    DEFAULT_MIGRATION_PATIENCE,
    Applier,
    Migration,
    Migrator,
)
from .operations import (
    Database,
    DuplicateKeyError,
    Operations,
    Row,
    SqlError,
    first_int,
    in_clause,
    placeholders,
)
from .scripts import (
    DEFAULT_TABLE_PREFIX,
    SCHEMA_VERSION_TABLE_NAME,
    is_valid_table_prefix,
    migrations_from_scripts,
    prefix_statement,
    prefixed,
    script_variant,
    statements,
)

__all__ = [
    "COMPONENT_COMMON",
    "COMPONENT_RECEIVER",
    "COMPONENT_TRANSMITTER",
    "DEFAULT_MIGRATION_PATIENCE",
    "DEFAULT_TABLE_PREFIX",
    "SCHEMA_VERSION_TABLE_NAME",
    "Applier",
    "Database",
    "DuplicateKeyError",
    "Migration",
    "Migrator",
    "Operations",
    "Row",
    "SqlError",
    "character_count",
    "cut",
    "first_int",
    "in_clause",
    "is_valid_table_prefix",
    "key",
    "key_of_text",
    "migrations_from_scripts",
    "placeholders",
    "prefix_statement",
    "prefixed",
    "script_variant",
    "statements",
    "utf16_length",
    "utf16_units",
]
