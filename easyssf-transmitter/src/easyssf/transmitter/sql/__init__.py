"""The stores of a transmitter in a database, on SQLAlchemy 2: its streams, their subjects, its
receiver registrations and its outbox, in the tables of ``easyssf-transmitter-jdbc`` of the Java
library, whose scripts ship with this package. Needs the extra ``easyssf-transmitter[sql]``.
Experimental and not published, like the transmitter itself.

Example:
    >>> operations = Operations(engine)
    >>> await migrate(operations)                      # or require_tables(operations)
    >>> transmitter = Transmitter(settings, signer, **stores(operations))

SQLite, PostgreSQL, MySQL, MariaDB, Oracle Database and Microsoft SQL Server are tested.
"""

from typing import Any

from easyssf.core.sql import DEFAULT_TABLE_PREFIX, Operations

from .lock import SqlTransmitterLock
from .outbox import KIND_POLL, KIND_PUSH, SqlOutboxStore
from .schema import (
    MIGRATION_SCRIPTS,
    ORACLE_SCHEMA_SQL,
    SCHEMA_SQL,
    SQLSERVER_SCHEMA_SQL,
    MigrationScript,
    Tables,
    migrate,
    migrations,
    mismatch,
    require_tables,
    schema_sql,
)
from .stores import SqlReceiverRegistrationStore, SqlStreamStore, SqlSubjectStore

__all__ = [
    "KIND_POLL",
    "KIND_PUSH",
    "MIGRATION_SCRIPTS",
    "ORACLE_SCHEMA_SQL",
    "SCHEMA_SQL",
    "SQLSERVER_SCHEMA_SQL",
    "MigrationScript",
    "SqlOutboxStore",
    "SqlReceiverRegistrationStore",
    "SqlStreamStore",
    "SqlSubjectStore",
    "SqlTransmitterLock",
    "Tables",
    "migrate",
    "migrations",
    "mismatch",
    "require_tables",
    "schema_sql",
    "stores",
]


def stores(operations: Operations, table_prefix: str = DEFAULT_TABLE_PREFIX) -> dict[str, Any]:
    """The four stores on a database, and its lock, as the keyword arguments of
    :class:`~easyssf.transmitter.Transmitter`: ``streams``, ``subjects``, ``outbox``,
    ``registrations`` and ``lock``."""
    return {
        "streams": SqlStreamStore(operations, table_prefix),
        "subjects": SqlSubjectStore(operations, table_prefix),
        "outbox": SqlOutboxStore(operations, table_prefix),
        "registrations": SqlReceiverRegistrationStore(operations, table_prefix),
        "lock": SqlTransmitterLock(operations, table_prefix),
    }
