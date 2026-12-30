"""The database stores of the easyssf receiver on SQLAlchemy 2: processed SETs, revocations and
the acknowledgements a poller owes, in the three tables the Java, Go, .NET and Rust libraries use
(``EASYSSF_PROCESSED_SET``, ``EASYSSF_REVOCATION``, ``EASYSSF_POLL_ACK``), so that applications of
any of the five can share one database. A port of ``easyssf-receiver-jdbc`` of the Java library
and of ``receiver/sqlstore`` of the Go port.

The stores are plain SQL, see :mod:`easyssf.core.sql`, on a sync or an async engine. SQLite,
PostgreSQL, MySQL, MariaDB, Oracle Database and Microsoft SQL Server are tested.
"""

from easyssf.core.sql import Database, DuplicateKeyError, Operations, SqlError

from .cleanup import Cleanup, ExpiringStore
from .dedup import DEFAULT_RETENTION, SqlJtiDedupStore
from .pollack import DEFAULT_DELETE_BATCH_SIZE, MAX_DESCRIPTION_LENGTH, SqlPollAckStore
from .revocation import SqlTokenRevocationStore
from .schema import (
    MARIADB_SCHEMA_LOCATION,
    MARIADB_SCHEMA_SQL,
    MAX_IDENTIFIER_LENGTH,
    MIGRATION_LOCATION,
    MIGRATION_SCRIPTS,
    MYSQL_SCHEMA_LOCATION,
    MYSQL_SCHEMA_SQL,
    ORACLE_SCHEMA_SQL,
    SCHEMA_LOCATION,
    SCHEMA_SQL,
    SQLSERVER_SCHEMA_SQL,
    IdentifierError,
    Identifiers,
    MigrationScript,
    SchemaUpgrade,
    compares_identifiers_exactly,
    create_poll_ack_table,
    create_processed_set_table,
    create_revocation_table,
    exact_identifier_statements,
    for_database,
    identifiers,
    migrate,
    migrations,
    mismatch,
    missing_upgrades,
    prepare_table,
    processed_set_upgrades,
    require_exact_identifiers,
    require_storable_issuer,
)
from .statements import (
    STATE_IN_PROGRESS,
    STATE_PROCESSED,
    StoreStatements,
    poll_ack_table,
    processed_set_table,
    revocation_table,
    schema_version_table,
)
from .stores import Stores

__all__ = [
    "DEFAULT_DELETE_BATCH_SIZE",
    "DEFAULT_RETENTION",
    "MARIADB_SCHEMA_LOCATION",
    "MARIADB_SCHEMA_SQL",
    "MAX_DESCRIPTION_LENGTH",
    "MAX_IDENTIFIER_LENGTH",
    "MIGRATION_LOCATION",
    "MIGRATION_SCRIPTS",
    "MYSQL_SCHEMA_LOCATION",
    "MYSQL_SCHEMA_SQL",
    "ORACLE_SCHEMA_SQL",
    "SCHEMA_LOCATION",
    "SCHEMA_SQL",
    "SQLSERVER_SCHEMA_SQL",
    "STATE_IN_PROGRESS",
    "STATE_PROCESSED",
    "Cleanup",
    "Database",
    "DuplicateKeyError",
    "ExpiringStore",
    "IdentifierError",
    "Identifiers",
    "MigrationScript",
    "Operations",
    "SchemaUpgrade",
    "SqlError",
    "SqlJtiDedupStore",
    "SqlPollAckStore",
    "SqlTokenRevocationStore",
    "StoreStatements",
    "Stores",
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
    "poll_ack_table",
    "prepare_table",
    "processed_set_table",
    "processed_set_upgrades",
    "require_exact_identifiers",
    "require_storable_issuer",
    "revocation_table",
    "schema_version_table",
]
