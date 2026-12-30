"""The database stores of a receiver, from its configuration."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any, Final

from sqlalchemy import Engine

from easyssf.core.sql import Database, Operations, SqlError
from easyssf.receiver import Clock, ReceiverConfig
from easyssf.receiver.config import SCHEMA_ALWAYS, SCHEMA_NEVER

from .cleanup import Cleanup
from .dedup import SqlJtiDedupStore
from .pollack import SqlPollAckStore
from .revocation import SqlTokenRevocationStore
from .schema import MIGRATION_LOCATION, migrate, mismatch
from .statements import StoreStatements

if TYPE_CHECKING:
    from sqlalchemy.ext.asyncio import AsyncEngine

__all__ = ["Stores"]

_log = logging.getLogger("easyssf.sqlalchemy")

_HINT: Final = (
    'set easyssf.receiver.data.initialize-schema = "always" to have it created on startup, or set '
    "easyssf.receiver.data.enabled = false to keep the state of the receiver in memory"
)


class Stores:
    """The database stores of the receiver, built from ``data``, ``dedup`` and ``revocation`` of
    its configuration: the counterpart of the JDBC auto-configuration of the Spring Boot starter.

    Example:
        >>> stores = Stores(engine, config)
        >>> await stores.prepare_tables()          # checks or migrates the tables, per data.*
        >>> receiver = Receiver(config, **stores.receiver_arguments())
        >>> async with stores.cleanup(), receiver:
        ...     ...

    Args:
        engine: an ``Engine`` or ``AsyncEngine`` (needs ``sqlalchemy[asyncio]``) of SQLAlchemy 2, or the
            :class:`~easyssf.core.sql.Operations` on one.
        config: the configuration of the receiver.
        statements: the statements the stores run, for an installation with statements of its
            own; those of the library for ``data.table-prefix`` by default.
        database: the database to take the one of the engine for, where it is compatible with
            another and its dialect has a name of its own.
        clock: the clock of the three stores, for tests; the system clock by default.
        logger: where the stores and the cleanup log, ``easyssf.sqlalchemy`` by default.

    Raises:
        ValueError: the table prefix is not letters, digits, ``_`` and ``.``.
    """

    def __init__(
        self,
        engine: Engine | AsyncEngine | Operations,
        config: ReceiverConfig,
        *,
        statements: StoreStatements | None = None,
        database: Database | None = None,
        clock: Clock | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._operations = engine if isinstance(engine, Operations) else Operations(engine, database=database)
        data = config.data
        statements = statements if statements is not None else StoreStatements(data.table_prefix)
        self._prefix = statements.table_prefix
        self._enabled = data.enabled
        self._initialize_schema = data.schema_initialization
        self._cleanup_interval = data.cleanup_interval
        self._log = logger if logger is not None else _log
        self._dedup = SqlJtiDedupStore(
            self._operations, statements, retention=config.dedup.retention, lease=config.dedup.lease, clock=clock
        )
        self._revocations = SqlTokenRevocationStore(
            self._operations, statements, ttl=config.revocation.ttl, clock=clock
        )
        self._acks = SqlPollAckStore(
            self._operations,
            statements,
            retention=data.ack_retention,
            delete_batch_size=data.ack_delete_batch_size,
            clock=clock,
        )

    @property
    def operations(self) -> Operations:
        """What the stores run their statements with."""
        return self._operations

    @property
    def is_enabled(self) -> bool:
        """Whether the stores are used, ``data.enabled``."""
        return self._enabled

    @property
    def jti_dedup_store(self) -> SqlJtiDedupStore:
        """The dedup store."""
        return self._dedup

    @property
    def token_revocation_store(self) -> SqlTokenRevocationStore:
        """The revocation store."""
        return self._revocations

    @property
    def poll_ack_store(self) -> SqlPollAckStore:
        """The poll acknowledgement store."""
        return self._acks

    @property
    def creates_tables(self) -> bool:
        """Whether the tables are to be created and changed, by ``data.initialize-schema``:
        ``always``, ``never``, or ``embedded`` for an embedded database (SQLite) only."""
        if self._initialize_schema == SCHEMA_ALWAYS:
            return True
        if self._initialize_schema == SCHEMA_NEVER:
            return False
        return self._operations.is_embedded_database

    async def prepare_tables(self) -> None:
        """Brings the tables to the schema of the release where the application lets the receiver
        change them (``data.initialize-schema`` is ``always``, or ``embedded`` on an embedded
        database): all three tables, by the numbered migrations, each applied once and noted in
        the version table, see :func:`easyssf.sqlalchemy.migrate`. On MySQL and MariaDB that
        rebuilds the tables of an earlier release once, so that identifiers are compared exactly.
        Where it does not, tables the library versioned have to be at the version of the release;
        an installation with a migration tool has no rows of the receiver in the version table
        and is taken at its word. Either way every table is then checked: that it exists, has the
        columns of this release and tells two identifiers apart. Does nothing if the stores are
        disabled.

        Raises:
            SqlError: a table is missing, outdated or compares identifiers inexactly and is not
                to be changed, with the statements to run: better at startup than on the first
                event.
        """
        if not self._enabled:
            return
        create = self.creates_tables
        if create:
            applied = await migrate(self._operations, self._prefix)
            if applied:
                self._log.info(
                    "Brought the tables of the easyssf receiver to schema version %d: %s",
                    applied[-1].version,
                    ", ".join(f"{migration.version} {migration.description}" for migration in applied),
                )
        else:
            wrong = await mismatch(self._operations, self._prefix)
            if wrong:
                raise SqlError(
                    f"The tables of the easyssf receiver are not at the schema of this release: {wrong}. Apply the "
                    f'scripts in {MIGRATION_LOCATION}, or set easyssf.receiver.data.initialize-schema = "always" '
                    "to have them applied on startup"
                )
        await self._dedup.prepare_table(create=create, hint=_HINT)
        await self._revocations.prepare_table(create=create, hint=_HINT)
        await self._acks.prepare_table(create=create, hint=_HINT)
        self._log.info("The SSF receiver keeps its state in the database")

    def cleanup(self) -> Cleanup:
        """A cleanup of the expired rows of the three stores every ``data.cleanup-interval``;
        start it with ``await cleanup.start()`` or ``async with``."""
        stores = (self._dedup, self._revocations, self._acks) if self._enabled else ()
        return Cleanup(stores, self._cleanup_interval, self._log)

    def receiver_arguments(self) -> dict[str, Any]:
        """The three stores as the keyword arguments of :class:`~easyssf.receiver.Receiver`, in
        place of its in-memory ones; none if the stores are disabled."""
        if not self._enabled:
            return {}
        return {
            "dedup_store": self._dedup,
            "revocation_store": self._revocations,
            "poll_ack_store": self._acks,
        }
