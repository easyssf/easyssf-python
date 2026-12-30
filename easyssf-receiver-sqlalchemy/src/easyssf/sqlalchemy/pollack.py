"""The store of the acknowledgements a poller owes, on a database table."""

from __future__ import annotations

import contextlib
from collections.abc import Sequence
from datetime import datetime, timedelta
from typing import Final

from easyssf.core.sql import DEFAULT_TABLE_PREFIX, DuplicateKeyError, Operations, cut, first_int
from easyssf.core.unicode import storable
from easyssf.receiver import Clock, PendingAck
from easyssf.receiver.errors import system_clock

from .dedup import CLEANUP_INTERVAL, DEFAULT_RETENTION, millis, millis_of
from .schema import create_poll_ack_table, identifiers, prepare_table, require_storable_issuer
from .statements import StoreStatements, poll_ack_table

__all__ = ["DEFAULT_DELETE_BATCH_SIZE", "MAX_DESCRIPTION_LENGTH", "SqlPollAckStore"]

MAX_DESCRIPTION_LENGTH: Final = 1024
"""The most characters of the description of an error the table keeps, in UTF-16 code units; a
longer one is cut."""
DEFAULT_DELETE_BATCH_SIZE: Final = 100
"""How many acknowledgements one ``DELETE`` removes at once by default."""


class SqlPollAckStore:
    """A :class:`~easyssf.receiver.PollAckStore` that keeps what a poller owes its transmitter in
    a database table (``JdbcSsfPollAckStore`` in Java): an acknowledgement survives a restart and
    goes out with the first poll after it, from whichever instance polls.

    Entries nobody could deliver are removed after the retention: the store deletes them when it
    is written to, at most once a minute, and :meth:`purge_expired` does so on demand. The
    description of an error is kept as far as the column takes it, U+0000 and what is not Unicode
    replaced.

    Args:
        operations: what runs the statements.
        statements: the statements to run, those of the library for the default table prefix if
            ``None``.
        retention: how long an entry no poll request managed to deliver is kept,
            :data:`~easyssf.sqlalchemy.DEFAULT_RETENTION` if not positive.
        delete_batch_size: how many entries one ``DELETE`` removes at once; databases limit the
            parameters of a statement. :data:`DEFAULT_DELETE_BATCH_SIZE` if not positive.
        clock: the clock of the store; the system clock by default.
    """

    name: Final = "SqlPollAckStore"

    def __init__(
        self,
        operations: Operations,
        statements: StoreStatements | None = None,
        *,
        retention: timedelta = DEFAULT_RETENTION,
        delete_batch_size: int = DEFAULT_DELETE_BATCH_SIZE,
        clock: Clock | None = None,
    ) -> None:
        self._operations = operations
        self._statements = statements if statements is not None else StoreStatements(DEFAULT_TABLE_PREFIX)
        self._table = poll_ack_table(self._statements.table_prefix)
        self._retention = retention if retention > timedelta(0) else DEFAULT_RETENTION
        self._delete_batch_size = delete_batch_size if delete_batch_size > 0 else DEFAULT_DELETE_BATCH_SIZE
        self.clock: Clock = clock if clock is not None else system_clock
        """The clock of the store."""
        self._next_cleanup: datetime | None = None

    @property
    def table(self) -> str:
        """The name of the table."""
        return self._table

    async def prepare_table(self, *, create: bool, hint: str = "") -> None:
        """Makes sure the table exists and compares identifiers exactly, see
        :func:`easyssf.sqlalchemy.prepare_table`."""
        await prepare_table(
            self._operations,
            self._table,
            create_poll_ack_table(self._statements.table_prefix),
            create=create,
            hint=hint,
        )

    async def require_storable_issuer(self, issuer: str) -> None:
        """Refuses an issuer of more characters than the table keeps, see
        :func:`easyssf.sqlalchemy.require_storable_issuer`."""
        await require_storable_issuer(self._operations, issuer, self._table)

    async def record(self, issuer: str, ack: PendingAck) -> None:
        """Records an acknowledgement or error report; the same ``jti`` again does nothing."""
        await self.require_storable_issuer(issuer)
        now = self.clock()
        if self._next_cleanup is None or now > self._next_cleanup:
            await self.purge_expired()
        code: str | None = None
        description: str | None = None
        if ack.is_error:
            code = ack.error
            if ack.description:
                description = cut(storable(ack.description), MAX_DESCRIPTION_LENGTH)
        # a duplicate: the same jti again does nothing
        with contextlib.suppress(DuplicateKeyError):
            written = await identifiers(self._operations)
            await self._operations.update(
                self._statements.poll_ack_insert,
                written.stored(issuer),
                written.stored(ack.jti),
                code,
                description,
                millis(now),
            )

    async def pending(self, issuer: str, limit: int) -> list[PendingAck]:
        """What is owed to the transmitter, oldest first, at most ``limit``; all if negative."""
        await self.require_storable_issuer(issuer)
        written = await identifiers(self._operations)
        rows = await self._operations.query(self._statements.poll_ack_select, limit, written.stored(issuer))
        return [PendingAck(written.read(str(row[0])), str(row[1] or ""), str(row[2] or "")) for row in rows]

    async def remove(self, issuer: str, jtis: Sequence[str]) -> None:
        """Removes entries the transmitter has received."""
        await self.require_storable_issuer(issuer)
        written = await identifiers(self._operations)
        for start in range(0, len(jtis), self._delete_batch_size):
            chunk = [written.stored(jti) for jti in jtis[start : start + self._delete_batch_size]]
            await self._operations.update(self._statements.poll_ack_delete(len(chunk)), written.stored(issuer), *chunk)

    async def size(self, issuer: str) -> int:
        """The number of entries waiting for the transmitter."""
        await self.require_storable_issuer(issuer)
        written = await identifiers(self._operations)
        rows = await self._operations.query(self._statements.poll_ack_count, 1, written.stored(issuer))
        return max(first_int(rows) or 0, 0)

    async def purge_expired(self) -> int:
        """Removes the entries that are older than the retention; how many."""
        now = self.clock()
        self._next_cleanup = now + CLEANUP_INTERVAL
        return await self._operations.update(
            self._statements.poll_ack_delete_expired, millis(now) - millis_of(self._retention)
        )
