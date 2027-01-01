"""The lock of the transmitter as a row with a lease in ``EASYSSF_LOCK``, the table and the
statements of ``JdbcSsfTransmitterLock`` of the Java library: nodes of either library on one
database keep each other from changing the streams of a transmitter at the same time."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta

from easyssf.core.sql import DEFAULT_TABLE_PREFIX, DuplicateKeyError, Operations, key

from .schema import Tables

__all__ = ["SqlTransmitterLock"]


class SqlTransmitterLock:
    """A :class:`~easyssf.transmitter.lock.TransmitterLock` on the table ``EASYSSF_LOCK``.

    Args:
        operations: the database.
        table_prefix: the prefix of the table.
        clock: tells the time a lease is measured by; the nodes have to agree on it about as
            well as a lease is long.
    """

    def __init__(
        self,
        operations: Operations,
        table_prefix: str = DEFAULT_TABLE_PREFIX,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._operations = operations
        self._table = Tables(table_prefix).lock
        self._clock = clock if clock is not None else lambda: datetime.now(tz=UTC)

    async def try_acquire(self, name: str, holder: str, lease: timedelta) -> bool:
        """Implements :class:`~easyssf.transmitter.lock.TransmitterLock`."""
        if not name or not holder or lease <= timedelta(0):
            raise ValueError("a lock needs a name, a holder and a lease that is positive")
        now = int(self._clock().timestamp() * 1000)
        until = now + int(lease.total_seconds() * 1000)
        name_key = key(name)
        # free, run out, or the holder's own: one statement, which only one node wins
        taken = await self._operations.update(
            f"UPDATE {self._table} SET HOLDER = ?, LOCKED_UNTIL = ? WHERE NAME_KEY = ? "
            "AND (HOLDER = ? OR LOCKED_UNTIL <= ?)",
            holder,
            until,
            name_key,
            holder,
            now,
        )
        if taken == 1:
            return True
        if await self._operations.query(f"SELECT HOLDER FROM {self._table} WHERE NAME_KEY = ?", 1, name_key):
            return False
        # nobody ever had it
        try:
            inserted = await self._operations.update(
                f"INSERT INTO {self._table} (NAME_KEY, NAME, HOLDER, LOCKED_UNTIL) VALUES (?, ?, ?, ?)",
                name_key,
                name,
                holder,
                until,
            )
        except DuplicateKeyError:
            return False
        return inserted == 1

    async def release(self, name: str, holder: str) -> None:
        """Implements :class:`~easyssf.transmitter.lock.TransmitterLock`."""
        await self._operations.update(
            f"UPDATE {self._table} SET LOCKED_UNTIL = 0 WHERE NAME_KEY = ? AND HOLDER = ?", key(name), holder
        )
