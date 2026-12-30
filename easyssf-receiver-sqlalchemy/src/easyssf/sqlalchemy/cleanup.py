"""The periodic cleanup of the expired rows of the stores."""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Sequence
from datetime import timedelta
from typing import Protocol

from easyssf.core.sql import SqlError

__all__ = ["Cleanup", "ExpiringStore"]

_log = logging.getLogger("easyssf.sqlalchemy")


class ExpiringStore(Protocol):
    """A store whose rows expire."""

    @property
    def name(self) -> str:
        """The name of the store, for messages."""
        ...

    async def purge_expired(self) -> int:
        """Removes the rows that expired; how many."""
        ...


class Cleanup:
    """Purges the expired rows of stores every interval (``JdbcSsfStoreCleanup`` in Java). The
    stores also purge when they are written to; this is for an instance that only reads, and for
    a table nothing is written to any more. The work is an ``asyncio.Task`` the cleanup owns:
    :meth:`start` returns at once, :meth:`stop` cancels and awaits it.

    Args:
        stores: the stores to purge.
        interval: how often; zero or less turns the cleanup off.
        logger: where failures are logged, ``easyssf.sqlalchemy`` by default.
    """

    def __init__(
        self, stores: Sequence[ExpiringStore], interval: timedelta, logger: logging.Logger | None = None
    ) -> None:
        self._stores = tuple(stores)
        self._interval = interval
        self._log = logger if logger is not None else _log
        self._task: asyncio.Task[None] | None = None

    @property
    def interval(self) -> timedelta:
        """How often the stores are purged."""
        return self._interval

    @property
    def is_enabled(self) -> bool:
        """Whether there is anything to do: an interval and stores."""
        return self._interval > timedelta(0) and bool(self._stores)

    @property
    def is_running(self) -> bool:
        """Whether the cleanup was started and not stopped."""
        return self._task is not None

    async def purge_expired(self) -> int:
        """Purges the stores now; how many rows went. A store that fails is logged and passed
        over."""
        deleted = 0
        for store in self._stores:
            try:
                deleted += await store.purge_expired()
            except SqlError as error:
                self._log.warning("Could not purge the expired rows of %s: %s", store.name, error)
        if deleted > 0:
            self._log.debug("Purged %d expired rows", deleted)
        return deleted

    async def start(self) -> None:
        """Starts the cleanup, unless it runs or has nothing to do."""
        if self._task is None and self.is_enabled:
            self._task = asyncio.create_task(self._run(), name="easyssf-sqlalchemy-cleanup")

    async def stop(self) -> None:
        """Stops the cleanup and waits for it to end."""
        task, self._task = self._task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def __aenter__(self) -> Cleanup:
        await self.start()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.stop()

    async def _run(self) -> None:
        while True:
            await asyncio.sleep(self._interval.total_seconds())
            await self.purge_expired()
