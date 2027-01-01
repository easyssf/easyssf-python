"""A lock that the nodes of an application share, for what only one of them may do at a time:
changing the streams of a transmitter, so that the rules that hold across the streams of a
receiver, how many it has and which event types each delivers, are checked against streams
nobody else is changing. The port of ``SsfTransmitterLock`` of the Java proof of concept.

Where several nodes work on one database the lock has to be the database's or the cluster's:
``easyssf.transmitter.sql.SqlTransmitterLock`` is a row with a lease in the table of the Java
library. :class:`LocalTransmitterLock` is for one process. The SETs of the outbox need no lock
here: a node claims each of them by itself.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Protocol

__all__ = ["LocalTransmitterLock", "TransmitterLock", "streams_lock_name"]


class TransmitterLock(Protocol):
    """A lock by name that a holder takes for a time."""

    async def try_acquire(self, name: str, holder: str, lease: timedelta) -> bool:
        """Takes the lock if nobody has it: whether the caller has it now. The same holder may
        take a lock again that it has; after ``lease`` the lock is free again whatever became of
        its holder."""
        ...

    async def release(self, name: str, holder: str) -> None:
        """Gives the lock back, if the holder still has it."""
        ...


def streams_lock_name(issuer: str) -> str:
    """The name of the lock the streams of the transmitter with that issuer are changed under,
    the same as in the Java library."""
    return "easyssf-streams:" + issuer


class LocalTransmitterLock:
    """A lock within one process, which is all a transmitter that keeps its state in memory
    needs. A lock whose holder did not give it back is free after its lease."""

    def __init__(self) -> None:
        self._holders: dict[str, tuple[str, datetime]] = {}

    async def try_acquire(self, name: str, holder: str, lease: timedelta) -> bool:
        """Implements :class:`TransmitterLock`."""
        if not name or not holder or lease <= timedelta(0):
            raise ValueError("a lock needs a name, a holder and a lease that is positive")
        now = datetime.now(tz=UTC)
        held = self._holders.get(name)
        if held is not None and held[0] != holder and held[1] > now:
            return False
        self._holders[name] = (holder, now + lease)
        return True

    async def release(self, name: str, holder: str) -> None:
        """Implements :class:`TransmitterLock`."""
        held = self._holders.get(name)
        if held is not None and held[0] == holder:
            del self._holders[name]
