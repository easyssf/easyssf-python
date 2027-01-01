"""The outbox of one transmitter as whoever operates it sees it: how much waits, which SETs were
given up and why, and what to do about them. The port of ``SsfOutboxAdministration`` of the Java
proof of concept, without its authorizer: who may call it is the application's to decide.

An entry is a signed SET, which may hold personal data: whatever shows entries to people should
leave :attr:`~easyssf.transmitter.outbox.OutboxEntry.encoded_set` out.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, datetime

from .outbox import EntryStatus, OutboxEntry, OutboxStore

__all__ = ["EntryId", "OutboxAdministration"]

EntryId = tuple[str, str]
"""What names an entry of the outbox of a transmitter: the identifier of its stream and the
``jti`` of its SET."""

_SETTLED = (EntryStatus.DELIVERED, EntryStatus.DEAD_LETTER)


class OutboxAdministration:
    """Looks at the entries of one issuer in an outbox that several transmitters may share.
    :attr:`Transmitter.outbox_administration
    <easyssf.transmitter.transmitter.Transmitter.outbox_administration>` is the one of a
    transmitter.

    Args:
        store: the outbox.
        issuer: the issuer of the transmitter whose entries are looked at.
        requeued: is run when entries were queued anew, to have them delivered at once and not
            when the outbox is next looked through.
        clock: tells the time.
    """

    def __init__(
        self,
        store: OutboxStore,
        issuer: str,
        requeued: Callable[[], None] | None = None,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if not issuer:
            raise ValueError("issuer must not be empty")
        self._store = store
        self._issuer = issuer
        self._requeued = requeued
        self._clock = clock if clock is not None else lambda: datetime.now(tz=UTC)

    async def counts(self, push: bool) -> dict[EntryStatus, int]:
        """How many entries the transmitter has in each status, of the pushed ones or of the
        polled ones; a status without entries is missing."""
        counts: dict[EntryStatus, int] = {}
        for entry in await self._store.all(self._issuer):
            if entry.push == push:
                counts[entry.status] = counts.get(entry.status, 0) + 1
        return counts

    async def entries(self, push: bool, status: EntryStatus, limit: int) -> list[OutboxEntry]:
        """The entries of the transmitter in that status, oldest first, ``limit`` at most."""
        if limit <= 0:
            return []
        return [entry for entry in await self._store.all(self._issuer, status) if entry.push == push][:limit]

    async def dead_letters(self, push: bool, limit: int) -> list[OutboxEntry]:
        """The SETs that were given up, oldest first, each with the error of its last attempt."""
        return await self.entries(push, EntryStatus.DEAD_LETTER, limit)

    async def entry(self, stream_id: str, jti: str) -> OutboxEntry | None:
        """The entry of that SET, ``None`` if the transmitter has none."""
        return await self._store.find(self._issuer, stream_id, jti)

    async def retry(self, push: bool, ids: Iterable[EntryId]) -> int:
        """Queues entries anew that were given up or delivered: they are tried as if they had
        just been queued, with all their attempts. What is pushed is pushed at once; what is
        polled is there for the next poll request. An entry that still waits is left as it is,
        and so are the entries of other transmitters. Returns how many were queued anew.

        A SET that was delivered and is queued anew is delivered twice: the receiver knows it
        by its ``jti``.
        """
        now = self._clock()
        queued = 0
        for stream_id, jti in dict.fromkeys(ids):
            entry = await self._store.find(self._issuer, stream_id, jti)
            if entry is None or entry.push != push or entry.status not in _SETTLED:
                continue
            await self._store.save(
                entry.with_changes(
                    status=EntryStatus.PENDING,
                    attempts=0,
                    queued_at=now,
                    next_attempt_at=None,
                    settled_at=None,
                    last_error="",
                    cause=None,
                )
            )
            queued += 1
        if queued and self._requeued is not None:
            self._requeued()
        return queued

    async def delete(self, push: bool, ids: Iterable[EntryId]) -> int:
        """Removes entries for good, whatever their status: an operator has looked at them. An
        entry that is under way is removed as well; its delivery is not recorded then. Entries
        of other transmitters are left alone. Returns how many were removed."""
        removed = 0
        for stream_id, jti in dict.fromkeys(ids):
            entry = await self._store.find(self._issuer, stream_id, jti)
            if entry is None or entry.push != push:
                continue
            await self._store.remove(entry)
            removed += 1
        return removed
