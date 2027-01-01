"""A transmitter as whoever operates it sees it, an administration console or a job: its outbox
(:class:`OutboxAdministration`: how much waits, which SETs were given up and why, and what to do
about them) and its streams (:class:`StreamAdministration`: look at all of them, pause, disable
and enable one, delete one, have one verified). The port of ``SsfOutboxAdministration`` and
``SsfStreamAdministrationService`` of the Java proof of concept. Who may call them is asked of
the :data:`~easyssf.transmitter.authorization.TransmitterAuthorizer` of the transmitter.

An entry is a signed SET, which may hold personal data: whatever shows entries to people should
leave :attr:`~easyssf.transmitter.outbox.OutboxEntry.encoded_set` out.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from easyssf.core import StreamState, StreamStatus

from .authorization import AuthorizationContext, TransmitterAuthorizer, TransmitterOperation, allow_all, authorize
from .outbox import EntryStatus, OutboxEntry, OutboxStore
from .store import Stream

if TYPE_CHECKING:
    from .transmitter import Transmitter

__all__ = ["EntryId", "OutboxAdministration", "StreamAdministration"]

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
        authorizer: says whether the caller may do an operation; it is asked with the issuer,
            and with the receiver and the stream as well where one entry is looked at.
            Everything is allowed by default.
    """

    def __init__(
        self,
        store: OutboxStore,
        issuer: str,
        requeued: Callable[[], None] | None = None,
        clock: Callable[[], datetime] | None = None,
        authorizer: TransmitterAuthorizer | None = None,
    ) -> None:
        if not issuer:
            raise ValueError("issuer must not be empty")
        self._store = store
        self._issuer = issuer
        self._requeued = requeued
        self._clock = clock if clock is not None else lambda: datetime.now(tz=UTC)
        self._authorizer: TransmitterAuthorizer = authorizer if authorizer is not None else allow_all

    async def _check(self, operation: TransmitterOperation) -> None:
        await authorize(self._authorizer, operation, AuthorizationContext(self._issuer))

    async def counts(self, push: bool) -> dict[EntryStatus, int]:
        """How many entries the transmitter has in each status, of the pushed ones or of the
        polled ones; a status without entries is missing."""
        await self._check(TransmitterOperation.OUTBOX_READ)
        counts: dict[EntryStatus, int] = {}
        for entry in await self._store.all(self._issuer):
            if entry.push == push:
                counts[entry.status] = counts.get(entry.status, 0) + 1
        return counts

    async def entries(self, push: bool, status: EntryStatus, limit: int) -> list[OutboxEntry]:
        """The entries of the transmitter in that status, oldest first, ``limit`` at most."""
        await self._check(TransmitterOperation.OUTBOX_READ)
        if limit <= 0:
            return []
        return [entry for entry in await self._store.all(self._issuer, status) if entry.push == push][:limit]

    async def dead_letters(self, push: bool, limit: int) -> list[OutboxEntry]:
        """The SETs that were given up, oldest first, each with the error of its last attempt."""
        return await self.entries(push, EntryStatus.DEAD_LETTER, limit)

    async def entry(self, stream_id: str, jti: str) -> OutboxEntry | None:
        """The entry of that SET, ``None`` if the transmitter has none."""
        entry = await self._store.find(self._issuer, stream_id, jti)
        # before the answer: whoever may not look does not learn whether it is there
        context = AuthorizationContext(
            self._issuer, entry.receiver or None if entry is not None else None, stream_id if entry else None
        )
        await authorize(self._authorizer, TransmitterOperation.OUTBOX_READ, context)
        return entry

    async def retry(self, push: bool, ids: Iterable[EntryId]) -> int:
        """Queues entries anew that were given up or delivered: they are tried as if they had
        just been queued, with all their attempts. What is pushed is pushed at once; what is
        polled is there for the next poll request. An entry that still waits is left as it is,
        and so are the entries of other transmitters. Returns how many were queued anew.

        A SET that was delivered and is queued anew is delivered twice: the receiver knows it
        by its ``jti``.
        """
        await self._check(TransmitterOperation.OUTBOX_RETRY)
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
        await self._check(TransmitterOperation.OUTBOX_DELETE)
        removed = 0
        for stream_id, jti in dict.fromkeys(ids):
            entry = await self._store.find(self._issuer, stream_id, jti)
            if entry is None or entry.push != push:
                continue
            await self._store.remove(entry)
            removed += 1
        return removed


class StreamAdministration:
    """What the application itself does with the streams of a transmitter, as opposed to what a
    receiver does with its own through the stream management API. It is not behind the endpoints
    and asks for no receiver; the authorizer is asked before each operation, with the receiver
    of the stream where the operation is about one stream.
    :attr:`Transmitter.stream_administration
    <easyssf.transmitter.transmitter.Transmitter.stream_administration>` is the one of a
    transmitter.

    A stream holds what stands for the ``Authorization`` header of its pushes
    (``stream.request.delivery.authorization_header``), the header itself unless the transmitter
    has a :class:`~easyssf.transmitter.secret_store.SecretStore`: whatever shows streams to
    people should leave it out.

    Args:
        transmitter: the transmitter whose streams are looked at.
        authorizer: says whether the caller may do an operation; everything is allowed by default.
    """

    def __init__(self, transmitter: Transmitter, authorizer: TransmitterAuthorizer | None = None) -> None:
        self._transmitter = transmitter
        self._authorizer: TransmitterAuthorizer = authorizer if authorizer is not None else allow_all

    async def _check(self, operation: TransmitterOperation, stream_id: str | None = None) -> Stream | None:
        issuer = self._transmitter.issuer
        if stream_id is None:
            await authorize(self._authorizer, operation, AuthorizationContext(issuer))
            return None
        stream = await self._transmitter.stream_store.find(issuer, stream_id)
        # before the answer: whoever may not look does not learn whether it is there
        context = AuthorizationContext(issuer, stream.receiver if stream is not None else None, stream_id)
        await authorize(self._authorizer, operation, context)
        return stream

    async def streams(self) -> list[Stream]:
        """All streams of the transmitter, of every receiver."""
        await self._check(TransmitterOperation.STREAM_READ)
        return await self._transmitter.stream_store.all(self._transmitter.issuer)

    async def find(self, stream_id: str) -> Stream | None:
        """The stream, ``None`` if the transmitter has none with that identifier."""
        return await self._check(TransmitterOperation.STREAM_READ, stream_id)

    async def update_status(self, stream_id: str, state: StreamState, reason: str = "") -> StreamStatus:
        """Changes the status of a stream and tells its receiver with a stream updated event
        (SSF 1.0, section 8.1.5). A stream that has the status already is left as it is and no
        event is sent. The status is the receiver's to change as well (section 8.1.2.2): a
        stream that is paused or disabled here can be enabled by its receiver.

        Raises:
            LookupError: there is no such stream.
        """
        await self._check(TransmitterOperation.STREAM_STATUS, stream_id)
        return await self._transmitter.set_status(stream_id, state, reason)

    async def delete_stream(self, stream_id: str) -> None:
        """Deletes a stream, with what waits for it and what its receiver registered. The
        receiver is not told: there is no event for it, its next request for the stream is
        answered with 404.

        Raises:
            LookupError: there is no such stream.
        """
        await self._check(TransmitterOperation.STREAM_DELETE, stream_id)
        await self._transmitter.remove_stream(stream_id)

    async def expire_inactive_streams(self) -> list[str]:
        """Pauses, disables or deletes the streams whose receiver was not seen for the
        inactivity timeout, as the settings of the transmitter say, ahead of the transmitter
        doing so by itself. Returns the identifiers of the streams it acted on."""
        await self._check(TransmitterOperation.STREAM_EXPIRE)
        return await self._transmitter.expire_inactive_streams()

    async def send_verification(self, stream_id: str) -> None:
        """Sends a verification event to a stream that its receiver did not ask for, to see that
        the stream delivers (SSF 1.0, section 8.1.4.1). It has no ``state``. A disabled stream
        gets one only if the registration of its receiver says so
        (``verification_regardless_of_status``).

        Raises:
            LookupError: there is no such stream.
        """
        await self._check(TransmitterOperation.STREAM_VERIFY, stream_id)
        await self._transmitter.verify_stream(stream_id)
