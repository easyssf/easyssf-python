"""One transmitter: one issuer, its streams, and the events it publishes.

:class:`Transmitter` has the operations of the stream management API without HTTP (SSF 1.0,
section 8.1), publishes events to the streams they are for, and delivers their SETs through an
outbox, pushed (RFC 8935) or polled (RFC 8936). The port of ``SsfTransmitter`` and its services
of the Java proof of concept; everything is in memory.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import inspect
import logging
import secrets
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final

import httpx

from easyssf.core import (
    Claims,
    DeliveryMethod,
    ErrorCode,
    Event,
    Profile,
    StreamConfiguration,
    StreamDelivery,
    StreamEvent,
    StreamRequest,
    StreamRequestError,
    StreamState,
    StreamStatus,
    event_types,
    known_error_code,
    new_jti,
    new_set,
)
from easyssf.core.signing import Signer
from easyssf.core.uris import reason_of

from .administration import OutboxAdministration, StreamAdministration
from .authorization import TransmitterAuthorizer
from .keys import SigningKeys
from .lock import LocalTransmitterLock, TransmitterLock, streams_lock_name
from .mapping import (
    EventMapper,
    IdentitySubjectMapper,
    MappingContext,
    StreamEventFilter,
    SubjectMapper,
    SubjectMatcher,
    matching_subjects,
)
from .metrics import NoopTransmitterMetrics, PushMetricOutcome, SuppressReason, TransmitterMetrics
from .observations import NoopTransmitterObservations, QueuedSet, TransmitterObservations
from .outbox import DeadLetterCause, EntryStatus, InMemoryOutbox, OutboxEntry, OutboxSettings, OutboxStore
from .push import HttpSetPusher, PushOutcome, PushResult, SetPusher, type_name
from .registration import InMemoryReceiverRegistrationStore, ReceiverRegistration, ReceiverRegistrationStore
from .secret_store import PlainSecretStore, SecretContext, SecretStore
from .settings import (
    DEFAULT_SUBJECTS_ALL,
    INACTIVITY_DELETE,
    INACTIVITY_DISABLE,
    PushEndpointPolicy,
    TransmitterSettings,
    standard_push_endpoint_policy,
)
from .store import InMemoryStreamStore, InMemorySubjectStore, Stream, StreamStore, SubjectStore, subject_key

__all__ = ["Publication", "StreamManagementError", "Transmitter"]

_log: Final = logging.getLogger("easyssf.transmitter")

_LOCK_WAIT: Final = timedelta(seconds=10)
"""How long a change of a stream waits for the lock of the streams before it is refused."""
_LOCK_LEASE: Final = timedelta(seconds=30)
"""After how long the lock of the streams is free again, whatever became of its holder."""
_HAND_OVER_DELAY: Final = timedelta(seconds=5)
"""How long a SET of a stream that is polled by now is put off if it could not be handed over to the
poll at once."""
_LOCAL_LOCK: Final = LocalTransmitterLock()
"""The lock of this process: one for all transmitters, as they may share a store."""
_MAX_POLL_READS: Final = 3
"""How often a poll reads again for the places that SETs of an earlier generation took."""

Clock = Callable[[], datetime]
AfterCommit = Callable[[Callable[[], None]], None]
"""Runs a task after the commit of the transaction the caller is in, and at once where there is
none: how a SET that was queued with a transaction is pushed after its commit and not before."""


def _now() -> datetime:
    return datetime.now(tz=UTC)


class StreamManagementError(Exception):
    """A request of the stream management API the transmitter refuses, with the HTTP status that
    says so (SSF 1.0, section 8.1.1)."""

    def __init__(self, status: int, code: str, description: str, retry_after: timedelta | None = None) -> None:
        super().__init__(description)
        self.status = status
        """The HTTP status."""
        self.code = code
        """A code for the body of the response."""
        self.description = description
        """What is wrong, for the receiver."""
        self.retry_after = retry_after
        """How long to wait, for a 429."""


@dataclass(frozen=True, slots=True)
class Publication:
    """What became of an event that was published."""

    txn: str
    """The transaction id of its SETs (RFC 8417, section 2.2)."""
    queued: tuple[tuple[str, str], ...]
    """The stream identifier and the ``jti`` of each SET that was queued."""
    duplicates: tuple[str, ...] = ()
    """The streams that had the SET already, by its idempotency key."""


class Transmitter:
    """A transmitter for one issuer.

    Args:
        settings: its issuer and what follows from it.
        signer: signs the SETs; its public key is the JWK Set. :class:`SigningKeys` for a key
            that changes: it signs with one key and publishes others besides.
        http_client: pushes the SETs, a client of its own if ``None``, which :meth:`stop` closes.
        streams: the stream store, in memory by default; several transmitters may share one.
            The stores of ``easyssf.transmitter.sql`` keep all four in a database.
        subjects: the subject store.
        outbox: the outbox.
        outbox_settings: its numbers.
        pusher: pushes one SET, over ``http_client`` by default.
        push_endpoint_policy: where the transmitter pushes, the standard policy with the
            ``insecure_push_endpoint_urls`` of the settings by default.
        registrations: what the transmitter knows of its receivers; a receiver that is not
            registered gets what the transmitter offers to everybody.
        after_commit: runs the push of what was published after the commit of the caller's
            transaction, at once by default.
        on_verification: called with the stream when its receiver asked for a verification and
            the event was queued; it may be a coroutine function.
        subject_mapper: says how each receiver knows a subject: the ``sub_id`` of its SETs, and
            the subject it names when it adds or removes one. Every receiver knows a subject as
            the application does by default.
        event_mapper: says what the payload of an event is for each receiver, the payload as
            it was published by default.
        event_filter: decides whether a stream gets an event about a subject at all; every
            stream that delivers the type and follows the subject does by default.
        subject_matcher: names the subjects that stand for the subject of an event besides
            itself and the members of a complex subject, none by default.
        metrics: is told what the transmitter does; nothing is recorded by default.
        observations: lets a tracer follow an event from its publication to its push; nothing is
            observed by default.
        lock: what the streams of the transmitter are changed under, so that the rules that hold
            across the streams of a receiver are checked against streams nobody else is
            changing; a lock of this process by default, and one of the database with the stores
            of ``easyssf.transmitter.sql``.
        secret_store: where the ``Authorization`` header a receiver wants on its pushes is kept:
            the stream has what stands for it, and the header is asked for right before a push.
            With the stream, in clear text, by default.
        authorizer: says whether whoever calls may do what the application operates the
            transmitter with, :attr:`stream_administration` and :attr:`outbox_administration`;
            everything is allowed by default.
        clock: tells the time.
    """

    def __init__(
        self,
        settings: TransmitterSettings,
        signer: Signer | SigningKeys,
        *,
        http_client: httpx.AsyncClient | None = None,
        streams: StreamStore | None = None,
        subjects: SubjectStore | None = None,
        outbox: OutboxStore | None = None,
        outbox_settings: OutboxSettings | None = None,
        pusher: SetPusher | None = None,
        push_endpoint_policy: PushEndpointPolicy | None = None,
        registrations: ReceiverRegistrationStore | None = None,
        after_commit: AfterCommit | None = None,
        on_verification: Callable[[Stream], Awaitable[None] | None] | None = None,
        subject_mapper: SubjectMapper | None = None,
        event_mapper: EventMapper | None = None,
        event_filter: StreamEventFilter | None = None,
        subject_matcher: SubjectMatcher | None = None,
        metrics: TransmitterMetrics | None = None,
        observations: TransmitterObservations | None = None,
        lock: TransmitterLock | None = None,
        secret_store: SecretStore | None = None,
        authorizer: TransmitterAuthorizer | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._settings = settings
        self._signer = signer if isinstance(signer, SigningKeys) else SigningKeys(signer)
        self._owned_client = httpx.AsyncClient() if http_client is None and pusher is None else None
        self._streams: StreamStore = streams if streams is not None else InMemoryStreamStore()
        self._subjects: SubjectStore = subjects if subjects is not None else InMemorySubjectStore()
        self._outbox: OutboxStore = outbox if outbox is not None else InMemoryOutbox()
        self._outbox_settings = outbox_settings if outbox_settings is not None else OutboxSettings()
        client = http_client if http_client is not None else self._owned_client
        if pusher is not None:
            self._pusher: SetPusher = pusher
        else:
            assert client is not None
            self._pusher = HttpSetPusher(client, self._outbox_settings.push_timeout)
        self._policy = (
            push_endpoint_policy
            if push_endpoint_policy is not None
            else standard_push_endpoint_policy(settings.insecure_push_endpoint_urls)
        )
        self._registrations: ReceiverRegistrationStore = (
            registrations if registrations is not None else InMemoryReceiverRegistrationStore()
        )
        # what this node claims the SETs it pushes with, among the nodes of one outbox
        self._node = secrets.token_hex(16)
        self._after_commit: AfterCommit = after_commit if after_commit is not None else _at_once
        self._on_verification = on_verification
        self._subject_mapper: SubjectMapper = subject_mapper if subject_mapper is not None else IdentitySubjectMapper()
        self._event_mapper = event_mapper
        self._event_filter = event_filter
        self._subject_matcher = subject_matcher
        self._metrics: TransmitterMetrics = metrics if metrics is not None else NoopTransmitterMetrics()
        self._observations: TransmitterObservations = (
            observations if observations is not None else NoopTransmitterObservations()
        )
        self._lock: TransmitterLock = lock if lock is not None else _LOCAL_LOCK
        self._secrets: SecretStore = secret_store if secret_store is not None else PlainSecretStore()
        self._authorizer = authorizer
        self._clock: Clock = clock if clock is not None else _now
        self._wake = asyncio.Event()
        # what was queued in a transaction that has not committed yet, by stream and jti: in a
        # database such an entry is not there for others, here it is kept from them
        self._uncommitted: set[tuple[str, str]] = set()
        self._task: asyncio.Task[None] | None = None
        self._draining = asyncio.Lock()

    # -- what it is ----------------------------------------------------------------------------------

    @property
    def settings(self) -> TransmitterSettings:
        """Its issuer and what follows from it."""
        return self._settings

    @property
    def issuer(self) -> str:
        """The issuer."""
        return self._settings.issuer

    @property
    def metadata(self) -> Claims:
        """The transmitter metadata (SSF 1.0, section 7.1)."""
        return self._settings.metadata.claims

    @property
    def sse_metadata(self) -> Claims | None:
        """The transmitter metadata of the legacy profile, ``None`` for a transmitter that does
        not speak it."""
        return self._settings.sse_metadata

    @property
    def jwks(self) -> Claims:
        """The JWK Set with the public key the SETs are signed with, and the keys that are
        published besides."""
        return self._signer.jwk_set()

    @property
    def signing_keys(self) -> SigningKeys:
        """The keys of the transmitter, to change the key that signs."""
        return self._signer

    @property
    def outbox(self) -> OutboxStore:
        """The outbox, for whoever operates the transmitter."""
        return self._outbox

    @property
    def outbox_administration(self) -> OutboxAdministration:
        """The outbox as whoever operates the transmitter sees it: what waits, what was given
        up, and the means to queue it anew or to remove it."""
        return OutboxAdministration(self._outbox, self.issuer, self._wake_drainer, self._clock, self._authorizer)

    @property
    def stream_administration(self) -> StreamAdministration:
        """The streams as whoever operates the transmitter sees them: all of them, and the means
        to pause, disable, enable, delete and verify one."""
        return StreamAdministration(self, self._authorizer)

    @property
    def stream_store(self) -> StreamStore:
        """The stream store."""
        return self._streams

    @property
    def registrations(self) -> ReceiverRegistrationStore:
        """What the transmitter knows of its receivers."""
        return self._registrations

    async def receiver_registration(self, receiver: str) -> ReceiverRegistration | None:
        """The registration of a receiver of this transmitter, ``None`` if it is not registered."""
        return await self._registrations.find(self.issuer, receiver)

    # -- what holds for one receiver -----------------------------------------------------------------

    async def _events_supported(self, receiver: str) -> tuple[str, ...]:
        supported = tuple(self._settings.events_supported)
        registration = await self.receiver_registration(receiver)
        if registration is None or registration.events is None:
            return supported
        return tuple(event for event in supported if event in registration.events)

    async def _audience(self, receiver: str) -> list[str]:
        registration = await self.receiver_registration(receiver)
        if registration is not None and registration.audience is not None:
            return list(registration.audience)
        return self._settings.audience_of(receiver)

    async def _min_verification_interval(self, receiver: str) -> timedelta:
        registration = await self.receiver_registration(receiver)
        if registration is not None and registration.min_verification_interval is not None:
            return registration.min_verification_interval
        return self._settings.min_verification_interval

    async def _inactivity_timeout(self, receiver: str) -> timedelta | None:
        registration = await self.receiver_registration(receiver)
        timeout = self._settings.inactivity_timeout
        if registration is not None and registration.inactivity_timeout is not None:
            timeout = registration.inactivity_timeout
        return timeout if timeout is not None and timeout > timedelta(0) else None

    # -- lifecycle -----------------------------------------------------------------------------------

    async def start(self) -> None:
        """Starts the drainer of the outbox, which pushes what is due when a SET is queued and
        every :attr:`OutboxSettings.interval`, and puts right what waits for streams whose status
        changed while nothing ran (:meth:`reconcile_streams`). Returns at once."""
        if self._task is not None and not self._task.done():
            return
        await self.reconcile_streams()
        self._metrics.transmitter_started(self.issuer, self._outbox)
        self._task = asyncio.create_task(self._run(), name=f"easyssf-transmitter-outbox-{self.issuer}")

    async def stop(self) -> None:
        """Ends the drainer. What waits in the outbox stays there."""
        task, self._task = self._task, None
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
            self._metrics.transmitter_stopped(self.issuer)
        if self._owned_client is not None:
            await self._owned_client.aclose()

    async def __aenter__(self) -> Transmitter:
        await self.start()
        return self

    async def __aexit__(self, *exc_info: object) -> None:
        await self.stop()

    async def _run(self) -> None:
        interval = self._outbox_settings.interval.total_seconds()
        while True:
            self._wake.clear()
            try:
                await self.expire_inactive_streams()
                await self.drain()
            except Exception as error:  # the next tick tries again
                # the words of easyssf, the type of anything else, and no traceback
                _log.warning("Could not deliver the SETs of %s: %s", self.issuer, reason_of(error))
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(self._wake.wait(), interval)

    def _wake_drainer(self) -> None:
        self._wake.set()

    # -- stream management: SSF 1.0, section 8.1.1 ---------------------------------------------------

    @contextlib.asynccontextmanager
    async def _changing_streams(self) -> AsyncIterator[None]:
        """Holds the lock the streams of this transmitter are changed under, among the nodes of
        the application. A change that does not get it in time is refused with 409: the receiver
        tries again."""
        name, holder = streams_lock_name(self.issuer), secrets.token_hex(16)
        deadline = time.monotonic() + _LOCK_WAIT.total_seconds()
        while not await self._lock.try_acquire(name, holder, _LOCK_LEASE):
            if time.monotonic() >= deadline:
                raise StreamManagementError(
                    409, "conflict", "The streams of the transmitter are being changed, try again"
                )
            await asyncio.sleep(0.02)
        try:
            yield
        finally:
            await self._lock.release(name, holder)

    async def _configuration(self, stream: Stream) -> StreamConfiguration:
        delivery = stream.request.delivery
        assert delivery is not None
        if delivery.is_poll:
            delivery = delivery.with_endpoint_url(self._settings.poll_url(stream.stream_id))
        interval = await self._min_verification_interval(stream.receiver)
        return StreamConfiguration.of(
            stream.request,
            stream_id=stream.stream_id,
            issuer=self.issuer,
            audience=await self._audience(stream.receiver),
            events_supported=await self._events_supported(stream.receiver),
            events_delivered=stream.events_delivered,
            delivery=delivery,
            min_verification_interval=interval if interval > timedelta(0) else None,
            inactivity_timeout=await self._inactivity_timeout(stream.receiver),
        )

    async def _stream_of(self, receiver: str, stream_id: object) -> Stream:
        if not isinstance(stream_id, str) or not stream_id:
            raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, "stream_id is required")
        stream = await self._streams.find(self.issuer, stream_id)
        # a stream of another receiver is none of this one's: it does not learn that it exists
        if stream is None or stream.receiver != receiver:
            raise StreamManagementError(404, "not_found", "There is no such stream")
        return await self._seen(stream)

    async def _seen(self, stream: Stream) -> Stream:
        """Notes that the receiver of a stream was there, where the transmitter has an inactivity
        timeout: at most once in a tenth of it, so that a receiver that polls every second does
        not make the store write every second."""
        timeout = await self._inactivity_timeout(stream.receiver)
        if timeout is None:
            return stream
        now = self._clock()
        if stream.last_activity_at is not None and now - stream.last_activity_at < timeout / 10:
            return stream
        seen = stream.with_changes(last_activity_at=now)
        await self._streams.save(seen)
        return seen

    async def expire_inactive_streams(self) -> list[str]:
        """Acts on the streams whose receiver stayed away for the inactivity timeout: pauses,
        disables or deletes them, as :attr:`TransmitterSettings.inactivity_action` says, and
        tells the receiver of a paused or disabled stream with a stream updated event. A stream
        that is paused or disabled already is left as it is. Returns their identifiers."""
        now = self._clock()
        action = self._settings.inactivity_action
        expired: list[str] = []
        for stream in await self._streams.all(self.issuer):
            timeout = await self._inactivity_timeout(stream.receiver)
            last = stream.last_activity_at or stream.created_at
            if timeout is None or now - last < timeout:
                continue
            if action == INACTIVITY_DELETE:
                await self._delete(stream)
            elif stream.state is StreamState.ENABLED or (
                action == INACTIVITY_DISABLE and stream.state is StreamState.PAUSED
            ):
                state = StreamState.DISABLED if action == INACTIVITY_DISABLE else StreamState.PAUSED
                await self.set_status(stream.stream_id, state, "The receiver was inactive")
            else:
                continue
            expired.append(stream.stream_id)
            _log.info("The stream %s of %s was inactive: %s", stream.stream_id, stream.receiver, action)
        return expired

    async def _checked(self, receiver: str, request: StreamRequest) -> StreamRequest:
        """The request with a delivery this transmitter offers and may deliver to."""
        delivery = request.delivery if request.delivery is not None else StreamDelivery.poll()
        method = delivery.delivery_method
        registration = await self.receiver_registration(receiver)
        offered = self._settings.delivery_methods
        if registration is not None and registration.delivery_methods is not None:
            offered = [offer for offer in offered if offer in registration.delivery_methods]
        if method is None or method not in offered:
            raise StreamManagementError(
                400, ErrorCode.INVALID_REQUEST, f"delivery.method {delivery.method} is not supported"
            )
        # the names of the drafts, for receivers of the drafts
        if delivery.has_legacy_method and self._profile_of(registration) is not Profile.SSE_CAEP:
            raise StreamManagementError(
                400,
                ErrorCode.INVALID_REQUEST,
                "delivery.method must be one of " + ", ".join(offer.uri for offer in offered),
            )
        if method is DeliveryMethod.PUSH:
            refusal = await self._push_refusal(delivery.endpoint_url, receiver)
            if refusal:
                raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, refusal)
        else:
            # the poll endpoint is the transmitter's to say; the name the receiver used for the
            # method is the name it gets back
            delivery = StreamDelivery(delivery.method)
        # as sent: the name of an event family is no event type from a peer
        return StreamRequest.as_sent(
            delivery=delivery, events_requested=request.events_requested, description=request.description
        )

    def _profile_of(self, registration: ReceiverRegistration | None) -> Profile:
        """The profile a receiver is spoken to in: the one of its registration if the
        transmitter speaks it. The registration of a receiver may say the drafts where the
        transmitter does not speak them, one that is kept in a store and outlives a change of
        the settings for instance; a transmitter of SSF 1.0 alone sends no SET without
        ``sub_id``, whatever the registration says."""
        if registration is not None and registration.profile in self._settings.profiles:
            return registration.profile
        return Profile.SSF_1_0

    async def _push_refusal(self, endpoint_url: str, receiver: str) -> str:
        """Why the transmitter does not push to the URL, ``""`` if it does: the policy, and the
        patterns of the registration of the receiver if it has any."""
        refusal = self._policy(endpoint_url, receiver)
        registration = await self.receiver_registration(receiver)
        if not refusal and registration is not None and not registration.may_be_pushed_to(endpoint_url):
            return "delivery.endpoint_url is not one this receiver may be pushed to"
        return refusal

    async def _delivered(self, receiver: str, request: StreamRequest, stream_id: str = "") -> tuple[str, ...]:
        """The event types a stream delivers: the supported ones among those asked for, all
        supported ones if none were asked for, without what another stream of the receiver
        delivers already."""
        supported = await self._events_supported(receiver)
        requested = request.events_requested
        delivered = [event for event in (requested if requested is not None else supported) if event in supported]
        for other in await self._streams.of_receiver(self.issuer, receiver):
            if other.stream_id != stream_id:
                delivered = [event for event in delivered if event not in other.events_delivered]
        return tuple(delivered)

    async def _check_one_stream(self, receiver: str, request: StreamRequest, stream_id: str = "") -> None:
        others = [s for s in await self._streams.of_receiver(self.issuer, receiver) if s.stream_id != stream_id]
        if not others:
            return
        delivery = request.delivery
        assert delivery is not None
        if not self._settings.stream_per_delivery_method or any(other.is_push == delivery.is_push for other in others):
            # SSF 1.0, section 8.1.1.1: 409 if the transmitter does not support multiple streams
            raise StreamManagementError(409, "conflict", "The receiver has a stream already")

    async def create_stream(self, receiver: str, body: Mapping[str, Any]) -> StreamConfiguration:
        """Creates the stream of a receiver (``POST``, section 8.1.1.1). The members the
        transmitter supplies are ignored.

        Raises:
            StreamManagementError: 400 for a request that cannot be taken, with the member that
                is wrong; 409 if the receiver has a stream already.
        """
        async with self._changing_streams():
            request = await self._checked(receiver, _parse(body))
            await self._check_one_stream(receiver, request)
            registration = await self.receiver_registration(receiver)
            status = StreamState.ENABLED
            if registration is not None and registration.default_stream_status is not None:
                status = registration.default_stream_status
            now = self._clock()
            stream_id = secrets.token_urlsafe(16)
            events_delivered = await self._delivered(receiver, request)
            last_activity_at = now if await self._inactivity_timeout(receiver) is not None else None
            # the stream is kept with what stands for the header of its pushes
            secret_of = SecretContext(self.issuer, receiver, stream_id)
            request, reference = await self._put_away(secret_of, request)
            stream = Stream(
                issuer=self.issuer,
                stream_id=stream_id,
                receiver=receiver,
                request=request,
                events_delivered=events_delivered,
                created_at=now,
                status=status.value,
                last_activity_at=last_activity_at,
            )
            try:
                await self._streams.save(stream)
            except Exception:
                # no stream, no secret
                await self._forget(secret_of, reference)
                raise
            verify = self._settings.verify_stream_after_creation
            if registration is not None and registration.verify_stream_after_creation is not None:
                verify = registration.verify_stream_after_creation
            if verify and (status is not StreamState.DISABLED or await self._verifies_regardless(receiver)):
                # nobody asked for it, so it has no state and does not count for the interval. A
                # pushed stream gets it after a moment, so that it does not arrive before the answer
                # that tells the receiver its stream
                delay = self._settings.verify_stream_after_creation_delay if stream.is_push else timedelta(0)
                await self._queue_verification(stream, None, not_before=now + delay if delay > timedelta(0) else None)
                self._after_commit(self._wake_drainer)
            return await self._configuration(stream)

    async def _verifies_regardless(self, receiver: str) -> bool:
        registration = await self.receiver_registration(receiver)
        return registration is not None and registration.verification_regardless_of_status

    async def _queue_verification(self, stream: Stream, state: str | None, not_before: datetime | None = None) -> None:
        await self._queue(
            stream,
            StreamEvent.verification(state),
            {"format": "opaque", "id": stream.stream_id},
            regardless=await self._verifies_regardless(stream.receiver),
            not_before=not_before,
        )
        self._metrics.verification_requested(self.issuer, stream.receiver)

    async def stream(self, receiver: str, stream_id: str) -> StreamConfiguration:
        """The configuration of a stream (``GET`` with ``stream_id``, section 8.1.1.2)."""
        return await self._configuration(await self._stream_of(receiver, stream_id))

    async def streams(self, receiver: str) -> list[StreamConfiguration]:
        """The streams of a receiver (``GET`` without ``stream_id``)."""
        return [await self._configuration(stream) for stream in await self._streams.of_receiver(self.issuer, receiver)]

    async def _put_away(self, context: SecretContext, request: StreamRequest) -> tuple[StreamRequest, str]:
        """The request with what stands for the header of its pushes in the place of the header,
        and that reference; the request as it is and ``""`` if it names no header."""
        delivery = request.delivery
        header = delivery.authorization_header if delivery is not None else ""
        if delivery is None or not header:
            return request, ""
        reference = await self._secrets.store(context, header)
        if not isinstance(reference, str) or not reference:
            raise ValueError("a secret store must return a reference that is not empty")
        kept = StreamRequest.as_sent(
            delivery=delivery.with_authorization_header(reference),
            events_requested=request.events_requested,
            description=request.description,
        )
        return kept, reference

    async def _forget(self, context: SecretContext, reference: str) -> None:
        """Has a secret removed that no stream needs any more. That it could not be removed
        changes nothing for the stream."""
        if not reference:
            return
        try:
            await self._secrets.delete(context, reference)
        except Exception as error:
            _log.warning(
                "Could not remove the secret of stream %s of receiver %s: %s",
                context.stream_id,
                context.receiver,
                type_name(error),
            )

    async def _wanted(self, receiver: str, request: StreamRequest) -> list[str]:
        """The event types a stream would deliver if it were the only one of its receiver."""
        supported = await self._events_supported(receiver)
        requested = request.events_requested
        return [event for event in (requested if requested is not None else supported) if event in supported]

    async def _changed(self, stream: Stream, request: StreamRequest, delivery_named: bool) -> StreamConfiguration:
        receiver = stream.receiver
        request = await self._checked(receiver, request)
        await self._check_one_stream(receiver, request, stream.stream_id)
        secret_of = SecretContext(self.issuer, receiver, stream.stream_id)
        # a delivery the request names brings its header, or none; one that is kept is kept with
        # what stands for its header
        replaced = reference = ""
        if delivery_named:
            was = stream.request.delivery
            replaced = was.authorization_header if was is not None else ""
            request, reference = await self._put_away(secret_of, request)
        try:
            # the event types it asks for now and did not ask for before are the ones it takes
            # from the other stream of its receiver
            asked = set(request.events_requested or ()) - set(stream.request.events_requested or ())
            delivered = await self._wanted(receiver, request)
            others: list[Stream] = []
            for other in await self._streams.of_receiver(self.issuer, receiver):
                if other.stream_id == stream.stream_id:
                    continue
                kept = [event for event in other.events_delivered if event not in asked]
                delivered = [event for event in delivered if event not in kept]
                # and what the other gets: what it asks for and this one does not deliver
                now = tuple(event for event in await self._wanted(receiver, other.request) if event not in delivered)
                if now != tuple(other.events_delivered):
                    others.append(other.with_changes(events_delivered=now))
            changed = stream.with_changes(request=request, events_delivered=tuple(delivered))
            await self._streams.save(changed)
        except Exception:
            # the stream stays as it was, with the secret it had
            if reference != replaced:
                await self._forget(secret_of, reference)
            raise
        for other in others:
            await self._streams.save(other)
            _log.info(
                "Stream %s of receiver %s delivers %d event type(s) now, after its other stream was changed",
                other.stream_id,
                receiver,
                len(other.events_delivered),
            )
        if replaced != reference:
            await self._forget(secret_of, replaced)
        if stream.is_push != changed.is_push:
            # what waits was queued for the other way of delivery
            await self._move_waiting(changed)
            self._after_commit(self._wake_drainer)
        return await self._configuration(changed)

    async def _check_supplied(self, stream: Stream, body: Mapping[str, Any]) -> None:
        mismatch = (await self._configuration(stream)).mismatch_of_transmitter_supplied(body)
        if mismatch:
            raise StreamManagementError(
                400, ErrorCode.INVALID_REQUEST, f"{mismatch} is supplied by the transmitter and cannot be changed"
            )

    async def update_stream(self, receiver: str, body: Mapping[str, Any]) -> StreamConfiguration:
        """Changes the members of a stream the request names (``PATCH``, section 8.1.1.3); the
        members the transmitter supplies have to match if they are named."""
        async with self._changing_streams():
            stream = await self._stream_of(receiver, body.get("stream_id"))
            await self._check_supplied(stream, body)
            changes = _parse(body)
            return await self._changed(stream, stream.request.merge(changes), changes.delivery is not None)

    async def replace_stream(self, receiver: str, body: Mapping[str, Any]) -> StreamConfiguration:
        """Replaces what the receiver asked of a stream (``PUT``, section 8.1.1.4)."""
        async with self._changing_streams():
            stream = await self._stream_of(receiver, body.get("stream_id"))
            await self._check_supplied(stream, body)
            return await self._changed(stream, _parse(body), True)

    async def delete_stream(self, receiver: str, stream_id: str) -> None:
        """Deletes a stream (``DELETE``, section 8.1.1.5) with what waits for it."""
        async with self._changing_streams():
            await self._delete(await self._stream_of(receiver, stream_id))

    async def _delete(self, stream: Stream) -> None:
        await self._streams.delete(self.issuer, stream.stream_id)
        await self._subjects.delete(self.issuer, stream.stream_id)
        await self._outbox.delete_stream(self.issuer, stream.stream_id)
        # the other stream of the receiver gets the event types it asked for and left to this one
        for other in await self._streams.of_receiver(self.issuer, stream.receiver):
            alone = await self._delivered(stream.receiver, other.request, other.stream_id)
            if alone != tuple(other.events_delivered):
                await self._streams.save(other.with_changes(events_delivered=alone))
        delivery = stream.request.delivery
        await self._forget(
            SecretContext(self.issuer, stream.receiver, stream.stream_id),
            delivery.authorization_header if delivery is not None else "",
        )

    async def remove_stream(self, stream_id: str) -> None:
        """Deletes a stream as the application decides, with what waits for it and what its
        receiver registered. The receiver is not told: there is no event for it, its next
        request for the stream is answered with 404.

        Raises:
            LookupError: there is no such stream.
        """
        async with self._changing_streams():
            stream = await self._streams.find(self.issuer, stream_id)
            if stream is None:
                raise LookupError(f"There is no stream {stream_id}")
            await self._delete(stream)

    # -- status: section 8.1.2 -----------------------------------------------------------------------

    async def status(self, receiver: str, stream_id: str) -> StreamStatus:
        """The status of a stream (section 8.1.2.1)."""
        stream = await self._stream_of(receiver, stream_id)
        return StreamStatus(stream.stream_id, stream.status, stream.reason)

    async def update_status(self, receiver: str, body: Mapping[str, Any]) -> StreamStatus:
        """Sets the status of a stream as its receiver asks (section 8.1.2.2)."""
        async with self._changing_streams():
            stream = await self._stream_of(receiver, body.get("stream_id"))
            status, reason = body.get("status"), body.get("reason")
            if not isinstance(status, str) or StreamState.of(status) is None:
                raise StreamManagementError(
                    400, ErrorCode.INVALID_REQUEST, "status must be one of " + ", ".join(StreamState.names())
                )
            if reason is not None and not isinstance(reason, str):
                raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, "reason must be a string")
            changed = await self._apply_status(stream, status, reason or "")
            return StreamStatus(changed.stream_id, changed.status, changed.reason)

    async def set_status(self, stream_id: str, state: StreamState, reason: str = "") -> StreamStatus:
        """Sets the status of a stream as the application decides, and tells its receiver with a
        stream updated event (section 8.1.5), which goes out whatever the status is. A stream
        that has the status already is left as it is, and no event is sent.

        Raises:
            LookupError: there is no such stream.
        """
        async with self._changing_streams():
            stream = await self._streams.find(self.issuer, stream_id)
            if stream is None:
                raise LookupError(f"There is no stream {stream_id}")
            if stream.status == state.value:
                return StreamStatus(stream.stream_id, stream.status, stream.reason)
            changed = await self._apply_status(stream, state.value, reason)
            await self._queue(
                changed, StreamEvent.updated(state.value, reason or None), {"format": "opaque", "id": stream_id}
            )
            self._after_commit(self._wake_drainer)
            return StreamStatus(changed.stream_id, changed.status, changed.reason)

    async def _apply_status(self, stream: Stream, status: str, reason: str) -> Stream:
        """The stream with the status, and what waits for it put right (section 8.1.2): a paused
        stream holds its events and delivers them when it is enabled again, a disabled one keeps
        nothing for later."""
        was, now = stream.state, StreamState.of(status)
        generation = stream.generation
        if now is StreamState.DISABLED and was is not StreamState.DISABLED:
            # what a publisher queues that read the stream before this is of an earlier generation
            generation += 1
        changed = stream.with_changes(status=status, reason=reason, generation=generation)
        await self._streams.save(changed)
        await self._reconcile(changed, left_disabled=was is StreamState.DISABLED and now is not StreamState.DISABLED)
        if now is StreamState.ENABLED:
            self._after_commit(self._wake_drainer)
        return changed

    async def _reconcile(self, stream: Stream, left_disabled: bool = False) -> None:
        """Puts what waits for a stream as its status says."""
        state = stream.state
        for entry in await self._outbox.of_stream(self.issuer, stream.stream_id, EntryStatus.PENDING, EntryStatus.HELD):
            if entry.about_stream:
                continue
            if state is StreamState.DISABLED or left_disabled or entry.generation < stream.generation:
                await self._outbox.remove(entry)
            elif state is StreamState.PAUSED and entry.status is EntryStatus.PENDING:
                await self._outbox.save(entry.with_changes(status=EntryStatus.HELD))
            elif state is StreamState.ENABLED and entry.status is EntryStatus.HELD:
                await self._outbox.save(entry.with_changes(status=EntryStatus.PENDING, next_attempt_at=None))

    async def reconcile_streams(self) -> None:
        """Puts what waits for every stream as the status of the stream says: for what a node
        that stopped between queuing a SET and looking at its stream again left."""
        for stream in await self._streams.all(self.issuer):
            await self._reconcile(stream)
        now = self._clock()
        for entry in await self._outbox.all(self.issuer, EntryStatus.PENDING, EntryStatus.HELD):
            if await self._streams.find(self.issuer, entry.stream_id) is None:
                await self._give_up(entry, DeadLetterCause.ORPHANED, "the stream is gone", now)

    # -- subjects: section 8.1.3 ---------------------------------------------------------------------

    async def _subject_of(self, receiver: str, body: Mapping[str, Any]) -> tuple[Stream, Claims]:
        if not self._settings.subject_management_enabled:
            raise StreamManagementError(404, "not_found", "There is no such endpoint")
        stream = await self._stream_of(receiver, body.get("stream_id"))
        subject = body.get("subject")
        if not isinstance(subject, dict) or not isinstance(subject.get("format"), str):
            raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, "subject must be a subject identifier")
        # the subject the application publishes events about, for the one the receiver names: the
        # streams are asked with that one when an event comes
        context = MappingContext(
            stream, "", None, await self.receiver_registration(stream.receiver), self._subject_mapper
        )
        own = self._subject_mapper.from_receiver(context, subject)
        if not own:
            # a subject the receiver has no business with is not found (section 8.1.3.2)
            raise StreamManagementError(404, "not_found", "There is no such subject")
        return stream, own

    async def add_subject(self, receiver: str, body: Mapping[str, Any]) -> None:
        """Adds a subject to a stream (section 8.1.3.2). ``verified`` is ignored."""
        stream, subject = await self._subject_of(receiver, body)
        await self._subjects.add(self.issuer, stream.stream_id, subject)

    async def remove_subject(self, receiver: str, body: Mapping[str, Any]) -> None:
        """Removes a subject from a stream (section 8.1.3.3)."""
        stream, subject = await self._subject_of(receiver, body)
        await self._subjects.remove(self.issuer, stream.stream_id, subject)

    async def _wants(self, stream: Stream, subject: Claims) -> bool:
        """Whether a stream gets the events of a subject: with ``default_subjects`` ``ALL`` all
        but the ones its receiver removed, with ``NONE`` the ones it added (section 7.1). A
        registration counts when it is the subject of the event, one or some of the members of
        a complex subject (section 8.1.3.1), or what the subject matcher of the application
        says stands for the subject."""
        keys = {subject_key(matching) for matching in matching_subjects(subject)}
        if self._subject_matcher is not None:
            keys.update(subject_key(named) for named in self._subject_matcher(subject) or ())
        if self._settings.default_subjects == DEFAULT_SUBJECTS_ALL:
            return not await self._subjects.has_removed(self.issuer, stream.stream_id, keys)
        return await self._subjects.has_added(self.issuer, stream.stream_id, keys)

    # -- verification: section 8.1.4 -----------------------------------------------------------------

    async def request_verification(self, receiver: str, body: Mapping[str, Any]) -> None:
        """Queues a verification event for a stream, with the ``state`` of the request (section
        8.1.4.2). It follows the status of the stream like any other event: the one for a paused
        stream waits until the stream is enabled, a request for a disabled stream does nothing.

        Raises:
            StreamManagementError: 429 with how long to wait if the receiver asked less than
                ``min_verification_interval`` ago.
        """
        async with self._changing_streams():
            stream = await self._stream_of(receiver, body.get("stream_id"))
            state = body.get("state")
            if state is not None and not isinstance(state, str):
                raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, "state must be a string")
            if stream.state is StreamState.DISABLED and not await self._verifies_regardless(receiver):
                return
            now = self._clock()
            interval = await self._min_verification_interval(receiver)
            last = stream.last_verification_at
            if interval > timedelta(0) and last is not None and now - last < interval:
                self._metrics.verification_refused(self.issuer, receiver)
                raise StreamManagementError(
                    429,
                    "too_many_requests",
                    "A verification was asked for less than min_verification_interval ago",
                    retry_after=interval - (now - last),
                )
            stream = stream.with_changes(last_verification_at=now)
            await self._streams.save(stream)
            await self._queue_verification(stream, state)
            self._after_commit(self._wake_drainer)
        # not under the lock: what is told may change a stream itself
        if self._on_verification is not None:
            told = self._on_verification(stream)
            if inspect.isawaitable(told):
                await told

    async def verify_stream(self, stream_id: str) -> None:
        """Queues a verification event nobody asked for, which has no ``state`` (section 8.1.4)
        and does not count for the interval.

        Raises:
            LookupError: there is no such stream.
        """
        stream = await self._streams.find(self.issuer, stream_id)
        if stream is None:
            raise LookupError(f"There is no stream {stream_id}")
        if stream.state is not StreamState.DISABLED or await self._verifies_regardless(stream.receiver):
            await self._queue_verification(stream, None)
            self._after_commit(self._wake_drainer)

    # -- publishing ----------------------------------------------------------------------------------

    async def publish(self, event: Event, subject: Claims, *, idempotency_key: str = "", txn: str = "") -> Publication:
        """Publishes an event about a subject: a signed SET for every stream that delivers its
        type and gets the events of the subject, queued in the outbox and pushed after the commit
        of the caller's transaction, or fetched with the next poll.

        The SET is queued at once, with the transaction of the caller, and kept from the drainer
        and from polls until ``after_commit`` ran its task: it is pushed after the commit and not
        before. A push that fails then is tried again by a later tick of the drainer.

        A SET is queued by what its stream is: held for a paused stream, due for an enabled one,
        none for a disabled one. It carries the generation of the stream, so that one that turns
        up after the stream was disabled and enabled again is dropped instead of delivered.

        Args:
            event: the event, of any family; :class:`~easyssf.core.GenericEvent` for a type of
                the application.
            subject: the subject identifier, the ``sub_id`` of the SETs.
            idempotency_key: names what happened, so that a repeated publication is the same SET
                with the same ``jti`` for each stream, which the outbox takes once for as long as
                it keeps the entry. ``""`` makes a new SET every time.
            txn: the transaction id that correlates the SETs of one occurrence (RFC 8417, section
                2.2); a new one if ``""``.
        """
        if not isinstance(subject, dict) or not subject:
            raise ValueError("the subject of an event must be a subject identifier")
        with self._observations.publish(self.issuer, event.event_type):
            txn = txn or new_jti()
            queued: list[tuple[str, str]] = []
            duplicates: list[str] = []
            payload = dict(event.payload)
            for stream in await self._streams.all(self.issuer):
                suppressed = ""
                if stream.state is StreamState.DISABLED:
                    suppressed = SuppressReason.STREAM_DISABLED
                elif event.event_type not in stream.events_delivered:
                    suppressed = SuppressReason.EVENT_NOT_REQUESTED
                elif not await self._wants(stream, subject):
                    suppressed = SuppressReason.SUBJECT
                elif self._event_filter is not None and not self._event_filter(stream, event.event_type, subject):
                    suppressed = SuppressReason.FILTER
                if suppressed:
                    self._metrics.event_suppressed(self.issuer, stream.receiver, suppressed)
                    continue
                context = MappingContext(
                    stream,
                    event.event_type,
                    subject,
                    await self.receiver_registration(stream.receiver),
                    self._subject_mapper,
                )
                # the subject as this receiver knows it
                subject_id = self._subject_mapper.to_receiver(context, subject)
                if not subject_id:
                    self._metrics.event_suppressed(self.issuer, stream.receiver, SuppressReason.SUBJECT)
                    continue
                # and what the event says besides, as this receiver gets it
                mapped = payload if self._event_mapper is None else self._event_mapper(context, payload)
                if mapped is None:
                    self._metrics.event_suppressed(self.issuer, stream.receiver, SuppressReason.FILTER)
                    continue
                jti = _jti_of(idempotency_key, event.event_type, stream.stream_id) if idempotency_key else new_jti()
                if idempotency_key and await self._outbox.has(self.issuer, stream.stream_id, jti):
                    # the SET it was the first time: nothing to sign, and no second event
                    self._metrics.event_suppressed(self.issuer, stream.receiver, SuppressReason.DUPLICATE)
                    duplicates.append(stream.stream_id)
                    continue
                if await self._queue(stream, event, subject_id, jti=jti, txn=txn, payload=mapped):
                    queued.append((stream.stream_id, jti))
                else:
                    duplicates.append(stream.stream_id)
            if queued:
                self._uncommitted.update(queued)

                def committed() -> None:
                    self._uncommitted.difference_update(queued)
                    self._wake_drainer()

                self._after_commit(committed)
            return Publication(txn, tuple(queued), tuple(duplicates))

    async def _queue(
        self,
        stream: Stream,
        event: Event,
        subject: Claims,
        *,
        jti: str = "",
        txn: str = "",
        regardless: bool = False,
        not_before: datetime | None = None,
        payload: Claims | None = None,
    ) -> bool:
        # the stream updated event goes out whatever the status is, and so does a verification
        # event where the registration of the receiver says so
        about_stream = regardless or (isinstance(event, StreamEvent) and event.is_updated)
        members = dict(event.payload if payload is None else payload)
        builder = (
            new_set(self.issuer)
            .jti(jti or new_jti())
            .issued_at(self._clock())
            .audience(*await self._audience(stream.receiver))
        )
        if self._profile_of(await self.receiver_registration(stream.receiver)) is Profile.SSE_CAEP:
            # the SET of the drafts before SSF 1.0: no sub_id and no txn, and the subject in the
            # event
            members["subject"] = _sse_subject(subject)
        else:
            # SSF 1.0, section 4.1.9: a transmitter should set txn, also on the events about a
            # stream
            builder.subject(subject).txn(txn or new_jti())
        claims = builder.event(event.event_type, members).claims()
        held = stream.state is StreamState.PAUSED and not about_stream
        encoded_set = self._signer.sign(claims)
        # a JWS in compact serialization is ASCII: its length is its size in bytes
        if len(encoded_set) > self._settings.max_set_size:
            self._metrics.event_suppressed(self.issuer, stream.receiver, SuppressReason.TOO_LARGE)
            raise ValueError(
                f"The SET of the event {event.event_type} for the stream {stream.stream_id} is {len(encoded_set)} "
                f"bytes, more than the {self._settings.max_set_size} a SET of this transmitter may be (max_set_size)"
            )
        observed = QueuedSet(self.issuer, stream.receiver, stream.stream_id, claims["jti"], event.event_type)
        # a tracer hands over what it wants kept with the SET, to link its push to this moment
        with self._observations.queued(observed) as carried:
            taken = await self._outbox.add(
                OutboxEntry(
                    issuer=self.issuer,
                    stream_id=stream.stream_id,
                    jti=claims["jti"],
                    encoded_set=encoded_set,
                    push=stream.is_push,
                    queued_at=self._clock(),
                    generation=stream.generation,
                    about_stream=about_stream,
                    receiver=stream.receiver,
                    event_type=event.event_type,
                    status=EntryStatus.HELD if held else EntryStatus.PENDING,
                    next_attempt_at=not_before,
                    trace=_trace_of(carried),
                )
            )
        if taken:
            self._metrics.event_queued(self.issuer, stream.receiver, _method_of(stream.is_push), event.event_type)
        else:
            # published at the same moment under the same key: the stream has the SET
            self._metrics.event_suppressed(self.issuer, stream.receiver, SuppressReason.DUPLICATE)
        return taken

    # -- delivery ------------------------------------------------------------------------------------

    async def _give_up(self, entry: OutboxEntry, cause: DeadLetterCause, error: str, now: datetime) -> None:
        await self._outbox.save(
            entry.with_changes(status=EntryStatus.DEAD_LETTER, cause=cause, last_error=error, settled_at=now)
        )
        self._metrics.dead_lettered(self.issuer, entry.receiver, _method_of(entry.push), cause.value)
        _log.warning(
            "Gave up the SET %s of stream %s: %s",
            entry.jti,
            entry.stream_id,
            error,
            extra={"jti": entry.jti, "stream": entry.stream_id, "cause": cause.value},
        )

    async def _deliverable(self, entry: OutboxEntry, stream: Stream | None, now: datetime) -> bool:
        """Whether an entry may go out now; what may not is put where it belongs: dropped for a
        stream that is disabled or was since the entry was queued, held for a paused one."""
        if stream is None:
            await self._give_up(entry, DeadLetterCause.ORPHANED, "the stream is gone", now)
            return False
        if entry.about_stream:
            return True
        if stream.state is StreamState.DISABLED or entry.generation < stream.generation:
            # a disabled stream keeps nothing for later, also not what was queued before it
            await self._outbox.remove(entry)
            return False
        if stream.state is StreamState.PAUSED:
            await self._outbox.save(entry.with_changes(status=EntryStatus.HELD))
            return False
        return True

    async def _hand_over(self, entry: OutboxEntry, now: datetime) -> None:
        """The drainer found a SET that waits to be pushed for a stream that is polled by now: the
        stream was changed while the SET was being queued, so that the change did not see it. What
        waits for the stream is put right as for any change of it, under the lock streams are
        changed under and for the stream as it is then; the entry the drainer holds goes with the
        others. If the lock is not to be had, somebody is changing a stream: the SET is put off
        and looked at again. So it is if the hand-over fails, a store that is away for a moment:
        that is no attempt to push and costs none, and the SETs of the other streams go out."""
        reason = "the stream is polled now, the SET is handed over"
        try:
            await self._put_right_what_waits(entry.stream_id)
        except Exception as error:
            # by its type: the message of a store may name its database
            reason = f"the stream is polled now, the SET could not be handed over: {type_name(error)}"
        held = await self._outbox.find(self.issuer, entry.stream_id, entry.jti)
        if held is not None and held.push and held.status is EntryStatus.PENDING:
            # not moved: looked at again, and the claim on it ends
            await self._outbox.save(
                held.with_changes(
                    next_attempt_at=now + _HAND_OVER_DELAY,
                    last_error=reason,
                )
            )

    async def _put_right_what_waits(self, stream_id: str) -> None:
        name, holder = streams_lock_name(self.issuer), secrets.token_hex(16)
        if not await self._lock.try_acquire(name, holder, _LOCK_LEASE):
            return
        try:
            current = await self._streams.find(self.issuer, stream_id)
            if current is None:
                await self._outbox.delete_stream(self.issuer, stream_id)
            else:
                # the entry this node holds as well: it is not its to deliver
                await self._move_waiting(current, held=True)
                await self._reconcile(current)
        finally:
            await self._lock.release(name, holder)

    async def _move_waiting(self, stream: Stream, held: bool = False) -> None:
        """What waits for a stream under the other delivery method goes the way of the stream.
        An entry a node holds stays for a change of the stream, as a push may be under way for
        it: it is moved with ``held``, by the node that found one of its own to be of a stream
        that is not pushed to any more."""
        await self._outbox.change_delivery(self.issuer, stream.stream_id, stream.is_push, self._clock(), held=held)

    async def drain(self) -> int:
        """Pushes the SETs that are due, one per request and the SETs of one stream in the order
        they were queued, and records what became of each. After a failure the other SETs of that
        stream are left for the next tick: a receiver that is down is tried once per tick, not
        once per SET. Returns how many were delivered."""
        async with self._draining:
            await self._tidy()
            now = self._clock()
            delivered = 0
            failed: set[str] = set()
            for due in await self._outbox.due(self.issuer, now):
                if due.stream_id in failed or (due.stream_id, due.jti) in self._uncommitted:
                    continue
                # what was claimed may have changed while another SET was pushed
                entry = await self._outbox.find(self.issuer, due.stream_id, due.jti)
                if entry is None or entry.status is not EntryStatus.PENDING:
                    continue
                # among several nodes on one outbox the one that claims a SET pushes it
                if not await self._outbox.claim(entry, self._node, now + self._outbox_settings.claim_lease, now):
                    continue
                stream = await self._streams.find(self.issuer, entry.stream_id)
                if stream is None:
                    self._metrics.pushed(self.issuer, entry.receiver, PushMetricOutcome.ORPHANED, timedelta(0))
                if not await self._deliverable(entry, stream, now):
                    continue
                assert stream is not None
                delivery = stream.request.delivery
                if not stream.is_push or delivery is None:
                    # not given up: the SET is one of the stream, which is polled by now
                    await self._hand_over(entry, now)
                    continue
                # asked again right before every push: a URL that was allowed may not be any more
                refusal = await self._push_refusal(delivery.endpoint_url, stream.receiver)
                if refusal:
                    self._metrics.pushed(self.issuer, stream.receiver, PushMetricOutcome.NOT_ALLOWED, timedelta(0))
                    await self._give_up(
                        entry, DeadLetterCause.HANDLER, f"the push endpoint is not allowed: {refusal}", now
                    )
                    continue
                started = time.monotonic()
                observed = QueuedSet(self.issuer, stream.receiver, entry.stream_id, entry.jti, entry.event_type)
                with self._observations.push(observed, entry.trace) as observation:
                    try:
                        result = await self._push(observed, delivery, entry)
                    except asyncio.CancelledError:
                        # the claim ends with what became of the SET: nothing did, so it is given
                        # back
                        await self._outbox.save(entry)
                        raise
                    except Exception as error:
                        # A pusher of the application that throws: a push that failed, named by
                        # its type in the log and with the entry, as its message may name the
                        # push endpoint with its query
                        result = PushResult(PushOutcome.FAILED, type_name(error))
                    observation.outcome = _PUSH_METRIC[result.outcome]
                self._metrics.pushed(
                    self.issuer,
                    stream.receiver,
                    _PUSH_METRIC[result.outcome],
                    timedelta(seconds=time.monotonic() - started),
                )
                now = self._clock()
                current = await self._outbox.find(self.issuer, entry.stream_id, entry.jti)
                if current is None:
                    continue  # its stream was deleted or disabled meanwhile
                if result.outcome in (PushOutcome.FAILED, PushOutcome.RETRY_AFTER):
                    # A push that failed is tried again by the rules of a push, and given up by
                    # them. None of that is for a stream that became a polled one while the
                    # push was under way: the change left the entry to this node, which looks
                    # at the stream once more and hands the SET over. A SET the receiver
                    # refused is given up all the same: the receiver has seen it
                    try:
                        polled = await self._streams.find(self.issuer, entry.stream_id)
                    except Exception as error:
                        # not known: put off without an attempt counted, as the attempt that
                        # would be counted may be the last one of a SET that is to be fetched
                        await self._outbox.save(
                            current.with_changes(
                                next_attempt_at=now + _HAND_OVER_DELAY,
                                last_error=f"the push failed and the stream could not be read: {type_name(error)}",
                            )
                        )
                        failed.add(entry.stream_id)
                        continue
                    if polled is not None and not polled.is_push:
                        await self._hand_over(current, now)
                        continue
                if result.outcome is PushOutcome.DELIVERED:
                    await self._outbox.save(
                        current.with_changes(status=EntryStatus.DELIVERED, settled_at=now, last_error="")
                    )
                    delivered += 1
                elif result.outcome is PushOutcome.REFUSED:
                    await self._give_up(current, DeadLetterCause.HANDLER, result.error, now)
                elif result.outcome is PushOutcome.RETRY_AFTER:
                    assert result.retry_after is not None
                    await self._outbox.save(
                        current.with_changes(next_attempt_at=now + result.retry_after, last_error=result.error)
                    )
                    failed.add(entry.stream_id)
                else:
                    attempts = current.attempts + 1
                    failed.add(entry.stream_id)
                    if attempts >= self._outbox_settings.max_attempts:
                        await self._give_up(
                            current.with_changes(attempts=attempts),
                            DeadLetterCause.ATTEMPTS_EXHAUSTED,
                            result.error,
                            now,
                        )
                    else:
                        backoff = self._outbox_settings.backoff[attempts - 1]
                        await self._outbox.save(
                            current.with_changes(
                                attempts=attempts, next_attempt_at=now + backoff, last_error=result.error
                            )
                        )
            return delivered

    async def _push(self, observed: QueuedSet, delivery: StreamDelivery, entry: OutboxEntry) -> PushResult:
        """Pushes one SET, with the trace context among the headers of the request where the
        registration of the receiver says that its pushes carry it."""
        url, authorization = delivery.endpoint_url, delivery.authorization_header
        if authorization:
            # the stream has what stands for the header: the header is asked for right before
            # the push. Where secrets are kept may be away for a moment; a SET is never pushed
            # without the header its receiver asked for
            secret_of = SecretContext(self.issuer, observed.receiver, entry.stream_id)
            try:
                resolved = await self._secrets.resolve(secret_of, authorization)
            except Exception as error:
                return PushResult(
                    PushOutcome.FAILED, f"the authorization of the push could not be had: {type_name(error)}"
                )
            if not resolved:
                return PushResult(PushOutcome.FAILED, "the authorization of the push could not be had: it is gone")
            authorization = resolved
        registration = await self.receiver_registration(observed.receiver)
        if registration is not None and registration.trace_propagation:
            # agreed with this receiver: its pushes carry the trace of the transmitter
            with self._observations.send(observed) as headers:
                traced = _trace_of(headers)
                if traced:
                    return await self._pusher.push(url, authorization, entry.encoded_set, headers=traced)
                return await self._pusher.push(url, authorization, entry.encoded_set)
        return await self._pusher.push(url, authorization, entry.encoded_set)

    async def _tidy(self) -> None:
        now = self._clock()
        settings = self._outbox_settings
        for entry in await self._outbox.all(self.issuer):
            settled = entry.settled_at
            kept = settings.delivered_retention if entry.status is EntryStatus.DELIVERED else None
            if entry.status is EntryStatus.DEAD_LETTER:
                kept = settings.dead_letter_retention
            if kept is not None and settled is not None and now - settled > kept:
                await self._outbox.remove(entry)
            elif (
                entry.status is EntryStatus.PENDING
                and not entry.push
                and now - entry.queued_at > settings.pending_max_age
            ):
                await self._give_up(entry, DeadLetterCause.PENDING_MAX_AGE, "nobody fetched the SET", now)

    async def poll(self, receiver: str, stream_id: str, body: Mapping[str, Any]) -> Claims:
        """Answers a poll request (RFC 8936, section 2): takes the acknowledgements and the
        errors the receiver reports, and hands out the SETs that wait, at once. A SET that was
        acknowledged is delivered; one the receiver reports an error for is given up and not sent
        again.

        A paused or disabled stream hands out only the events that are about the stream itself.
        SETs that were queued before the stream was disabled are dropped, and the poll reads
        again for the places they took, a bounded number of times, and builds its answer from the
        last read only.
        """
        stream = await self._stream_of(receiver, stream_id)
        if stream.is_push:
            raise StreamManagementError(404, "not_found", "The stream is not polled")
        now = self._clock()
        ack, errors = body.get("ack"), body.get("setErrs")
        if ack is not None and (not isinstance(ack, list) or not all(isinstance(jti, str) for jti in ack)):
            raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, "ack must be an array of strings")
        if errors is not None and not isinstance(errors, dict):
            raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, "setErrs must be an object")
        acknowledged = rejected = 0
        for jti in ack or []:
            entry = await self._outbox.find(self.issuer, stream.stream_id, jti)
            if entry is not None and entry.status is EntryStatus.PENDING:
                await self._outbox.save(entry.with_changes(status=EntryStatus.DELIVERED, settled_at=now))
                acknowledged += 1
        for jti, error in (errors or {}).items():
            entry = await self._outbox.find(self.issuer, stream.stream_id, jti)
            if entry is not None and entry.status is EntryStatus.PENDING:
                # the description is text of the receiver; the code is kept if it is known
                reported = error if isinstance(error, dict) else {}
                code = known_error_code(reported.get("err")) or ErrorCode.INVALID_REQUEST
                await self._give_up(entry, DeadLetterCause.RECEIVER_ERROR, f"the receiver reported {code}", now)
                rejected += 1
        max_events = body.get("maxEvents", self._settings.max_poll_events)
        if isinstance(max_events, bool) or not isinstance(max_events, int) or max_events < 0:
            raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, "maxEvents must be a number, 0 or more")
        limit = min(max_events, self._settings.max_poll_events)
        sets: dict[str, str] = {}
        more = False
        for _ in range(_MAX_POLL_READS):
            # the answer is built from the last read only
            sets = {}
            waiting = await self._waiting(stream.stream_id)
            dropped = False
            for entry in waiting[:limit]:
                # the stream as it is now: it may have been disabled since the SET was queued
                current = await self._streams.find(self.issuer, stream.stream_id)
                if await self._deliverable(entry, current, now):
                    sets[entry.jti] = entry.encoded_set
                else:
                    dropped = True
            more = len(waiting) > limit
            if not dropped:
                break
        else:
            # what was dropped in the last read may have left places: the receiver asks again
            more = more or bool((await self._waiting(stream.stream_id))[limit:])
        self._metrics.polled(self.issuer, stream.receiver, len(sets), acknowledged, rejected)
        return {"sets": sets, "moreAvailable": more}

    async def _waiting(self, stream_id: str) -> list[OutboxEntry]:
        """The SETs of a stream that wait to be fetched, without those of a transaction that has
        not committed and without those that wait to be pushed: a push may be under way for one
        of a stream that was pushed to until a moment ago, and the drainer hands over what is
        left of them."""
        return [
            entry
            for entry in await self._outbox.of_stream(self.issuer, stream_id, EntryStatus.PENDING)
            if not entry.push and (entry.stream_id, entry.jti) not in self._uncommitted
        ]


_PUSH_METRIC: Final = {
    PushOutcome.DELIVERED: PushMetricOutcome.DELIVERED,
    PushOutcome.REFUSED: PushMetricOutcome.REFUSED,
    PushOutcome.RETRY_AFTER: PushMetricOutcome.DEFERRED,
    PushOutcome.FAILED: PushMetricOutcome.RETRY,
}


def _trace_of(carried: Mapping[str, Any] | None) -> dict[str, str]:
    """What a tracer handed over, as names and values that are strings."""
    return {name: value for name, value in (carried or {}).items() if isinstance(name, str) and isinstance(value, str)}


def _method_of(push: bool) -> str:
    return "push" if push else "poll"


def _sse_subject(subject: Claims) -> Claims:
    """The subject of an event of the legacy profile: the members of a complex subject side by
    side, and a simple subject as the ``user``."""
    if subject.get("format") == "complex":
        return {member: value for member, value in subject.items() if member != "format"}
    return {"user": subject}


def _at_once(task: Callable[[], None]) -> None:
    task()


def _parse(body: Mapping[str, Any]) -> StreamRequest:
    try:
        return StreamRequest.parse(body)
    except StreamRequestError as error:
        raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, str(error)) from error


def _jti_of(idempotency_key: str, event_type: str, stream_id: str) -> str:
    """The ``jti`` of the SET of a stream for an event published under an idempotency key: the
    SHA-256 of the three, which tells nothing of the key."""
    text = "\n".join((idempotency_key, event_types.resolve(event_type), stream_id))
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
