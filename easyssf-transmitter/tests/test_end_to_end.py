"""The receiver of easyssf against the transmitter, over HTTP in-process: what the proof of
concept is for."""

from datetime import timedelta

import httpx
from transmitter_support import HostRouter

from easyssf.core import EventToken, EventTypes, StreamEvent, caep
from easyssf.core.signing import Signer
from easyssf.core.subjects import complex_subject, iss_sub, opaque
from easyssf.receiver import EventContext, Receiver, for_events
from easyssf.receiver.asgi import push_endpoints_app
from easyssf.receiver.config import STREAM_MANAGEMENT_RECEIVER, default_receiver_config
from easyssf.receiver.stream import StreamRegistrarState
from easyssf.testing import eventually, shared_key
from easyssf.transmitter import (
    EntryStatus,
    FixedTokenAuthenticator,
    HttpSetPusher,
    OutboxSettings,
    PushOutcome,
    Transmitter,
    TransmitterEndpoints,
    TransmitterSettings,
    transmitter_app,
)

ISSUER = "https://idp.example/tenants/t1"
TOKEN = "receiver-token"
ALICE = iss_sub(ISSUER, "alice")
SESSION_REVOKED = caep.Event.of("CaepSessionRevoked", {"reason_admin": {"en": "Logged out"}})
assert SESSION_REVOKED is not None


def receiver_config(delivery: str):
    config = default_receiver_config()
    config.transmitter_issuer = ISSUER
    config.transmitter_access_token = TOKEN
    config.delivery_method = delivery
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.stream.events_requested = ["CaepSessionRevoked"]
    config.poll.interval = timedelta(milliseconds=50)
    config.push.delivery_endpoint_url = "https://app.example/ssf/push"
    config.push.expected_auth_header = "Bearer push-secret"
    return config


async def test_receiver_registers_its_stream_at_the_transmitter_and_polls_what_is_published():
    key = shared_key()
    transmitter = Transmitter(TransmitterSettings(ISSUER), Signer(key.key, key_id=key.key_id))
    endpoints = TransmitterEndpoints(transmitter, FixedTokenAuthenticator("app", TOKEN))
    client = httpx.AsyncClient(transport=HostRouter({"idp.example": transmitter_app(endpoints)}))
    handled: list[tuple[str, str]] = []
    verified: list[StreamEvent] = []

    async def on_caep(event: caep.Event, context: EventContext) -> None:
        handled.append((event.alias, context.subject.sub))

    receiver = Receiver(
        receiver_config("poll"),
        http_client=client,
        handlers=[for_events(caep.Event, on_caep), for_events(StreamEvent, lambda event, _: verified.append(event))],
    )
    registrar = receiver.transmitters[0].registrar
    assert registrar is not None
    async with receiver:
        await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED, 5, what="the stream")
        (stream,) = await transmitter.stream_store.all(ISSUER)
        assert stream.receiver == "app" and stream.events_delivered == (EventTypes.CAEP_SESSION_REVOKED,)
        # the audience of the stream is the one the receiver expects of the SETs
        publication = await transmitter.publish(SESSION_REVOKED, complex_subject(ALICE, opaque("s1")))
        (queued,) = publication.queued
        await eventually(lambda: handled == [("CaepSessionRevoked", "alice")], 5, what="the event")

        async def delivered() -> bool:
            entry = await transmitter.outbox.find(ISSUER, *queued)
            return entry is not None and entry.status is EntryStatus.DELIVERED

        await eventually(delivered, 5, what="the acknowledgement")
        # the receiver asks for a verification, and the event with its state arrives
        configured = receiver.transmitters[0]
        assert configured.verification is not None and configured.stream_client is not None
        state = await configured.verification.request_verification(configured.stream_client, stream.stream_id)
        await eventually(lambda: [event.state for event in verified] == [state], 5, what="the verification")
        assert not configured.verification.is_pending
        # an event the stream does not deliver reaches nobody
        assert (await transmitter.publish(caep.Event.of("CaepCredentialChange"), ALICE)).queued == ()  # type: ignore[arg-type]
    await client.aclose()
    await transmitter.stop()


async def test_transmitter_pushes_to_the_endpoint_of_the_receiver_and_gives_up_a_set_the_receiver_refuses():
    key = shared_key()
    apps: dict = {}
    client = httpx.AsyncClient(transport=HostRouter(apps))
    transmitter = Transmitter(
        TransmitterSettings(ISSUER),
        Signer(key.key, key_id=key.key_id),
        http_client=client,
        outbox_settings=OutboxSettings(interval=timedelta(milliseconds=50)),
    )
    endpoints = TransmitterEndpoints(transmitter, FixedTokenAuthenticator("app", TOKEN))
    handled: list[EventToken] = []

    async def record(context: EventContext) -> None:
        handled.append(context.event_token)

    receiver = Receiver(receiver_config("push"), http_client=client, handlers=[record])
    apps["idp.example"] = transmitter_app(endpoints)
    apps["app.example"] = push_endpoints_app(receiver.push_endpoints)
    registrar = receiver.transmitters[0].registrar
    assert registrar is not None
    await transmitter.start()
    async with receiver:
        await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED, 5, what="the stream")
        (stream,) = await transmitter.stream_store.all(ISSUER)
        assert stream.is_push and stream.request.delivery is not None
        assert stream.request.delivery.authorization_header == "Bearer push-secret"
        (queued,) = (await transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key="logout-1")).queued
        await eventually(lambda: any(token.jti == queued[1] for token in handled), 5, what="the pushed SET")
        entry = await transmitter.outbox.find(ISSUER, *queued)
        assert entry is not None

        async def recorded() -> bool:
            pushed = await transmitter.outbox.find(ISSUER, *queued)
            return pushed is not None and pushed.status is EntryStatus.DELIVERED

        await eventually(recorded, 5, what="the push to be recorded")
        # published again under its key: nothing is signed, nothing is pushed
        assert (await transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key="logout-1")).queued == ()

        # a SET the receiver refuses (RFC 8935, section 2.3) is given up: here one whose
        # Authorization header the receiver does not expect any more
        pusher = HttpSetPusher(client)
        refused = await pusher.push("https://app.example/ssf/push", "Bearer wrong", entry.encoded_set)
        assert refused.outcome is PushOutcome.FAILED and refused.error.startswith("401")
        malformed = await pusher.push("https://app.example/ssf/push", "Bearer push-secret", "not-a-set")
        assert malformed.outcome is PushOutcome.REFUSED and malformed.error.startswith("400")
        unreachable = await pusher.push("https://nowhere.example/push", "", entry.encoded_set)
        assert unreachable.outcome is PushOutcome.FAILED and "ConnectError" in unreachable.error
    await transmitter.stop()
    await client.aclose()


async def test_receiver_that_asks_to_wait_is_told_apart_from_one_that_fails():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/busy":
            return httpx.Response(429, headers={"Retry-After": "7"})
        if request.url.path == "/date":
            return httpx.Response(503, headers={"Retry-After": "Wed, 21 Oct 2026 07:28:00 GMT"})
        if request.url.path == "/moved":
            return httpx.Response(307, headers={"Location": "https://elsewhere.example/push"})
        assert request.headers["Content-Type"] == "application/secevent+jwt"
        return httpx.Response(202)

    pusher = HttpSetPusher(httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    busy = await pusher.push("https://app.example/busy", "", "a.b.c")
    assert busy.outcome is PushOutcome.RETRY_AFTER and busy.retry_after == timedelta(seconds=7)
    assert (await pusher.push("https://app.example/date", "", "a.b.c")).outcome is PushOutcome.FAILED
    # a redirect is not followed: the endpoint is the one the receiver named
    assert (await pusher.push("https://app.example/moved", "", "a.b.c")).outcome is PushOutcome.FAILED
    assert (await pusher.push("https://app.example/push", "", "a.b.c")).outcome is PushOutcome.DELIVERED


async def test_failed_push_keeps_no_text_of_the_receiver_or_of_the_http_client():
    # the description of a refusal is text of the receiver and may quote the push endpoint with
    # its query; so may the message of an HTTP client. Both end up with the entry of the outbox
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/refused":
            return httpx.Response(400, json={"err": "invalid_key", "description": f"refused at {request.url}"})
        if request.url.path == "/echo":
            return httpx.Response(400, json={"err": "Bearer-s3cr3t", "description": "s3cr3t"})
        if request.url.path == "/html":
            return httpx.Response(502, text="<html>upstream https://app.example/html?token=s3cr3t</html>")
        if request.url.path == "/unchecked":
            raise RuntimeError(f"could not call {request.url}")
        raise httpx.ConnectError(f"could not reach {request.url}")

    pusher = HttpSetPusher(httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    refused = await pusher.push("https://app.example/refused?token=s3cr3t", "Bearer s3cr3t", "a.b.c")
    assert refused.outcome is PushOutcome.REFUSED and refused.error == "400 invalid_key"
    # a code that is none of the known ones is not kept either
    echo = await pusher.push("https://app.example/echo?token=s3cr3t", "", "a.b.c")
    assert echo.outcome is PushOutcome.REFUSED and echo.error == "400 invalid_request"
    html = await pusher.push("https://app.example/html?token=s3cr3t", "", "a.b.c")
    assert html.outcome is PushOutcome.FAILED and html.error == "502"
    # an exception of the HTTP client, also one that is no httpx.HTTPError, is a push that failed
    unreachable = await pusher.push("https://app.example/down?token=s3cr3t", "", "a.b.c")
    assert unreachable.outcome is PushOutcome.FAILED and unreachable.error == "httpx.ConnectError"
    unchecked = await pusher.push("https://app.example/unchecked?token=s3cr3t", "", "a.b.c")
    assert unchecked.outcome is PushOutcome.FAILED and unchecked.error == "RuntimeError"
