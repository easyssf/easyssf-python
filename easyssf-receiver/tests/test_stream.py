"""SsfStreamManagementTests and SsfStreamVerificationTests of the Java library,
receiver/stream_test.go of the Go port."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Callable
from datetime import timedelta

import httpx
import pytest

from easyssf.core import (
    PUSH_URI,
    Claims,
    DeliveryMethod,
    EventToken,
    EventTypes,
    StreamConfiguration,
    StreamRequest,
    StreamStatusValue,
)
from easyssf.core.subjects import email, iss_sub, opaque
from easyssf.receiver.authorizer import Authorizers, BearerToken, StaticHeaders
from easyssf.receiver.errors import ErrorCode, RejectedError, TransmitterUnavailableError
from easyssf.receiver.event import EventContext
from easyssf.receiver.stream import (
    DEFAULT_PENDING_STATE_LIFETIME,
    MAX_PENDING_VERIFICATION_STATES,
    IssuerMismatchError,
    ReceiverStream,
    StreamClient,
    StreamError,
    StreamRegistrar,
    StreamRegistrarState,
    StreamVerification,
    changes_for,
    has_desired_authorization_header,
    has_desired_delivery,
    has_desired_events,
    stream_status_of,
)
from easyssf.receiver.transmitter import ClientCredentialsTokenProvider, FixedToken, MetadataResolver, UriPolicy
from easyssf.testing import CLIENT_ID, CLIENT_SECRET, ManualClock, TestTransmitter, during, eventually


def metadata_resolver(transmitter: TestTransmitter) -> MetadataResolver:
    return MetadataResolver(transmitter.issuer, None, transmitter.client, UriPolicy())


def token_provider(transmitter: TestTransmitter) -> ClientCredentialsTokenProvider:
    return ClientCredentialsTokenProvider(transmitter.client, transmitter.token_url, CLIENT_ID, CLIENT_SECRET)


def stream_client(transmitter: TestTransmitter) -> StreamClient:
    return StreamClient(metadata_resolver(transmitter), transmitter.client, token_provider(transmitter))


def push_stream(*events: str) -> StreamConfiguration:
    return StreamRequest.push("https://app.example/ssf/push", "Bearer s3cr3t", events, "test stream")


async def test_manages_stream():
    transmitter = TestTransmitter()
    client = stream_client(transmitter)
    assert await client.streams() == []
    created = await client.create_stream(push_stream("CaepSessionRevoked"))
    stream_id = created.stream_id
    assert created.issuer == transmitter.issuer
    assert created.audience[0] == CLIENT_ID + "/" + stream_id
    assert created.events_delivered == [EventTypes.CAEP_SESSION_REVOKED]
    assert "authorization_header" not in created.claims["delivery"], "the transmitter does not echo the header"
    assert len(await client.streams()) == 1
    assert (await client.stream(stream_id)).stream_id == stream_id
    updated = await client.update_stream(stream_id, StreamRequest(description="changed"))
    assert updated.description == "changed"
    replaced = await client.replace_stream(stream_id, push_stream("CaepCredentialChange"))
    assert replaced.events_requested[0] == EventTypes.CAEP_CREDENTIAL_CHANGE
    status = await client.status(stream_id)
    assert status.status == StreamStatusValue.ENABLED
    paused = await client.update_status(stream_id, StreamStatusValue.PAUSED, "maintenance")
    assert paused.status == StreamStatusValue.PAUSED
    await client.add_subject(stream_id, email("alice@example.com"), True)
    assert transmitter.added_subjects[0] == {"format": "email", "email": "alice@example.com"}
    await client.remove_subject(stream_id, email("alice@example.com"))
    assert len(transmitter.removed_subjects) == 1
    await client.request_verification(stream_id, "state-1")
    assert transmitter.verification_requests[0] == "state-1"
    await client.delete_stream(stream_id)
    assert await client.streams() == []


async def test_reports_status_of_failed_calls():
    transmitter = TestTransmitter()
    client = stream_client(transmitter)
    with pytest.raises(StreamError) as raised:
        await client.stream("missing")
    assert stream_status_of(raised.value) == 404
    assert "404" in str(raised.value)
    transmitter.set_available(False)
    with pytest.raises(StreamError) as raised:
        await client.streams()
    assert stream_status_of(raised.value) == 503, "the cached token was used, the transmitter answered"
    with pytest.raises(StreamError) as raised:
        await stream_client(transmitter).streams()
    assert stream_status_of(raised.value) == 0, "the token request failed, the transmitter was not called"
    assert TransmitterUnavailableError.of(raised.value) is not None
    assert stream_status_of(None) == 0
    assert stream_status_of(ValueError("x")) == 0


async def test_refuses_stream_created_with_another_issuer():
    transmitter = TestTransmitter()
    transmitter.set_stream_issuer("https://other.example")
    with pytest.raises(IssuerMismatchError) as raised:
        await stream_client(transmitter).create_stream(push_stream("CaepSessionRevoked"))
    # what the transmitter returned is at the error and not in its message
    assert "https://other.example" not in str(raised.value) and "another issuer" in str(raised.value)
    assert raised.value.stream.issuer == "https://other.example"
    assert raised.value.expected_issuer == transmitter.issuer


async def test_registrar_deletes_stream_created_with_another_issuer_and_gives_up():
    transmitter = TestTransmitter()
    transmitter.set_stream_issuer("https://other.example")
    stream = ReceiverStream()
    registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter), stream, push_stream("CaepSessionRevoked")
    )
    await registrar.start()
    await eventually(lambda: registrar.state is StreamRegistrarState.FAILED, what="the registrar gave up")
    assert "another issuer" in registrar.last_error and "other.example" not in registrar.last_error
    assert transmitter.streams == []
    assert stream.configuration is None
    await registrar.stop()


async def test_refuses_existing_streams_with_another_issuer():
    transmitter = TestTransmitter()
    transmitter.set_stream_issuer("https://other.example")
    stream_id = transmitter.add_stream(StreamRequest.poll(["CaepSessionRevoked"]).claims)["stream_id"]
    client = stream_client(transmitter)
    with pytest.raises(IssuerMismatchError):
        await client.stream(stream_id)
    with pytest.raises(IssuerMismatchError):
        await client.streams()
    with pytest.raises(IssuerMismatchError):
        await client.update_stream(stream_id, StreamRequest(description="x"))
    with pytest.raises(IssuerMismatchError):
        await client.replace_stream(stream_id, StreamRequest.poll(["CaepSessionRevoked"]))


async def test_registrar_gives_up_on_existing_stream_with_another_issuer_without_deleting_it():
    transmitter = TestTransmitter()
    transmitter.set_stream_issuer("https://other.example")
    stream_id = transmitter.add_stream(StreamRequest.poll(["CaepSessionRevoked"]).claims)["stream_id"]
    for registrar in (
        StreamRegistrar.for_existing_stream(stream_client(transmitter), ReceiverStream(), stream_id),
        StreamRegistrar.for_managed_stream(
            stream_client(transmitter), ReceiverStream(), StreamRequest.poll(["CaepSessionRevoked"])
        ),
    ):
        await registrar.start()
        await eventually(lambda r=registrar: r.state is StreamRegistrarState.FAILED, what="the registrar gave up")
        await registrar.stop()
        assert "another issuer" in registrar.last_error and "other.example" not in registrar.last_error
        assert registrar.stream.stream_id == ""
        # the stream is not this registrar's to delete
        assert len(transmitter.streams) == 1


async def test_obtains_new_access_token_when_the_transmitter_rejects_the_current_one():
    transmitter = TestTransmitter()
    client = stream_client(transmitter)
    await client.streams()
    transmitter.expire_access_tokens()
    await client.streams()
    assert transmitter.token_requests == 2


async def test_registrar_creates_stream():
    transmitter = TestTransmitter()
    stream = ReceiverStream()
    registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter), stream, push_stream("CaepSessionRevoked")
    )
    assert registrar.state is StreamRegistrarState.NOT_STARTED
    assert str(registrar.state) == "not_started"
    registered = await registrar.register()
    assert registrar.state is StreamRegistrarState.REGISTERED
    assert stream.stream_id == registered.stream_id
    assert len(stream.audience) == 1
    assert len(transmitter.streams) == 1
    assert registrar.current is registered
    assert registrar.stream is stream
    assert registrar.manages_stream


async def test_registrar_tells_its_listeners_once_the_stream_is_registered():
    transmitter = TestTransmitter()
    stream = ReceiverStream()
    registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter), stream, push_stream("CaepSessionRevoked")
    )
    told: list[str] = []
    registrar.add_listener(lambda s: told.append(s.stream_id))
    await registrar.start()
    assert registrar.is_running
    await eventually(lambda: len(told) > 0, what="the listener was told")
    assert told[0] == stream.stream_id
    await registrar.stop()
    assert not registrar.is_running


async def test_registrar_reuses_existing_stream():
    transmitter = TestTransmitter()
    existing = transmitter.add_stream(push_stream("CaepSessionRevoked").claims)
    registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter), ReceiverStream(), push_stream("CaepSessionRevoked")
    )
    registered = await registrar.register()
    assert registered.stream_id == existing["stream_id"]
    assert len(transmitter.streams) == 1


async def test_registrar_updates_requested_events_of_existing_stream():
    transmitter = TestTransmitter()
    existing = transmitter.add_stream(push_stream("CaepSessionRevoked").claims)
    registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter), ReceiverStream(), push_stream("CaepSessionRevoked", "CaepCredentialChange")
    )
    registered = await registrar.register()
    assert registered.stream_id == existing["stream_id"]
    assert len(registered.events_requested) == 2
    assert len(transmitter.streams) == 1


async def test_registrar_changes_delivery_of_the_only_stream_the_transmitter_allows():
    transmitter = TestTransmitter()
    existing = transmitter.add_stream(StreamRequest.poll(["CaepSessionRevoked"]).claims)
    registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter), ReceiverStream(), push_stream("CaepSessionRevoked")
    )
    registered = await registrar.register()
    assert registered.stream_id == existing["stream_id"]
    assert registered.delivery_method_uri == PUSH_URI
    assert registered.delivery_endpoint_url == "https://app.example/ssf/push"


async def test_registrar_looks_up_stream_created_at_the_transmitter():
    transmitter = TestTransmitter()
    existing = transmitter.add_stream(StreamRequest.poll(["CaepSessionRevoked"]).claims)
    stream_id = existing["stream_id"]
    stream = ReceiverStream()
    registrar = StreamRegistrar.for_existing_stream(stream_client(transmitter), stream, stream_id)
    assert not registrar.manages_stream
    await registrar.register()
    assert stream.stream_id == stream_id
    assert stream.poll_endpoint_url == transmitter.poll_url
    missing = StreamRegistrar.for_existing_stream(stream_client(transmitter), ReceiverStream(), "missing")
    with pytest.raises(StreamError) as raised:
        await missing.register()
    assert stream_status_of(raised.value) == 404


async def test_registrar_retries_in_the_background_until_the_transmitter_answers():
    transmitter = TestTransmitter()
    transmitter.set_available(False)
    stream = ReceiverStream()
    registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter),
        stream,
        push_stream("CaepSessionRevoked"),
        initial_retry_delay=timedelta(milliseconds=20),
    )
    await registrar.start()
    await eventually(lambda: registrar.last_error != "", what="a failed attempt")
    assert registrar.state is StreamRegistrarState.REGISTERING
    transmitter.set_available(True)
    await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED, what="the registration")
    assert registrar.last_error == ""
    assert stream.stream_id != ""
    await registrar.stop()


async def test_registrar_deletes_managed_stream_on_shutdown_if_asked():
    transmitter = TestTransmitter()
    registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter), ReceiverStream(), push_stream("CaepSessionRevoked"), delete_on_shutdown=True
    )
    await registrar.start()
    await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED, what="the registration")
    assert len(transmitter.streams) == 1, "created"
    await registrar.stop()
    assert transmitter.streams == [], "deleted"
    # not asked: the stream stays
    keep = StreamRegistrar.for_managed_stream(
        stream_client(transmitter), ReceiverStream(), push_stream("CaepSessionRevoked")
    )
    await keep.register()
    await keep.stop()
    assert len(transmitter.streams) == 1, "kept"


async def test_stop_deletes_only_the_stream_published_since_the_last_stop():
    transmitter = TestTransmitter()
    client = stream_client(transmitter)
    registrar = StreamRegistrar.for_managed_stream(
        client,
        ReceiverStream(),
        push_stream("CaepSessionRevoked"),
        delete_on_shutdown=True,
        initial_retry_delay=timedelta(milliseconds=10),
    )
    await registrar.register()
    await registrar.stop()
    assert transmitter.streams == [], "deleted"
    deletes = 0
    delete_stream = client.delete_stream

    async def counting(stream_id: str) -> None:
        nonlocal deletes
        deletes += 1
        await delete_stream(stream_id)

    client.delete_stream = counting  # type: ignore[method-assign]
    await registrar.stop()
    assert deletes == 0, "not deleted again"
    # started again, stopped before the registration completed: the old stream is not deleted again
    transmitter.set_available(False)
    await registrar.start()
    await registrar.stop()
    assert deletes == 0, "nothing published since the last stop"


async def test_stream_whose_deletion_is_under_way_is_not_adopted_by_the_next_registration():
    transmitter = TestTransmitter()
    client = stream_client(transmitter)
    stream = ReceiverStream()
    registrar = StreamRegistrar.for_managed_stream(
        client, stream, push_stream("CaepSessionRevoked"), delete_on_shutdown=True
    )
    await registrar.register()
    deleted = stream.stream_id
    deleting = asyncio.Event()
    proceed = asyncio.Event()
    delete_stream = client.delete_stream

    async def slow(stream_id: str) -> None:
        deleting.set()
        await proceed.wait()
        await delete_stream(stream_id)

    client.delete_stream = slow  # type: ignore[method-assign]
    stopping = asyncio.create_task(registrar.stop())
    await deleting.wait()
    starting = asyncio.create_task(registrar.start())
    await during(lambda: not registrar.is_running, timedelta(milliseconds=50), what="start to wait for stop")
    proceed.set()
    await stopping
    await starting
    await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED, what="the registration")
    assert stream.stream_id not in ("", deleted), "a new stream, not the deleted one"
    assert [s["stream_id"] for s in transmitter.streams] == [stream.stream_id]
    await registrar.stop()


async def test_registrar_starts_again_after_the_context_of_start_was_cancelled():
    # there is no context to cancel in asyncio: stop ends the task of start, and start works again
    transmitter = TestTransmitter()
    transmitter.set_available(False)
    stream = ReceiverStream()
    registrar = StreamRegistrar.for_managed_stream(
        stream_client(transmitter),
        stream,
        push_stream("CaepSessionRevoked"),
        initial_retry_delay=timedelta(milliseconds=10),
    )
    await registrar.start()
    assert registrar.is_running
    await registrar.start()  # a second start while running does nothing
    await registrar.stop()
    await eventually(lambda: not registrar.is_running, what="the registrar to end")
    transmitter.set_available(True)
    await registrar.start()
    await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED, what="the stream")
    await registrar.stop()


def configuration(request: StreamRequest) -> StreamConfiguration:
    """What a receiver asked for as a configuration, as it was one until 0.9.0."""
    return StreamConfiguration(request.claims)


def test_stream_comparison_helpers():
    push = configuration(push_stream("CaepSessionRevoked"))
    assert has_desired_events(push, configuration(push_stream(EventTypes.CAEP_SESSION_REVOKED)))
    assert not has_desired_events(push, configuration(push_stream("CaepSessionRevoked", "CaepCredentialChange")))
    assert has_desired_delivery(push, configuration(push_stream("CaepCredentialChange")))
    assert not has_desired_delivery(push, configuration(StreamRequest.push("https://other.example/push")))
    poll = configuration(StreamRequest.poll(["CaepSessionRevoked"]))
    assert has_desired_delivery(
        poll, StreamConfiguration({"delivery": {"method": poll.delivery_method_uri, "endpoint_url": "x"}})
    )
    assert not has_desired_delivery(poll, push)
    changes = changes_for(push)
    assert changes == {
        "delivery": push.claims["delivery"],
        "events_requested": [EventTypes.CAEP_SESSION_REVOKED],
        "description": "test stream",
    }
    assert "description" not in changes_for(configuration(StreamRequest.poll(["CaepSessionRevoked"])))


def test_receiver_stream_holds_what_is_known():
    stream = ReceiverStream()
    assert stream.configuration is None
    assert stream.stream_id == ""
    assert stream.audience == []
    assert stream.poll_endpoint_url == ""
    stream.set_configuration(StreamConfiguration({"stream_id": "s-1", "aud": "a", "delivery": {"method": PUSH_URI}}))
    assert stream.stream_id == "s-1"
    assert stream.audience == ["a"]
    assert stream.poll_endpoint_url == "", "push delivery"


# -- SsfStreamVerificationTests ----------------------------------------------------------------------


def context_of(claims: Claims) -> EventContext:
    token = EventToken.from_claims(claims)
    assert token is not None
    return EventContext(token, DeliveryMethod.PUSH)


def verification_event(stream_id: str, state: str) -> EventContext:
    event: Claims = {}
    if state:
        event["state"] = state
    claims: Claims = {
        "jti": "1",
        "iss": "https://t.example",
        "iat": 1,
        "events": {EventTypes.SSF_STREAM_VERIFICATION: event},
    }
    if stream_id:
        claims["sub_id"] = opaque(stream_id)
    return context_of(claims)


def for_stream(stream_id: str) -> StreamVerification:
    return StreamVerification(lambda: stream_id)


def code(exc: BaseException) -> str:
    rejected = RejectedError.of(exc)
    assert rejected is not None, f"not rejected: {exc!r}"
    return rejected.code


def test_accepts_verification_event_that_echoes_the_requested_state():
    verification = for_stream("s-1")
    state = verification.new_state()
    assert verification.is_pending
    verification.check(verification_event("s-1", state))
    assert not verification.is_pending, "answered"


def test_rejects_verification_event_with_another_state_than_the_requested_one():
    verification = for_stream("s-1")
    verification.new_state()
    with pytest.raises(RejectedError) as raised:
        verification.check(verification_event("s-1", "other"))
    assert code(raised.value) == ErrorCode.INVALID_STATE
    assert verification.is_pending, "the request stays pending"


def test_accepts_verification_event_initiated_by_the_transmitter():
    verification = for_stream("s-1")
    verification.check(verification_event("s-1", ""))
    verification.new_state()
    verification.check(verification_event("s-1", ""))


def test_accepts_state_when_no_verification_was_requested_unless_strict():
    for_stream("s-1").check(verification_event("s-1", "transmitter-state"))
    strict = StreamVerification(lambda: "s-1", reject_unrequested_state=True)
    with pytest.raises(RejectedError) as raised:
        strict.check(verification_event("s-1", "transmitter-state"))
    assert code(raised.value) == ErrorCode.INVALID_STATE


def test_rejects_verification_event_about_another_stream():
    verification = for_stream("s-1")
    with pytest.raises(RejectedError) as raised:
        verification.check(verification_event("s-2", ""))
    assert code(raised.value) == ErrorCode.INVALID_REQUEST
    # an iss_sub subject is not a stream either
    claims: Claims = {
        "jti": "1",
        "iss": "i",
        "iat": 1,
        "sub_id": iss_sub("i", "s-1"),
        "events": {EventTypes.SSF_STREAM_VERIFICATION: {}},
    }
    with pytest.raises(RejectedError) as raised:
        verification.check(context_of(claims))
    assert code(raised.value) == ErrorCode.INVALID_REQUEST


def test_rejects_verification_event_without_subject_id():
    with pytest.raises(RejectedError) as raised:
        for_stream("s-1").check(verification_event("", ""))
    assert code(raised.value) == ErrorCode.INVALID_REQUEST


def test_does_not_check_the_stream_while_it_is_unknown():
    verification = StreamVerification(None)
    verification.check(verification_event("whatever", ""))
    verification.check(verification_event("", ""))


def test_ignores_other_events():
    verification = for_stream("s-1")
    verification.new_state()
    claims: Claims = {
        "jti": "1",
        "iss": "i",
        "iat": 1,
        "sub_id": iss_sub("i", "alice"),
        "events": {EventTypes.CAEP_SESSION_REVOKED: {"state": "x"}},
    }
    verification.check(context_of(claims))
    assert verification.is_pending


async def test_request_verification_remembers_the_state_until_answered():
    transmitter = TestTransmitter()
    client = stream_client(transmitter)
    created = await client.create_stream(push_stream("CaepSessionRevoked"))
    verification = for_stream(created.stream_id)
    state = await verification.request_verification(client, created.stream_id)
    assert transmitter.verification_requests == [state]
    assert verification.is_pending
    verification.check(verification_event(created.stream_id, state))
    assert not verification.is_pending
    # a failed request forgets the state
    transmitter.set_available(False)
    with pytest.raises(StreamError):
        await verification.request_verification(client, created.stream_id)
    assert not verification.is_pending


async def test_processor_rejects_invalid_verification_event_without_handling_or_remembering_it():
    from dataclasses import replace

    from easyssf.receiver.dedup import InMemoryJtiDedupStore
    from easyssf.receiver.jwks import HttpJwkSetSource
    from easyssf.receiver.processor import Processor, ProcessorOptions
    from easyssf.receiver.verifier import JwtVerifier, default_verifier_options
    from easyssf.testing import AUDIENCE

    transmitter = TestTransmitter()
    verification = for_stream("s-1")
    handled: list[EventContext] = []
    verifier = JwtVerifier(
        transmitter.issuer,
        HttpJwkSetSource(transmitter.client, transmitter.jwks_url),
        replace(default_verifier_options(), expected_audiences=[AUDIENCE]),
    )
    options = ProcessorOptions(stream_verifications=lambda issuer: verification.check)
    processor = Processor(verifier, InMemoryJtiDedupStore(10), options).add_handler(handled.append)
    verification.new_state()
    encoded = transmitter.sign_set(
        transmitter.set_claims_with_payload("SsfStreamVerification", opaque("s-1"), {"state": "unexpected"})
    )
    with pytest.raises(RejectedError) as raised:
        await processor.process(encoded, DeliveryMethod.PUSH)
    assert code(raised.value) == ErrorCode.INVALID_STATE
    assert handled == []
    # a valid one is handled, and the SET was not remembered as processed by the rejection
    encoded = transmitter.sign_set(transmitter.set_claims_with_payload("SsfStreamVerification", opaque("s-1"), None))
    await processor.process(encoded, DeliveryMethod.PUSH)
    assert len(handled) == 1


class Answering(httpx.AsyncBaseTransport):
    """Answers the calls to the stream configuration endpoint itself and passes the others on."""

    def __init__(self, transmitter: TestTransmitter, method: str, status: int, body: Callable[[bytes], str]) -> None:
        self._next = transmitter.transport
        self._method = method
        self._status = status
        self._body = body

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/ssf/streams") and self._method in ("", request.method):
            return httpx.Response(self._status, content=self._body(await request.aread()).encode(), request=request)
        return await self._next.handle_async_request(request)


async def test_failed_call_does_not_report_the_body_of_the_transmitter_as_it_is():
    transmitter = TestTransmitter()

    # a transmitter that echoes the rejected stream configuration with its error
    def echo(request: bytes) -> str:
        return (
            '{"err": "invalid_stream", "description": "The delivery with Bearer s3cr3t is not acceptable", "stream": '
            + request.decode()
            + "}"
        )

    async with httpx.AsyncClient(transport=Answering(transmitter, "POST", 400, echo)) as echoing:
        client = StreamClient(metadata_resolver(transmitter), echoing, token_provider(transmitter))
        with pytest.raises(StreamError) as raised:
            await client.create_stream(push_stream("CaepSessionRevoked"))
    assert stream_status_of(raised.value) == 400
    message = str(raised.value)
    assert "s3cr3t" not in message and "authorization_header" not in message, (
        "the Authorization header of the push endpoint is in the message"
    )
    # neither the description, which is text of the transmitter, nor a code that is none
    assert "not acceptable" not in message and "invalid_stream" not in message
    assert message == "POST at the configuration endpoint of the transmitter failed with status 400"
    # a body that is no error document is left out
    async with httpx.AsyncClient(
        transport=Answering(transmitter, "", 502, lambda _: "<html>Bad Gateway</html>")
    ) as plain:
        client = StreamClient(metadata_resolver(transmitter), plain, token_provider(transmitter))
        with pytest.raises(StreamError) as raised:
            await client.streams()
    assert "html" not in str(raised.value)
    assert str(raised.value).endswith("failed with status 502")


async def test_error_of_a_failed_call_is_the_code_and_description_of_oauth_too_and_not_longer_than_a_log_line():
    transmitter = TestTransmitter()
    document = json.dumps({"error": "access_denied", "error_description": "x" * 1000, "other": "left out"})
    async with httpx.AsyncClient(transport=Answering(transmitter, "", 403, lambda _: document)) as refusing:
        client = StreamClient(metadata_resolver(transmitter), refusing, token_provider(transmitter))
        with pytest.raises(StreamError) as raised:
            await client.streams()
    message = str(raised.value)
    # the error code if it is one that is known, and no description
    assert message.endswith("failed with status 403: access_denied") and "xxx" not in message
    assert "left out" not in message and transmitter.issuer not in message


async def test_rejected_access_token_of_a_stream_call_is_not_sent_again_when_there_is_no_other():
    transmitter = TestTransmitter()
    stale = Authorizers(StaticHeaders({"X-Tenant": "acme"}), BearerToken(FixedToken("stale")))
    client = StreamClient(metadata_resolver(transmitter), transmitter.client, stale)
    # the metadata is resolved with the first call
    with pytest.raises(StreamError):
        await client.streams()
    before = transmitter.requests
    with pytest.raises(StreamError) as raised:
        await client.streams()
    assert stream_status_of(raised.value) == 401
    assert transmitter.requests - before == 1, "the same token was sent once"


async def test_registrar_sends_a_changed_authorization_header_to_the_existing_stream():
    transmitter = TestTransmitter()

    def desired(header: str) -> StreamConfiguration:
        return StreamRequest.push("https://app.example/ssf/push", header, ["CaepSessionRevoked"], "test stream")

    async def register(header: str) -> str:
        registrar = StreamRegistrar.for_managed_stream(stream_client(transmitter), ReceiverStream(), desired(header))
        return (await registrar.register()).stream_id

    stream_id = await register("Bearer first")
    assert transmitter.push_authorization_header(stream_id) == "Bearer first", "created with the header"
    # the transmitter keeps the header to itself, so the registrar cannot tell that it changed:
    # the delivery is sent again
    assert await register("Bearer second") == stream_id
    assert transmitter.push_authorization_header(stream_id) == "Bearer second"
    assert len(transmitter.streams) == 1
    # a stream without a header to expect is only looked up
    before = transmitter.requests
    await register("")
    assert transmitter.requests - before == 3, "metadata, token, list"


def test_registrar_takes_the_authorization_header_for_sent_only_when_the_transmitter_returns_it():
    def stream(header: str) -> StreamConfiguration:
        return configuration(StreamRequest.push("https://app.example/ssf/push", header, ["CaepSessionRevoked"], ""))

    assert has_desired_authorization_header(stream("Bearer a"), stream("Bearer a"))
    assert not has_desired_authorization_header(stream("Bearer a"), stream("Bearer b"))
    for other in ("Bearer ab", "Bearer", "Bearer \u00e9", "Bearer \ud800"):
        assert not has_desired_authorization_header(stream("Bearer a"), stream(other)), other
        assert not has_desired_authorization_header(stream(other), stream("Bearer a")), other
    assert not has_desired_authorization_header(stream(""), stream("Bearer b")), "kept to itself, or not set"
    assert has_desired_authorization_header(stream("Bearer a"), stream("")), "no header to expect"
    assert has_desired_authorization_header(configuration(StreamRequest.poll(["CaepSessionRevoked"])), stream(""))


def test_unanswered_verification_request_is_forgotten_after_its_lifetime():
    clock = ManualClock()
    verification = StreamVerification(lambda: "s-1", clock=clock)
    verification.new_state()
    with pytest.raises(RejectedError) as raised:
        verification.check(verification_event("s-1", "other"))
    assert code(raised.value) == ErrorCode.INVALID_STATE, "rejected while the request is waited for"
    clock.advance(DEFAULT_PENDING_STATE_LIFETIME + timedelta(seconds=1))
    assert not verification.is_pending, "forgotten"
    # the answer went to another instance, say: events with another state are accepted again
    verification.check(verification_event("s-1", "other"))
    # and the state itself is one the receiver did not ask for
    strict = StreamVerification(
        lambda: "s-1", clock=clock, reject_unrequested_state=True, pending_state_lifetime=timedelta(minutes=1)
    )
    state = strict.new_state()
    clock.advance(timedelta(minutes=1, seconds=1))
    with pytest.raises(RejectedError) as raised:
        strict.check(verification_event("s-1", state))
    assert code(raised.value) == ErrorCode.INVALID_STATE, "expired"


def test_keeps_the_most_recent_verification_requests_only():
    clock = ManualClock()
    verification = StreamVerification(lambda: "s-1", clock=clock, reject_unrequested_state=True)
    first = verification.new_state()
    clock.advance(timedelta(seconds=1))
    second = verification.new_state()
    for _ in range(MAX_PENDING_VERIFICATION_STATES - 1):
        clock.advance(timedelta(milliseconds=1))
        verification.new_state()
    with pytest.raises(RejectedError) as raised:
        verification.check(verification_event("s-1", first))
    assert code(raised.value) == ErrorCode.INVALID_STATE, "the request that was sent first made room"
    verification.check(verification_event("s-1", second))


def test_verification_set_that_is_delivered_again_is_not_rejected_for_its_used_state():
    clock = ManualClock()
    verification = StreamVerification(lambda: "s-1", clock=clock, reject_unrequested_state=True)
    state = verification.new_state()
    verification.new_state()
    verification.check(verification_event("s-1", state))
    # a handler failed on the SET, or it is a duplicate: delivered again, while another request
    # is pending
    verification.check(verification_event("s-1", state))
    assert verification.is_pending, "the other request is still pending"
    clock.advance(DEFAULT_PENDING_STATE_LIFETIME + timedelta(seconds=1))
    with pytest.raises(RejectedError) as raised:
        verification.check(verification_event("s-1", state))
    assert code(raised.value) == ErrorCode.INVALID_STATE, "only for the lifetime of a verification request"


async def test_registrar_sends_a_changed_additional_property_to_the_existing_stream():
    transmitter = TestTransmitter()
    priority = "https://vendor.example/priority"
    desired = StreamRequest.push("https://app.example/ssf/push", "", ["CaepSessionRevoked"])

    async def register(request: StreamRequest) -> StreamConfiguration:
        return await StreamRegistrar.for_managed_stream(
            stream_client(transmitter), ReceiverStream(), request
        ).register()

    stream_id = (await register(desired.with_property(priority, "low"))).stream_id
    # the same again is the stream as it is
    before = transmitter.requests
    assert (await register(desired.with_property(priority, "low"))).stream_id == stream_id
    assert transmitter.requests - before == 3, "metadata, token, list"

    stream = await register(desired.with_property(priority, "high"))
    assert stream.stream_id == stream_id
    assert len(transmitter.streams) == 1
    assert transmitter.streams[0][priority] == "high"


def test_registrar_needs_a_delivery_to_manage_a_stream():
    with pytest.raises(ValueError, match="delivery"):
        StreamRegistrar.for_managed_stream(stream_client(TestTransmitter()), ReceiverStream(), StreamRequest())


async def test_stream_configuration_is_still_taken_where_a_request_is_asked_for():
    # as until 0.9.0, deprecated: all members are sent as they are
    transmitter = TestTransmitter()
    client = stream_client(transmitter)
    asked = StreamConfiguration({**push_stream("CaepSessionRevoked").claims, "x-vendor": 1})
    with pytest.warns(DeprecationWarning, match="create_stream"):
        created = await client.create_stream(asked)
    assert transmitter.streams[0]["x-vendor"] == 1
    with pytest.warns(DeprecationWarning, match="update_stream"):
        updated = await client.update_stream(created.stream_id, {"description": "changed"})
    assert updated.description == "changed"
    with pytest.warns(DeprecationWarning, match="replace_stream"):
        await client.replace_stream(created.stream_id, StreamConfiguration(push_stream("CaepCredentialChange").claims))

    other = TestTransmitter()
    with pytest.warns(DeprecationWarning, match="for_managed_stream"):
        registrar = StreamRegistrar.for_managed_stream(stream_client(other), ReceiverStream(), asked)
    stream = await registrar.register()
    assert other.streams[0]["x-vendor"] == 1
    # and an update sends its delivery, events and description
    changed = StreamConfiguration({**push_stream("CaepCredentialChange").claims, "x-vendor": 2})
    with pytest.warns(DeprecationWarning, match="for_managed_stream"):
        registrar = StreamRegistrar.for_managed_stream(stream_client(other), ReceiverStream(), changed)
    assert (await registrar.register()).stream_id == stream.stream_id
    assert other.streams[0]["events_requested"] == [EventTypes.CAEP_CREDENTIAL_CHANGE]
