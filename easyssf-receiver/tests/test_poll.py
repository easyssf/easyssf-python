"""SsfPollerTests and SsfPollerRateLimitTests of the Java library, receiver/poll_test.go of the
Go port."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Sequence
from dataclasses import replace
from datetime import timedelta
from urllib.parse import urlsplit

import httpx
import pytest

from easyssf.core import Claims, EventToken, strings
from easyssf.core.subjects import iss_sub
from easyssf.core.unicode import is_well_formed
from easyssf.receiver import poll as poll_module
from easyssf.receiver.authorizer import Authorizers, BearerToken
from easyssf.receiver.config import PollConfig, ReceiverConfig
from easyssf.receiver.dedup import InMemoryJtiDedupStore, JtiClaim
from easyssf.receiver.errors import ErrorCode
from easyssf.receiver.event import EventContext, Handler
from easyssf.receiver.jwks import HttpJwkSetSource
from easyssf.receiver.metrics import NoopMetrics
from easyssf.receiver.poll import (
    InMemoryPollAckStore,
    PendingAck,
    PollAckStore,
    Poller,
    PollerOptions,
    PollError,
    default_poller_options,
    fixed_poll_endpoint,
)
from easyssf.receiver.processor import Processor
from easyssf.receiver.transmitter import ClientCredentialsTokenProvider, FixedToken, UriPolicyError
from easyssf.receiver.verifier import JwtVerifier, default_verifier_options
from easyssf.testing import (
    ACCESS_TOKEN,
    AUDIENCE,
    CLIENT_ID,
    CLIENT_SECRET,
    ManualClock,
    ReportedError,
    TestTransmitter,
    claims_of,
    client_for,
    during,
    eventually,
)


class Recorder:
    """Counts the SETs it handled."""

    def __init__(self) -> None:
        self.count = 0

    async def handle(self, context: EventContext) -> None:
        self.count += 1


def alice(transmitter: TestTransmitter) -> Claims:
    return iss_sub(transmitter.issuer, "alice")


def verifier(transmitter: TestTransmitter) -> JwtVerifier:
    keys = HttpJwkSetSource(transmitter.client, transmitter.jwks_url)
    return JwtVerifier(transmitter.issuer, keys, replace(default_verifier_options(), expected_audiences=[AUDIENCE]))


def processor(transmitter: TestTransmitter, *handlers: Handler) -> Processor:
    return Processor(verifier(transmitter), InMemoryJtiDedupStore(10)).add_handler(*handlers)


def token_provider(transmitter: TestTransmitter) -> ClientCredentialsTokenProvider:
    return ClientCredentialsTokenProvider(transmitter.client, transmitter.token_url, CLIENT_ID, CLIENT_SECRET)


def poller_options() -> PollerOptions:
    return replace(
        default_poller_options(), interval=timedelta(milliseconds=100), endpoint_retry=timedelta(milliseconds=20)
    )


def poller_with(transmitter: TestTransmitter, p: Processor, options: PollerOptions) -> Poller:
    return Poller(transmitter.client, FixedToken(ACCESS_TOKEN), fixed_poll_endpoint(transmitter.poll_url), p, options)


def poller(transmitter: TestTransmitter, recorder: Recorder | None = None) -> Poller:
    handlers = (recorder,) if recorder is not None else ()
    return poller_with(transmitter, processor(transmitter, *handlers), poller_options())


def queue(transmitter: TestTransmitter) -> str:
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    transmitter.queue_set(encoded_set)
    return str(claims_of(encoded_set)["jti"])


async def test_start_is_idempotent_and_stop_ends_the_polling_task():
    transmitter = TestTransmitter()
    p = poller(transmitter, Recorder())
    assert not p.is_running
    await p.start()
    await p.start()
    assert p.is_running
    await eventually(lambda: transmitter.poll_requests > 0, what="a poll")
    await p.stop()
    assert not p.is_running
    polls = transmitter.poll_requests
    await during(lambda: transmitter.poll_requests == polls, 0.25, what="no more polls")
    await p.stop()


async def test_handles_and_acknowledges_available_sets():
    transmitter = TestTransmitter()
    recorder = Recorder()
    p = poller(transmitter, recorder)
    jti = queue(transmitter)
    assert await p.poll_now() == 1
    assert recorder.count == 1
    assert transmitter.acknowledged_sets == [jti], "acknowledged with a second, immediate request"
    assert transmitter.queued_set_count == 0
    assert await p.pending_ack_count() == 0
    assert p.last_successful_poll_at is not None
    assert p.last_poll_error == ""
    assert await p.poll_now() == 0, "nothing more"


async def test_fetches_all_sets_when_more_are_available_than_fit_in_one_request():
    transmitter = TestTransmitter()
    recorder = Recorder()
    options = replace(poller_options(), max_events=2)
    p = poller_with(transmitter, processor(transmitter, recorder), options)
    for _ in range(5):
        queue(transmitter)
    assert await p.poll_now() == 5
    assert recorder.count == 5
    assert len(transmitter.acknowledged_sets) == 5


async def test_reports_invalid_set_to_the_transmitter():
    transmitter = TestTransmitter()
    recorder = Recorder()
    p = poller(transmitter, recorder)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://other.example"
    claims["jti"] = "bad"
    transmitter.queue_set_with_jti("bad", transmitter.sign_set(claims))
    transmitter.queue_set_with_jti("garbage", "not a set")
    assert await p.poll_now() == 2
    assert recorder.count == 0, "fetched, not handled"
    codes = {reported.jti: reported.code for reported in transmitter.reported_errors}
    assert codes == {"bad": ErrorCode.INVALID_AUDIENCE, "garbage": ErrorCode.INVALID_REQUEST}
    assert transmitter.acknowledged_sets == []


async def test_reports_set_whose_jti_differs_from_the_key_it_is_listed_under_without_handling_it():
    transmitter = TestTransmitter()
    recorder = Recorder()
    p = poller(transmitter, recorder)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    jti = str(claims_of(encoded_set)["jti"])
    transmitter.queue_set_with_jti("another-key", encoded_set)
    valid = queue(transmitter)
    assert await p.poll_now() == 2
    # the SET is not handled, and the error names the key so that the transmitter drops it
    assert recorder.count == 1
    assert transmitter.acknowledged_sets == [valid]
    assert [(reported.jti, reported.code) for reported in transmitter.reported_errors] == [
        ("another-key", ErrorCode.INVALID_REQUEST)
    ]
    assert jti in transmitter.reported_errors[0].description
    assert "another-key" in transmitter.reported_errors[0].description


async def test_does_not_acknowledge_set_that_could_not_be_handled_so_that_it_is_delivered_again():
    transmitter = TestTransmitter()
    attempts = 0

    async def failing(context: EventContext) -> None:
        nonlocal attempts
        attempts += 1
        if attempts == 1:
            raise RuntimeError("first attempt fails")

    p = poller_with(transmitter, processor(transmitter).add_handler(failing), poller_options())
    jti = queue(transmitter)
    assert await p.poll_now() == 1
    assert transmitter.acknowledged_sets == []
    assert transmitter.queued_set_count == 1, "not acknowledged"
    # delivered again with the next poll
    assert await p.poll_now() == 1
    assert transmitter.acknowledged_sets == [jti]
    assert attempts == 2, "redelivered"


async def test_does_not_fetch_the_backlog_while_no_set_could_be_settled():
    # RFC 8936, section 2.4: a SET that was neither acknowledged nor reported comes back with the
    # next request, so asking for more would only call the handler that failed on it again
    transmitter = TestTransmitter()
    handled: list[str] = []

    async def failing_on_the_first(context: EventContext) -> None:
        handled.append(context.event_token.jti)
        if context.event_token.jti == first:
            raise RuntimeError("the handler is down")

    options = replace(poller_options(), max_events=1)
    p = poller_with(transmitter, processor(transmitter).add_handler(failing_on_the_first), options)
    first, second = queue(transmitter), queue(transmitter)
    assert await p.poll_now() == 1
    assert transmitter.poll_requests == 1, "more was asked for although nothing was settled"
    assert handled == [first], "the failing handler was called again within the poll"
    assert transmitter.acknowledged_sets == []
    # the next poll tries again, and the backlog is fetched once the handler recovered
    first = ""
    assert await p.poll_now() == 2
    assert transmitter.acknowledged_sets == [handled[0], second]


async def test_fetches_the_backlog_past_a_set_that_could_not_be_handled():
    transmitter = TestTransmitter()
    handled: list[str] = []

    async def failing_on_the_first(context: EventContext) -> None:
        handled.append(context.event_token.jti)
        if context.event_token.jti == first:
            raise RuntimeError("the handler is down")

    options = replace(poller_options(), max_events=2)
    p = poller_with(transmitter, processor(transmitter).add_handler(failing_on_the_first), options)
    first = queue(transmitter)
    others = [queue(transmitter) for _ in range(10)]
    assert await p.poll_now() == 11, "a SET that came back within the poll is counted once"
    assert sorted(transmitter.acknowledged_sets) == sorted(others), "the SETs behind the failing one were not fetched"
    # the SETs of a response are handled in the order of their jti
    assert handled.count(first) == 1, "the failing handler was called again within the poll"
    assert sorted(handled) == sorted([first, *others])
    assert transmitter.queued_set_count == 1
    # the next poll tries the one left again
    await p.poll_now()
    assert handled.count(first) == 2


async def test_poller_obtains_new_access_token_when_the_transmitter_rejects_the_current_one():
    transmitter = TestTransmitter()
    p = Poller(
        transmitter.client,
        token_provider(transmitter),
        fixed_poll_endpoint(transmitter.poll_url),
        processor(transmitter, Recorder()),
        poller_options(),
    )
    await p.poll_now()
    transmitter.expire_access_tokens()
    queue(transmitter)
    assert await p.poll_now() == 1
    assert transmitter.token_requests == 2, "new token"


class KnownEndpoint:
    """A poll endpoint that becomes known later, as the one of a stream being registered."""

    def __init__(self) -> None:
        self.url = ""

    def get(self) -> str:
        return self.url


async def test_does_not_poll_while_the_poll_endpoint_is_unknown():
    transmitter = TestTransmitter()
    known = KnownEndpoint()
    p = Poller(transmitter.client, FixedToken(ACCESS_TOKEN), known.get, processor(transmitter), poller_options())
    assert await p.poll_now() == 0
    assert transmitter.poll_requests == 0
    assert p.last_poll_at is None
    assert await p.pending_ack_count() == 0, "not polled"
    known.url = transmitter.poll_url
    await p.poll_now()
    assert transmitter.poll_requests == 1, "polled"


async def test_polls_soon_after_the_endpoint_becomes_known_instead_of_waiting_the_interval():
    transmitter = TestTransmitter()
    known = KnownEndpoint()
    options = replace(
        default_poller_options(), interval=timedelta(minutes=1), endpoint_retry=timedelta(milliseconds=20)
    )
    p = Poller(transmitter.client, FixedToken(ACCESS_TOKEN), known.get, processor(transmitter), options)
    await p.start()
    try:
        await during(lambda: transmitter.poll_requests == 0, 0.1, what="no poll without an endpoint")
        known.url = transmitter.poll_url
        await eventually(lambda: transmitter.poll_requests > 0, 2, what="a poll within the endpoint retry")
    finally:
        await p.stop()


async def test_wake_up_ends_the_pause_and_polls_at_once():
    transmitter = TestTransmitter()
    options = replace(default_poller_options(), interval=timedelta(minutes=1))
    p = poller_with(transmitter, processor(transmitter), options)
    await p.start()
    try:
        await eventually(lambda: transmitter.poll_requests == 1, 2, what="the first poll")
        await during(lambda: transmitter.poll_requests == 1, 0.1, what="the pause")
        p.wake_up()
        await eventually(lambda: transmitter.poll_requests == 2, 2, what="the second poll")
    finally:
        await p.stop()


async def test_wake_up_does_nothing_while_the_poller_is_not_running():
    transmitter = TestTransmitter()
    poller(transmitter, Recorder()).wake_up()
    await during(lambda: transmitter.poll_requests == 0, 0.1, what="no poll")


async def test_reports_failed_poll_request():
    transmitter = TestTransmitter()
    p = poller(transmitter, Recorder())
    transmitter.set_available(False)
    with pytest.raises(PollError, match="503"):
        await p.poll_now()
    assert p.last_poll_at is not None
    assert p.last_successful_poll_at is None
    assert "503" in p.last_poll_error
    transmitter.set_available(True)
    await p.poll_now()
    assert p.last_poll_error == "", "recovered"


async def test_acknowledgements_wait_in_the_store_until_a_request_carried_them():
    transmitter = TestTransmitter()
    store = InMemoryPollAckStore()
    options = replace(poller_options(), ack_store=store, transmitter=transmitter.issuer)
    p = poller_with(transmitter, processor(transmitter), options)
    jti = queue(transmitter)
    await p.poll_now()
    assert transmitter.acknowledged_sets == [jti]
    assert await store.size(transmitter.issuer) == 0, "empty"
    # an acknowledgement recorded by hand rides on the next request
    await store.record(transmitter.issuer, PendingAck.ack("manual"))
    assert await p.pending_ack_count() == 1, "pending"
    transmitter.set_available(False)
    with pytest.raises(PollError):
        await p.poll_now()
    assert await p.pending_ack_count() == 1, "kept after a failed request"
    transmitter.set_available(True)
    await p.poll_now()
    assert await p.pending_ack_count() == 0, "delivered"
    assert strings(transmitter.last_poll_request.get("ack")) == ["manual"], "delivered with the fetch"


async def test_acknowledgements_are_sent_in_batches():
    transmitter = TestTransmitter()
    store = InMemoryPollAckStore()
    options = replace(poller_options(), ack_store=store, max_ack_batch=2, transmitter=transmitter.issuer)
    p = poller_with(transmitter, processor(transmitter), options)
    for jti in ("a", "b", "c"):
        await store.record(transmitter.issuer, PendingAck.ack(jti))
    await p.poll_now()
    assert len(strings(transmitter.last_poll_request.get("ack"))) == 1, (
        "two with the fetch, the third with the acknowledging request"
    )
    assert await p.pending_ack_count() == 0, "all delivered"


class Gauge(NoopMetrics):
    def __init__(self) -> None:
        self.values: list[int] = []
        self.polls: list[bool] = []

    def pending_acks_changed(self, transmitter: str, pending_acks: int) -> None:
        self.values.append(pending_acks)

    def poll_completed(self, transmitter: str, duration: timedelta, success: bool) -> None:
        self.polls.append(success)


async def test_pending_acknowledgements_are_a_gauge():
    transmitter = TestTransmitter()
    gauge = Gauge()
    options = replace(poller_options(), metrics=gauge)
    p = poller_with(transmitter, processor(transmitter), options)
    queue(transmitter)
    await p.poll_now()
    assert gauge.values == [1, 0]
    assert gauge.polls == [True, True], "the fetch and the acknowledging request"


async def test_stop_flushes_the_pending_acknowledgements():
    transmitter = TestTransmitter()
    store = InMemoryPollAckStore()
    options = replace(
        default_poller_options(), ack_store=store, transmitter=transmitter.issuer, interval=timedelta(minutes=1)
    )
    p = poller_with(transmitter, processor(transmitter), options)
    await p.start()
    await eventually(lambda: transmitter.poll_requests == 1, 2, what="the first poll")
    await store.record(transmitter.issuer, PendingAck.ack("owed"))
    await p.stop()
    assert strings(transmitter.last_poll_request.get("ack")) == ["owed"]
    assert transmitter.last_poll_request.get("maxEvents") == 0
    assert await store.size(transmitter.issuer) == 0, "flushed"


async def test_long_poll_is_held_until_a_set_arrives():
    transmitter = TestTransmitter()
    transmitter.set_long_poll_hold(timedelta(seconds=10))
    recorder = Recorder()
    options = replace(default_poller_options(), long_polling_hold=timedelta(seconds=10), interval=timedelta(minutes=1))
    p = poller_with(transmitter, processor(transmitter, recorder), options)
    assert p.is_long_polling
    await p.start()
    try:
        await eventually(lambda: transmitter.poll_requests == 1, 2, what="the held request")
        assert transmitter.last_poll_request["returnImmediately"] is False, "held"
        await during(lambda: recorder.count == 0, 0.15, what="held")
        queue(transmitter)
        await eventually(lambda: recorder.count == 1, 2, what="the SET")
        await eventually(
            lambda: len(transmitter.acknowledged_sets) == 1, 2, what="the acknowledgement with the next held request"
        )
    finally:
        await p.stop()


async def test_long_poll_against_a_transmitter_that_answers_at_once_waits_the_interval():
    transmitter = TestTransmitter()
    options = replace(default_poller_options(), long_polling_hold=timedelta(seconds=10), interval=timedelta(minutes=1))
    p = poller_with(transmitter, processor(transmitter), options)
    await p.start()
    try:
        await eventually(lambda: transmitter.poll_requests == 1, 2, what="the first poll")
        await during(lambda: transmitter.poll_requests == 1, 0.3, what="no tight loop")
    finally:
        await p.stop()


async def test_stop_cancels_a_held_long_poll():
    transmitter = TestTransmitter()
    transmitter.set_long_poll_hold(timedelta(seconds=30))
    options = replace(default_poller_options(), long_polling_hold=timedelta(seconds=30))
    p = poller_with(transmitter, processor(transmitter), options)
    await p.start()
    await eventually(lambda: transmitter.poll_requests == 1, 2, what="the held request")
    started = time.monotonic()
    await p.stop()
    assert time.monotonic() - started < 2, "stop returned before the hold elapsed"
    assert not p.is_running


async def test_poll_now_asks_for_an_immediate_answer_even_when_long_polling():
    transmitter = TestTransmitter()
    transmitter.set_long_poll_hold(timedelta(seconds=30))
    options = replace(default_poller_options(), long_polling_hold=timedelta(seconds=30))
    p = poller_with(transmitter, processor(transmitter), options)
    async with asyncio.timeout(2):
        await p.poll_now()
    assert transmitter.last_poll_request["returnImmediately"] is True, "immediate"


# SsfPollerRateLimitTests


class RateLimiting(httpx.AsyncBaseTransport):
    """Answers the poll endpoint with a canned response, everything else goes to the transmitter."""

    def __init__(self, next_transport: httpx.AsyncBaseTransport, status: int, retry_after: str) -> None:
        self.next = next_transport
        self.status = status
        self.retry_after = retry_after

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/poll"):
            headers = {"Retry-After": self.retry_after} if self.retry_after else {}
            return httpx.Response(self.status, headers=headers, request=request)
        return await self.next.handle_async_request(request)


def rate_limited(transmitter: TestTransmitter, status: int, retry_after: str) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=RateLimiting(transmitter.transport, status, retry_after))


async def paused_after(status: int, retry_after: str, options: PollerOptions) -> timedelta:
    transmitter = TestTransmitter()
    clock = ManualClock()
    p = Poller(
        rate_limited(transmitter, status, retry_after),
        FixedToken(ACCESS_TOKEN),
        fixed_poll_endpoint(transmitter.poll_url),
        processor(transmitter),
        replace(options, clock=clock),
    )
    with pytest.raises(PollError):
        await p.poll_now()
    until = p.paused_until
    return until - clock.now if until is not None else timedelta(0)


async def test_pauses_for_retry_after():
    assert await paused_after(429, "120", poller_options()) == timedelta(seconds=120)
    assert await paused_after(503, "60", poller_options()) == timedelta(seconds=60)
    # a date instead of seconds is treated like no header
    assert await paused_after(429, "Wed, 21 Oct 2026 07:28:00 GMT", poller_options()) == timedelta(0)


async def test_polls_again_at_the_regular_interval_after_429_without_retry_after_by_default():
    assert await paused_after(429, "", poller_options()) == timedelta(0)


async def test_pauses_for_the_fallback_after_429_without_retry_after():
    options = replace(poller_options(), rate_limit_fallback=timedelta(seconds=90))
    assert await paused_after(429, "", options) == timedelta(seconds=90)


async def test_fallback_does_not_apply_to_503_without_retry_after():
    options = replace(poller_options(), rate_limit_fallback=timedelta(seconds=90))
    assert await paused_after(503, "", options) == timedelta(0)


async def test_pause_is_capped_at_the_maximum():
    options = replace(poller_options(), max_pause=timedelta(seconds=300))
    assert await paused_after(429, "3600", options) == timedelta(seconds=300)


async def test_paused_poller_skips_polls_until_the_pause_is_over():
    transmitter = TestTransmitter()
    clock = ManualClock()
    p = Poller(
        rate_limited(transmitter, 429, "60"),
        FixedToken(ACCESS_TOKEN),
        fixed_poll_endpoint(transmitter.poll_url),
        processor(transmitter),
        replace(poller_options(), clock=clock),
    )
    with pytest.raises(PollError):
        await p.poll_now()
    assert await p.poll_now() == 0, "skipped while paused"
    assert p.paused_until is not None
    clock.advance(timedelta(seconds=61))
    assert p.paused_until is None
    with pytest.raises(PollError):
        await p.poll_now()


async def test_in_memory_poll_ack_store_keeps_acknowledgements_and_errors_in_order_per_issuer():
    store: PollAckStore = InMemoryPollAckStore()
    await store.record("a", PendingAck.ack("1"))
    await store.record("a", PendingAck.ack_error("2", ErrorCode.INVALID_REQUEST, "bad"))
    await store.record("b", PendingAck.ack("3"))
    pending = await store.pending("a", 10)
    assert [ack.jti for ack in pending] == ["1", "2"]
    assert not pending[0].is_error and pending[1].is_error
    assert pending[1].error == ErrorCode.INVALID_REQUEST and pending[1].description == "bad"
    assert len(await store.pending("a", 1)) == 1, "limit"
    assert len(await store.pending("a", -1)) == 2, "no limit"
    assert await store.size("b") == 1
    assert await store.size("c") == 0
    # recording the same SET again changes nothing
    await store.record("a", PendingAck.ack_error("1", ErrorCode.INVALID_REQUEST, ""))
    pending = await store.pending("a", 10)
    assert len(pending) == 2 and not pending[0].is_error, "unchanged"
    # removes what the transmitter received
    await store.remove("a", ["1", "x"])
    pending = await store.pending("a", 10)
    assert [ack.jti for ack in pending] == ["2"], "removed"
    await store.remove("unknown", ["1"])


async def test_poller_starts_again_after_the_context_of_start_was_cancelled():
    # there is no context to cancel in asyncio: stop ends the task of start, and start works again
    transmitter = TestTransmitter()
    p = poller(transmitter, Recorder())
    await p.start()
    assert p.is_running
    await p.stop()
    await eventually(lambda: not p.is_running, what="the poller to end")
    await p.start()
    assert p.is_running, "not started again"
    await p.stop()
    assert not p.is_running, "not stopped"


async def test_poller_refuses_poll_endpoint_the_policy_forbids():
    transmitter = TestTransmitter()
    insecure = "http://transmitter.example/realms/test/ssf/poll"
    p = Poller(
        transmitter.client,
        FixedToken(ACCESS_TOKEN),
        fixed_poll_endpoint(insecure),
        processor(transmitter, Recorder()),
        poller_options(),
    )
    with pytest.raises(UriPolicyError, match="https"):
        await p.poll_now()
    assert transmitter.poll_requests == 0


async def test_does_not_flush_acknowledgements_on_stop_to_a_poll_endpoint_without_tls():
    # the stream moved to plain http after the acknowledgements were recorded
    transmitter = TestTransmitter()
    store = InMemoryPollAckStore()
    options = replace(poller_options(), ack_store=store, transmitter=transmitter.issuer)
    insecure = transmitter.poll_url.replace("https://", "http://")
    p = Poller(transmitter.client, FixedToken(ACCESS_TOKEN), lambda: insecure, processor(transmitter), options)
    await store.record(transmitter.issuer, PendingAck.ack("owed"))
    await p.stop()
    assert transmitter.poll_requests == 0, "the access token stayed home"
    assert await store.size(transmitter.issuer) == 1, "still owed"


def test_poller_refuses_options_out_of_range():
    transmitter = TestTransmitter()
    for bad in (
        replace(default_poller_options(), interval=timedelta(0)),
        replace(default_poller_options(), max_events=0),
        replace(default_poller_options(), max_ack_batch=0),
        replace(default_poller_options(), max_pause=timedelta(0)),
        replace(default_poller_options(), endpoint_retry=timedelta(0)),
        replace(default_poller_options(), long_polling_hold=timedelta(seconds=-1)),
    ):
        with pytest.raises(ValueError):
            poller_with(transmitter, processor(transmitter), bad)
    p = poller_with(transmitter, processor(transmitter), default_poller_options())
    assert p.options.ack_store is not None and p.options.metrics is not None
    assert not p.is_long_polling


async def test_rejected_access_token_is_not_sent_again_when_there_is_no_other():
    transmitter = TestTransmitter()
    # a configured token the transmitter no longer accepts; the Authorizers pass an invalidate
    # on, which a fixed token has no use for
    stale = Authorizers(BearerToken(FixedToken("stale")))
    p = Poller(
        transmitter.client, stale, fixed_poll_endpoint(transmitter.poll_url), processor(transmitter), poller_options()
    )
    before = transmitter.requests
    with pytest.raises(PollError, match="401"):
        await p.poll_now()
    assert transmitter.requests - before == 1, "the same token was sent once"


@pytest.mark.parametrize(
    "body", ['{"sets": []}', '{"sets": "none"}', "{}", "", "   ", "[]", '"sets"', "<html>", '{"sets": null}']
)
async def test_response_that_is_not_a_poll_response_fails_the_poll(body: str):
    transmitter = TestTransmitter()
    transmitter.publish_document(urlsplit(transmitter.poll_url).path, body)
    p = poller(transmitter, Recorder())
    with pytest.raises(PollError, match="RFC 8936"):
        await p.poll_now()
    assert p.last_poll_error != "" and p.last_successful_poll_at is None, "does not look like a successful poll"


async def test_empty_sets_object_is_a_poll_without_sets():
    transmitter = TestTransmitter()
    transmitter.publish_document(urlsplit(transmitter.poll_url).path, '{"sets": {}}')
    p = poller(transmitter, Recorder())
    assert await p.poll_now() == 0
    assert p.last_poll_error == "" and p.last_successful_poll_at is not None


async def test_empty_response_counts_as_no_sets_only_where_the_receiver_was_told_so(caplog: pytest.LogCaptureFixture):
    options = replace(poller_options(), allow_empty_response=True)
    # a sets member that is no object fails the poll in any case
    for body in ('{"sets": []}', '{"sets": "none"}', "[]"):
        transmitter = TestTransmitter()
        transmitter.publish_document(urlsplit(transmitter.poll_url).path, body)
        with pytest.raises(PollError):
            await poller_with(transmitter, processor(transmitter), options).poll_now()
    for body in ("", "{}", '{"moreAvailable": false}'):
        transmitter = TestTransmitter()
        transmitter.publish_document(urlsplit(transmitter.poll_url).path, body)
        p = poller_with(transmitter, processor(transmitter), options)
        caplog.clear()
        with caplog.at_level(logging.WARNING, logger="easyssf.receiver.poll"):
            assert await p.poll_now() == 0, body
            assert await p.poll_now() == 0, body
        assert p.last_poll_error == "", body
        assert len([r for r in caplog.records if "RFC 8936" in r.getMessage()]) == 1, "logged once"


def test_allow_empty_response_comes_from_the_configuration():
    assert PollerOptions.from_config(PollConfig()).allow_empty_response is False
    config = ReceiverConfig.from_mapping({"poll": {"allow-empty-response": True}})
    assert PollerOptions.from_config(config.poll).allow_empty_response is True


async def test_acknowledgements_stay_pending_when_the_response_is_not_a_poll_response():
    transmitter = TestTransmitter()
    store = InMemoryPollAckStore()
    options = replace(poller_options(), ack_store=store, transmitter=transmitter.issuer)
    p = poller_with(transmitter, processor(transmitter), options)
    await store.record(transmitter.issuer, PendingAck.ack("owed"))
    path = urlsplit(transmitter.poll_url).path
    transmitter.publish_document(path, "{}")
    with pytest.raises(PollError):
        await p.poll_now()
    assert await store.size(transmitter.issuer) == 1, "nothing tells that the transmitter took the acknowledgement"
    transmitter.remove_document(path)
    await p.poll_now()
    assert await store.size(transmitter.issuer) == 0, "sent again"


async def test_stop_flushes_the_pending_acknowledgements_of_several_batches():
    transmitter = TestTransmitter()
    store = InMemoryPollAckStore()
    options = replace(default_poller_options(), ack_store=store, transmitter=transmitter.issuer, max_ack_batch=2)
    p = poller_with(transmitter, processor(transmitter), options)
    for jti in ("a", "b", "c", "d", "e"):
        await store.record(transmitter.issuer, PendingAck.ack(jti))
    await p.stop()
    assert await store.size(transmitter.issuer) == 0
    assert transmitter.poll_requests == 3


class FailingAckStore(InMemoryPollAckStore):
    """Fails or ignores what it is told to."""

    def __init__(self, keep_all: bool = False) -> None:
        super().__init__()
        self.fail_size = False
        self.keep_all = keep_all
        self.fail_record_of = ""

    async def size(self, issuer: str) -> int:
        if self.fail_size:
            raise RuntimeError("the database is shutting down")
        return await super().size(issuer)

    async def remove(self, issuer: str, jtis: Sequence[str]) -> None:
        if not self.keep_all:
            await super().remove(issuer, jtis)

    async def record(self, issuer: str, ack: PendingAck) -> None:
        if self.fail_record_of == ack.jti:
            raise RuntimeError("the store fails on this SET")
        await super().record(issuer, ack)


async def test_stop_does_not_fail_when_the_ack_store_does():
    transmitter = TestTransmitter()
    store = FailingAckStore()
    p = poller_with(transmitter, processor(transmitter), replace(poller_options(), ack_store=store))
    await p.start()
    await eventually(lambda: transmitter.poll_requests >= 1, 2, what="the first poll")
    store.fail_size = True
    await p.stop()
    assert not p.is_running


async def test_stop_gives_up_flushing_when_the_transmitter_does_not_take_the_acknowledgements():
    transmitter = TestTransmitter()
    store = FailingAckStore(keep_all=True)
    options = replace(default_poller_options(), ack_store=store, transmitter=transmitter.issuer)
    p = poller_with(transmitter, processor(transmitter), options)
    await store.record(transmitter.issuer, PendingAck.ack("owed"))
    started = time.monotonic()
    await p.stop()
    assert transmitter.poll_requests == 1
    assert time.monotonic() - started < 2


class Silent(httpx.AsyncBaseTransport):
    """A transmitter that does not answer."""

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        await asyncio.Event().wait()
        raise AssertionError("never answered")


async def test_requests_of_the_flush_on_stop_are_given_the_time_the_stop_has_left(monkeypatch: pytest.MonkeyPatch):
    transmitter = TestTransmitter()
    store = InMemoryPollAckStore()
    options = replace(
        default_poller_options(), ack_store=store, transmitter=transmitter.issuer, timeout=timedelta(minutes=1)
    )
    async with httpx.AsyncClient(transport=Silent()) as silent:
        p = Poller(
            silent, FixedToken(ACCESS_TOKEN), fixed_poll_endpoint(transmitter.poll_url), processor(transmitter), options
        )
        await store.record(transmitter.issuer, PendingAck.ack("owed"))
        # the caller gives the stop less time than the flush would take
        started = time.monotonic()
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(p.stop(), 0.2)
        assert time.monotonic() - started < 2, "the shutdown was held up"
        assert await store.size(transmitter.issuer) == 1, "still owed"
        # and the flush ends by itself when its time is over, whatever the timeout of a request
        monkeypatch.setattr(poll_module, "FLUSH_TIME", timedelta(milliseconds=100))
        started = time.monotonic()
        await p.stop()
        assert time.monotonic() - started < 2, "the shutdown was held up"
        assert await store.size(transmitter.issuer) == 1, "still owed"


async def test_long_poll_waits_the_interval_when_no_set_could_be_settled():
    transmitter = TestTransmitter()
    transmitter.set_long_poll_hold(timedelta(seconds=10))

    async def failing(context: EventContext) -> None:
        raise RuntimeError("the handler is down")

    options = replace(default_poller_options(), long_polling_hold=timedelta(seconds=10), interval=timedelta(minutes=1))
    p = poller_with(transmitter, processor(transmitter, failing), options)
    # the transmitter returns the SET at once, with every request
    queue(transmitter)
    await p.start()
    try:
        await eventually(lambda: transmitter.poll_requests == 1, 2, what="the first poll")
        await during(lambda: transmitter.poll_requests == 1, 0.3, what="no tight loop")
        assert p.last_poll_error == "", "a failing handler is expected to recover"
    finally:
        await p.stop()


async def test_set_the_ack_store_fails_on_does_not_keep_the_others_from_being_handled():
    transmitter = TestTransmitter()
    store = FailingAckStore()
    options = replace(poller_options(), ack_store=store, transmitter=transmitter.issuer)
    recorder = Recorder()
    p = poller_with(transmitter, processor(transmitter, recorder), options)
    first, second, third = queue(transmitter), queue(transmitter), queue(transmitter)
    store.fail_record_of = second
    assert await p.poll_now() >= 3
    assert recorder.count == 3
    assert second in p.last_poll_error and p.last_successful_poll_at is not None, (
        "the poll succeeded and tells about the SET"
    )
    assert sorted(transmitter.acknowledged_sets) == sorted([first, third])
    # once the store works again the SET is delivered again, skipped as a duplicate and acknowledged
    store.fail_record_of = ""
    await p.poll_now()
    assert p.last_poll_error == ""
    assert len(transmitter.acknowledged_sets) == 3
    assert recorder.count == 3


class FailingDedupStore(InMemoryJtiDedupStore):
    """Fails to claim the SET with the given jti."""

    jti = ""

    async def claim(self, token: EventToken) -> JtiClaim:
        if token.jti == self.jti:
            raise RuntimeError("the dedup store fails on this SET")
        return await super().claim(token)


async def test_set_a_store_fails_on_does_not_fail_the_poll_and_shows_in_its_last_error():
    transmitter = TestTransmitter()
    store = FailingDedupStore(10)
    recorder = Recorder()
    p = poller_with(transmitter, Processor(verifier(transmitter), store).add_handler(recorder), poller_options())
    first, second = queue(transmitter), queue(transmitter)
    store.jti = first
    assert await p.poll_now() == 2
    assert recorder.count == 1
    assert transmitter.acknowledged_sets == [second]
    assert first in p.last_poll_error


# acknowledgements and reports a store cannot keep


class StoreWithAColumnForTheJti(InMemoryPollAckStore):
    """An acknowledgement store as a database is one: it fails on a ``jti`` its column cannot
    keep, an empty one included, which Oracle Database takes for NULL, and on a description with
    what PostgreSQL keeps in no text column."""

    async def record(self, issuer: str, ack: PendingAck) -> None:
        for text in (ack.jti, ack.description):
            if "\x00" in text or not is_well_formed(text):
                raise ValueError("the database does not keep that text")
        if len(ack.jti) > 255:
            raise ValueError("value too long for type character varying(255)")
        if not ack.jti:
            raise ValueError("ORA-01400: cannot insert NULL into the column of the jti")
        await super().record(issuer, ack)


def strict_poller(transmitter: TestTransmitter, recorder: Recorder, **options: object) -> Poller:
    with_store = replace(poller_options(), **{"ack_store": StoreWithAColumnForTheJti(), **options})  # type: ignore[arg-type]
    return poller_with(transmitter, processor(transmitter, recorder), with_store)


def queue_with_jti(transmitter: TestTransmitter, jti: str) -> str:
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    transmitter.queue_set(transmitter.sign_set({**claims, "jti": jti}))
    return jti


def reported(transmitter: TestTransmitter) -> dict[str, ReportedError]:
    return {error.jti: error for error in transmitter.reported_errors}


async def test_set_with_a_jti_the_ack_store_cannot_keep_is_reported_and_not_delivered_again():
    transmitter = TestTransmitter()
    recorder = Recorder()
    p = strict_poller(transmitter, recorder)
    oversized = queue_with_jti(transmitter, "j" * 256)
    # a SET listed under a key that is not its jti is reported under that key, which is as long
    # as the transmitter likes
    oversized_key = "k" * 300
    transmitter.queue_set_with_jti(oversized_key, transmitter.set("CaepSessionRevoked", alice(transmitter)))
    fine = queue(transmitter)

    assert await p.poll_now() == 3
    assert recorder.count == 1
    assert transmitter.acknowledged_sets == [fine]
    assert set(reported(transmitter)) == {oversized, oversized_key}
    assert reported(transmitter)[oversized].code == ErrorCode.INVALID_REQUEST
    assert p.last_poll_error == ""
    assert await p.pending_ack_count() == 0
    # nothing is delivered again
    assert await p.poll_now() == 0


async def test_set_with_a_jti_that_is_not_unicode_is_reported_under_that_jti_and_not_delivered_again():
    transmitter = TestTransmitter()
    recorder = Recorder()
    p = strict_poller(transmitter, recorder)
    # an escaped surrogate without its pair (RFC 8259, section 8.2): encoded as UTF-8 it would
    # go back as another jti, and the SET would come again
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    text = json.dumps({**claims, "jti": "PLACEHOLDER"}).replace("PLACEHOLDER", "\\uD800")
    transmitter.queue_set_with_jti("\ud800", transmitter.sign_set(text))
    fine = queue(transmitter)

    assert await p.poll_now() == 2
    assert recorder.count == 1
    assert transmitter.acknowledged_sets == [fine]
    assert set(reported(transmitter)) == {"\ud800"}
    assert reported(transmitter)["\ud800"].code == ErrorCode.INVALID_REQUEST
    assert p.last_poll_error == ""
    assert await p.poll_now() == 0


async def test_report_of_a_set_listed_under_another_jti_does_not_carry_what_a_store_cannot_keep():
    transmitter = TestTransmitter()
    recorder = Recorder()
    p = strict_poller(transmitter, recorder)
    # the key is fine, so the report goes to the store, and its description names the jti of the
    # SET, which holds U+0000 or is not Unicode
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    transmitter.queue_set_with_jti("listed-1", transmitter.sign_set({**claims, "jti": "order-\x00-1"}))
    text = json.dumps({**claims, "jti": "PLACEHOLDER"}).replace("PLACEHOLDER", "order-\\uD800-2")
    transmitter.queue_set_with_jti("listed-2", transmitter.sign_set(text))
    fine = queue(transmitter)

    assert await p.poll_now() == 3
    assert recorder.count == 1
    assert transmitter.acknowledged_sets == [fine]
    errors = reported(transmitter)
    assert set(errors) == {"listed-1", "listed-2"}
    assert errors["listed-1"].code == ErrorCode.INVALID_REQUEST
    assert "order-\ufffd-1" in errors["listed-1"].description and "listed-1" in errors["listed-1"].description
    assert "\x00" not in errors["listed-1"].description
    assert "order-\ufffd-2" in errors["listed-2"].description
    assert p.last_poll_error == ""
    assert await p.pending_ack_count() == 0
    assert await p.poll_now() == 0


async def test_set_listed_under_an_empty_key_is_reported_and_not_delivered_again():
    transmitter = TestTransmitter()
    store = StoreWithAColumnForTheJti()
    p = strict_poller(transmitter, Recorder(), ack_store=store)
    transmitter.queue_set_with_jti("", "not-a-set")

    assert await p.poll_now() == 1
    assert set(reported(transmitter)) == {""}
    # Oracle Database takes an empty string for NULL: the store is not asked
    assert await store.size(transmitter.issuer) == 0
    assert await p.poll_now() == 0


async def test_set_with_a_jti_that_holds_nul_is_reported_and_not_delivered_again():
    transmitter = TestTransmitter()
    recorder = Recorder()
    p = strict_poller(transmitter, recorder)
    # Unicode, and written as \u0000 in JSON, but PostgreSQL keeps it in no text column
    nul = queue_with_jti(transmitter, "order-\x00-1")
    fine = queue(transmitter)

    assert await p.poll_now() == 2
    assert recorder.count == 1
    assert transmitter.acknowledged_sets == [fine]
    assert set(reported(transmitter)) == {nul}
    assert reported(transmitter)[nul].code == ErrorCode.INVALID_REQUEST
    assert p.last_poll_error == ""
    assert await p.pending_ack_count() == 0
    assert await p.poll_now() == 0


async def test_report_the_poller_keeps_itself_is_not_sent_to_another_endpoint():
    transmitter, other = TestTransmitter(), TestTransmitter(host="other.example")
    endpoint = [transmitter.poll_url]
    options = replace(poller_options(), ack_store=StoreWithAColumnForTheJti())
    available = asyncio.Event()

    class GoingAway(Recorder):
        async def handle(self, context: EventContext) -> None:
            await super().handle(context)
            if not available.is_set():
                transmitter.set_available(False)

    p = Poller(
        client_for(transmitter, other),
        FixedToken(ACCESS_TOKEN),
        lambda: endpoint[0],
        processor(transmitter, GoingAway()),
        options,
    )
    oversized = queue_with_jti(transmitter, "j" * 256)
    fine = queue(transmitter)
    # the SETs are handled, the request that acknowledges them fails
    with pytest.raises(PollError):
        await p.poll_now()
    assert await p.pending_ack_count() == 2
    available.set()

    # the endpoint changes: what waits for the first transmitter is not for the second one,
    # neither what is in the store nor what the poller keeps itself
    endpoint[0] = other.poll_url
    assert await p.pending_ack_count() == 0
    assert await p.poll_now() == 0
    assert other.poll_requests == 1
    assert "ack" not in other.last_poll_request and "setErrs" not in other.last_poll_request
    assert other.reported_errors == []

    # and it still waits for the first one
    transmitter.set_available(True)
    endpoint[0] = transmitter.poll_url
    assert await p.pending_ack_count() == 2
    assert await p.poll_now() == 0
    assert set(reported(transmitter)) == {oversized}
    assert transmitter.acknowledged_sets == [fine]
    assert await p.pending_ack_count() == 0


async def test_reports_the_poller_keeps_itself_are_bounded_for_all_endpoints_together_and_the_one_polled_now_goes_first():
    transmitter, other = TestTransmitter(), TestTransmitter(host="other.example")
    endpoint = [transmitter.poll_url]
    options = replace(poller_options(), ack_store=StoreWithAColumnForTheJti(), max_events=200)
    available = asyncio.Event()

    class GoingAway(Recorder):
        async def handle(self, context: EventContext) -> None:
            if not available.is_set():
                transmitter.set_available(False)

    p = Poller(
        client_for(transmitter, other),
        FixedToken(ACCESS_TOKEN),
        lambda: endpoint[0],
        processor(transmitter, GoingAway()),
        options,
    )
    oversized = [queue_with_jti(transmitter, "j" * 256 + f"{i:03}") for i in range(100)]
    queue(transmitter)
    with pytest.raises(PollError):
        await p.poll_now()
    # 100 reports the poller keeps itself and an acknowledgement in the store
    assert await p.pending_ack_count() == 101
    available.set()

    # a SET of the other endpoint whose report the store cannot keep either: it is not issued by
    # the transmitter the poller verifies for, and it takes the place of the oldest report that
    # waits for the first endpoint
    endpoint[0] = other.poll_url
    strange = "s" * 256
    claims = other.set_claims("CaepSessionRevoked", alice(other))
    other.queue_set(other.sign_set({**claims, "jti": strange}))
    assert await p.poll_now() == 1
    assert set(reported(other)) == {strange}

    # the first endpoint gets the 99 that are left, and delivers the SET whose report made room
    # again, which is reported then
    transmitter.set_available(True)
    endpoint[0] = transmitter.poll_url
    assert await p.pending_ack_count() == 100
    assert await p.poll_now() == 1
    assert set(reported(transmitter)) == set(oversized)
    assert await p.poll_now() == 0


async def test_set_with_a_jti_too_long_to_report_is_not_settled_and_does_not_make_a_long_poll_spin():
    transmitter = TestTransmitter()
    transmitter.set_long_poll_hold(timedelta(milliseconds=10))
    p = strict_poller(transmitter, Recorder(), long_polling_hold=timedelta(seconds=5), interval=timedelta(hours=1))
    endless = queue_with_jti(transmitter, "j" * 8193)
    await p.start()
    try:
        await eventually(lambda: transmitter.poll_requests >= 1, 5, what="the first poll")
        # not reported, so the transmitter returns it at once with every request: the poller
        # waits its interval instead of asking again right away
        await during(lambda: transmitter.poll_requests == 1, 0.5, what="no tight loop")
        assert endless not in reported(transmitter)
        assert await p.pending_ack_count() == 0
    finally:
        await p.stop()


async def test_reports_the_poller_keeps_itself_are_bounded_and_the_rest_is_reported_later():
    transmitter = TestTransmitter()
    p = strict_poller(transmitter, Recorder(), max_events=200, max_ack_batch=200)
    oversized = [queue_with_jti(transmitter, "j" * 256 + f"{i:03}") for i in range(101)]
    # one response with all of them: 100 reports are kept and sent, the SET beyond is neither
    # reported nor settled
    assert await p.poll_now() == 101
    assert len(reported(transmitter)) == 100 and set(reported(transmitter)) == set(oversized[:100])
    assert await p.pending_ack_count() == 0
    # it comes back with the next poll and is reported then
    assert await p.poll_now() == 1
    assert len(reported(transmitter)) == 101
    assert await p.poll_now() == 0


async def test_reports_the_poller_keeps_itself_count_for_the_ack_batch_and_go_first():
    transmitter = TestTransmitter()
    p = strict_poller(transmitter, Recorder(), max_ack_batch=2)
    first = queue_with_jti(transmitter, "a" * 256)
    second = queue_with_jti(transmitter, "b" * 256)
    fine = {queue(transmitter), queue(transmitter)}

    assert await p.poll_now() == 4
    # the one request that acknowledges right away carries a batch: the two reports a restart
    # would lose
    assert set(transmitter.last_poll_request["setErrs"]) == {first, second}
    assert "ack" not in transmitter.last_poll_request
    assert transmitter.acknowledged_sets == []
    assert await p.pending_ack_count() == 2

    assert await p.poll_now() == 0
    assert set(transmitter.acknowledged_sets) == fine
    assert await p.pending_ack_count() == 0


async def test_stop_sends_the_reports_the_poller_keeps_itself():
    transmitter = TestTransmitter()
    p = strict_poller(transmitter, Recorder(), max_ack_batch=1, initial_delay=timedelta(hours=1))
    first = queue_with_jti(transmitter, "a" * 256)
    second = queue_with_jti(transmitter, "b" * 256)
    # a poll acknowledges right away with one request, which carries one batch
    assert await p.poll_now() == 2
    assert set(reported(transmitter)) == {first}
    assert await p.pending_ack_count() == 1

    await p.start()
    await p.stop()
    assert set(reported(transmitter)) == {first, second}
    assert await p.pending_ack_count() == 0


async def test_stop_does_not_flush_while_the_transmitter_asked_to_wait():
    transmitter = TestTransmitter()
    recorder = Recorder()
    requests = 0

    class LimitingTheSecondRequest(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal requests
            if request.url.path.endswith("/poll"):
                requests += 1
                if requests == 2:
                    return httpx.Response(429, headers={"Retry-After": "60"}, request=request)
            return await transmitter.transport.handle_async_request(request)

    p = Poller(
        httpx.AsyncClient(transport=LimitingTheSecondRequest()),
        FixedToken(ACCESS_TOKEN),
        fixed_poll_endpoint(transmitter.poll_url),
        processor(transmitter, recorder),
        replace(poller_options(), initial_delay=timedelta(hours=1)),
    )
    queue(transmitter)
    # the SET is handled, and the request that acknowledges it is answered with 429
    with pytest.raises(PollError, match="429"):
        await p.poll_now()
    assert recorder.count == 1 and requests == 2
    assert await p.pending_ack_count() == 1

    await p.start()
    await p.stop()
    assert requests == 2, "acknowledged although the transmitter asked to wait"
    assert await p.pending_ack_count() == 1


async def test_failed_poll_names_its_endpoint_without_the_query(caplog: pytest.LogCaptureFixture):
    # a transmitter may put a token into the URL of its poll endpoint: it is not for the log, and
    # not for what shows the last error of the poller either
    transmitter = TestTransmitter()
    endpoint = transmitter.poll_url + "?token=s3cr3t"
    p = Poller(
        transmitter.client,
        FixedToken(ACCESS_TOKEN),
        fixed_poll_endpoint(endpoint),
        processor(transmitter),
        poller_options(),
    )
    transmitter.set_available(False)
    with caplog.at_level(logging.DEBUG, logger="easyssf.receiver"):
        with pytest.raises(Exception) as failed:
            await p.poll_now()
        await p.start()
        await eventually(lambda: p.last_poll_error != "", what="the failed poll")
        await p.stop()
    for text in (
        str(failed.value),
        p.last_poll_error,
        caplog.text,
        *(str(record.__dict__) for record in caplog.records),
    ):
        assert "s3cr3t" not in text, text
    # the endpoint is one the transmitter provides: it is not named at all
    assert p.last_poll_error == "Poll request failed with status 503" and "transmitter.example" not in caplog.text
