"""What a transmitter tells its metrics. The tests of ``SsfTransmitterMetricsTests`` of the Java
proof of concept, against a recorder in place of Micrometer."""

from datetime import timedelta
from typing import Any

import pytest
from transmitter_support import ISSUER, OTHER_TOKEN, Fixture, new_fixture

from easyssf.core import EventTypes, StreamState, caep
from easyssf.core.subjects import iss_sub
from easyssf.transmitter import (
    DEFAULT_MAX_SET_SIZE,
    NoopTransmitterMetrics,
    OutboxStore,
    PushMetricOutcome,
    PushOutcome,
    SuppressReason,
    TransmitterMetrics,
)

USER = iss_sub(ISSUER, "user-1")
SESSION_REVOKED = caep.Event.of("CaepSessionRevoked", {})
CREDENTIAL_CHANGE = caep.Event.of("CaepCredentialChange", {"change_type": "update"})
assert SESSION_REVOKED is not None and CREDENTIAL_CHANGE is not None


class Recorder(NoopTransmitterMetrics):
    """Remembers what it is told, without the durations."""

    def __init__(self) -> None:
        self.told: list[tuple[Any, ...]] = []
        self.durations: list[timedelta] = []

    def of(self, kind: str) -> list[tuple[Any, ...]]:
        return [entry[1:] for entry in self.told if entry[0] == kind]

    def transmitter_started(self, issuer: str, outbox: OutboxStore) -> None:
        self.told.append(("started", issuer, outbox))

    def transmitter_stopped(self, issuer: str) -> None:
        self.told.append(("stopped", issuer))

    def event_queued(self, issuer: str, receiver: str, delivery_method: str, event_type: str) -> None:
        self.told.append(("queued", issuer, receiver, delivery_method, event_type))

    def event_suppressed(self, issuer: str, receiver: str, reason: str) -> None:
        self.told.append(("suppressed", issuer, receiver, reason))

    def pushed(self, issuer: str, receiver: str, outcome: str, duration: timedelta) -> None:
        self.told.append(("pushed", issuer, receiver, outcome))
        self.durations.append(duration)

    def dead_lettered(self, issuer: str, receiver: str, delivery_method: str, cause: str) -> None:
        self.told.append(("dead", issuer, receiver, delivery_method, cause))

    def polled(self, issuer: str, receiver: str, served: int, acknowledged: int, rejected: int) -> None:
        self.told.append(("polled", issuer, receiver, served, acknowledged, rejected))

    def verification_requested(self, issuer: str, receiver: str) -> None:
        self.told.append(("verification", issuer, receiver))

    def verification_refused(self, issuer: str, receiver: str) -> None:
        self.told.append(("refused", issuer, receiver))


def recording(**settings: Any) -> tuple[Fixture, Recorder]:
    recorder = Recorder()
    metrics: TransmitterMetrics = recorder
    return new_fixture(transmitter={"metrics": metrics, **settings.pop("transmitter", {})}, **settings), recorder


async def test_streams_that_get_no_event_are_counted_by_reason():
    fixture, metrics = recording(transmitter={"event_filter": lambda stream, event_type, subject: False})
    stream_id = await fixture.poll_stream(["CaepSessionRevoked"])
    await fixture.transmitter.publish(CREDENTIAL_CHANGE, USER)
    await fixture.transmitter.publish(SESSION_REVOKED, USER)
    await fixture.json("POST", "/subjects/remove", {"stream_id": stream_id, "subject": USER}, status=204)
    await fixture.transmitter.publish(SESSION_REVOKED, USER)
    await fixture.transmitter.set_status(stream_id, StreamState.DISABLED)
    await fixture.transmitter.publish(SESSION_REVOKED, USER)
    assert [reason for _, _, reason in metrics.of("suppressed")] == [
        SuppressReason.EVENT_NOT_REQUESTED,
        SuppressReason.FILTER,
        SuppressReason.SUBJECT,
        SuppressReason.STREAM_DISABLED,
    ]
    # the stream updated event is the only SET that was made
    assert metrics.of("queued") == [(ISSUER, "receiver", "poll", EventTypes.SSF_STREAM_UPDATED)]


async def test_event_whose_set_is_too_large_is_counted_and_not_as_queued():
    fixture, metrics = recording()
    await fixture.poll_stream()
    large = caep.Event.of("CaepSessionRevoked", {"reason_admin": {"en": "x" * DEFAULT_MAX_SET_SIZE}})
    assert large is not None
    with pytest.raises(ValueError, match="max_set_size"):
        await fixture.transmitter.publish(large, USER)
    assert metrics.of("suppressed") == [(ISSUER, "receiver", SuppressReason.TOO_LARGE)]
    assert metrics.of("queued") == []


async def test_event_published_again_under_its_key_is_counted_once():
    fixture, metrics = recording()
    await fixture.push_stream()
    for _ in range(2):
        await fixture.transmitter.publish(SESSION_REVOKED, USER, idempotency_key="logout-1")
    assert metrics.of("queued") == [(ISSUER, "receiver", "push", EventTypes.CAEP_SESSION_REVOKED)]
    assert metrics.of("suppressed") == [(ISSUER, "receiver", SuppressReason.DUPLICATE)]


async def test_pushes_are_counted_and_timed_by_outcome():
    fixture, metrics = recording()
    stream_id = await fixture.push_stream()
    for outcome in (PushOutcome.DELIVERED, PushOutcome.RETRY_AFTER, PushOutcome.FAILED, PushOutcome.REFUSED):
        fixture.pusher.answer(outcome, timedelta(seconds=1) if outcome is PushOutcome.RETRY_AFTER else None)
        await fixture.transmitter.publish(SESSION_REVOKED, USER)
        await fixture.transmitter.drain()
        fixture.clock.advance(timedelta(minutes=1))
        # what failed is delivered by the next look, so that the next push is of the next SET
        await fixture.transmitter.drain()
    assert [outcome for _, _, outcome in metrics.of("pushed")] == [
        PushMetricOutcome.DELIVERED,
        PushMetricOutcome.DEFERRED,
        PushMetricOutcome.DELIVERED,
        PushMetricOutcome.RETRY,
        PushMetricOutcome.DELIVERED,
        PushMetricOutcome.REFUSED,
    ]
    assert all(duration >= timedelta(0) for duration in metrics.durations)
    assert metrics.of("dead") == [(ISSUER, "receiver", "push", "handler")]
    # a SET whose stream is gone has nowhere to go: nothing is sent
    await fixture.transmitter.publish(SESSION_REVOKED, USER)
    await fixture.transmitter.stream_store.delete(ISSUER, stream_id)
    await fixture.transmitter.drain()
    assert metrics.of("pushed")[-1] == (ISSUER, "receiver", PushMetricOutcome.ORPHANED)
    assert metrics.of("dead")[-1] == (ISSUER, "receiver", "push", "orphaned")


async def test_push_to_an_endpoint_that_is_not_allowed_any_more_is_counted_as_such():
    fixture, metrics = recording()
    await fixture.push_stream()
    await fixture.transmitter.publish(SESSION_REVOKED, USER)
    fixture.transmitter._policy = lambda endpoint_url, receiver: "not any more"
    await fixture.transmitter.drain()
    assert metrics.of("pushed") == [(ISSUER, "receiver", PushMetricOutcome.NOT_ALLOWED)]
    assert fixture.pusher.pushed == []


async def test_polls_are_counted_with_what_they_fetch_and_settle():
    fixture, metrics = recording()
    stream_id = await fixture.poll_stream()
    other = await fixture.poll_stream(token=OTHER_TOKEN)
    for _ in range(3):
        await fixture.transmitter.publish(SESSION_REVOKED, USER)
    first, second, third = (await fixture.poll(stream_id))["sets"]
    await fixture.poll(stream_id, {"ack": [first, "unknown"], "setErrs": {second: {"err": "invalid_key"}}})
    await fixture.poll(other, token=OTHER_TOKEN)
    assert metrics.of("polled") == [
        (ISSUER, "receiver", 3, 0, 0),
        (ISSUER, "receiver", 1, 1, 1),
        (ISSUER, "other", 3, 0, 0),
    ]
    assert metrics.of("dead") == [(ISSUER, "receiver", "poll", "receiver_error")]
    assert third


async def test_verifications_are_counted_when_they_are_queued_and_when_they_are_refused():
    fixture, metrics = recording()
    stream_id = await fixture.poll_stream()
    await fixture.json("POST", "/verify", {"stream_id": stream_id}, status=204)
    await fixture.call("POST", "/verify", {"stream_id": stream_id})
    assert metrics.of("verification") == [(ISSUER, "receiver")]
    assert metrics.of("refused") == [(ISSUER, "receiver")]


async def test_transmitter_tells_when_it_starts_and_stops():
    fixture, metrics = recording()
    async with fixture.transmitter:
        assert metrics.of("started") == [(ISSUER, fixture.transmitter.outbox)]
        assert metrics.of("stopped") == []
    assert metrics.of("stopped") == [(ISSUER,)]
