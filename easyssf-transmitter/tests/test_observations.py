"""What a tracer is handed of an event on its way through a transmitter. The tests of
``SsfTransmitterObservationsTests`` of the Java proof of concept, against a recorder in place of
a tracer."""

import contextlib
from collections.abc import Iterator, Mapping
from datetime import timedelta
from typing import Any

import httpx
from transmitter_support import ISSUER, PUSH_URL, Fixture, new_database, new_fixture

from easyssf.core import EventTypes, caep
from easyssf.core.subjects import iss_sub
from easyssf.transmitter import (
    HttpSetPusher,
    NoopTransmitterObservations,
    PushObservation,
    PushOutcome,
    QueuedSet,
    ReceiverRegistration,
    TransmitterObservations,
)

USER = iss_sub(ISSUER, "user-1")
SESSION_REVOKED = caep.Event.of("CaepSessionRevoked", {})
assert SESSION_REVOKED is not None


class Tracer(NoopTransmitterObservations):
    """Remembers what it observes, and links a push to its publication as a tracer does."""

    def __init__(self) -> None:
        self.seen: list[Any] = []
        self.spans = 0

    @contextlib.contextmanager
    def publish(self, issuer: str, event_type: str) -> Iterator[None]:
        self.seen.append(("publish", issuer, event_type))
        try:
            yield
        finally:
            self.seen.append(("published",))

    @contextlib.contextmanager
    def queued(self, queued_set: QueuedSet) -> Iterator[Mapping[str, str]]:
        self.spans += 1
        self.seen.append(("queued", queued_set))
        yield {"traceparent": f"00-trace-{self.spans}-01"}

    @contextlib.contextmanager
    def push(self, queued_set: QueuedSet, carried: Mapping[str, str]) -> Iterator[PushObservation]:
        observation = PushObservation()
        yield observation
        self.seen.append(("push", queued_set, dict(carried), observation.outcome))

    @contextlib.contextmanager
    def send(self, queued_set: QueuedSet) -> Iterator[Mapping[str, str]]:
        self.seen.append(("send", queued_set.jti))
        yield {"traceparent": "00-trace-send-01", "Authorization": "Bearer of-the-tracer", "weight": 1}  # type: ignore[dict-item]

    def of(self, kind: str) -> list[Any]:
        return [entry[1:] for entry in self.seen if entry[0] == kind]


def traced(**settings: Any) -> tuple[Fixture, Tracer]:
    tracer = Tracer()
    observations: TransmitterObservations = tracer
    return new_fixture(transmitter={"observations": observations}, **settings), tracer


async def test_publication_is_observed_with_the_sets_that_are_queued_inside_it():
    fixture, tracer = traced()
    stream_id = await fixture.push_stream()
    ((_, jti),) = (await fixture.transmitter.publish(SESSION_REVOKED, USER)).queued
    observed = QueuedSet(ISSUER, "receiver", stream_id, jti, EventTypes.CAEP_SESSION_REVOKED)
    assert tracer.seen == [("publish", ISSUER, EventTypes.CAEP_SESSION_REVOKED), ("queued", observed), ("published",)]
    # what the tracer handed over is kept with the SET
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.trace == {"traceparent": "00-trace-1-01"}


async def test_publication_that_fails_is_observed_to_its_end():
    fixture, tracer = traced(max_set_size=10)
    await fixture.push_stream()
    with contextlib.suppress(ValueError):
        await fixture.transmitter.publish(SESSION_REVOKED, USER)
    assert [entry[0] for entry in tracer.seen] == ["publish", "published"]


async def test_set_about_a_stream_is_queued_without_a_publication():
    fixture, tracer = traced()
    stream_id = await fixture.poll_stream()
    await fixture.json("POST", "/verify", {"stream_id": stream_id}, status=204)
    assert [entry[0] for entry in tracer.seen] == ["queued"]
    assert tracer.of("queued")[0][0].event_type == EventTypes.SSF_STREAM_VERIFICATION


async def test_push_is_observed_with_what_was_kept_for_its_set_and_with_what_became_of_it():
    fixture, tracer = traced()
    stream_id = await fixture.push_stream()
    fixture.pusher.answer(PushOutcome.FAILED)
    ((_, jti),) = (await fixture.transmitter.publish(SESSION_REVOKED, USER)).queued
    await fixture.transmitter.drain()
    fixture.clock.advance(timedelta(minutes=1))
    await fixture.transmitter.drain()
    observed = QueuedSet(ISSUER, "receiver", stream_id, jti, EventTypes.CAEP_SESSION_REVOKED)
    assert tracer.of("push") == [
        (observed, {"traceparent": "00-trace-1-01"}, "retry"),
        (observed, {"traceparent": "00-trace-1-01"}, "delivered"),
    ]
    # a receiver is told nothing of a trace unless that was agreed
    assert tracer.of("send") == [] and fixture.pusher.headers == [{}, {}]


async def test_push_on_another_node_is_linked_to_the_publication_by_what_the_outbox_keeps(backend: str):
    if backend == "memory":
        return
    operations = new_database()
    publisher = new_fixture(operations=operations, transmitter={"observations": Tracer()})
    tracer = Tracer()
    pushing = new_fixture(operations=operations, transmitter={"observations": tracer})
    await publisher.push_stream()
    await publisher.transmitter.publish(SESSION_REVOKED, USER)
    assert await pushing.transmitter.drain() == 1
    assert [carried for _, carried, _ in tracer.of("push")] == [{"traceparent": "00-trace-1-01"}]


async def test_receiver_whose_pushes_carry_the_trace_gets_its_headers_and_no_other_receiver_does():
    fixture, tracer = traced(registrations=[ReceiverRegistration("receiver", trace_propagation=True)])
    await fixture.push_stream()
    ((_, jti),) = (await fixture.transmitter.publish(SESSION_REVOKED, USER)).queued
    await fixture.transmitter.drain()
    assert tracer.of("send") == [(jti,)]
    # names and values that are strings, and nothing else
    assert fixture.pusher.headers == [{"traceparent": "00-trace-send-01", "Authorization": "Bearer of-the-tracer"}]
    kept = await fixture.transmitter.receiver_registration("receiver")
    assert kept is not None and kept.trace_propagation is True
    # where nothing is traced the pusher is called as it always was
    untraced = new_fixture(registrations=[ReceiverRegistration("receiver", trace_propagation=True)])
    await untraced.push_stream()
    await untraced.transmitter.publish(SESSION_REVOKED, USER)
    assert await untraced.transmitter.drain() == 1
    assert untraced.pusher.headers == [{}]


async def test_headers_of_a_tracer_do_not_replace_what_the_request_of_a_push_is():
    sent: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        sent.append(request)
        return httpx.Response(202)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handle)) as client:
        pusher = HttpSetPusher(client)
        headers = {"traceparent": "00-trace-01", "authorization": "Bearer of-the-tracer", "Content-Type": "text/plain"}
        assert (
            await pusher.push(PUSH_URL, "Bearer push-secret", "a.b.c", headers=headers)
        ).outcome is PushOutcome.DELIVERED
        assert (await pusher.push(PUSH_URL, "", "a.b.c", headers=headers)).outcome is PushOutcome.DELIVERED
        assert (await pusher.push(PUSH_URL, "Bearer push-secret", "a.b.c")).outcome is PushOutcome.DELIVERED
    assert [request.headers.get("traceparent") for request in sent] == ["00-trace-01", "00-trace-01", None]
    assert [request.headers.get("authorization") for request in sent] == [
        "Bearer push-secret",
        None,
        "Bearer push-secret",
    ]
    assert all(request.headers["content-type"] == "application/secevent+jwt" for request in sent)
