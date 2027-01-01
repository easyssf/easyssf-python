"""Publishing and delivery through the outbox: push (RFC 8935), poll (RFC 8936), the status of a
stream (SSF 1.0, section 8.1.2) and what is hard to get right about them."""

import asyncio
from datetime import timedelta
from typing import Any

from transmitter_support import EVENTS, ISSUER, OTHER_TOKEN, PUSH_URL, Fixture, new_fixture

from easyssf.core import (
    DeliveryMethod,
    EventToken,
    EventTypes,
    GenericEvent,
    StreamEvent,
    StreamRequest,
    StreamState,
    caep,
    parse_claims,
)
from easyssf.core.signing import SECEVENT_JWT_TYPE, Signer
from easyssf.core.subjects import complex_subject, email, iss_sub, opaque
from easyssf.testing import eventually, shared_key
from easyssf.testing.keys import claims_of
from easyssf.transmitter import (
    DeadLetterCause,
    EntryStatus,
    OutboxEntry,
    OutboxSettings,
    PushOutcome,
    PushResult,
    Transmitter,
    TransmitterSettings,
    streams_lock_name,
)

ALICE = iss_sub("https://idp.example", "alice")
SESSION_REVOKED = caep.Event.of("CaepSessionRevoked", {"reason_admin": {"en": "Logged out"}})
CREDENTIAL_CHANGE = caep.Event.of("CaepCredentialChange", {"change_type": "update"})
assert SESSION_REVOKED is not None and CREDENTIAL_CHANGE is not None


async def statuses(fixture: Fixture, stream_id: str) -> list[EntryStatus]:
    return [entry.status for entry in await fixture.transmitter.outbox.of_stream(ISSUER, stream_id)]


def set_of(encoded_set: str) -> EventToken:
    return EventToken.parse(claims_of(encoded_set))


def types_of(sets: dict[str, str]) -> list[str]:
    return [next(iter(set_of(encoded).events)) for encoded in sets.values()]


# what must not be delivered


async def test_event_of_a_type_or_a_subject_the_stream_does_not_get_is_not_queued(fixture: Fixture):
    stream_id = await fixture.poll_stream(["CaepSessionRevoked"])
    assert (await fixture.transmitter.publish(CREDENTIAL_CHANGE, ALICE)).queued == ()
    # an event type of the application that the transmitter does not support
    assert (await fixture.transmitter.publish(GenericEvent("https://events.example/thing"), ALICE)).queued == ()
    # a subject the receiver removed (default_subjects ALL)
    # SSF 1.0, section 8.1.3.3: 204 for a subject that was removed
    await fixture.json("POST", "/subjects/remove", {"stream_id": stream_id, "subject": ALICE}, status=204)
    assert (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued == ()
    assert (await fixture.transmitter.publish(SESSION_REVOKED, complex_subject(ALICE, opaque("s1")))).queued == ()
    assert len((await fixture.transmitter.publish(SESSION_REVOKED, email("bob@example.com"))).queued) == 1


async def test_stream_gets_the_events_of_the_subjects_its_receiver_added_where_none_is_the_default():
    fixture = new_fixture(default_subjects="NONE")
    stream_id = await fixture.poll_stream()
    assert (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued == ()
    await fixture.json("POST", "/subjects/add", {"stream_id": stream_id, "subject": ALICE, "verified": True})
    assert len((await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued) == 1
    # a member of a complex subject counts
    assert len((await fixture.transmitter.publish(SESSION_REVOKED, complex_subject(ALICE, opaque("s1")))).queued) == 1
    assert (await fixture.transmitter.publish(SESSION_REVOKED, email("bob@example.com"))).queued == ()
    await fixture.json("POST", "/subjects/remove", {"stream_id": stream_id, "subject": ALICE}, status=204)
    assert (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued == ()


async def test_disabled_stream_drops_what_waits_and_what_comes(fixture: Fixture):
    # SSF 1.0, section 8.1.2
    stream_id = await fixture.poll_stream()
    await fixture.transmitter.publish(SESSION_REVOKED, ALICE)
    await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "disabled"})
    assert await statuses(fixture, stream_id) == []
    assert (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued == ()
    # a verification request for a disabled stream does nothing
    assert (await fixture.call("POST", "/verify", {"stream_id": stream_id, "state": "s"})).status == 204
    assert (await fixture.poll(stream_id)) == {"sets": {}, "moreAvailable": False}


async def test_paused_stream_holds_its_events_and_delivers_them_when_it_is_enabled_again(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    await fixture.transmitter.publish(SESSION_REVOKED, ALICE)
    await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "paused"})
    await fixture.transmitter.publish(CREDENTIAL_CHANGE, ALICE)
    await fixture.call("POST", "/verify", {"stream_id": stream_id, "state": "s"})
    assert await statuses(fixture, stream_id) == [EntryStatus.HELD] * 3
    assert (await fixture.poll(stream_id))["sets"] == {}
    await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "enabled"})
    sets = (await fixture.poll(stream_id))["sets"]
    assert types_of(sets) == [
        EventTypes.CAEP_SESSION_REVOKED,
        EventTypes.CAEP_CREDENTIAL_CHANGE,
        EventTypes.SSF_STREAM_VERIFICATION,
    ]
    # SSF 1.0, section 4.1.9: every SET has a txn, the verification event as well
    assert all(set_of(encoded).txn for encoded in sets.values())


async def test_set_queued_before_a_stream_was_disabled_is_not_delivered_after_it_is_enabled_again(fixture: Fixture):
    # a publisher that read the stream before it was disabled queues its SET afterwards: the SET
    # carries the generation of the stream it read, and is dropped at the push
    stream_id = await fixture.push_stream()
    before = await fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert before is not None and before.generation == 0
    await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "disabled"})
    await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "enabled"})
    now = await fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert now is not None and now.generation == 1
    late = OutboxEntry(ISSUER, stream_id, "late", "e30.e30.sig", True, fixture.clock(), generation=0)
    assert await fixture.transmitter.outbox.add(late)
    fresh = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]

    assert await fixture.transmitter.drain() == 1
    assert [claims_of(pushed)["jti"] for _, _, pushed in fixture.pusher.pushed] == [fresh]
    assert await fixture.transmitter.outbox.find(ISSUER, stream_id, "late") is None, "dropped, not kept for later"


async def test_poll_drops_sets_of_an_earlier_generation_and_reads_again_for_the_places_they_took(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "disabled"})
    await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "enabled"})
    for index in range(3):
        await fixture.transmitter.outbox.add(
            OutboxEntry(ISSUER, stream_id, f"late-{index}", "e30.e30.sig", False, fixture.clock(), generation=0)
        )
    fresh = [(await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1] for _ in range(3)]

    # the first read finds the two late SETs: the answer is built from a read without them
    answer = await fixture.poll(stream_id, {"maxEvents": 2})
    assert list(answer["sets"]) == fresh[:2] and answer["moreAvailable"] is True
    assert [entry.jti for entry in await fixture.transmitter.outbox.of_stream(ISSUER, stream_id)] == fresh
    answer = await fixture.poll(stream_id, {"maxEvents": 2, "ack": fresh[:2]})
    assert list(answer["sets"]) == fresh[2:] and answer["moreAvailable"] is False


async def test_poll_that_keeps_finding_sets_of_an_earlier_generation_gives_up_reading_after_a_few_times(
    fixture: Fixture,
):
    stream_id = await fixture.poll_stream()
    await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "disabled"})
    await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "enabled"})
    for index in range(10):
        await fixture.transmitter.outbox.add(
            OutboxEntry(ISSUER, stream_id, f"late-{index:02}", "e30.e30.sig", False, fixture.clock(), generation=0)
        )
    fresh = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    # three reads of two places each drop six, four late SETs are left before the fresh one: the
    # answer carries none of them, and says that there is more
    answer = await fixture.poll(stream_id, {"maxEvents": 2})
    assert answer == {"sets": {}, "moreAvailable": True}
    waiting = [entry.jti for entry in await fixture.transmitter.outbox.of_stream(ISSUER, stream_id)]
    assert len(waiting) == 5 and waiting[-1] == fresh
    # the next poll drops the four that are left and hands out what is not late
    assert list((await fixture.poll(stream_id, {"maxEvents": 2}))["sets"]) == [fresh]
    assert [entry.jti for entry in await fixture.transmitter.outbox.of_stream(ISSUER, stream_id)] == [fresh]


async def test_set_the_receiver_reports_an_error_for_is_not_sent_again(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    refused = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    accepted = (await fixture.transmitter.publish(CREDENTIAL_CHANGE, ALICE)).queued[0][1]
    assert list((await fixture.poll(stream_id))["sets"]) == [refused, accepted]
    # neither acknowledged nor reported: handed out again (RFC 8936, section 2.4)
    assert list((await fixture.poll(stream_id))["sets"]) == [refused, accepted]
    errors = {refused: {"err": "invalid_audience", "description": "not for me"}}
    assert (await fixture.poll(stream_id, {"ack": [accepted], "setErrs": errors}))["sets"] == {}
    given_up = await fixture.transmitter.outbox.find(ISSUER, stream_id, refused)
    assert given_up is not None and given_up.status is EntryStatus.DEAD_LETTER
    assert (
        given_up.cause is DeadLetterCause.RECEIVER_ERROR
        and given_up.last_error == "the receiver reported invalid_audience"
    )
    delivered = await fixture.transmitter.outbox.find(ISSUER, stream_id, accepted)
    assert delivered is not None and delivered.status is EntryStatus.DELIVERED


async def test_set_the_receiver_refuses_with_400_is_given_up_and_not_pushed_again(fixture: Fixture):
    stream_id = await fixture.push_stream()
    jti = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    fixture.pusher.answer(PushOutcome.REFUSED, error='400 {"err":"invalid_key"}')
    assert await fixture.transmitter.drain() == 0
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.status is EntryStatus.DEAD_LETTER and entry.cause is DeadLetterCause.HANDLER
    assert "invalid_key" in entry.last_error
    fixture.clock.advance(timedelta(days=1))
    assert await fixture.transmitter.drain() == 0 and len(fixture.pusher.pushed) == 1


async def test_set_is_not_pushed_to_an_endpoint_that_is_no_longer_allowed(fixture: Fixture):
    # the policy is asked again right before every push
    allowed = [True]
    transmitter = Transmitter(
        TransmitterSettings(ISSUER, events_supported=["CaepSessionRevoked"]),
        Signer(shared_key().key, key_id=shared_key().key_id),
        pusher=fixture.pusher,
        push_endpoint_policy=lambda url, receiver: "" if allowed[0] else "the host is not one of this receiver",
    )
    delivery = {"method": "urn:ietf:rfc:8935", "endpoint_url": PUSH_URL}
    stream_id = (await transmitter.create_stream("receiver", {"delivery": delivery})).stream_id
    jti = (await transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    allowed[0] = False
    assert await transmitter.drain() == 0 and fixture.pusher.pushed == []
    entry = await transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.status is EntryStatus.DEAD_LETTER
    assert "the push endpoint is not allowed" in entry.last_error


# push delivery


async def test_published_event_is_signed_as_a_set_and_pushed_with_the_header_of_the_receiver(fixture: Fixture):
    stream_id = await fixture.push_stream(header="Bearer push-secret")
    publication = await fixture.transmitter.publish(SESSION_REVOKED, ALICE, txn="txn-1")
    assert publication.txn == "txn-1" and [stream for stream, _ in publication.queued] == [stream_id]
    assert await fixture.transmitter.drain() == 1
    ((url, header, encoded_set),) = fixture.pusher.pushed
    assert url == PUSH_URL and header == "Bearer push-secret"
    protected = parse_claims(__import__("base64").urlsafe_b64decode(encoded_set.split(".")[0] + "=="))
    assert protected["typ"] == SECEVENT_JWT_TYPE and protected["kid"] == shared_key().key_id
    token = set_of(encoded_set)
    assert token.issuer == ISSUER and token.audience == ["receiver"] and token.txn == "txn-1"
    assert token.subject_id == ALICE
    assert token.events == {EventTypes.CAEP_SESSION_REVOKED: {"reason_admin": {"en": "Logged out"}}}
    assert await statuses(fixture, stream_id) == [EntryStatus.DELIVERED]
    assert await fixture.transmitter.drain() == 0 and len(fixture.pusher.pushed) == 1, "pushed once"


async def test_failed_push_is_tried_again_with_a_backoff_and_given_up_after_the_last_attempt(fixture: Fixture):
    stream_id = await fixture.push_stream()
    jti = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    waits = [1, 5, 30, 120, 600, 3600, 21600, 86400]
    # an attempt more than there are delays, or the last delay is never waited: about 31 hours
    assert OutboxSettings().max_attempts == len(waits) + 1 and 31 * 3600 < sum(waits) < 32 * 3600
    for attempt, wait in enumerate(waits, start=1):
        fixture.pusher.answer(PushOutcome.FAILED, error="503 down")
        assert await fixture.transmitter.drain() == 0
        entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
        assert entry is not None and entry.status is EntryStatus.PENDING and entry.attempts == attempt
        # not before its backoff is over
        fixture.clock.advance(timedelta(seconds=wait - 1))
        await fixture.transmitter.drain()
        assert len(fixture.pusher.pushed) == attempt, f"pushed again before {wait} s were over"
        fixture.clock.advance(timedelta(seconds=1))
    fixture.pusher.answer(PushOutcome.FAILED, error="503 still down")
    await fixture.transmitter.drain()
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.status is EntryStatus.DEAD_LETTER and entry.attempts == 9
    assert entry.cause is DeadLetterCause.ATTEMPTS_EXHAUSTED and entry.last_error == "503 still down"


async def test_receiver_that_asks_to_wait_is_waited_for_and_no_attempt_is_counted(fixture: Fixture):
    stream_id = await fixture.push_stream()
    first = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    second = (await fixture.transmitter.publish(CREDENTIAL_CHANGE, ALICE)).queued[0][1]
    fixture.pusher.answer(PushOutcome.RETRY_AFTER, retry_after=timedelta(seconds=30))
    assert await fixture.transmitter.drain() == 0
    # after a failure the other SETs of that stream are left for the next tick
    assert len(fixture.pusher.pushed) == 1
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, first)
    assert entry is not None and entry.attempts == 0 and entry.status is EntryStatus.PENDING
    fixture.clock.advance(timedelta(seconds=31))
    assert await fixture.transmitter.drain() == 2
    assert [claims_of(pushed)["jti"] for _, _, pushed in fixture.pusher.pushed] == [first, first, second]


async def test_sets_of_a_stream_that_is_gone_or_no_longer_pushed_to_are_given_up_or_delivered_the_new_way(
    fixture: Fixture,
):
    stream_id = await fixture.push_stream()
    jti = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    # the receiver changes the delivery: what waits is fetched now
    await fixture.json("PATCH", "/streams", {"stream_id": stream_id, "delivery": {"method": "urn:ietf:rfc:8936"}})
    assert await fixture.transmitter.drain() == 0 and fixture.pusher.pushed == []
    assert list((await fixture.poll(stream_id))["sets"]) == [jti]
    # a stream that is deleted takes what waits with it
    assert (await fixture.call("DELETE", f"/streams?stream_id={stream_id}")).status == 204
    assert await fixture.transmitter.outbox.of_stream(ISSUER, stream_id) == []


async def test_delivered_and_given_up_entries_are_kept_for_a_while_and_then_removed(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    delivered = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    await fixture.poll(stream_id, {"maxEvents": 0, "ack": [delivered]})
    never_fetched = (await fixture.transmitter.publish(CREDENTIAL_CHANGE, ALICE)).queued[0][1]
    fixture.clock.advance(timedelta(minutes=61))
    await fixture.transmitter.drain()
    assert [entry.jti for entry in await fixture.transmitter.outbox.of_stream(ISSUER, stream_id)] == [never_fetched]
    # a SET nobody fetched is given up after a week, and removed a week after that
    fixture.clock.advance(timedelta(days=7))
    await fixture.transmitter.drain()
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, never_fetched)
    assert entry is not None and entry.cause is DeadLetterCause.PENDING_MAX_AGE
    fixture.clock.advance(timedelta(days=7, seconds=1))
    await fixture.transmitter.drain()
    assert await fixture.transmitter.outbox.of_stream(ISSUER, stream_id) == []


# publishing


async def test_event_published_under_an_idempotency_key_is_the_same_set_however_often_it_is_published(
    fixture: Fixture,
):
    stream_id = await fixture.poll_stream()
    first = await fixture.transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key="logout-s1")
    again = await fixture.transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key="logout-s1")
    assert len(first.queued) == 1 and again.queued == () and again.duplicates == (stream_id,)
    jti = first.queued[0][1]
    assert len(jti) == 64 and "logout" not in jti, "the jti tells nothing of the key"
    assert list((await fixture.poll(stream_id))["sets"]) == [jti]
    # also after it was delivered, for as long as the entry is kept
    await fixture.poll(stream_id, {"maxEvents": 0, "ack": [jti]})
    assert (await fixture.transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key="logout-s1")).queued == ()
    # another event type, another key and no key are other SETs
    assert (await fixture.transmitter.publish(CREDENTIAL_CHANGE, ALICE, idempotency_key="logout-s1")).queued[0][
        1
    ] != jti
    assert (await fixture.transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key="logout-s2")).queued[0][1] != jti
    assert (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1] != jti


async def test_sets_of_one_occurrence_carry_one_transaction_id_and_each_publication_has_one(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    one = await fixture.transmitter.publish(SESSION_REVOKED, ALICE)
    other = await fixture.transmitter.publish(CREDENTIAL_CHANGE, ALICE, txn=one.txn)
    apart = await fixture.transmitter.publish(SESSION_REVOKED, ALICE)
    assert one.txn and other.txn == one.txn and apart.txn != one.txn
    sets = (await fixture.poll(stream_id))["sets"]
    assert [set_of(encoded).txn for encoded in sets.values()] == [one.txn, one.txn, apart.txn]


async def test_set_published_in_a_transaction_is_queued_with_it_and_pushed_after_the_commit():
    fixture = new_fixture()
    after_commit: list[Any] = []
    transmitter = Transmitter(
        fixture.transmitter.settings,
        Signer(shared_key().key, key_id=shared_key().key_id),
        pusher=fixture.pusher,
        after_commit=after_commit.append,
        clock=fixture.clock,
    )
    delivery = {"method": "urn:ietf:rfc:8935", "endpoint_url": PUSH_URL}
    stream_id = (await transmitter.create_stream("receiver", {"delivery": delivery})).stream_id
    await transmitter.start()
    try:
        jti = (await transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
        # queued with the transaction, and not pushed before its commit, also not by a tick
        entry = await transmitter.outbox.find(ISSUER, stream_id, jti)
        assert entry is not None and entry.status is EntryStatus.PENDING
        await asyncio.sleep(0.02)
        assert await transmitter.drain() == 0
        assert fixture.pusher.pushed == [], "pushed before the commit"
        # the commit: the push fails, and is picked up by a later tick rather than lost
        fixture.pusher.answer(PushOutcome.FAILED, error="connection reset")
        for task in after_commit:
            task()
        await eventually(lambda: len(fixture.pusher.pushed) == 1, what="the push after the commit")
        entry = await transmitter.outbox.find(ISSUER, stream_id, jti)
        assert entry is not None and entry.status is EntryStatus.PENDING and entry.attempts == 1
        fixture.clock.advance(timedelta(seconds=2))
        assert await transmitter.drain() == 1
        assert claims_of(fixture.pusher.pushed[-1][2])["jti"] == jti
    finally:
        await transmitter.stop()


async def test_set_of_a_transaction_that_has_not_committed_is_not_handed_out_to_a_poll():
    fixture = new_fixture()
    after_commit: list[Any] = []
    transmitter = Transmitter(
        fixture.transmitter.settings,
        Signer(shared_key().key, key_id=shared_key().key_id),
        pusher=fixture.pusher,
        after_commit=after_commit.append,
    )
    stream_id = (await transmitter.create_stream("receiver", {})).stream_id
    jti = (await transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    assert await transmitter.poll("receiver", stream_id, {}) == {"sets": {}, "moreAvailable": False}
    after_commit[0]()
    assert list((await transmitter.poll("receiver", stream_id, {}))["sets"]) == [jti]


async def test_application_sets_the_status_and_the_receiver_is_told_with_a_stream_updated_event(fixture: Fixture):
    # SSF 1.0, section 8.1.5: the event is about the stream itself and goes out whatever the status
    stream_id = await fixture.poll_stream()
    await fixture.transmitter.publish(SESSION_REVOKED, ALICE)
    status = await fixture.transmitter.set_status(stream_id, StreamState.PAUSED, "maintenance")
    assert status.is_paused and status.reason == "maintenance"
    sets = (await fixture.poll(stream_id))["sets"]
    (updated,) = [StreamEvent.in_token(set_of(encoded))[0] for encoded in sets.values()]
    assert updated.is_updated and updated.status == "paused" and updated.reason == "maintenance"
    assert set_of(next(iter(sets.values()))).subject_id == {"format": "opaque", "id": stream_id}
    await fixture.poll(stream_id, {"maxEvents": 0, "ack": list(sets)})
    # disabled: what waits is dropped, the event about the status still goes out
    await fixture.transmitter.set_status(stream_id, StreamState.DISABLED)
    sets = (await fixture.poll(stream_id))["sets"]
    assert types_of(sets) == [EventTypes.SSF_STREAM_UPDATED]


async def test_transmitter_that_starts_puts_right_what_waits_for_its_streams(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    held = OutboxEntry(ISSUER, stream_id, "held", "e30.e30.sig", False, fixture.clock(), status=EntryStatus.HELD)
    orphan = OutboxEntry(ISSUER, "gone", "orphan", "e30.e30.sig", True, fixture.clock())
    await fixture.transmitter.outbox.add(held)
    await fixture.transmitter.outbox.add(orphan)
    await fixture.transmitter.reconcile_streams()
    # held though the stream is enabled: due again
    assert await statuses(fixture, stream_id) == [EntryStatus.PENDING]
    gone = await fixture.transmitter.outbox.find(ISSUER, "gone", "orphan")
    assert gone is not None and gone.cause is DeadLetterCause.ORPHANED


async def test_pusher_that_throws_is_a_push_that_failed_and_named_by_its_type(fixture: Fixture):
    class Throwing:
        async def push(self, endpoint_url: str, authorization_header: str, encoded_set: str) -> PushResult:
            raise RuntimeError(f"could not push to {endpoint_url}?token=s3cr3t with {authorization_header}")

    stream_id = await fixture.push_stream()
    jti = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    fixture.transmitter._pusher = Throwing()
    assert await fixture.transmitter.drain() == 0
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    # tried again like any failed push, and nothing of the message is kept
    assert entry is not None and entry.status is EntryStatus.PENDING and entry.attempts == 1
    assert entry.last_error == "RuntimeError"


# a stream that is polled by the time a SET for it is pushed


async def test_set_queued_for_a_stream_that_is_polled_by_the_time_it_is_pushed_goes_to_the_poll(fixture: Fixture):
    # A SET is published for a stream that is pushed to, and before it is in the outbox the
    # receiver has its stream polled. The change does not see the SET, and the drainer comes to
    # it. The SET is one of the stream all the same: it is to be had with a poll, not given up.
    stream_id = await fixture.push_stream()
    outbox = fixture.transmitter.outbox
    add = outbox.add
    change: list[dict[str, Any]] = [{"stream_id": stream_id, "delivery": {"method": DeliveryMethod.POLL.uri}}]

    async def add_after_the_change(entry: OutboxEntry) -> bool:
        if change:
            # before the SET is there: what changes the stream does not see it
            await fixture.json("PATCH", "/streams", change.pop())
        return await add(entry)

    outbox.add = add_after_the_change  # type: ignore[method-assign]
    publication = await fixture.transmitter.publish(SESSION_REVOKED, ALICE)
    ((_, jti),) = publication.queued
    queued = await outbox.find(ISSUER, stream_id, jti)
    assert queued is not None and queued.push
    await fixture.transmitter.drain()
    assert fixture.pusher.pushed == []
    assert await outbox.all(ISSUER, EntryStatus.DEAD_LETTER) == []
    assert list((await fixture.poll(stream_id))["sets"]) == [jti]


async def test_set_of_a_stream_that_is_polled_now_is_put_off_while_the_streams_are_changed(fixture: Fixture):
    stream_id = await fixture.push_stream()
    fixture.pusher.answer(PushOutcome.FAILED)
    publication = await fixture.transmitter.publish(SESSION_REVOKED, ALICE)
    ((_, jti),) = publication.queued
    await fixture.transmitter.drain()
    assert len(fixture.pusher.pushed) == 1
    # the stream is polled without what waits for it being moved
    streams = fixture.transmitter.stream_store
    stream = await streams.find(ISSUER, stream_id)
    assert stream is not None
    await streams.save(stream.with_changes(request=StreamRequest.poll(stream.request.events_requested)))
    lock, name = fixture.transmitter._lock, streams_lock_name(ISSUER)
    assert await lock.try_acquire(name, "another node", timedelta(seconds=30))
    try:
        fixture.clock.advance(timedelta(minutes=1))
        await fixture.transmitter.drain()
        # somebody changes a stream: the SET is neither pushed nor given up, and looked at again
        entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
        assert entry is not None and entry.push and entry.status is EntryStatus.PENDING
        assert entry.next_attempt_at == fixture.clock() + timedelta(seconds=5)
        assert entry.attempts == 1
        # not looked at before its time
        fixture.clock.advance(timedelta(seconds=4))
        await fixture.transmitter.drain()
        assert await fixture.transmitter.outbox.find(ISSUER, stream_id, jti) == entry
    finally:
        # the lock of a process is one for all its transmitters, the ones of the next test included
        await lock.release(name, "another node")
    fixture.clock.advance(timedelta(seconds=1))
    await fixture.transmitter.drain()
    assert len(fixture.pusher.pushed) == 1
    moved = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert moved is not None and not moved.push and moved.next_attempt_at is None
    assert await fixture.transmitter.outbox.all(ISSUER, EntryStatus.DEAD_LETTER) == []
    assert list((await fixture.poll(stream_id))["sets"]) == [jti]
    # the lock is given back
    assert await lock.try_acquire(name, "another node", timedelta(seconds=30))
    await lock.release(name, "another node")


async def test_hand_over_that_fails_costs_no_attempt(fixture: Fixture):
    # The hand-over may fail, a store that is away for a moment. That is no attempt to push: the
    # SET would be given up without ever having been pushed to where its stream is now, and the
    # SETs of the other streams would wait for the next tick.
    stream_id = await fixture.push_stream()
    fixture.pusher.answer(PushOutcome.FAILED)
    ((_, jti),) = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued
    await fixture.transmitter.drain()
    streams, outbox = fixture.transmitter.stream_store, fixture.transmitter.outbox
    stream = await streams.find(ISSUER, stream_id)
    assert stream is not None
    await streams.save(stream.with_changes(request=StreamRequest.poll(stream.request.events_requested)))
    move = outbox.change_delivery
    failing = [True]

    async def move_when_the_store_is_back(*arguments: Any, held: bool = False) -> int:
        if held and failing:
            failing.clear()
            raise RuntimeError("postgresql://db.internal/outbox is away")
        return await move(*arguments, held=held)

    outbox.change_delivery = move_when_the_store_is_back  # type: ignore[method-assign]
    fixture.clock.advance(timedelta(minutes=1))
    delivery = {"method": DeliveryMethod.PUSH.uri, "endpoint_url": PUSH_URL}
    other_id = str(
        (await fixture.create({"delivery": delivery, "events_requested": EVENTS}, token=OTHER_TOKEN))["stream_id"]
    )
    later = dict((await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued)
    other_jti = later[other_id]
    pushed = len(fixture.pusher.pushed)
    await fixture.transmitter.drain()
    assert not failing
    entry = await outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.push and entry.status is EntryStatus.PENDING
    assert entry.attempts == 1 and entry.next_attempt_at == fixture.clock() + timedelta(seconds=5)
    assert "RuntimeError" in entry.last_error and "db.internal" not in entry.last_error
    # the SET of the other stream went out with the same look
    assert len(fixture.pusher.pushed) == pushed + 1
    delivered = await outbox.find(ISSUER, other_id, other_jti)
    assert delivered is not None and delivered.status is EntryStatus.DELIVERED
    # and the lock of the streams is given back: the store is back, the SET goes to the poll
    fixture.clock.advance(timedelta(seconds=5))
    await fixture.transmitter.drain()
    assert await outbox.all(ISSUER, EntryStatus.DEAD_LETTER) == []
    assert list((await fixture.poll(stream_id))["sets"]) == [jti, later[stream_id]]


# a stream that becomes a polled one while a SET for it is being pushed


async def becomes_polled_during_the_push(
    fixture: Fixture, outcome: PushOutcome, retry_after: timedelta | None = None, attempts: int = 0
) -> tuple[str, str, list[Any]]:
    """Publishes a SET for a pushed stream whose receiver has it polled while the push is under
    way, and polls at once; ``attempts`` are the ones the SET has behind it. Returns the stream,
    the ``jti`` and what that poll got."""
    stream_id = await fixture.push_stream()
    push = fixture.pusher.push
    polled: list[Any] = []

    async def push_while_the_stream_changes(*arguments: Any, **keywords: Any) -> PushResult:
        change = {"stream_id": stream_id, "delivery": {"method": DeliveryMethod.POLL.uri}}
        await fixture.json("PATCH", "/streams", change)
        polled.append((await fixture.poll(stream_id))["sets"])
        return await push(*arguments, **keywords)

    fixture.pusher.push = push_while_the_stream_changes  # type: ignore[method-assign]
    fixture.pusher.answer(outcome, retry_after)
    fixture.deferred.clear()
    ((_, jti),) = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued
    if attempts:
        queued = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
        assert queued is not None
        await fixture.transmitter.outbox.save(queued.with_changes(attempts=attempts))
    await fixture.transmitter.drain()
    fixture.pusher.push = push  # type: ignore[method-assign]
    return stream_id, jti, polled


async def test_set_that_is_being_pushed_when_its_stream_becomes_polled_is_not_delivered_a_second_time(
    fixture: Fixture,
):
    stream_id, jti, polled = await becomes_polled_during_the_push(fixture, PushOutcome.DELIVERED)
    # the push is finished first: the SET is not offered to the poll while it is under way
    assert polled == [{}]
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.status is EntryStatus.DELIVERED
    # nor afterwards: the receiver took it
    assert (await fixture.poll(stream_id))["sets"] == {}
    assert len(fixture.pusher.pushed) == 1


async def test_set_whose_push_fails_after_its_stream_became_polled_is_handed_over_and_not_tried_again(
    fixture: Fixture,
):
    # A push that failed is tried again by the rules of a push, and given up by them. None of
    # that is for a stream that became a polled one while the push was under way: the SET is
    # one of the stream, and is to be fetched. Also where the attempt was the last one.
    last = fixture.transmitter._outbox_settings.max_attempts - 1
    for outcome, retry_after, attempts in (
        (PushOutcome.FAILED, None, 0),
        (PushOutcome.FAILED, None, last),
        (PushOutcome.RETRY_AFTER, timedelta(hours=1), 0),
    ):
        pushed = len(fixture.pusher.pushed)
        stream_id, jti, polled = await becomes_polled_during_the_push(fixture, outcome, retry_after, attempts)
        assert polled == [{}], "not the poll's while the push is under way"
        entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
        assert entry is not None and not entry.push and entry.status is EntryStatus.PENDING, (outcome, attempts)
        # no attempt is counted, and nothing is waited for
        assert entry.attempts == attempts and entry.next_attempt_at is None
        assert len(fixture.pusher.pushed) == pushed + 1
        assert await fixture.transmitter.outbox.all(ISSUER, EntryStatus.DEAD_LETTER) == []
        assert list((await fixture.poll(stream_id))["sets"]) == [jti]
        assert (await fixture.call("DELETE", f"/streams?stream_id={stream_id}")).status == 204


async def test_set_the_receiver_refused_is_given_up_also_where_its_stream_became_polled(fixture: Fixture):
    # the receiver has seen it (RFC 8935, section 2.3)
    stream_id, jti, _ = await becomes_polled_during_the_push(fixture, PushOutcome.REFUSED)
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.status is EntryStatus.DEAD_LETTER
    assert (await fixture.poll(stream_id))["sets"] == {}


async def test_failed_push_of_a_stream_that_cannot_be_read_afterwards_costs_no_attempt(fixture: Fixture):
    # After a push that failed the drainer looks at the stream once more, as it may be polled
    # by now. If the stream cannot be read, the attempt is not counted: it might be the last one
    # of a SET that is to be fetched.
    stream_id = await fixture.push_stream()
    streams = fixture.transmitter.stream_store
    find, push = streams.find, fixture.pusher.push
    away: list[bool] = []

    async def find_while_the_store_is_there(issuer: str, stream_id: str) -> Any:
        if away:
            raise RuntimeError("postgresql://db.internal/streams is away")
        return await find(issuer, stream_id)

    async def push_before_the_store_goes_away(*arguments: Any, **keywords: Any) -> PushResult:
        away.append(True)
        return await push(*arguments, **keywords)

    streams.find = find_while_the_store_is_there  # type: ignore[method-assign]
    fixture.pusher.push = push_before_the_store_goes_away  # type: ignore[method-assign]
    fixture.pusher.answer(PushOutcome.FAILED)
    ((_, jti),) = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued
    await fixture.transmitter.drain()
    away.clear()
    fixture.pusher.push = push  # type: ignore[method-assign]
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.push and entry.status is EntryStatus.PENDING
    assert entry.attempts == 0 and entry.next_attempt_at == fixture.clock() + timedelta(seconds=5)
    assert entry.last_error == "the push failed and the stream could not be read: RuntimeError"
    # the store is back: pushed again
    fixture.clock.advance(timedelta(seconds=5))
    await fixture.transmitter.drain()
    delivered = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert delivered is not None and delivered.status is EntryStatus.DELIVERED


async def test_entry_is_claimed_only_while_it_is_delivered_the_way_it_was_read(fixture: Fixture):
    # A node reads an entry to push, and before it claims it another node has the stream polled
    # and the entry moved. The claim of the first would hold an entry that is to be fetched,
    # which nothing moves while it is held: not when the stream is pushed to again either.
    outbox, now = fixture.transmitter.outbox, fixture.clock()
    lease = now + timedelta(minutes=5)
    read = OutboxEntry(ISSUER, "s1", "a1", "e30.e30.sig", True, now)
    await outbox.add(read)
    assert await outbox.change_delivery(ISSUER, "s1", False, now) == 1
    assert not await outbox.claim(read, "node-1", lease, now)
    # nobody holds it: it goes back with its stream, and is claimed as what it is then
    assert await outbox.change_delivery(ISSUER, "s1", True, now) == 1
    assert [found.jti for found in await outbox.due(ISSUER, now)] == ["a1"]
    assert await outbox.claim(read, "node-2", lease, now)


async def test_entry_a_node_holds_keeps_its_way_of_delivery_when_its_stream_changes_until_the_claim_has_run_out(
    fixture: Fixture,
):
    outbox, now = fixture.transmitter.outbox, fixture.clock()
    lease = now + timedelta(minutes=5)

    def entry(jti: str, push: bool = True) -> OutboxEntry:
        return OutboxEntry(ISSUER, "s1", jti, "e30.e30.sig", push, now)

    for queued in (entry("a1"), entry("a2"), entry("other", push=False)):
        await outbox.add(queued)
    await outbox.add(OutboxEntry(ISSUER, "s2", "of-another-stream", "e30.e30.sig", True, now))
    assert await outbox.claim(entry("a1"), "node-1", lease, now)
    # a push may be under way for what a node holds: it stays as it is, and that node's
    assert await outbox.change_delivery(ISSUER, "s1", False, now) == 1
    assert {found.jti: found.push for found in await outbox.of_stream(ISSUER, "s1")} == {
        "a1": True,
        "a2": False,
        "other": False,
    }
    assert not await outbox.claim(entry("a1"), "node-2", lease, now)
    assert await outbox.change_delivery(ISSUER, "s1", False, now) == 0
    # the node is gone, its claim run out: the entry goes with the others
    assert await outbox.change_delivery(ISSUER, "s1", False, lease) == 1
    assert [found.push for found in await outbox.of_stream(ISSUER, "s1")] == [False, False, False]
    # and the other way round, which makes them due
    assert await outbox.change_delivery(ISSUER, "s1", True, lease) == 3
    assert [found.jti for found in await outbox.due(ISSUER, lease)] == ["a1", "a2", "other", "of-another-stream"]
    # what is settled stays what it was
    await outbox.save(entry("a2").with_changes(status=EntryStatus.DELIVERED, settled_at=now))
    assert await outbox.change_delivery(ISSUER, "s1", False, lease) == 2
    settled = await outbox.find(ISSUER, "s1", "a2")
    assert settled is not None and settled.push


async def test_entry_a_node_holds_is_handed_over_and_is_not_that_nodes_any_more(fixture: Fixture):
    outbox, now = fixture.transmitter.outbox, fixture.clock()
    lease = now + timedelta(minutes=5)
    held = OutboxEntry(ISSUER, "s1", "a1", "e30.e30.sig", True, now)
    await outbox.add(held)
    assert await outbox.claim(held, "node-1", lease, now)
    assert await outbox.change_delivery(ISSUER, "s1", False, now, held=True) == 1
    moved = await outbox.find(ISSUER, "s1", "a1")
    assert moved is not None and not moved.push and moved.status is EntryStatus.PENDING
    assert await outbox.due(ISSUER, lease) == []
    assert await outbox.change_delivery(ISSUER, "s1", False, now, held=True) == 0
    # no node's: had it stayed pushed, another node could have it at once
    assert await outbox.change_delivery(ISSUER, "s1", True, now) == 1
    assert await outbox.claim(held, "node-2", lease, now)


async def test_set_published_while_its_stream_becomes_polled_is_pushed_or_fetched_and_not_both(fixture: Fixture):
    # One publishes for a pushed stream, and pushes at once, while the receiver has the stream
    # polled, again and again. Whichever is first: the SET is pushed, or it is there to be
    # fetched, and it is never given up or left where nobody delivers it. Not both.
    stream_id = await fixture.push_stream()
    push = fixture.pusher.push
    pushed_to_push = {"method": DeliveryMethod.PUSH.uri, "endpoint_url": PUSH_URL}

    async def push_that_takes_a_moment(*arguments: Any, **keywords: Any) -> PushResult:
        for _ in range(3):
            await asyncio.sleep(0)
        return await push(*arguments, **keywords)

    fixture.pusher.push = push_that_takes_a_moment  # type: ignore[method-assign]
    outcomes: set[str] = set()
    for turn in range(24):

        async def published(turn: int = turn) -> str:
            # at another moment of the change of the stream with every turn
            for _ in range(turn % 3 * 4):
                await asyncio.sleep(0)
            ((_, jti),) = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued
            await fixture.transmitter.drain()
            return jti

        async def polled_from_now_on(turn: int = turn) -> None:
            # at another moment of the publication with every turn
            for _ in range(turn % 8):
                await asyncio.sleep(0)
            await fixture.json(
                "PATCH", "/streams", {"stream_id": stream_id, "delivery": {"method": DeliveryMethod.POLL.uri}}
            )

        before = len(fixture.pusher.pushed)
        jti, _ = await asyncio.gather(published(), polled_from_now_on())
        # the next look of the drainer hands over what is left; a moment later, where the
        # streams were being changed when it looked first
        fixture.clock.advance(timedelta(seconds=5))
        await fixture.transmitter.drain()
        fetched = list((await fixture.poll(stream_id))["sets"])
        pushes = len(fixture.pusher.pushed) - before
        assert (pushes, fetched) in ((1, []), (0, [jti])), f"turn {turn}: pushed {pushes} times, fetched {fetched}"
        outcomes.add("pushed" if pushes else "fetched")
        assert await fixture.transmitter.outbox.all(ISSUER, EntryStatus.DEAD_LETTER) == []
        await fixture.poll(stream_id, {"maxEvents": 0, "ack": fetched})
        await fixture.json("PATCH", "/streams", {"stream_id": stream_id, "delivery": pushed_to_push})
    assert outcomes == {"pushed", "fetched"}, "both orders were tried"
