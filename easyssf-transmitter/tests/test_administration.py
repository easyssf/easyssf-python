"""The outbox as whoever operates a transmitter sees it: what waits, what was given up, and what
is queued anew or removed. The tests of ``SsfOutboxAdministration`` in ``SsfPushDeliveryTests`` of
the Java proof of concept."""

from datetime import timedelta

import pytest
from transmitter_support import ISSUER, Fixture, new_fixture

from easyssf.core import caep
from easyssf.core.subjects import iss_sub
from easyssf.testing import eventually
from easyssf.transmitter import DeadLetterCause, EntryStatus, OutboxAdministration, PushOutcome

USER = iss_sub(ISSUER, "user-1")
SESSION_REVOKED = caep.Event.of("CaepSessionRevoked", {})
assert SESSION_REVOKED is not None


async def publish(fixture: Fixture) -> tuple[str, str]:
    queued = (await fixture.transmitter.publish(SESSION_REVOKED, USER)).queued
    await fixture.transmitter.drain()
    return queued[0]


# what must not happen


async def test_entry_that_still_waits_or_is_of_another_transmitter_or_kind_is_not_queued_anew(fixture: Fixture):
    administration = fixture.transmitter.outbox_administration
    await fixture.push_stream()
    fixture.pusher.answer(PushOutcome.FAILED)
    waiting = await publish(fixture)
    assert await administration.retry(True, [waiting, ("unknown", "unknown")]) == 0
    entry = await administration.entry(*waiting)
    # what failed once still has its attempt and its time
    assert entry is not None and entry.attempts == 1 and entry.next_attempt_at is not None
    fixture.pusher.answer(PushOutcome.REFUSED)
    fixture.clock.advance(timedelta(minutes=1))
    await fixture.transmitter.drain()
    # a pushed entry is none of the polled ones
    assert await administration.retry(False, [waiting]) == 0
    assert await administration.delete(False, [waiting]) == 0
    # and the administration of another transmitter on the same outbox does not see it
    other = OutboxAdministration(fixture.transmitter.outbox, "https://idp.example/t2")
    assert await other.entry(*waiting) is None
    assert await other.retry(True, [waiting]) == 0 and await other.delete(True, [waiting]) == 0
    assert await other.counts(True) == {}
    assert await administration.counts(True) == {EntryStatus.DEAD_LETTER: 1}
    with pytest.raises(ValueError, match="issuer"):
        OutboxAdministration(fixture.transmitter.outbox, "")


# what an operator sees and does


async def test_outbox_is_counted_by_status_and_listed_oldest_first(fixture: Fixture):
    administration = fixture.transmitter.outbox_administration
    await fixture.push_stream()
    delivered = await publish(fixture)
    refused = []
    for _ in range(2):
        fixture.pusher.answer(PushOutcome.REFUSED)
        refused.append(await publish(fixture))
        fixture.clock.advance(timedelta(seconds=1))
    assert await administration.counts(True) == {EntryStatus.DELIVERED: 1, EntryStatus.DEAD_LETTER: 2}
    assert await administration.counts(False) == {}
    dead = await administration.dead_letters(True, 10)
    assert [(entry.stream_id, entry.jti) for entry in dead] == refused
    assert all(entry.cause is DeadLetterCause.HANDLER and entry.last_error for entry in dead)
    assert [entry.jti for entry in await administration.dead_letters(True, 1)] == [refused[0][1]]
    assert await administration.dead_letters(True, 0) == []
    assert [entry.jti for entry in await administration.entries(True, EntryStatus.DELIVERED, 10)] == [delivered[1]]


async def test_set_that_is_queued_anew_by_its_operator_is_pushed_at_once(fixture: Fixture):
    administration = fixture.transmitter.outbox_administration
    await fixture.push_stream()
    fixture.pusher.answer(PushOutcome.REFUSED)
    refused = await publish(fixture)
    assert await administration.counts(True) == {EntryStatus.DEAD_LETTER: 1}
    async with fixture.transmitter:
        # nothing is queued anew: nothing is pushed
        assert await administration.retry(True, [("unknown", "unknown")]) == 0
        assert len(fixture.pusher.pushed) == 1
        # no SET, no change of a stream and no tick in between
        assert await administration.retry(True, [refused, refused]) == 1
        await eventually(lambda: len(fixture.pusher.pushed) == 2)

        async def delivered() -> bool:
            return await administration.counts(True) == {EntryStatus.DELIVERED: 1}

        await eventually(delivered)
    entry = await administration.entry(*refused)
    assert entry is not None and entry.attempts == 0 and entry.cause is None and entry.last_error == ""
    assert fixture.pusher.pushed[0][2] == fixture.pusher.pushed[1][2]


async def test_set_that_was_given_up_has_all_its_attempts_again_when_it_is_queued_anew(fixture: Fixture):
    administration = fixture.transmitter.outbox_administration
    await fixture.push_stream()
    for _ in range(9):
        fixture.pusher.answer(PushOutcome.FAILED)
    given_up = await publish(fixture)
    for _ in range(8):
        fixture.clock.advance(timedelta(days=2))
        await fixture.transmitter.drain()
    entry = await administration.entry(*given_up)
    assert entry is not None and entry.cause is DeadLetterCause.ATTEMPTS_EXHAUSTED and entry.attempts == 9
    assert await administration.retry(True, [given_up]) == 1
    fixture.pusher.answer(PushOutcome.FAILED)
    await fixture.transmitter.drain()
    entry = await administration.entry(*given_up)
    assert entry is not None and entry.status is EntryStatus.PENDING and entry.attempts == 1
    # as if just queued: it is not given up for the age it had
    assert entry.queued_at == fixture.clock() and entry.settled_at is None


async def test_polled_set_that_is_queued_anew_is_there_for_the_next_poll(fixture: Fixture):
    administration = fixture.transmitter.outbox_administration
    stream_id = await fixture.poll_stream()
    await fixture.transmitter.publish(SESSION_REVOKED, USER)
    (jti,) = (await fixture.poll(stream_id))["sets"]
    assert (await fixture.poll(stream_id, {"ack": [jti]}))["sets"] == {}
    assert await administration.counts(False) == {EntryStatus.DELIVERED: 1}
    assert await administration.retry(False, [(stream_id, jti)]) == 1
    assert list((await fixture.poll(stream_id))["sets"]) == [jti]


async def test_entries_are_removed_for_good_whatever_their_status(fixture: Fixture):
    administration = fixture.transmitter.outbox_administration
    await fixture.push_stream()
    delivered = await publish(fixture)
    fixture.pusher.answer(PushOutcome.FAILED)
    waiting = await publish(fixture)
    assert await administration.delete(True, [delivered, waiting, ("unknown", "unknown")]) == 2
    assert await administration.counts(True) == {}
    fixture.clock.advance(timedelta(days=1))
    assert await fixture.transmitter.drain() == 0
    assert len(fixture.pusher.pushed) == 2


def test_administration_of_a_transmitter_is_the_one_of_its_issuer():
    fixture = new_fixture(issuer="https://idp.example/t7")
    assert fixture.transmitter.outbox_administration._issuer == "https://idp.example/t7"
