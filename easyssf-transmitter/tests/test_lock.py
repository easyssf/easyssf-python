"""The lock the streams of a transmitter are changed under, in one process and in the table of
the Java library. The tests of ``JdbcSsfTransmitterLock`` and of the rules across the streams of
a receiver of ``SsfStreamRulesTests`` of the Java proof of concept."""

import asyncio
from datetime import timedelta
from typing import Any

import pytest
import transmitter_support
from transmitter_support import ISSUER, OTHER_TOKEN, Fixture, new_database, new_fixture

from easyssf.core import DeliveryMethod, StreamState
from easyssf.testing import ManualClock
from easyssf.transmitter import LocalTransmitterLock, TransmitterLock, streams_lock_name
from easyssf.transmitter import transmitter as transmitter_module

LEASE = timedelta(seconds=30)


def new_lock(clock: ManualClock) -> TransmitterLock:
    """The lock of the backend of the test."""
    if transmitter_support.backend == "memory":
        return LocalTransmitterLock()
    from easyssf.transmitter.sql import SqlTransmitterLock

    return SqlTransmitterLock(new_database(), clock=clock)


async def test_lock_is_held_by_one_holder_until_it_gives_it_back():
    lock = new_lock(ManualClock())
    assert await lock.try_acquire("streams", "one", LEASE)
    assert not await lock.try_acquire("streams", "two", LEASE)
    # the same holder may take a lock again that it has, and another lock is another lock
    assert await lock.try_acquire("streams", "one", LEASE)
    assert await lock.try_acquire("other", "two", LEASE)
    # who does not hold it gives nothing back
    await lock.release("streams", "two")
    assert not await lock.try_acquire("streams", "two", LEASE)
    await lock.release("streams", "one")
    assert await lock.try_acquire("streams", "two", LEASE)
    assert not await lock.try_acquire("streams", "one", LEASE)
    for name, holder, lease in (("", "one", LEASE), ("streams", "", LEASE), ("streams", "one", timedelta(0))):
        with pytest.raises(ValueError, match="a lock needs"):
            await lock.try_acquire(name, holder, lease)


async def test_lock_is_free_after_its_lease_whatever_became_of_its_holder(backend: str):
    if backend == "memory":
        lock: TransmitterLock = LocalTransmitterLock()
        assert await lock.try_acquire("streams", "one", timedelta(milliseconds=1))
        await asyncio.sleep(0.005)
        assert await lock.try_acquire("streams", "two", LEASE)
        return
    clock = ManualClock()
    lock = new_lock(clock)
    assert await lock.try_acquire("streams", "one", LEASE)
    clock.advance(timedelta(seconds=29))
    assert not await lock.try_acquire("streams", "two", LEASE)
    clock.advance(timedelta(seconds=1))
    assert await lock.try_acquire("streams", "two", LEASE)
    # what the first holder gives back late is not the lock of the second
    await lock.release("streams", "one")
    assert not await lock.try_acquire("streams", "one", LEASE)


async def test_of_several_that_ask_at_the_same_moment_one_gets_the_lock():
    lock = new_lock(ManualClock())
    taken = await asyncio.gather(*(lock.try_acquire("streams", f"holder-{n}", LEASE) for n in range(8)))
    assert sorted(taken) == [False] * 7 + [True]


def test_lock_of_the_streams_is_named_as_in_the_java_library():
    assert streams_lock_name(ISSUER) == "easyssf-streams:" + ISSUER


# the streams of a transmitter


async def test_change_of_a_stream_waits_for_the_lock_and_is_refused_when_it_does_not_get_it(
    fixture: Fixture, monkeypatch: pytest.MonkeyPatch
):
    lock = fixture.transmitter._lock
    name = streams_lock_name(ISSUER)
    assert await lock.try_acquire(name, "another node", LEASE)
    release = asyncio.get_running_loop().call_later(
        0.05, lambda: asyncio.ensure_future(lock.release(name, "another node"))
    )
    # waits until the other node is done
    stream_id = await fixture.poll_stream()
    release.cancel()
    assert await lock.try_acquire(name, "another node", LEASE)
    monkeypatch.setattr(transmitter_module, "_LOCK_WAIT", timedelta(milliseconds=30))
    body: dict[str, Any] = {"stream_id": stream_id, "status": "paused"}
    for method, path, sent in (
        ("POST", "/streams", {"delivery": {"method": DeliveryMethod.POLL.uri}}),
        ("PATCH", "/streams", {"stream_id": stream_id, "description": "changed"}),
        ("PUT", "/streams", {"stream_id": stream_id, "delivery": {"method": DeliveryMethod.POLL.uri}}),
        ("DELETE", f"/streams?stream_id={stream_id}", None),
        ("POST", "/status", body),
        ("POST", "/verify", {"stream_id": stream_id}),
    ):
        refused = await fixture.call(method, path, sent)
        assert refused.status == 409, (method, path, refused.body)
        assert b"try again" in refused.body
    # what only reads is not held up
    assert (await fixture.call("GET", f"/streams?stream_id={stream_id}")).status == 200
    assert (await fixture.call("GET", f"/status?stream_id={stream_id}")).status == 200
    assert (await fixture.call("POST", f"/poll/{stream_id}", {})).status == 200
    await lock.release(name, "another node")
    assert (await fixture.call("POST", "/status", body)).status == 200
    # and the lock is given back, also by a request that was refused for another reason
    assert (await fixture.call("POST", "/status", {"stream_id": stream_id, "status": "asleep"})).status == 400
    assert await lock.try_acquire(name, "another node", LEASE)
    # the lock of a process is one for all its transmitters, the ones of the next test included
    await lock.release(name, "another node")


async def test_receiver_gets_one_stream_from_two_nodes_that_are_asked_at_the_same_moment(backend: str):
    if backend == "memory":
        first = second = new_fixture()
    else:
        operations = new_database()
        first, second = new_fixture(operations=operations), new_fixture(operations=operations)
    body = {"delivery": {"method": DeliveryMethod.POLL.uri}}
    answers = await asyncio.gather(
        *(node.call("POST", "/streams", body) for node in (first, second, first, second)),
        first.call("POST", "/streams", body, token=OTHER_TOKEN),
    )
    assert sorted(answer.status for answer in answers) == [201, 201, 409, 409, 409]
    assert len(await first.transmitter.stream_store.of_receiver(ISSUER, "receiver")) == 1
    assert len(await first.transmitter.stream_store.of_receiver(ISSUER, "other")) == 1


async def test_what_is_told_of_a_verification_may_change_the_stream(fixture: Fixture):
    told: list[str] = []

    async def pause(stream: Any) -> None:
        await fixture.transmitter.set_status(stream.stream_id, StreamState.PAUSED)
        told.append(stream.stream_id)

    fixture.transmitter._on_verification = pause
    stream_id = await fixture.poll_stream()
    assert (await fixture.call("POST", "/verify", {"stream_id": stream_id})).status == 204
    assert told == [stream_id]
    assert (await fixture.transmitter.status("receiver", stream_id)).status == "paused"
