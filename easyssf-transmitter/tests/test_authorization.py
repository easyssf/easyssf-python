"""Who may operate a transmitter: the authorizer that is asked before the administration of the
streams and of the outbox does or returns anything. The tests of ``SsfTransmitterAuthorizer`` in
``SsfTransmitterAuthorizerTests`` of the Java proof of concept."""

import asyncio
from typing import Any

import pytest
from transmitter_support import ISSUER, Fixture, new_fixture

from easyssf.core import EventTypes, StreamState, caep
from easyssf.core.subjects import iss_sub
from easyssf.transmitter import (
    AccessDeniedError,
    AuthorizationContext,
    EntryStatus,
    OutboxAdministration,
    PushOutcome,
    StreamAdministration,
    TransmitterOperation,
    allow_all,
    as_system,
)

USER = iss_sub(ISSUER, "user-1")
SESSION_REVOKED = caep.Event.of("CaepSessionRevoked", {})
assert SESSION_REVOKED is not None
Asked = tuple[TransmitterOperation, AuthorizationContext]


class Recording:
    """An authorizer that allows what a test says, and remembers what it was asked."""

    def __init__(self, *allowed: TransmitterOperation) -> None:
        self.allowed = set(allowed)
        self.asked: list[Asked] = []

    def __call__(self, operation: TransmitterOperation, context: AuthorizationContext) -> None:
        self.asked.append((operation, context))
        if operation not in self.allowed:
            raise AccessDeniedError(operation)


def guarded(*allowed: TransmitterOperation) -> tuple[Fixture, Recording]:
    authorizer = Recording(*allowed)
    return new_fixture(transmitter={"authorizer": authorizer}), authorizer


# what must not happen


async def test_caller_that_is_not_allowed_changes_no_stream_and_sees_none():
    fixture, authorizer = guarded()
    stream_id = await fixture.push_stream()
    streams = fixture.transmitter.stream_administration
    refused: list[Any] = [
        (TransmitterOperation.STREAM_READ, streams.streams, None),
        (TransmitterOperation.STREAM_READ, lambda: streams.find(stream_id), stream_id),
        (TransmitterOperation.STREAM_STATUS, lambda: streams.update_status(stream_id, StreamState.DISABLED), stream_id),
        (TransmitterOperation.STREAM_DELETE, lambda: streams.delete_stream(stream_id), stream_id),
        (TransmitterOperation.STREAM_VERIFY, lambda: streams.send_verification(stream_id), stream_id),
        (TransmitterOperation.STREAM_EXPIRE, streams.expire_inactive_streams, None),
    ]
    for operation, call, about in refused:
        with pytest.raises(AccessDeniedError) as denied:
            await call()
        assert denied.value.operation is operation
        # asked with the receiver of the stream where the operation is about one
        assert authorizer.asked[-1] == (
            operation,
            AuthorizationContext(ISSUER, "receiver" if about else None, about),
        )
    # nothing happened
    kept = await fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert kept is not None and kept.state is StreamState.ENABLED
    assert await fixture.transmitter.outbox.all(ISSUER) == []


async def test_caller_that_is_not_allowed_changes_no_entry_of_the_outbox_and_sees_none():
    fixture, authorizer = guarded()
    stream_id = await fixture.push_stream()
    fixture.pusher.answer(PushOutcome.REFUSED)
    ((_, jti),) = (await fixture.transmitter.publish(SESSION_REVOKED, USER)).queued
    await fixture.transmitter.drain()
    outbox = fixture.transmitter.outbox_administration
    ids = [(stream_id, jti)]
    refused: list[Any] = [
        (TransmitterOperation.OUTBOX_READ, lambda: outbox.counts(True)),
        (TransmitterOperation.OUTBOX_READ, lambda: outbox.entries(True, EntryStatus.DEAD_LETTER, 10)),
        (TransmitterOperation.OUTBOX_READ, lambda: outbox.dead_letters(True, 10)),
        (TransmitterOperation.OUTBOX_RETRY, lambda: outbox.retry(True, ids)),
        (TransmitterOperation.OUTBOX_DELETE, lambda: outbox.delete(True, ids)),
    ]
    for operation, call in refused:
        with pytest.raises(AccessDeniedError) as denied:
            await call()
        assert denied.value.operation is operation
        assert authorizer.asked[-1] == (operation, AuthorizationContext(ISSUER))
    # one entry is asked about with its receiver and its stream
    with pytest.raises(AccessDeniedError):
        await outbox.entry(stream_id, jti)
    assert authorizer.asked[-1] == (
        TransmitterOperation.OUTBOX_READ,
        AuthorizationContext(ISSUER, "receiver", stream_id),
    )
    # nothing happened
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.status is EntryStatus.DEAD_LETTER


async def test_caller_that_may_not_look_does_not_learn_whether_a_stream_or_an_entry_is_there():
    fixture, authorizer = guarded()
    streams, outbox = fixture.transmitter.stream_administration, fixture.transmitter.outbox_administration
    # refused as for one that is there, and not answered with "there is none"
    with pytest.raises(AccessDeniedError):
        await streams.find("unknown")
    assert authorizer.asked[-1] == (TransmitterOperation.STREAM_READ, AuthorizationContext(ISSUER, None, "unknown"))
    for call in (
        lambda: streams.update_status("unknown", StreamState.PAUSED),
        lambda: streams.delete_stream("unknown"),
        lambda: streams.send_verification("unknown"),
    ):
        with pytest.raises(AccessDeniedError):
            await call()
    with pytest.raises(AccessDeniedError):
        await outbox.entry("unknown", "unknown")
    assert authorizer.asked[-1] == (TransmitterOperation.OUTBOX_READ, AuthorizationContext(ISSUER))


async def test_caller_that_may_read_may_not_change():
    fixture, authorizer = guarded(TransmitterOperation.STREAM_READ, TransmitterOperation.OUTBOX_READ)
    stream_id = await fixture.poll_stream()
    streams = fixture.transmitter.stream_administration
    assert [stream.stream_id for stream in await streams.streams()] == [stream_id]
    found = await streams.find(stream_id)
    assert found is not None and found.receiver == "receiver"
    assert await fixture.transmitter.outbox_administration.counts(False) == {}
    with pytest.raises(AccessDeniedError):
        await streams.update_status(stream_id, StreamState.PAUSED)
    with pytest.raises(AccessDeniedError):
        await fixture.transmitter.outbox_administration.delete(False, [])
    assert all(operation.is_read for operation in authorizer.allowed)


async def test_what_the_authorizer_raises_reaches_the_caller_as_it_is():
    class UnauthorizedError(Exception):
        pass

    async def of_the_framework(operation: TransmitterOperation, context: AuthorizationContext) -> None:
        # a coroutine function, and the error of the framework of the application
        await asyncio.sleep(0)
        raise UnauthorizedError(operation.value)

    fixture = new_fixture(transmitter={"authorizer": of_the_framework})
    with pytest.raises(UnauthorizedError, match="stream:read"):
        await fixture.transmitter.stream_administration.streams()
    with pytest.raises(UnauthorizedError, match="outbox:read"):
        await fixture.transmitter.outbox_administration.counts(True)


async def test_what_is_run_as_the_application_ends_with_its_block():
    fixture, authorizer = guarded()
    streams = fixture.transmitter.stream_administration
    with as_system(), as_system():
        assert await streams.streams() == []
    with pytest.raises(AccessDeniedError):
        await streams.streams()
    with pytest.raises(RuntimeError, match="failed"), as_system():
        raise RuntimeError("failed")
    with pytest.raises(AccessDeniedError):
        await streams.streams()
    # a task that was started before is not the application's
    started = asyncio.Event()

    async def another_caller() -> None:
        await started.wait()
        await streams.streams()

    task = asyncio.create_task(another_caller())
    with as_system():
        started.set()
        with pytest.raises(AccessDeniedError):
            await task
    assert len(authorizer.asked) == 3


# what must happen


async def test_everything_is_allowed_where_the_application_names_no_authorizer(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    streams = fixture.transmitter.stream_administration
    assert [stream.stream_id for stream in await streams.streams()] == [stream_id]
    assert await streams.find("unknown") is None
    assert allow_all(TransmitterOperation.STREAM_DELETE, AuthorizationContext(ISSUER)) is None
    assert await OutboxAdministration(fixture.transmitter.outbox, ISSUER).counts(False) == {}
    assert await StreamAdministration(fixture.transmitter).find(stream_id) is not None


async def test_operator_pauses_verifies_and_deletes_a_stream():
    fixture, authorizer = guarded(*TransmitterOperation)
    stream_id = await fixture.poll_stream()
    streams = fixture.transmitter.stream_administration
    status = await streams.update_status(stream_id, StreamState.PAUSED, "maintenance")
    assert (status.status, status.reason) == ("paused", "maintenance")
    # the receiver is told, with the one event a paused stream still gets
    sets = (await fixture.poll(stream_id))["sets"]
    assert len(sets) == 1
    await fixture.poll(stream_id, {"maxEvents": 0, "ack": list(sets)})
    # a stream that has the status already is left as it is, and no event is sent
    again = await streams.update_status(stream_id, StreamState.PAUSED, "another reason")
    assert (again.status, again.reason) == ("paused", "maintenance")
    assert (await fixture.poll(stream_id))["sets"] == {}
    await streams.update_status(stream_id, StreamState.ENABLED)
    await fixture.poll(stream_id, {"maxEvents": 0, "ack": list((await fixture.poll(stream_id))["sets"])})
    # a verification nobody asked for
    await streams.send_verification(stream_id)
    entries = await fixture.transmitter.outbox.of_stream(ISSUER, stream_id, EntryStatus.PENDING)
    assert [entry.event_type for entry in entries] == [EventTypes.SSF_STREAM_VERIFICATION]
    assert await streams.expire_inactive_streams() == []
    await streams.delete_stream(stream_id)
    assert await streams.find(stream_id) is None
    assert await fixture.transmitter.outbox.of_stream(ISSUER, stream_id) == []
    assert (await fixture.call("GET", f"/streams?stream_id={stream_id}")).status == 404
    for call in (
        lambda: streams.delete_stream(stream_id),
        lambda: streams.update_status(stream_id, StreamState.PAUSED),
        lambda: streams.send_verification(stream_id),
    ):
        with pytest.raises(LookupError):
            await call()
    assert {operation for operation, _ in authorizer.asked} == {
        operation for operation in TransmitterOperation if operation.resource == "stream"
    }


async def test_what_the_application_does_itself_is_not_asked_about():
    fixture, authorizer = guarded()
    stream_id = await fixture.poll_stream()
    # the methods of the transmitter an application calls from its own code
    await fixture.transmitter.set_status(stream_id, StreamState.PAUSED)
    await fixture.transmitter.verify_stream(stream_id)
    assert await fixture.transmitter.expire_inactive_streams() == []
    # what a receiver does with its own stream is its authenticator's to decide
    assert (await fixture.call("GET", f"/streams?stream_id={stream_id}")).status == 200
    # and a job of the application that goes through the administration says so
    with as_system():
        await fixture.transmitter.stream_administration.delete_stream(stream_id)
        assert await fixture.transmitter.outbox_administration.counts(False) == {}
    assert authorizer.asked == []


def test_operation_is_an_action_on_a_kind_of_thing():
    assert [operation.value for operation in TransmitterOperation] == [
        "stream:read",
        "stream:status",
        "stream:delete",
        "stream:verify",
        "stream:expire",
        "outbox:read",
        "outbox:retry",
        "outbox:delete",
    ]
    delete = TransmitterOperation.STREAM_DELETE
    assert (delete.resource, delete.action, delete.is_read) == ("stream", "delete", False)
    assert [operation for operation in TransmitterOperation if operation.is_read] == [
        TransmitterOperation.STREAM_READ,
        TransmitterOperation.OUTBOX_READ,
    ]
    assert str(AccessDeniedError(delete)) == "stream:delete is not allowed"
