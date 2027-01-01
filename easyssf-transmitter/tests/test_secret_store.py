"""Where the header a receiver wants on its pushes is kept: a stream has what stands for it, and
the header is asked for right before a push. The tests of ``SsfSecretStore`` in
``SsfSecretStoreTests`` of the Java proof of concept."""

import logging
from datetime import timedelta
from typing import Any

import pytest
from transmitter_support import EVENTS, ISSUER, PUSH_URL, Fixture, new_fixture

from easyssf.core import POLL_URI, PUSH_URI, StreamState, caep
from easyssf.core.subjects import iss_sub
from easyssf.transmitter import EntryStatus, PlainSecretStore, SecretContext

USER = iss_sub(ISSUER, "user-1")
SESSION_REVOKED = caep.Event.of("CaepSessionRevoked", {})
assert SESSION_REVOKED is not None
PUSH = {"method": PUSH_URI, "endpoint_url": PUSH_URL}


class Vault:
    """Keeps secrets by a path a test can read, and fails where a test says so."""

    def __init__(self) -> None:
        self.secrets: dict[str, str] = {}
        self.failing: set[str] = set()
        self.calls: list[tuple[str, SecretContext, str]] = []
        self._version = 0

    def _fail(self, operation: str) -> None:
        if operation in self.failing:
            raise ConnectionError("https://vault.internal:8200 is away, token hvs.s3cr3t")

    async def store(self, context: SecretContext, secret: str) -> str:
        self.calls.append(("store", context, secret))
        self._fail("store")
        self._version += 1
        reference = f"vault:{context.receiver}/{context.stream_id}#{self._version}"
        self.secrets[reference] = secret
        return reference

    async def resolve(self, context: SecretContext, reference: str) -> str | None:
        self.calls.append(("resolve", context, reference))
        self._fail("resolve")
        return self.secrets.get(reference)

    async def delete(self, context: SecretContext, reference: str) -> None:
        self.calls.append(("delete", context, reference))
        self._fail("delete")
        self.secrets.pop(reference, None)


def with_vault(**settings: Any) -> tuple[Fixture, Vault]:
    vault = Vault()
    return new_fixture(transmitter={"secret_store": vault}, **settings), vault


async def reference_of(fixture: Fixture, stream_id: str) -> str:
    stream = await fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert stream is not None and stream.request.delivery is not None
    return stream.request.delivery.authorization_header


async def publish(fixture: Fixture) -> tuple[str, str]:
    (queued,) = (await fixture.transmitter.publish(SESSION_REVOKED, USER)).queued
    await fixture.transmitter.drain()
    return queued


# what must not happen


async def test_set_is_not_pushed_without_the_header_its_receiver_asked_for():
    fixture, vault = with_vault()
    stream_id = await fixture.push_stream(header="Bearer push-secret")
    vault.failing.add("resolve")
    queued = await publish(fixture)
    assert fixture.pusher.pushed == []
    entry = await fixture.transmitter.outbox.find(ISSUER, *queued)
    # tried again later: where secrets are kept may be away for a moment
    assert entry is not None and entry.status is EntryStatus.PENDING and entry.attempts == 1
    # named by its type: the message of a vault may name its address and its token
    assert entry.last_error == "the authorization of the push could not be had: ConnectionError"
    # the secret is gone: not pushed either
    vault.failing.clear()
    vault.secrets.clear()
    fixture.clock.advance(fixture.transmitter._outbox_settings.backoff[0])
    await fixture.transmitter.drain()
    assert fixture.pusher.pushed == []
    entry = await fixture.transmitter.outbox.find(ISSUER, *queued)
    assert entry is not None and entry.attempts == 2
    assert entry.last_error == "the authorization of the push could not be had: it is gone"
    assert await reference_of(fixture, stream_id)


async def test_stream_is_not_created_when_its_secret_cannot_be_put_away():
    fixture, vault = with_vault()
    vault.failing.add("store")
    body = {"delivery": {**PUSH, "authorization_header": "Bearer push-secret"}}
    with pytest.raises(ConnectionError):
        await fixture.call("POST", "/streams", body)
    assert await fixture.transmitter.stream_store.all(ISSUER) == []
    # and the lock of the streams is given back
    vault.failing.clear()
    assert (await fixture.call("POST", "/streams", body)).status == 201


async def test_secret_of_a_stream_that_was_not_created_or_changed_is_removed_again():
    fixture, vault = with_vault()
    streams = fixture.transmitter.stream_store
    save = streams.save

    async def failing(stream: Any) -> None:
        raise RuntimeError("the database is away")

    streams.save = failing  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await fixture.call("POST", "/streams", {"delivery": {**PUSH, "authorization_header": "Bearer push-secret"}})
    # no stream, no secret
    assert vault.secrets == {} and [call[0] for call in vault.calls] == ["store", "delete"]
    streams.save = save  # type: ignore[method-assign]
    stream_id = await fixture.push_stream(header="Bearer first")
    first = await reference_of(fixture, stream_id)
    streams.save = failing  # type: ignore[method-assign]
    with pytest.raises(RuntimeError):
        await fixture.call(
            "PATCH",
            "/streams",
            {"stream_id": stream_id, "delivery": {**PUSH, "authorization_header": "Bearer second"}},
        )
    # the stream stays as it was, with the secret it had
    assert vault.secrets == {first: "Bearer first"}
    streams.save = save  # type: ignore[method-assign]
    assert await reference_of(fixture, stream_id) == first


async def test_secret_that_cannot_be_removed_keeps_no_stream_from_being_deleted(caplog: pytest.LogCaptureFixture):
    fixture, vault = with_vault()
    stream_id = await fixture.push_stream(header="Bearer push-secret")
    vault.failing.add("delete")
    with caplog.at_level(logging.WARNING, logger="easyssf.transmitter"):
        assert (await fixture.call("DELETE", f"/streams?stream_id={stream_id}")).status == 204
    assert await fixture.transmitter.stream_store.find(ISSUER, stream_id) is None
    (warning,) = [record.getMessage() for record in caplog.records if "secret" in record.getMessage()]
    assert warning == f"Could not remove the secret of stream {stream_id} of receiver receiver: ConnectionError"


async def test_store_that_returns_no_reference_is_refused():
    class Forgetful(PlainSecretStore):
        async def store(self, context: SecretContext, secret: str) -> str:
            return ""

    fixture = new_fixture(transmitter={"secret_store": Forgetful()})
    with pytest.raises(ValueError, match="reference"):
        await fixture.call("POST", "/streams", {"delivery": {**PUSH, "authorization_header": "Bearer push-secret"}})
    assert await fixture.transmitter.stream_store.all(ISSUER) == []


def test_secret_belongs_to_a_stream_of_a_receiver_of_a_transmitter():
    for context in (("", "receiver", "s1"), (ISSUER, "", "s1"), (ISSUER, "receiver", "")):
        with pytest.raises(ValueError, match="must not be empty"):
            SecretContext(*context)


# what must happen


async def test_stream_is_kept_with_what_stands_for_the_header_and_pushed_with_the_header():
    fixture, vault = with_vault()
    stream_id = await fixture.push_stream(header="Bearer push-secret")
    context = SecretContext(ISSUER, "receiver", stream_id)
    reference = await reference_of(fixture, stream_id)
    assert reference == f"vault:receiver/{stream_id}#1" and vault.secrets == {reference: "Bearer push-secret"}
    # a receiver that reads its stream is shown neither
    shown = await fixture.json("GET", f"/streams?stream_id={stream_id}")
    assert shown["delivery"] == PUSH
    await publish(fixture)
    ((url, header, _),) = fixture.pusher.pushed
    assert (url, header) == (PUSH_URL, "Bearer push-secret")
    assert vault.calls == [("store", context, "Bearer push-secret"), ("resolve", context, reference)]


async def test_header_is_replaced_kept_or_dropped_as_a_change_of_the_stream_says():
    fixture, vault = with_vault()
    stream_id = await fixture.push_stream(header="Bearer first")
    first = await reference_of(fixture, stream_id)
    # a change that names no delivery keeps the delivery, with what stands for its header
    await fixture.json("PATCH", "/streams", {"stream_id": stream_id, "description": "changed"})
    assert await reference_of(fixture, stream_id) == first and vault.secrets == {first: "Bearer first"}
    # one that names a delivery brings its header: the one before is not needed any more
    changed = {"stream_id": stream_id, "delivery": {**PUSH, "authorization_header": "Bearer second"}}
    await fixture.json("PATCH", "/streams", changed)
    second = await reference_of(fixture, stream_id)
    assert second != first and vault.secrets == {second: "Bearer second"}
    await publish(fixture)
    assert fixture.pusher.pushed[-1][1] == "Bearer second"
    # or none
    await fixture.json("PUT", "/streams", {"stream_id": stream_id, "delivery": PUSH, "events_requested": EVENTS})
    assert await reference_of(fixture, stream_id) == "" and vault.secrets == {}
    await publish(fixture)
    assert fixture.pusher.pushed[-1][1] == ""


async def test_secret_goes_with_its_stream():
    fixture, vault = with_vault(inactivity_timeout=timedelta(minutes=1), inactivity_action="delete")
    stream_id = await fixture.push_stream(header="Bearer first")
    # a stream that is polled from now on has no header
    await fixture.json("PUT", "/streams", {"stream_id": stream_id, "delivery": {"method": POLL_URI}})
    assert vault.secrets == {}
    await fixture.json("PUT", "/streams", {"stream_id": stream_id, "delivery": {**PUSH, "authorization_header": "b"}})
    assert len(vault.secrets) == 1
    assert (await fixture.call("DELETE", f"/streams?stream_id={stream_id}")).status == 204
    assert vault.secrets == {}
    # deleted by whoever operates the transmitter, and by the transmitter itself
    operated = await fixture.push_stream(header="Bearer second")
    await fixture.transmitter.stream_administration.delete_stream(operated)
    assert vault.secrets == {}
    await fixture.push_stream(header="Bearer third")
    fixture.clock.advance(timedelta(minutes=1))
    assert len(await fixture.transmitter.expire_inactive_streams()) == 1
    assert vault.secrets == {}


async def test_secret_stays_with_the_stream_in_clear_text_by_default(fixture: Fixture):
    stream_id = await fixture.push_stream(header="Bearer push-secret")
    assert await reference_of(fixture, stream_id) == "Bearer push-secret"
    # the same header again is the same reference: nothing is removed
    changed = {"stream_id": stream_id, "delivery": {**PUSH, "authorization_header": "Bearer push-secret"}}
    await fixture.json("PATCH", "/streams", changed)
    await publish(fixture)
    assert fixture.pusher.pushed[-1][1] == "Bearer push-secret"
    await fixture.transmitter.set_status(stream_id, StreamState.PAUSED)
    plain, context = PlainSecretStore(), SecretContext(ISSUER, "receiver", stream_id)
    assert await plain.store(context, "s") == "s" and await plain.resolve(context, "s") == "s"
    assert await plain.delete(context, "s") is None
