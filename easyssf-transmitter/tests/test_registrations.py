"""What a transmitter knows of a receiver, verification after creation, and receivers that went
quiet."""

import json
from datetime import timedelta

import pytest
from transmitter_support import ISSUER, PUSH_URL, READ_TOKEN, new_fixture

from easyssf.core import POLL_URI, PUSH_URI, DeliveryMethod, EventToken, EventTypes, StreamEvent, StreamState, caep
from easyssf.core.subjects import iss_sub
from easyssf.testing.keys import claims_of
from easyssf.transmitter import (
    EntryStatus,
    InMemoryReceiverRegistrationStore,
    ReceiverAccess,
    ReceiverRegistration,
    TransmitterSettings,
)

ALICE = iss_sub("https://idp.example", "alice")
SESSION_REVOKED = caep.Event.of("CaepSessionRevoked")
assert SESSION_REVOKED is not None
PUSH = {"method": PUSH_URI, "endpoint_url": PUSH_URL}


def events_of(sets: dict[str, str]) -> list[str]:
    return [next(iter(EventToken.parse(claims_of(encoded)).events)) for encoded in sets.values()]


# what a registration keeps a receiver from


async def test_receiver_gets_only_the_events_and_delivery_methods_of_its_registration():
    limited = ReceiverRegistration(
        "receiver", events=["CaepSessionRevoked", "RiscAccountDisabled"], delivery_methods=[DeliveryMethod.POLL]
    )
    fixture = new_fixture(registrations=[limited])
    refused = await fixture.call("POST", "/streams", {"delivery": PUSH})
    assert refused.status == 400 and "delivery.method" in json.loads(refused.body)["description"]
    stream = await fixture.create({"events_requested": ["CaepSessionRevoked", "CaepCredentialChange"]})
    # out of the ones the transmitter supports
    assert stream["events_supported"] == [EventTypes.CAEP_SESSION_REVOKED]
    assert stream["events_delivered"] == [EventTypes.CAEP_SESSION_REVOKED]
    assert fixture.transmitter.publish(caep.Event.of("CaepCredentialChange"), ALICE).queued == ()  # type: ignore[arg-type]
    # a receiver that is not registered gets what the transmitter offers to everybody
    other = await fixture.create({"delivery": PUSH}, token="other-token")
    assert len(other["events_supported"]) == 2


async def test_receiver_is_pushed_to_where_its_registration_says_only():
    registered = ReceiverRegistration("receiver", push_endpoint_patterns=["https://app.example/ssf/*"])
    fixture = new_fixture(registrations=[registered])
    elsewhere = {"method": PUSH_URI, "endpoint_url": "https://elsewhere.example/ssf/push"}
    refused = await fixture.call("POST", "/streams", {"delivery": elsewhere})
    assert refused.status == 400 and "delivery.endpoint_url" in json.loads(refused.body)["description"]
    # a path that fits the pattern and names another place fits none
    assert not registered.may_be_pushed_to("https://app.example/ssf/../admin")
    assert not registered.may_be_pushed_to("https://app.example/ssf/..%5cadmin")
    assert registered.may_be_pushed_to("https://app.example/ssf/push.v2")
    stream_id = (await fixture.create({"delivery": PUSH}))["stream_id"]
    # and again right before every push: the registration may have changed
    jti = fixture.transmitter.publish(SESSION_REVOKED, ALICE).queued[0][1]
    fixture.transmitter.registrations.save(
        ISSUER, ReceiverRegistration("receiver", push_endpoint_patterns=["https://moved.example/*"])
    )
    assert await fixture.transmitter.drain() == 0 and fixture.pusher.pushed == []
    entry = fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.status is EntryStatus.DEAD_LETTER
    assert "not allowed" in entry.last_error


async def test_registration_says_the_most_a_receiver_may_do_whatever_its_credentials_allow():
    fixture = new_fixture(registrations=[ReceiverRegistration("receiver", access=ReceiverAccess.READ)])
    assert (await fixture.call("POST", "/streams", {})).status == 403
    assert await fixture.json("GET", "/streams") == []
    # it does not give a receiver more than its credentials do
    fixture.transmitter.registrations.save(ISSUER, ReceiverRegistration("reader", access=ReceiverAccess.MANAGE))
    assert (await fixture.call("POST", "/streams", {}, token=READ_TOKEN)).status == 403


def test_registration_is_of_one_transmitter_and_a_client_is_one_receiver():
    store = InMemoryReceiverRegistrationStore()
    store.save(ISSUER, ReceiverRegistration("acme", client_id="acme-client", events=["CaepSessionRevoked"]))
    found = store.find_by_client_id(ISSUER + "/", "acme-client")
    assert found is not None and found.name == "acme" and found.events == (EventTypes.CAEP_SESSION_REVOKED,)
    assert store.find("https://idp.example/t2", "acme") is None
    assert store.find_by_client_id("https://idp.example/t2", "acme-client") is None
    with pytest.raises(ValueError, match="acme-client"):
        store.save(ISSUER, ReceiverRegistration("other", client_id="acme-client"))
    with pytest.raises(ValueError):
        ReceiverRegistration(" ")
    assert [registration.name for registration in store.all(ISSUER)] == ["acme"]
    assert store.delete(ISSUER, "acme") and not store.delete(ISSUER, "acme")


# what a registration gives a receiver


async def test_registration_gives_a_receiver_an_audience_a_status_and_a_verification_interval_of_its_own():
    registered = ReceiverRegistration(
        "receiver",
        audience=["https://app.example"],
        default_stream_status=StreamState.PAUSED,
        min_verification_interval=timedelta(0),
    )
    fixture = new_fixture(registrations=[registered])
    stream = await fixture.create({})
    stream_id = stream["stream_id"]
    assert stream["aud"] == ["https://app.example"]
    assert "min_verification_interval" not in stream, "no limit for this receiver"
    # a new stream is looked at before it is delivered to: what is published meanwhile is kept
    assert (await fixture.json("GET", f"/status?stream_id={stream_id}"))["status"] == "paused"
    fixture.transmitter.publish(SESSION_REVOKED, ALICE)
    for state in ("one", "two"):
        assert (await fixture.call("POST", "/verify", {"stream_id": stream_id, "state": state})).status == 204
    assert (await fixture.poll(stream_id))["sets"] == {}
    fixture.transmitter.set_status(stream_id, StreamState.ENABLED)
    sets = (await fixture.poll(stream_id))["sets"]
    assert len(sets) == 4, "the event, the two verifications and the stream updated event"
    assert all(EventToken.parse(claims_of(encoded)).audience == ["https://app.example"] for encoded in sets.values())


async def test_verification_event_is_sent_whatever_the_status_where_the_registration_says_so():
    # going by SSF 1.0, section 8.1.4, as Keycloak does; by default a verification follows the status
    fixture = new_fixture(registrations=[ReceiverRegistration("receiver", verification_regardless_of_status=True)])
    stream_id = await fixture.poll_stream()
    for status in ("paused", "disabled"):
        await fixture.json("POST", "/status", {"stream_id": stream_id, "status": status})
        fixture.clock.advance(timedelta(minutes=2))
        assert (await fixture.call("POST", "/verify", {"stream_id": stream_id, "state": status})).status == 204
        sets = (await fixture.poll(stream_id))["sets"]
        (verification,) = [StreamEvent.in_token(EventToken.parse(claims_of(encoded)))[0] for encoded in sets.values()]
        assert verification.state == status
        await fixture.poll(stream_id, {"maxEvents": 0, "ack": list(sets)})


async def test_stream_gets_a_verification_event_when_it_was_created_where_the_transmitter_says_so():
    # nobody asked for it, so it has no state and does not count for the interval
    fixture = new_fixture(verify_stream_after_creation=True)
    polled = (await fixture.create({}))["stream_id"]
    sets = (await fixture.poll(polled))["sets"]
    (verification,) = [StreamEvent.in_token(EventToken.parse(claims_of(encoded)))[0] for encoded in sets.values()]
    assert verification.is_verification and "state" not in verification.payload
    assert (await fixture.call("POST", "/verify", {"stream_id": polled, "state": "asked"})).status == 204

    # a pushed stream gets it after a moment, so that it does not arrive before the answer
    pushed = (await fixture.create({"delivery": PUSH}, token="other-token"))["stream_id"]
    assert await fixture.transmitter.drain() == 0 and fixture.pusher.pushed == []
    # an event published within that time is pushed first
    first = fixture.transmitter.publish(SESSION_REVOKED, ALICE).queued
    await fixture.transmitter.drain()
    assert [claims_of(pushed_set)["jti"] for _, _, pushed_set in fixture.pusher.pushed] == [
        jti for stream, jti in first if stream == pushed
    ]
    fixture.clock.advance(timedelta(milliseconds=1600))
    assert await fixture.transmitter.drain() == 1
    assert events_of({"x": fixture.pusher.pushed[-1][2]}) == [EventTypes.SSF_STREAM_VERIFICATION]


async def test_registration_decides_about_the_verification_after_creation_for_its_receiver():
    fixture = new_fixture(
        verify_stream_after_creation=True,
        registrations=[ReceiverRegistration("receiver", verify_stream_after_creation=False)],
    )
    assert (await fixture.poll((await fixture.create({}))["stream_id"]))["sets"] == {}
    assert (
        len(
            (await fixture.poll((await fixture.create({}, token="other-token"))["stream_id"], token="other-token"))[
                "sets"
            ]
        )
        == 1
    )


# receivers that went quiet


@pytest.mark.parametrize(("action", "status"), [("pause", "paused"), ("disable", "disabled"), ("delete", None)])
async def test_stream_of_a_receiver_that_went_quiet_is_paused_disabled_or_deleted(action: str, status: str | None):
    fixture = new_fixture(inactivity_timeout=timedelta(hours=1), inactivity_action=action)
    stream = await fixture.create({})
    stream_id = stream["stream_id"]
    # SSF 1.0, section 8.1.1: the stream tells its receiver how long it may stay away
    assert stream["inactivity_timeout"] == 3600
    fixture.clock.advance(timedelta(minutes=50))
    assert fixture.transmitter.expire_inactive_streams() == []
    # activity is a request of the receiver for the stream: a poll, or a call to the API
    await fixture.poll(stream_id)
    fixture.clock.advance(timedelta(minutes=50))
    assert fixture.transmitter.expire_inactive_streams() == []
    fixture.clock.advance(timedelta(minutes=11))
    assert fixture.transmitter.expire_inactive_streams() == [stream_id]
    kept = fixture.transmitter.stream_store.find(ISSUER, stream_id)
    if status is None:
        assert kept is None
        return
    assert kept is not None and kept.status == status
    # the receiver is told with a stream updated event, and nothing happens a second time
    assert fixture.transmitter.expire_inactive_streams() == []
    sets = (await fixture.poll(stream_id))["sets"]
    assert events_of(sets) == [EventTypes.SSF_STREAM_UPDATED]


async def test_receiver_is_noted_as_seen_at_most_once_in_a_tenth_of_the_timeout():
    fixture = new_fixture(inactivity_timeout=timedelta(hours=1))
    stream_id = (await fixture.create({}))["stream_id"]
    created = fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert created is not None and created.last_activity_at is not None
    fixture.clock.advance(timedelta(minutes=5))
    await fixture.poll(stream_id)
    seen = fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert seen is not None and seen.last_activity_at == created.last_activity_at, "written again within six minutes"
    fixture.clock.advance(timedelta(minutes=2))
    await fixture.poll(stream_id)
    later = fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert later is not None and later.last_activity_at == fixture.clock()


async def test_registration_gives_a_receiver_a_timeout_of_its_own_and_nothing_expires_without_one():
    patient = ReceiverRegistration("receiver", inactivity_timeout=timedelta(0))
    fixture = new_fixture(inactivity_timeout=timedelta(hours=1), registrations=[patient])
    stream = await fixture.create({})
    assert "inactivity_timeout" not in stream
    fixture.clock.advance(timedelta(days=30))
    assert fixture.transmitter.expire_inactive_streams() == []
    # and one for a transmitter that has none for all receivers
    hasty = ReceiverRegistration("receiver", inactivity_timeout=timedelta(minutes=10))
    other = new_fixture(registrations=[hasty])
    stream_id = (await other.create({}))["stream_id"]
    await other.create({"delivery": {"method": POLL_URI}}, token="other-token")
    other.clock.advance(timedelta(minutes=11))
    assert other.transmitter.expire_inactive_streams() == [stream_id]
    with pytest.raises(ValueError, match="inactivity_action"):
        TransmitterSettings(ISSUER, inactivity_action="ignore")
