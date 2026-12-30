"""What a transmitter knows of a receiver, verification after creation, and receivers that went
quiet."""

import json
from datetime import timedelta

import pytest
from transmitter_support import ISSUER, PUSH_URL, READ_TOKEN, new_fixture

from easyssf.core import (
    POLL_URI,
    PUSH_URI,
    DeliveryMethod,
    EventFamily,
    EventToken,
    EventTypes,
    StreamEvent,
    StreamState,
    caep,
    event_types,
)
from easyssf.core.subjects import iss_sub
from easyssf.testing.keys import claims_of
from easyssf.transmitter import (
    EntryStatus,
    InMemoryReceiverRegistrationStore,
    ReceiverAccess,
    ReceiverRegistration,
    TransmitterSettings,
    validate_push_endpoint_patterns,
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
    assert (await fixture.transmitter.publish(caep.Event.of("CaepCredentialChange"), ALICE)).queued == ()  # type: ignore[arg-type]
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
    jti = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    await fixture.transmitter.registrations.save(
        ISSUER, ReceiverRegistration("receiver", push_endpoint_patterns=["https://moved.example/*"])
    )
    assert await fixture.transmitter.drain() == 0 and fixture.pusher.pushed == []
    entry = await fixture.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert entry is not None and entry.status is EntryStatus.DEAD_LETTER
    assert "not allowed" in entry.last_error


async def test_registration_says_the_most_a_receiver_may_do_whatever_its_credentials_allow():
    fixture = new_fixture(registrations=[ReceiverRegistration("receiver", access=ReceiverAccess.READ)])
    assert (await fixture.call("POST", "/streams", {})).status == 403
    assert await fixture.json("GET", "/streams") == []
    # it does not give a receiver more than its credentials do
    await fixture.transmitter.registrations.save(ISSUER, ReceiverRegistration("reader", access=ReceiverAccess.MANAGE))
    assert (await fixture.call("POST", "/streams", {}, token=READ_TOKEN)).status == 403


async def test_registration_is_of_one_transmitter_and_a_client_is_one_receiver():
    store = InMemoryReceiverRegistrationStore()
    await store.save(ISSUER, ReceiverRegistration("acme", client_id="acme-client", events=["CaepSessionRevoked"]))
    found = await store.find_by_client_id(ISSUER + "/", "acme-client")
    assert found is not None and found.name == "acme" and found.events == (EventTypes.CAEP_SESSION_REVOKED,)
    assert await store.find("https://idp.example/t2", "acme") is None
    assert await store.find_by_client_id("https://idp.example/t2", "acme-client") is None
    with pytest.raises(ValueError, match="acme-client"):
        await store.save(ISSUER, ReceiverRegistration("other", client_id="acme-client"))
    with pytest.raises(ValueError):
        ReceiverRegistration(" ")
    assert [registration.name for registration in await store.all(ISSUER)] == ["acme"]
    assert await store.delete(ISSUER, "acme") and not await store.delete(ISSUER, "acme")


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
    await fixture.transmitter.publish(SESSION_REVOKED, ALICE)
    for state in ("one", "two"):
        assert (await fixture.call("POST", "/verify", {"stream_id": stream_id, "state": state})).status == 204
    assert (await fixture.poll(stream_id))["sets"] == {}
    await fixture.transmitter.set_status(stream_id, StreamState.ENABLED)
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
    first = (await fixture.transmitter.publish(SESSION_REVOKED, ALICE)).queued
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
    assert await fixture.transmitter.expire_inactive_streams() == []
    # activity is a request of the receiver for the stream: a poll, or a call to the API
    await fixture.poll(stream_id)
    fixture.clock.advance(timedelta(minutes=50))
    assert await fixture.transmitter.expire_inactive_streams() == []
    fixture.clock.advance(timedelta(minutes=11))
    assert await fixture.transmitter.expire_inactive_streams() == [stream_id]
    kept = await fixture.transmitter.stream_store.find(ISSUER, stream_id)
    if status is None:
        assert kept is None
        return
    assert kept is not None and kept.status == status
    # the receiver is told with a stream updated event, and nothing happens a second time
    assert await fixture.transmitter.expire_inactive_streams() == []
    sets = (await fixture.poll(stream_id))["sets"]
    assert events_of(sets) == [EventTypes.SSF_STREAM_UPDATED]


async def test_receiver_is_noted_as_seen_at_most_once_in_a_tenth_of_the_timeout():
    fixture = new_fixture(inactivity_timeout=timedelta(hours=1))
    stream_id = (await fixture.create({}))["stream_id"]
    created = await fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert created is not None and created.last_activity_at is not None
    fixture.clock.advance(timedelta(minutes=5))
    await fixture.poll(stream_id)
    seen = await fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert seen is not None and seen.last_activity_at == created.last_activity_at, "written again within six minutes"
    fixture.clock.advance(timedelta(minutes=2))
    await fixture.poll(stream_id)
    later = await fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert later is not None and later.last_activity_at == fixture.clock()


async def test_registration_gives_a_receiver_a_timeout_of_its_own_and_nothing_expires_without_one():
    patient = ReceiverRegistration("receiver", inactivity_timeout=timedelta(0))
    fixture = new_fixture(inactivity_timeout=timedelta(hours=1), registrations=[patient])
    stream = await fixture.create({})
    assert "inactivity_timeout" not in stream
    fixture.clock.advance(timedelta(days=30))
    assert await fixture.transmitter.expire_inactive_streams() == []
    # and one for a transmitter that has none for all receivers
    hasty = ReceiverRegistration("receiver", inactivity_timeout=timedelta(minutes=10))
    other = new_fixture(registrations=[hasty])
    stream_id = (await other.create({}))["stream_id"]
    await other.create({"delivery": {"method": POLL_URI}}, token="other-token")
    other.clock.advance(timedelta(minutes=11))
    assert await other.transmitter.expire_inactive_streams() == [stream_id]
    with pytest.raises(ValueError, match="inactivity_action"):
        TransmitterSettings(ISSUER, inactivity_action="ignore")


@pytest.mark.parametrize(
    "pattern",
    [
        "*",
        "https://*.example/push",
        "https://receiver.example*",
        "https://receiver.example/*/push",
        "receiver.example/push",
        "/push",
        "https://receiver.example",
        "https://user@receiver.example/push",
        "https://receiver.example/push#here",
        "https://receiver.example:port/push",
        "https://receiver.example/pu sh",
        # a prefix is the path an endpoint begins with, which has no query
        "https://receiver.example/push?tenant=*",
        "https://receiver.example/push?*",
        # a path no push endpoint may use fits nothing
        "https://receiver.example/ssf/.",
        "https://receiver.example/ssf/../*",
        "https://receiver.example/ssf/a%5Cb",
        "https://receiver.example/ssf/a%5cb*",
        "",
    ],
)
def test_pattern_is_a_url_with_at_most_one_star_at_its_end(pattern: str):
    with pytest.raises(ValueError):
        ReceiverRegistration("acme", push_endpoint_patterns=[pattern])
    with pytest.raises(ValueError):
        validate_push_endpoint_patterns([pattern])
    with pytest.raises(ValueError):
        TransmitterSettings(ISSUER, insecure_push_endpoint_urls=[pattern])


@pytest.mark.parametrize(
    "endpoint",
    [
        "https://receiver.example.evil.example/ssf/push",  # another host that begins like it
        "https://evil.example/https://receiver.example/ssf/push",
        "https://receiver.example:8443/ssf/push",  # another port
        "http://receiver.example/ssf/push",  # another scheme
        "https://receiver.example/ssfx",  # the prefix is /ssf/
        "https://receiver.example/other?next=/ssf/push",
        "https://user@receiver.example/ssf/push",
        "https://receiver.example/ssf/push#here",
        "https://receiver.example/ssf/../admin",
        "https://receiver.example/exact?tenant=2",
        "https://receiver.example/exactly",
        "https://receiver.example/EXACT?tenant=1",
        "receiver.example/ssf/push",
        "https://receiver.example:port/ssf/push",
    ],
)
def test_push_endpoint_that_fits_no_pattern_is_refused(endpoint: str):
    registration = ReceiverRegistration(
        "acme", push_endpoint_patterns=["https://receiver.example/ssf/*", "https://receiver.example/exact?tenant=1"]
    )
    assert not registration.may_be_pushed_to(endpoint)


def test_push_endpoint_that_fits_a_pattern_is_allowed():
    registration = ReceiverRegistration(
        "acme",
        push_endpoint_patterns=[
            "https://receiver.example/ssf/*",
            "https://receiver.example/exact?tenant=1",
            "https://receiver.example/.*",
            "http://*",
        ],
    )
    for endpoint in (
        "https://receiver.example/ssf/push",
        "https://RECEIVER.example:443/ssf/push?tenant=7",  # the query is whatever the receiver chose
        "https://receiver.example/ssf/",
        "https://receiver.example/exact?tenant=1",
        # a prefix that ends with a dot still stands for names such as .well-known
        "https://receiver.example/.well-known/push",
        "http://anywhere.example:8080/push",
    ):
        assert registration.may_be_pushed_to(endpoint), endpoint
    # what fnmatch would take for wildcards is text
    literal = ReceiverRegistration("acme", push_endpoint_patterns=["https://receiver.example/p?sh", "https://[::1]/*"])
    assert not literal.may_be_pushed_to("https://receiver.example/push")
    assert literal.may_be_pushed_to("https://[::1]/push")
    # no patterns: any URL the policy of the transmitter takes
    assert ReceiverRegistration("acme").may_be_pushed_to("https://anywhere.example/push")


def test_name_of_an_event_family_stands_for_its_event_types_in_what_a_transmitter_supports_and_a_receiver_gets():
    settings = TransmitterSettings(ISSUER, events_supported=["risc", "CaepSessionRevoked"])
    assert settings.events_supported == (*event_types.of_family(EventFamily.RISC), EventTypes.CAEP_SESSION_REVOKED)
    registration = ReceiverRegistration("acme", events=["caep"])
    assert registration.events == tuple(event_types.of_family(EventFamily.CAEP))
    EventFamily.register("transmitter-empty", "urn:transmitter:empty:")
    with pytest.raises(ValueError, match="transmitter-empty"):
        TransmitterSettings(ISSUER, events_supported=["transmitter-empty"])


async def test_name_of_an_event_family_is_no_event_type_a_receiver_asks_for():
    fixture = new_fixture()
    stream = await fixture.create({"events_requested": ["caep", "CaepSessionRevoked"]})
    assert stream["events_requested"] == ["caep", EventTypes.CAEP_SESSION_REVOKED]
    assert stream["events_delivered"] == [EventTypes.CAEP_SESSION_REVOKED]
