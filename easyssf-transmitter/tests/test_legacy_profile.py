"""The legacy profile of the drafts before SSF 1.0 (SSE with CAEP events), for the receivers that
never moved on. The tests of ``SsfLegacyProfileTests`` of the Java proof of concept."""

from typing import Any

from transmitter_support import OTHER_TOKEN, PUSH_URL, TOKEN, Fixture, new_fixture

from easyssf.core import Claims, DeliveryMethod, Profile, caep
from easyssf.core.subjects import complex_subject, email, iss_sub, opaque
from easyssf.testing.keys import claims_of
from easyssf.transmitter import SSE_WELL_KNOWN_PATH, ReceiverRegistration

ISSUER = "https://transmitter.example/tenants/one"
LEGACY_METADATA = "https://transmitter.example/.well-known/sse-configuration/tenants/one"
LEGACY_POLL = DeliveryMethod.POLL.legacy_uri
LEGACY_PUSH = DeliveryMethod.PUSH.legacy_uri
SESSION_REVOKED = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
CREDENTIAL_CHANGE = "https://schemas.openid.net/secevent/caep/event-type/credential-change"


def transmitter(*profiles: Profile) -> Fixture:
    """A transmitter whose receiver ``receiver`` is registered with the legacy profile, and whose
    receiver ``other`` is not registered at all."""
    return new_fixture(
        issuer=ISSUER,
        profiles=profiles,
        registrations=[ReceiverRegistration("receiver", profile=Profile.SSE_CAEP)],
    )


def event(alias: str, payload: dict[str, Any]) -> caep.Event:
    made = caep.Event.of(alias, payload)
    assert made is not None
    return made


async def call(fixture: Fixture, method: str, path: str, body: Any = None, token: str = TOKEN) -> Any:
    return await fixture.call(method, path, body, token=token, url=ISSUER + path)


async def created(fixture: Fixture, body: Any, token: str = TOKEN) -> Claims:
    import json

    response = await call(fixture, "POST", "/streams", body, token)
    assert response.status == 201, response.body
    return json.loads(response.body)  # type: ignore[no-any-return]


async def polled(fixture: Fixture, stream: Claims, token: str = TOKEN) -> list[Claims]:
    import json

    response = await call(fixture, "POST", f"/poll/{stream['stream_id']}", {}, token)
    assert response.status == 200, response.body
    return [claims_of(encoded) for encoded in json.loads(response.body)["sets"].values()]


# a transmitter that does not speak it


async def test_transmitter_that_does_not_speak_the_legacy_profile_has_nothing_of_it():
    current = transmitter(Profile.SSF_1_0)
    assert not current.endpoints.handles(LEGACY_METADATA)
    assert not current.endpoints.permits_cross_origin(LEGACY_METADATA)
    assert (await current.call("GET", "", token=None, url=LEGACY_METADATA)).status == 404
    assert current.transmitter.sse_metadata is None
    # also not for a receiver that is registered with it
    refused = await call(current, "POST", "/streams", {"delivery": {"method": LEGACY_POLL}})
    assert refused.status == 400


async def test_transmitter_that_does_not_speak_the_legacy_profile_sends_no_set_in_its_shape():
    # the registration of a receiver may say the drafts where the transmitter does not speak
    # them. Its SETs are the ones of SSF 1.0: a SET without sub_id is one of the drafts and
    # nothing a transmitter of SSF 1.0 sends
    current = transmitter(Profile.SSF_1_0)
    stream = await created(current, {"delivery": {"method": DeliveryMethod.POLL.uri}})
    await current.transmitter.publish(
        event("CaepSessionRevoked", {"event_timestamp": 1798000000}), email("alice@example.com")
    )
    (claims,) = await polled(current, stream)
    assert "sub_id" in claims and "txn" in claims
    assert "subject" not in claims["events"][SESSION_REVOKED]


async def test_receiver_of_ssf_does_not_get_the_names_of_the_drafts():
    fixture = transmitter(Profile.SSF_1_0, Profile.SSE_CAEP)
    refused = await call(fixture, "POST", "/streams", {"delivery": {"method": LEGACY_POLL}}, OTHER_TOKEN)
    assert refused.status == 400
    assert b"urn:ietf:rfc:8936" in refused.body


# a transmitter that speaks it


async def test_legacy_metadata_is_the_metadata_without_what_the_drafts_did_not_have():
    import json

    fixture = transmitter(Profile.SSF_1_0, Profile.SSE_CAEP)
    assert fixture.transmitter.settings.sse_metadata_url == LEGACY_METADATA
    assert LEGACY_METADATA.endswith(SSE_WELL_KNOWN_PATH + "/tenants/one")
    assert fixture.endpoints.handles(LEGACY_METADATA) and fixture.endpoints.permits_cross_origin(LEGACY_METADATA)
    response = await fixture.call("GET", "", token=None, url=LEGACY_METADATA)
    assert response.status == 200
    legacy = json.loads(response.body)
    for member in ("spec_version", "status_endpoint", "authorization_schemes", "default_subjects"):
        assert member not in legacy
    assert legacy["issuer"] == ISSUER
    assert legacy["jwks_uri"] == ISSUER + "/jwks"
    assert legacy["configuration_endpoint"] == ISSUER + "/streams"
    assert legacy["verification_endpoint"] == ISSUER + "/verify"
    assert legacy["delivery_methods_supported"] == [
        "https://schemas.openid.net/secevent/risc/delivery-method/push",
        "https://schemas.openid.net/secevent/risc/delivery-method/poll",
    ]
    # and the metadata of SSF 1.0 is what it was
    current = fixture.transmitter.metadata
    for member in ("spec_version", "status_endpoint", "authorization_schemes", "default_subjects"):
        assert member in current
    assert current["delivery_methods_supported"] == ["urn:ietf:rfc:8935", "urn:ietf:rfc:8936"]
    # anything else that is well known is nothing of the transmitter
    assert not fixture.endpoints.handles("https://transmitter.example/.well-known/openid-configuration/tenants/one")


async def test_legacy_receiver_gets_its_stream_and_its_sets_in_the_shape_of_the_drafts():
    fixture = transmitter(Profile.SSF_1_0, Profile.SSE_CAEP)
    # a receiver of the drafts sends what it thinks is its to say; iss and aud are the
    # transmitter's all the same
    legacy_stream = await created(
        fixture,
        {
            "iss": "https://somebody.example",
            "aud": "somebody",
            "format": "iss_sub",
            "delivery": {"method": LEGACY_POLL},
        },
    )
    assert legacy_stream["iss"] == ISSUER and legacy_stream["aud"] in ("receiver", ["receiver"])
    # the name it used is the name it gets back, also when it reads the stream again
    assert legacy_stream["delivery"]["method"] == LEGACY_POLL
    assert legacy_stream["delivery"]["endpoint_url"] == f"{ISSUER}/poll/{legacy_stream['stream_id']}"
    current_stream = await created(fixture, {"delivery": {"method": DeliveryMethod.POLL.uri}}, OTHER_TOKEN)
    assert current_stream["delivery"]["method"] == DeliveryMethod.POLL.uri

    user_and_session = complex_subject(iss_sub("https://idp.example", "alice"), opaque("sid-1"))
    await fixture.transmitter.publish(event("CaepSessionRevoked", {"event_timestamp": 1798000000}), user_and_session)
    await fixture.transmitter.publish(
        event("CaepCredentialChange", {"credential_type": "password", "change_type": "update"}),
        email("alice@example.com"),
    )

    legacy = await polled(fixture, legacy_stream)
    assert len(legacy) == 2
    for claims in legacy:
        assert "sub_id" not in claims and "txn" not in claims
        assert claims["iss"] == ISSUER and claims["jti"]
    revoked = legacy[0]["events"][SESSION_REVOKED]
    assert revoked["event_timestamp"] == 1798000000
    # the members of a complex subject, side by side
    assert set(revoked["subject"]) == {"user", "session"}
    assert revoked["subject"]["session"] == {"format": "opaque", "id": "sid-1"}
    changed = legacy[1]["events"][CREDENTIAL_CHANGE]
    assert changed["credential_type"] == "password"
    # a simple subject is the user
    assert changed["subject"] == {"user": {"format": "email", "email": "alice@example.com"}}

    # the receiver of SSF 1.0 got the same events as SSF 1.0 has them
    current = await polled(fixture, current_stream, OTHER_TOKEN)
    assert len(current) == 2
    assert "sub_id" in current[0] and "txn" in current[0]
    assert "subject" not in current[0]["events"][SESSION_REVOKED]


async def test_legacy_receiver_that_asks_to_be_pushed_to_is_pushed_to():
    fixture = transmitter(Profile.SSF_1_0, Profile.SSE_CAEP)
    stream = await created(fixture, {"delivery": {"method": LEGACY_PUSH, "endpoint_url": PUSH_URL}})
    assert stream["delivery"]["method"] == LEGACY_PUSH
    found = await fixture.transmitter.stream_store.find(ISSUER, stream["stream_id"])
    assert found is not None and found.is_push
    await fixture.transmitter.publish(
        event("CaepSessionRevoked", {"event_timestamp": 1798000000}), email("alice@example.com")
    )
    # pushed, not left for a poll nobody makes
    assert await fixture.transmitter.drain() == 1
    assert [endpoint for endpoint, _, _ in fixture.pusher.pushed] == [PUSH_URL]
    pushed = claims_of(fixture.pusher.pushed[0][2])
    assert "sub_id" not in pushed and pushed["events"][SESSION_REVOKED]["subject"]["user"]["format"] == "email"
    assert (await call(fixture, "POST", f"/poll/{stream['stream_id']}", {})).status == 404


async def test_legacy_receiver_gets_the_events_about_its_stream_in_the_shape_of_the_drafts():
    fixture = transmitter(Profile.SSF_1_0, Profile.SSE_CAEP)
    stream = await created(fixture, {"delivery": {"method": LEGACY_POLL}})
    assert (await call(fixture, "POST", "/verify", {"stream_id": stream["stream_id"], "state": "s"})).status == 204
    (claims,) = await polled(fixture, stream)
    (verification,) = claims["events"].values()
    assert "sub_id" not in claims
    assert verification == {"state": "s", "subject": {"user": {"format": "opaque", "id": stream["stream_id"]}}}


async def test_registration_keeps_its_profile_where_it_is_kept():
    fixture = transmitter(Profile.SSF_1_0, Profile.SSE_CAEP)
    kept = await fixture.transmitter.receiver_registration("receiver")
    assert kept is not None and kept.profile is Profile.SSE_CAEP
    await fixture.transmitter.registrations.save(ISSUER, ReceiverRegistration("current"))
    current = await fixture.transmitter.receiver_registration("current")
    assert current is not None and current.profile is Profile.SSF_1_0
