"""Stream management (SSF 1.0, section 8.1) through the endpoints, and who may do what."""

import json
from datetime import timedelta

import pytest
from transmitter_support import EVENTS, ISSUER, OTHER_TOKEN, PUSH_URL, READ_TOKEN, Fixture, new_fixture

from easyssf.core import POLL_URI, PUSH_URI, EventTypes, StreamConfiguration, TransmitterMetadata
from easyssf.transmitter import EndpointRequest, FixedTokenAuthenticator, TransmitterEndpoints

PUSH = {"method": PUSH_URI, "endpoint_url": PUSH_URL}

# what must be refused


async def test_request_without_credentials_or_with_unknown_ones_is_answered_with_401(fixture: Fixture):
    # RFC 6750, section 3.1: credentials that were presented are told the error code
    for token, challenge in ((None, "Bearer"), ("made-up", 'Bearer error="invalid_token"')):
        response = await fixture.call("GET", "/streams", token=token)
        assert response.status == 401 and response.headers["WWW-Authenticate"] == challenge
        assert (await fixture.call("POST", "/streams", {}, token=token)).status == 401
        assert (await fixture.call("POST", "/poll/x", {}, token=token)).status == 401
    assert await fixture.transmitter.streams("receiver") == []


async def test_receiver_with_read_access_may_read_and_poll_and_nothing_else(fixture: Fixture):
    # CAEP Interoperability Profile 1.0, section 2.7: ssf.read and ssf.manage
    for method, path in (
        ("POST", "/streams"),
        ("PATCH", "/streams"),
        ("PUT", "/streams"),
        ("DELETE", "/streams?stream_id=x"),
        ("POST", "/status"),
        ("POST", "/subjects/add"),
        ("POST", "/subjects/remove"),
        ("POST", "/verify"),
    ):
        response = await fixture.call(method, path, {}, token=READ_TOKEN)
        assert response.status == 403, (method, path)
        assert response.headers["WWW-Authenticate"] == 'Bearer error="insufficient_scope"'
    assert await fixture.json("GET", "/streams", token=READ_TOKEN) == []


@pytest.mark.parametrize(
    ("body", "member"),
    [
        ({"delivery": "poll"}, "delivery"),
        ({"delivery": {}}, "delivery.method"),
        ({"delivery": {"method": PUSH_URI}}, "delivery.endpoint_url"),
        ({"delivery": {"method": PUSH_URI, "endpoint_url": "/push"}}, "delivery.endpoint_url"),
        ({"delivery": {"method": PUSH_URI, "endpoint_url": "http://app.example/push"}}, "delivery.endpoint_url"),
        ({"delivery": {**PUSH, "authorization_header": 1}}, "delivery.authorization_header"),
        ({"delivery": {"method": "urn:example:carrier-pigeon"}}, "delivery.method"),
        ({"events_requested": "CaepSessionRevoked"}, "events_requested"),
        ({"description": 1}, "description"),
    ],
)
async def test_stream_request_that_cannot_be_taken_is_refused_with_the_member_that_is_wrong(
    fixture: Fixture, body: dict, member: str
):
    response = await fixture.call("POST", "/streams", body)
    assert response.status == 400, response.body
    error = json.loads(response.body)
    assert error["err"] == "invalid_request" and member in error["description"]
    assert await fixture.transmitter.streams("receiver") == []


async def test_request_that_is_no_json_object_or_too_large_is_refused(fixture: Fixture):
    assert (await fixture.call("POST", "/streams", b"{not json")).status == 400
    assert (await fixture.call("POST", "/streams", b"[]")).status == 400
    assert (await fixture.call("POST", "/streams", b"x" * (256 * 1024 + 1))).status == 413


async def test_second_stream_of_a_receiver_is_refused_with_409(fixture: Fixture):
    await fixture.poll_stream()
    assert (await fixture.call("POST", "/streams", {})).status == 409
    assert len(await fixture.transmitter.streams("receiver")) == 1
    # another receiver has a stream of its own
    await fixture.poll_stream(token=OTHER_TOKEN)


async def test_stream_of_another_receiver_is_answered_like_one_that_does_not_exist(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    for method, path, body in (
        ("GET", f"/streams?stream_id={stream_id}", None),
        ("PATCH", "/streams", {"stream_id": stream_id, "description": "taken over"}),
        ("PUT", "/streams", {"stream_id": stream_id}),
        ("DELETE", f"/streams?stream_id={stream_id}", None),
        ("GET", f"/status?stream_id={stream_id}", None),
        ("POST", "/status", {"stream_id": stream_id, "status": "disabled"}),
        ("POST", "/subjects/add", {"stream_id": stream_id, "subject": {"format": "email", "email": "a@b.example"}}),
        ("POST", "/verify", {"stream_id": stream_id}),
        ("POST", f"/poll/{stream_id}", {}),
    ):
        assert (await fixture.call(method, path, body, token=OTHER_TOKEN)).status == 404, (method, path)
    assert await fixture.json("GET", "/streams", token=OTHER_TOKEN) == []
    assert (await fixture.json("GET", f"/streams?stream_id={stream_id}"))["stream_id"] == stream_id


async def test_members_the_transmitter_supplies_cannot_be_changed(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    for member, value in (("iss", "https://other.example"), ("aud", "other"), ("events_delivered", [])):
        for method in ("PATCH", "PUT"):
            response = await fixture.call(method, "/streams", {"stream_id": stream_id, member: value})
            assert response.status == 400 and member in json.loads(response.body)["description"], (method, member)
    # and are ignored when the stream is created
    other = await fixture.create({"iss": "https://other.example", "aud": "x"}, token=OTHER_TOKEN)
    assert other["iss"] == ISSUER and other["aud"] == ["other"]


async def test_status_that_is_none_of_the_specification_and_unknown_streams_are_refused(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    assert (await fixture.call("POST", "/status", {"stream_id": stream_id, "status": "suspended"})).status == 400
    assert (await fixture.call("POST", "/status", {"status": "paused"})).status == 400
    assert (await fixture.call("GET", "/status?stream_id=unknown")).status == 404
    assert (await fixture.call("POST", "/subjects/add", {"stream_id": stream_id, "subject": "alice"})).status == 400
    assert (await fixture.call("DELETE", "/streams")).status == 400
    assert (await fixture.call("GET", "/nothing")).status == 404
    assert (await fixture.call("DELETE", "/status")).status == 405


async def test_verification_asked_for_too_soon_is_answered_with_429_and_retry_after(fixture: Fixture):
    # SSF 1.0, sections 8.1.1 and 8.1.4.2: min_verification_interval
    stream_id = await fixture.poll_stream()
    assert (await fixture.call("POST", "/verify", {"stream_id": stream_id, "state": "one"})).status == 204
    fixture.clock.advance(timedelta(seconds=20))
    too_soon = await fixture.call("POST", "/verify", {"stream_id": stream_id, "state": "two"})
    assert too_soon.status == 429 and too_soon.headers["Retry-After"] == "40"
    fixture.clock.advance(timedelta(seconds=41))
    assert (await fixture.call("POST", "/verify", {"stream_id": stream_id, "state": "three"})).status == 204
    assert len((await fixture.poll(stream_id))["sets"]) == 2


async def test_request_for_another_transmitter_is_answered_with_404(fixture: Fixture):
    for url in ("https://idp.example/t2/streams", "https://idp.example/streams", "https://idp.example/t1x/jwks"):
        assert not fixture.endpoints.handles(url)
        response = await fixture.endpoints.handle(EndpointRequest("GET", url, {"authorization": "Bearer manage-token"}))
        assert response.status == 404


# what a receiver does with its stream


async def test_metadata_and_keys_are_published_without_credentials(fixture: Fixture):
    url = "https://idp.example/.well-known/ssf-configuration/t1"
    response = await fixture.call("GET", "", token=None, url=url)
    assert response.status == 200 and response.headers["Content-Type"] == "application/json"
    metadata = TransmitterMetadata.parse(json.loads(response.body))
    assert metadata.issuer == ISSUER and metadata.configuration_endpoint == ISSUER + "/streams"
    keys = await fixture.json("GET", "/jwks", token=None)
    assert keys["keys"][0]["kid"] and "d" not in keys["keys"][0], "the private key is not published"
    assert (await fixture.call("POST", "/jwks", token=None)).status == 405


async def test_receiver_creates_reads_updates_replaces_and_deletes_its_stream(fixture: Fixture):
    created = await fixture.create(
        {
            "delivery": {**PUSH, "authorization_header": "Bearer push-secret"},
            "events_requested": ["CaepSessionRevoked", "https://example.com/unknown"],
            "description": "first",
        }
    )
    stream = StreamConfiguration(created)
    stream_id = stream.stream_id
    assert stream.issuer == ISSUER and stream.audience == ["receiver"]
    assert stream.events_supported == [EventTypes.CAEP_SESSION_REVOKED, EventTypes.CAEP_CREDENTIAL_CHANGE]
    assert stream.events_requested == [EventTypes.CAEP_SESSION_REVOKED, "https://example.com/unknown"]
    assert stream.events_delivered == [EventTypes.CAEP_SESSION_REVOKED]
    assert stream.min_verification_interval == timedelta(seconds=60)
    # the header is a secret of the receiver: used for the pushes, not returned
    assert created["delivery"] == PUSH
    assert await fixture.json("GET", f"/streams?stream_id={stream_id}") == created
    assert await fixture.json("GET", "/streams") == [created]

    updated = await fixture.json("PATCH", "/streams", {"stream_id": stream_id, "description": "second"})
    assert updated["description"] == "second" and updated["delivery"] == PUSH
    assert updated["events_delivered"] == [EventTypes.CAEP_SESSION_REVOKED], "what was not named stays"
    kept = await fixture.transmitter.stream_store.find(ISSUER, stream_id)
    assert kept is not None and kept.request.delivery is not None
    assert kept.request.delivery.authorization_header == "Bearer push-secret", "the header survives an update"

    replaced = await fixture.json(
        "PUT", "/streams", {"stream_id": stream_id, "delivery": {"method": POLL_URI}, "events_requested": EVENTS}
    )
    assert replaced["delivery"] == {"method": POLL_URI, "endpoint_url": f"{ISSUER}/poll/{stream_id}"}
    assert replaced["events_delivered"] == [EventTypes.CAEP_SESSION_REVOKED, EventTypes.CAEP_CREDENTIAL_CHANGE]
    assert "description" not in replaced, "a replace keeps nothing that it does not name"

    assert (await fixture.call("DELETE", f"/streams?stream_id={stream_id}")).status == 204
    assert (await fixture.call("GET", f"/streams?stream_id={stream_id}")).status == 404
    assert await fixture.json("GET", "/streams") == []


async def test_stream_without_a_request_is_polled_and_delivers_what_is_supported(fixture: Fixture):
    created = await fixture.create({})
    assert created["delivery"]["method"] == POLL_URI
    assert created["delivery"]["endpoint_url"] == f"{ISSUER}/poll/{created['stream_id']}"
    assert created["events_delivered"] == [EventTypes.CAEP_SESSION_REVOKED, EventTypes.CAEP_CREDENTIAL_CHANGE]
    assert "events_requested" not in created


async def test_receiver_reads_and_sets_the_status_of_its_stream(fixture: Fixture):
    stream_id = await fixture.poll_stream()
    assert await fixture.json("GET", f"/status?stream_id={stream_id}") == {"stream_id": stream_id, "status": "enabled"}
    paused = await fixture.json("POST", "/status", {"stream_id": stream_id, "status": "paused", "reason": "busy"})
    assert paused == {"stream_id": stream_id, "status": "paused", "reason": "busy"}
    assert await fixture.json("GET", f"/status?stream_id={stream_id}", token=READ_TOKEN, status=404) is not None
    assert (await fixture.json("GET", f"/status?stream_id={stream_id}"))["status"] == "paused"


async def test_receiver_gets_a_stream_that_is_pushed_to_and_one_it_polls_where_the_transmitter_says_so():
    fixture = new_fixture(stream_per_delivery_method=True)
    pushed = await fixture.create({"delivery": PUSH, "events_requested": ["CaepSessionRevoked"]})
    polled = await fixture.create({"delivery": {"method": POLL_URI}})
    assert pushed["events_delivered"] == [EventTypes.CAEP_SESSION_REVOKED]
    # an event type both delivered would reach the receiver twice
    assert polled["events_delivered"] == [EventTypes.CAEP_CREDENTIAL_CHANGE]
    assert (await fixture.call("POST", "/streams", {"delivery": {"method": POLL_URI}})).status == 409
    assert (await fixture.call("POST", "/streams", {"delivery": PUSH})).status == 409


async def test_subject_endpoints_are_gone_where_receivers_do_not_manage_subjects():
    fixture = new_fixture(subject_management_enabled=False)
    stream_id = await fixture.poll_stream()
    body = {"stream_id": stream_id, "subject": {"format": "email", "email": "alice@example.com"}}
    assert (await fixture.call("POST", "/subjects/add", body)).status == 404
    assert (await fixture.call("POST", "/subjects/remove", body)).status == 404


async def test_request_goes_to_the_transmitter_whose_issuer_its_url_is_below():
    from easyssf.core.signing import Signer
    from easyssf.testing import shared_key
    from easyssf.transmitter import (
        FixedTokenAuthenticator,
        Transmitter,
        TransmitterEndpoints,
        TransmitterSettings,
        any_of,
    )

    key = shared_key()
    tenants = {
        name: Transmitter(TransmitterSettings(f"https://idp.example/{name}"), Signer(key.key, key_id=key.key_id))
        for name in ("t1", "t1/eu", "t2")
    }
    endpoints = TransmitterEndpoints(
        list(tenants.values()),
        any_of(
            FixedTokenAuthenticator("app", "token-1", issuer="https://idp.example/t1"),
            FixedTokenAuthenticator("app", "token-2", issuer="https://idp.example/t2"),
        ),
    )

    async def call(method: str, url: str, token: str, body: bytes = b"{}") -> int:
        headers = {"authorization": f"Bearer {token}"}
        return (await endpoints.handle(EndpointRequest(method, url, headers, body))).status

    assert await call("POST", "https://idp.example/t1/streams", "token-1") == 201
    assert len(await tenants["t1"].streams("app")) == 1 and await tenants["t2"].streams("app") == []
    # a token for one tenant is not a token for another
    assert await call("GET", "https://idp.example/t2/streams", "token-1") == 401
    assert await call("GET", "https://idp.example/t1/eu/streams", "token-1") == 401, "a transmitter of its own"
    assert await call("GET", "https://idp.example/t2/streams", "token-2") == 200
    metadata = await endpoints.handle(
        EndpointRequest("GET", "https://idp.example/.well-known/ssf-configuration/t1/eu", {})
    )
    assert json.loads(metadata.body)["issuer"] == "https://idp.example/t1/eu"
    for transmitter in tenants.values():
        await transmitter.stop()


# -- another origin (CORS) ------------------------------------------------------------------------

METADATA_URL = "https://idp.example/.well-known/ssf-configuration/t1"
PREFLIGHT = {
    "origin": "https://console.example",
    "access-control-request-method": "GET",
    "access-control-request-headers": "x-requested-with",
}


async def test_endpoints_that_need_credentials_permit_no_other_origin(fixture: Fixture):
    stream_id = (await fixture.create({"delivery": {"method": POLL_URI}}))["stream_id"]
    for path in ("/streams", "/status", "/verify", "/subjects/add", "/subjects/remove", f"/poll/{stream_id}"):
        preflight = await fixture.endpoints.handle(EndpointRequest("OPTIONS", ISSUER + path, PREFLIGHT))
        assert preflight.status in (401, 405), path
        assert not any(name.lower().startswith("access-control-") for name in preflight.headers), path
        assert not fixture.endpoints.permits_cross_origin(ISSUER + path)
    read = await fixture.call("GET", "/streams")
    assert read.status == 200 and "Access-Control-Allow-Origin" not in read.headers
    assert not fixture.endpoints.permits_cross_origin("https://idp.example/other/jwks")
    assert not fixture.endpoints.permits_cross_origin("/t1/jwks")


async def test_metadata_and_keys_are_not_read_from_another_origin_when_that_is_turned_off(fixture: Fixture):
    endpoints = TransmitterEndpoints(fixture.transmitter, FixedTokenAuthenticator("receiver", "t"), cors_enabled=False)
    for url in (METADATA_URL, ISSUER + "/jwks"):
        assert not endpoints.permits_cross_origin(url)
        preflight = await endpoints.handle(EndpointRequest("OPTIONS", url, PREFLIGHT))
        assert preflight.status == 405 and "Access-Control-Allow-Origin" not in preflight.headers
        read = await endpoints.handle(EndpointRequest("GET", url, {}))
        assert read.status == 200 and "Access-Control-Allow-Origin" not in read.headers


async def test_metadata_and_keys_are_read_from_any_origin(fixture: Fixture):
    for url in (METADATA_URL, ISSUER + "/jwks"):
        assert fixture.endpoints.permits_cross_origin(url)
        read = await fixture.endpoints.handle(EndpointRequest("GET", url, {}))
        assert read.status == 200 and read.headers["Access-Control-Allow-Origin"] == "*"
        assert "Access-Control-Allow-Credentials" not in read.headers
        preflight = await fixture.endpoints.handle(EndpointRequest("OPTIONS", url, PREFLIGHT))
        assert preflight.status == 204 and preflight.body == b""
        assert preflight.headers == {
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET",
            "Access-Control-Allow-Headers": "x-requested-with",
            "Vary": "Access-Control-Request-Headers",
            "Access-Control-Max-Age": "86400",
        }
        # OPTIONS that is no preflight request is a method the document does not have
        assert (await fixture.endpoints.handle(EndpointRequest("OPTIONS", url, {}))).status == 405
        without_method = {"origin": "https://console.example"}
        assert (await fixture.endpoints.handle(EndpointRequest("OPTIONS", url, without_method))).status == 405


# two streams of one receiver share the event types


async def test_stream_that_is_deleted_leaves_its_event_types_to_the_other_stream_of_its_receiver():
    fixture = new_fixture(stream_per_delivery_method=True)
    pushed = await fixture.create({"delivery": PUSH, "events_requested": ["CaepSessionRevoked"]})
    polled = await fixture.create({"delivery": {"method": POLL_URI}})
    assert polled["events_delivered"] == [EventTypes.CAEP_CREDENTIAL_CHANGE]
    assert (await fixture.call("DELETE", f"/streams?stream_id={pushed['stream_id']}")).status == 204
    # the one that is left asked for everything, and nobody else delivers it now
    left = await fixture.json("GET", f"/streams?stream_id={polled['stream_id']}")
    assert left["events_delivered"] == [EventTypes.CAEP_SESSION_REVOKED, EventTypes.CAEP_CREDENTIAL_CHANGE]


async def test_stream_takes_the_event_types_it_asks_for_anew_from_the_other_stream_of_its_receiver():
    fixture = new_fixture(stream_per_delivery_method=True)
    pushed = await fixture.create({"delivery": PUSH, "events_requested": ["CaepSessionRevoked"]})
    polled = await fixture.create({"delivery": {"method": POLL_URI}, "events_requested": EVENTS})
    assert polled["events_delivered"] == [EventTypes.CAEP_CREDENTIAL_CHANGE]
    # a change that asks for nothing new takes nothing: what the other delivers stays there
    same = await fixture.json("PATCH", "/streams", {"stream_id": polled["stream_id"], "description": "same"})
    assert same["events_delivered"] == [EventTypes.CAEP_CREDENTIAL_CHANGE]
    # the pushed stream asks for the other event type as well, and gets it
    changed = await fixture.json("PATCH", "/streams", {"stream_id": pushed["stream_id"], "events_requested": EVENTS})
    assert changed["events_delivered"] == [EventTypes.CAEP_SESSION_REVOKED, EventTypes.CAEP_CREDENTIAL_CHANGE]
    other = await fixture.json("GET", f"/streams?stream_id={polled['stream_id']}")
    assert other["events_delivered"] == [], "no event type reaches the receiver twice"
    # and gives back what it asks for no more
    fewer = await fixture.json(
        "PATCH", "/streams", {"stream_id": pushed["stream_id"], "events_requested": ["CaepCredentialChange"]}
    )
    assert fewer["events_delivered"] == [EventTypes.CAEP_CREDENTIAL_CHANGE]
    other = await fixture.json("GET", f"/streams?stream_id={polled['stream_id']}")
    assert other["events_delivered"] == [EventTypes.CAEP_SESSION_REVOKED]
