"""The WISE example with a relying party that manages its stream and polls, in-process. The
tests of ``ExampleWiseTransmitterApplicationTests`` of the Java library."""

from __future__ import annotations

import base64
import json
from collections.abc import AsyncIterator
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest

from easyssf.core import POLL_URI
from example_wise_transmitter import wise
from example_wise_transmitter.main import DEFAULT_RECEIVER_TOKEN, create_app

ISSUER = "https://authority.example"
WISE = wise.NAMESPACE
AUTHORIZED = {"Authorization": f"Bearer {DEFAULT_RECEIVER_TOKEN}"}


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(ISSUER)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER) as client:
        yield client
    await app.state.transmitter.stop()


async def new_stream(client: httpx.AsyncClient, request: dict[str, Any]) -> tuple[dict[str, Any], str]:
    """A stream of the relying party, and the path of its poll endpoint."""
    created = await client.post("/streams", json=request, headers=AUTHORIZED)
    assert created.status_code == 201, created.text
    stream = created.json()
    return stream, urlsplit(stream["delivery"]["endpoint_url"]).path


async def follow(client: httpx.AsyncClient, stream_id: str, subject: str) -> None:
    body = {"stream_id": stream_id, "subject": {"format": "uri", "uri": subject}}
    added = await client.post("/subjects/add", json=body, headers=AUTHORIZED)
    assert added.status_code == 200, added.text


async def polled(client: httpx.AsyncClient, poll: str) -> list[dict[str, Any]]:
    """The claims of the SETs the relying party has not acknowledged."""
    response = await client.post(poll, json={}, headers=AUTHORIZED)
    assert response.status_code == 200, response.text
    claims = []
    for encoded in response.json()["sets"].values():
        payload = encoded.split(".")[1]
        claims.append(json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))))
    return claims


def event_of(claims: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    ((event_type, payload),) = claims["events"].items()
    return event_type, payload


# what must not happen


async def test_event_that_the_profile_does_not_have_or_that_lacks_what_it_needs_is_refused(client: httpx.AsyncClient):
    assert (await client.post("/events/workload-teleported?workload=ledger", json={})).status_code == 404
    # an event about a workload names the workload
    assert (await client.post("/events/workload-enabled", json={})).status_code == 400
    # and has the members the profile requires
    assert (await client.post("/events/credential-issued?workload=ledger", json={})).status_code == 400
    assert (await client.post("/events/trust-anchor-added", json={"anchor_type": "jwks"})).status_code == 400
    issued = await client.post("/events/credential-issued?workload=ledger", json={"credential_type": "wit"})
    assert issued.status_code == 200


async def test_relying_party_learns_nothing_about_what_it_does_not_follow_or_did_not_ask_for(
    client: httpx.AsyncClient,
):
    metadata = (await client.get("/.well-known/ssf-configuration")).json()
    # a stream gets the events of the subjects its receiver adds, and of no others
    assert metadata["default_subjects"] == "NONE"
    assert urlsplit(metadata["add_subject_endpoint"]).path == "/subjects/add"
    assert (await client.get("/streams")).status_code == 401
    stream, poll = await new_stream(
        client, {"delivery": {"method": POLL_URI}, "events_requested": [WISE + "workload-disabled"]}
    )
    # nothing about a workload the relying party does not follow
    assert (await client.post("/workloads/payment-service/disable")).json()["sets"] == []
    # a workload of another trust domain is none of the one it follows, and a path is no origin
    await follow(client, stream["stream_id"], "wimse://partner.example.org")
    await follow(client, stream["stream_id"], "wimse://trust.example.com/workload")
    assert (await client.post("/workloads/payment-service/disable")).json()["sets"] == []
    await follow(client, stream["stream_id"], "wimse://trust.example.com")
    # an event the stream did not ask for is not delivered
    compromised = await client.post(
        "/events/credential-compromised?workload=payment-service", json={"credential_type": "wit"}
    )
    assert compromised.json()["sets"] == []
    assert await polled(client, poll) == []


# what must happen


async def test_relying_party_follows_a_trust_domain_and_learns_what_happens_to_its_workloads(
    client: httpx.AsyncClient,
):
    requested = [WISE + name for name in ("workload-disabled", "credential-revoked", "trust-anchor-rotated")]
    stream, poll = await new_stream(client, {"delivery": {"method": POLL_URI}, "events_requested": requested})
    # it follows the trust domain, by its Workload Identifier Origin, and with it every workload
    # of the trust domain
    await follow(client, stream["stream_id"], "wimse://trust.example.com")
    disabled = await client.post("/workloads/payment-service/disable?reason=compromise")
    assert disabled.status_code == 200
    txn = disabled.json()["txn"]
    sets = await polled(client, poll)
    # the workload that was disabled and its credential that was revoked with it
    assert sorted(event_of(claims)[0] for claims in sets) == [WISE + "credential-revoked", WISE + "workload-disabled"]
    for claims in sets:
        # one cause: the same txn (WISE, "Correlating Related Events")
        assert claims["txn"] == txn
        # the subject is the workload, a top-level sub_id in the uri format
        assert claims["sub_id"] == {"format": "uri", "uri": "wimse://trust.example.com/workload/payment-service"}
        # every WISE event says when it happened, as a number
        assert isinstance(event_of(claims)[1]["event_timestamp"], int)
    revoked = next(payload for event_type, payload in map(event_of, sets) if event_type.endswith("revoked"))
    assert revoked["credential_type"] == "wit" and revoked["reason"] == "compromise"
    # an event about the trust domain itself has the trust domain as its subject
    rotated = await client.post(
        "/events/trust-anchor-rotated", json={"anchor_type": "jwks", "trust_domain": "trust.example.com"}
    )
    assert rotated.json()["sets"] != []
    everything = await polled(client, poll)
    assert len(everything) == 3
    about_the_domain = next(claims for claims in everything if event_of(claims)[0] == WISE + "trust-anchor-rotated")
    assert about_the_domain["sub_id"] == {"format": "uri", "uri": "wimse://trust.example.com"}
    assert event_of(about_the_domain)[1]["trust_domain"] == "trust.example.com"


async def test_every_event_type_of_the_profile_is_delivered_to_a_stream_that_follows_its_subject(
    client: httpx.AsyncClient,
):
    # without events_requested a stream asks for every event type
    stream, poll = await new_stream(client, {"delivery": {"method": POLL_URI}})
    await follow(client, stream["stream_id"], "wimse://trust.example.com")
    # the partner of a federation is another trust domain
    await follow(client, stream["stream_id"], "wimse://partner.example.org")
    assert len(wise.EVENT_TYPES) == 26
    subjects: dict[str, str] = {}
    for event_type in wise.EVENT_TYPES:
        assert event_type.uri in stream["events_delivered"], event_type.alias
        federation = event_type.name.startswith("trust-domain-federation")
        domain = "partner.example.org" if federation else "trust.example.com"
        payload = {member: domain if member == "trust_domain" else "x" for member in event_type.required}
        about_a_workload = event_type.scope is wise.Scope.WORKLOAD
        path = f"/events/{event_type.name}" + ("?workload=ledger" if about_a_workload else "")
        published = await client.post(path, json=payload)
        assert published.status_code == 200, (event_type.alias, published.text)
        assert published.json()["event"] == event_type.alias and published.json()["sets"] != []
        subjects[event_type.uri] = (
            "wimse://trust.example.com/workload/ledger" if about_a_workload else f"wimse://{domain}"
        )
    sets = await polled(client, poll)
    assert {event_of(claims)[0]: claims["sub_id"]["uri"] for claims in sets} == subjects


async def test_publication_always_adds_a_numeric_event_timestamp(client: httpx.AsyncClient):
    stream, poll = await new_stream(client, {"delivery": {"method": POLL_URI}})
    await follow(client, stream["stream_id"], "wimse://trust.example.com")
    for value in (None, "yesterday"):
        published = await client.post("/events/workload-enabled?workload=ledger", json={"event_timestamp": value})
        assert published.status_code == 200
    sets = await polled(client, poll)
    assert len(sets) == 2
    assert all(isinstance(event_of(claims)[1]["event_timestamp"], int) for claims in sets)
