"""The example transmitter with the receiver of easyssf as its receiver, in-process."""

from __future__ import annotations

from datetime import timedelta

import httpx

from easyssf.core import caep
from easyssf.receiver import EventContext, Receiver, for_events
from easyssf.receiver.config import STREAM_MANAGEMENT_RECEIVER, default_receiver_config
from easyssf.receiver.stream import StreamRegistrarState
from easyssf.testing import eventually
from example_transmitter.main import DEFAULT_RECEIVER_TOKEN, create_app

ISSUER = "https://transmitter.example"


async def test_logout_is_published_as_a_session_revoked_event_and_reaches_the_receiver_once():
    app = create_app(ISSUER)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=ISSUER)
    assert (await client.get("/.well-known/ssf-configuration")).json()["issuer"] == ISSUER
    assert (await client.get("/streams")).status_code == 401

    config = default_receiver_config()
    config.transmitter_issuer = ISSUER
    config.transmitter_access_token = DEFAULT_RECEIVER_TOKEN
    config.delivery_method = "poll"
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.stream.events_requested = ["CaepSessionRevoked"]
    config.poll.interval = timedelta(milliseconds=50)
    revoked: list[tuple[str, str]] = []

    async def on_caep(event: caep.Event, context: EventContext) -> None:
        revoked.append((context.subject.sub, context.subject.session_id))

    receiver = Receiver(config, http_client=client, handlers=[for_events(caep.Event, on_caep)])
    registrar = receiver.transmitters[0].registrar
    assert registrar is not None
    async with receiver:
        await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED, 5, what="the stream")
        published = (await client.post("/logout", json={"user": "alice", "session": "s1"})).json()
        assert published["streams"] == 1 and published["txn"]
        await eventually(lambda: revoked == [("alice", "s1")], 5, what="the session revoked event")
        # the request again is the same SET, which the outbox takes once
        again = (await client.post("/logout", json={"user": "alice", "session": "s1"})).json()
        assert again == {"txn": again["txn"], "streams": 0, "duplicates": 1}
    await app.state.transmitter.stop()
    await client.aclose()
