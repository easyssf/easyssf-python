"""An application on FastAPI that is an SSF transmitter: it publishes its metadata and keys, lets
a receiver manage a stream, and delivers the events the application publishes, pushed or polled.
The transmitter is the experimental ``easyssf-transmitter``, a proof of concept that keeps
everything in memory; the port of the Spring Boot ``example-transmitter`` of the Java library.

    uv run example-transmitter      # http://localhost:9000

``SSF_ISSUER``, ``SSF_RECEIVER_TOKEN`` and ``SSF_INSECURE_PUSH_URLS`` override the defaults. The
application contains no SSF code apart from ``create_transmitter`` and the one endpoint of its
own, ``POST /logout``, which stands for whatever ends a session in a real application and
publishes a session revoked event.
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import sys
from collections.abc import AsyncIterator
from typing import Any, Final

import httpx
import uvicorn
from fastapi import FastAPI
from joserfc.jwk import RSAKey

from easyssf.core import caep
from easyssf.core.signing import Signer
from easyssf.core.subjects import complex_subject, iss_sub, opaque
from easyssf.transmitter import (
    FixedTokenAuthenticator,
    Transmitter,
    TransmitterEndpoints,
    TransmitterSettings,
    transmitter_app,
)

__all__ = ["DEFAULT_ISSUER", "DEFAULT_RECEIVER_TOKEN", "create_app", "create_transmitter", "main"]

DEFAULT_ISSUER: Final = "http://localhost:9000"
"""The issuer by default: http on a loopback address, for a transmitter on the machine of a
developer."""
DEFAULT_RECEIVER_TOKEN: Final = "example-receiver-token"
"""The bearer token of the one receiver, by default."""

_log: Final = logging.getLogger("example_transmitter")


def create_transmitter(issuer: str, http_client: httpx.AsyncClient | None = None) -> Transmitter:
    """The transmitter of the application: its issuer, the events it supports and where it pushes
    without TLS, which is nowhere unless ``SSF_INSECURE_PUSH_URLS`` names URLs for development
    (``http://localhost:8081/*``). The signing key is made when the application starts; a real
    application reads it from where it keeps its secrets."""
    insecure = [url.strip() for url in os.environ.get("SSF_INSECURE_PUSH_URLS", "").split(",") if url.strip()]
    settings = TransmitterSettings(
        issuer,
        events_supported=["CaepSessionRevoked", "CaepCredentialChange"],
        insecure_push_endpoint_urls=insecure,
        verify_stream_after_creation=True,
    )
    signer = Signer(RSAKey.generate_key(2048), key_id="example-1")
    return Transmitter(settings, signer, http_client=http_client)


def create_app(
    issuer: str = DEFAULT_ISSUER,
    receiver_token: str = DEFAULT_RECEIVER_TOKEN,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """The application: the endpoints of the transmitter below its issuer, and ``POST /logout``."""
    transmitter = create_transmitter(issuer, http_client)
    endpoints = TransmitterEndpoints(transmitter, FixedTokenAuthenticator("example-receiver", receiver_token))

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # the drainer of the outbox pushes what is published
        async with transmitter:
            yield

    app = FastAPI(title="easyssf example transmitter", lifespan=lifespan)
    app.state.transmitter = transmitter

    @app.post("/logout")
    async def logout(body: dict[str, Any]) -> dict[str, Any]:
        """Ends the session of a user, which is all this example does about it, and tells the
        receivers: a session revoked event for the user and the session, published under a key
        that names what happened, so that a request that is sent twice is one SET."""
        user, session = str(body.get("user", "")), str(body.get("session", ""))
        if not user or not session:
            return {"error": "user and session are required"}
        event = caep.Event.of(
            "CaepSessionRevoked", {"initiating_entity": "user", "reason_admin": {"en": "The user logged out"}}
        )
        assert event is not None
        subject = complex_subject(iss_sub(transmitter.issuer, user), opaque(session))
        publication = await transmitter.publish(event, subject, idempotency_key=f"logout-{session}")
        _log.info("Published the logout of %s to %d stream(s)", user, len(publication.queued))
        return {"txn": publication.txn, "streams": len(publication.queued), "duplicates": len(publication.duplicates)}

    # everything else is the transmitter's: metadata, keys, stream management, poll
    app.mount("/", transmitter_app(endpoints))
    return app


def main(arguments: list[str] | None = None) -> None:
    """Runs the application: ``uv run example-transmitter [--port 9000]``."""
    parser = argparse.ArgumentParser(description="An SSF transmitter on FastAPI")
    parser.add_argument("--port", type=int, default=9000)
    options = parser.parse_args(sys.argv[1:] if arguments is None else arguments)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    issuer = os.environ.get("SSF_ISSUER", f"http://localhost:{options.port}")
    token = os.environ.get("SSF_RECEIVER_TOKEN", DEFAULT_RECEIVER_TOKEN)
    uvicorn.run(create_app(issuer, token), host="127.0.0.1", port=options.port, log_level="info")


if __name__ == "__main__":
    main()
