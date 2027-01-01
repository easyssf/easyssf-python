"""A trust domain authority that tells its relying parties what happens to its workloads, with
the events of the OpenID WISE profile, which is a draft. The transmitter is the experimental
``easyssf-transmitter``; what is of the profile is in ``wise.py`` and in the two endpoints here.
The port of the Spring Boot ``example-wise-transmitter`` of the Java library.

    uv run example-wise-transmitter      # http://localhost:9005

``SSF_ISSUER``, ``SSF_RECEIVER_TOKEN``, ``SSF_INSECURE_PUSH_URLS`` and ``TRUST_DOMAIN`` override
the defaults. The endpoints that publish are open to everybody: this is a demo, a trust domain
authority would publish from where it disables workloads, revokes credentials and rotates its keys.
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import secrets
import sys
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any, Final

import httpx
import uvicorn
from fastapi import Body, FastAPI, HTTPException
from joserfc.jwk import RSAKey

from easyssf.core import Claims, GenericEvent, InitiatingEntity
from easyssf.core.signing import Signer
from easyssf.core.subjects import uri
from easyssf.transmitter import (
    DEFAULT_SUBJECTS_NONE,
    FixedTokenAuthenticator,
    Transmitter,
    TransmitterEndpoints,
    TransmitterSettings,
    transmitter_app,
    uri_origin_matcher,
)

from . import wise
from .wise import Scope, WiseEventType

__all__ = [
    "DEFAULT_ISSUER",
    "DEFAULT_RECEIVER_TOKEN",
    "DEFAULT_TRUST_DOMAIN",
    "create_app",
    "create_transmitter",
    "main",
]

DEFAULT_ISSUER: Final = "http://localhost:9005"
"""The issuer by default: http on a loopback address, for a transmitter on the machine of a
developer."""
DEFAULT_RECEIVER_TOKEN: Final = "demo-token"
"""The bearer token of the one receiver, by default."""
DEFAULT_TRUST_DOMAIN: Final = "trust.example.com"
"""The trust domain the application is the authority of, by default; its workloads are under it."""


def create_transmitter(issuer: str, http_client: httpx.AsyncClient | None = None) -> Transmitter:
    """The transmitter of the authority. What is of the profile:

    - it supports the event types of the family ``wise``, which ``wise.register`` names;
    - a stream gets nothing until its receiver has added a subject: "Transmitters MUST verify
      that Receivers are authorized to receive events for the specified subjects" (WISE,
      "Authorization");
    - a trust domain a receiver added (``wimse://trust.example.com``, the Workload Identifier
      Origin) stands for every workload under it (``wimse://trust.example.com/workload/...``).
    """
    wise.register()
    insecure = [url.strip() for url in os.environ.get("SSF_INSECURE_PUSH_URLS", "").split(",") if url.strip()]
    settings = TransmitterSettings(
        issuer,
        # the name of the family stands for all its event types
        events_supported=[wise.FAMILY],
        default_subjects=DEFAULT_SUBJECTS_NONE,
        insecure_push_endpoint_urls=insecure,
    )
    signer = Signer(RSAKey.generate_key(2048), key_id="example-wise-1")
    return Transmitter(settings, signer, http_client=http_client, subject_matcher=uri_origin_matcher)


def create_app(
    issuer: str = DEFAULT_ISSUER,
    receiver_token: str = DEFAULT_RECEIVER_TOKEN,
    trust_domain: str = DEFAULT_TRUST_DOMAIN,
    http_client: httpx.AsyncClient | None = None,
) -> FastAPI:
    """The application: the endpoints of the transmitter below its issuer, and the two that
    publish, ``POST /workloads/{workload}/disable`` and ``POST /events/{event}``."""
    transmitter = create_transmitter(issuer, http_client)
    endpoints = TransmitterEndpoints(transmitter, FixedTokenAuthenticator("demo", receiver_token))

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        # the drainer of the outbox pushes what is published
        async with transmitter:
            yield

    app = FastAPI(title="easyssf example WISE transmitter", lifespan=lifespan)
    app.state.transmitter = transmitter

    def subject_of(event_type: WiseEventType, workload: str | None, payload: Claims) -> Claims:
        """The subject of an event, in the ``uri`` format: a workload by its Workload Identifier,
        a URI with the trust domain as its authority (WISE, "URI Format"), and a trust domain by
        its origin, without a path (WISE, "Trust Domain Subject"). That is the trust domain the
        event names, another one where a federation with it begins or ends, and the one of this
        authority where the event names none. A deployment with SPIFFE writes
        ``spiffe://trust.example.com/ns/production/sa/payment-service`` for a workload."""
        if event_type.scope is Scope.TRUST_DOMAIN:
            about = payload.get("trust_domain")
            return uri("wimse://" + (about if isinstance(about, str) else trust_domain))
        return uri(f"wimse://{trust_domain}/workload/{workload}")

    async def published(event: GenericEvent, subject: Claims, txn: str = "") -> list[str]:
        # one SET for each stream that asked for the event and follows the subject
        publication = await transmitter.publish(event, subject, txn=txn)
        return [jti for _, jti in publication.queued]

    @app.post("/workloads/{workload}/disable")
    async def disable(workload: str, reason: str = "administrative") -> dict[str, Any]:
        """A workload is disabled, and its credential is revoked with it: two events of different
        types that have one cause, which their SETs say with the same ``txn`` (WISE, "Correlating
        Related Events"). ``reason`` is ``compromise``, ``policy_violation``, ``administrative``
        or ``maintenance``."""
        txn = secrets.token_hex(16)
        disabled_type, revoked_type = wise.named("workload-disabled"), wise.named("credential-revoked")
        assert disabled_type is not None and revoked_type is not None
        subject = subject_of(disabled_type, workload, {})
        disabled = (
            GenericEvent.builder(disabled_type.alias)
            .event_timestamp(datetime.now(tz=UTC))
            .initiating_entity(InitiatingEntity.ADMIN)
            .member("reason", reason)
            .build()
        )
        sets = await published(disabled, subject, txn)
        # "the resulting credential cancellation is signaled separately through accompanying
        # credential-revoked events" (WISE, workload-disabled)
        revoked = (
            GenericEvent.builder(revoked_type.alias)
            .event_timestamp(datetime.now(tz=UTC))
            .member("credential_type", "wit")
            .member("credential_id", f"jti:{workload}-wit")
            .member("reason", "compromise" if reason == "compromise" else "cessation")
            .build()
        )
        sets += await published(revoked, subject, txn)
        return {"subject": subject, "txn": txn, "sets": sets}

    @app.post("/events/{event}")
    async def publish(
        event: str,
        workload: str | None = None,
        txn: str | None = None,
        payload: dict[str, Any] | None = Body(default=None),  # noqa: B008
    ) -> dict[str, Any]:
        """Any event of the profile, by its name: ``POST /events/credential-rotated``, with
        ``?workload=`` for an event about a workload, ``?txn=`` for what its SET has in common
        with others of the same cause, and the members of the event as the profile names them
        as the body; the time of the event is added."""
        event_type = wise.named(event)
        if event_type is None:
            raise HTTPException(404, f"The WISE profile has no event {event}")
        if event_type.scope is Scope.WORKLOAD and not (workload or "").strip():
            raise HTTPException(400, f"{event} is about a workload: name it with ?workload=")
        members = payload or {}
        missing = [member for member in event_type.required if members.get(member) is None]
        if missing:
            raise HTTPException(400, f"{event} needs {missing}")
        # every WISE event says when it happened, in seconds (WISE, "Common Mandatory Claims"): a
        # member of the event, which is not the iat of its SET
        built = GenericEvent.builder(event_type.alias).members(members).event_timestamp(datetime.now(tz=UTC)).build()
        subject = subject_of(event_type, workload, members)
        return {"event": event_type.alias, "subject": subject, "sets": await published(built, subject, txn or "")}

    # everything else is the transmitter's: metadata, keys, stream management, poll
    app.mount("/", transmitter_app(endpoints))
    return app


def main(arguments: list[str] | None = None) -> None:
    """Runs the application: ``uv run example-wise-transmitter [--port 9005]``."""
    parser = argparse.ArgumentParser(description="A trust domain authority that publishes WISE events, on FastAPI")
    parser.add_argument("--port", type=int, default=9005)
    options = parser.parse_args(sys.argv[1:] if arguments is None else arguments)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    issuer = os.environ.get("SSF_ISSUER", f"http://localhost:{options.port}")
    token = os.environ.get("SSF_RECEIVER_TOKEN", DEFAULT_RECEIVER_TOKEN)
    trust_domain = os.environ.get("TRUST_DOMAIN", DEFAULT_TRUST_DOMAIN)
    uvicorn.run(create_app(issuer, token, trust_domain), host="127.0.0.1", port=options.port, log_level="info")


if __name__ == "__main__":
    main()
