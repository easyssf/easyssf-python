"""The transmitter under test: an ``easyssf-transmitter`` the suite, which plays the receiver,
manages a stream at and is delivered to. The port of ``EasyssfTransmitterConformanceTest`` of the
Java library."""

from __future__ import annotations

import logging
import time
from collections.abc import Awaitable, Callable, MutableMapping
from typing import Any, Final

import httpx
from joserfc.jwk import RSAKey

from easyssf.core import caep
from easyssf.core.signing import Signer
from easyssf.core.subjects import iss_sub
from easyssf.transmitter import (
    FixedTokenAuthenticator,
    Stream,
    Transmitter,
    TransmitterEndpoints,
    TransmitterSettings,
    transmitter_app,
)

from .api import PlanModule
from .transmitter_plan import CAEP_INTEROP_MODULE, POLL_ENDPOINT_PER_STREAM_MODULE

__all__ = ["ACCESS_TOKEN", "TransmitterUnderTest"]

ACCESS_TOKEN: Final = "easyssf-transmitter-access-token"
"""The bearer token the suite authenticates with at the transmitter under test."""

_USER: Final = iss_sub("https://idp.example.com", "user-1234")
_EVENTS: Final = ("CaepSessionRevoked", "CaepCredentialChange", "CaepDeviceComplianceChange", "CaepRiskLevelChange")
_log: Final = logging.getLogger("easyssf.conformance.transmitter")


class TransmitterUnderTest:
    """Serves a transmitter that is made anew before every module, so that no module sees the
    streams of another, under one issuer and with one signing key.

    Args:
        issuer: the issuer as the suite reaches it.
        client: pushes to the suite, whose certificate is its own.
    """

    def __init__(self, issuer: str, client: httpx.AsyncClient) -> None:
        self._issuer = issuer
        self._client = client
        self._signer = Signer(RSAKey.generate_key(2048), key_id="conformance")
        self._transmitter: Transmitter | None = None
        self._app: Callable[..., Awaitable[None]] | None = None

    @property
    def issuer(self) -> str:
        """The issuer of the transmitter."""
        return self._issuer

    @property
    def transmitter(self) -> Transmitter | None:
        """The transmitter of the module that runs."""
        return self._transmitter

    async def before_module(self, module: PlanModule) -> None:
        """Replaces the transmitter by one without streams."""
        await self.stop()
        settings = TransmitterSettings(
            self._issuer,
            events_supported=_EVENTS,
            # CAEP Interoperability Profile 1.0, section 2.3.7; the suite authenticates with a
            # token it was given all the same
            authorization_schemes=("urn:ietf:rfc:6749",),
            audience=lambda receiver: [f"https://receiver.example/{receiver}"],
        )
        # the module asks for a verification and then waits for the events: nobody is there to
        # trigger them, so the verification request does
        listener = self._publish_caep_events if module.name == CAEP_INTEROP_MODULE else None
        transmitter = Transmitter(settings, self._signer, http_client=self._client, on_verification=listener)
        endpoints = TransmitterEndpoints(transmitter, FixedTokenAuthenticator("conformance-suite", ACCESS_TOKEN))
        self._transmitter = transmitter
        self._app = transmitter_app(endpoints)
        await transmitter.start()

    async def _publish_caep_events(self, stream: Stream) -> None:
        transmitter = self._transmitter
        if transmitter is None:
            return
        now = int(time.time())
        reason = {"en": "Triggered for the conformance test"}
        payloads: dict[str, dict[str, Any]] = {
            "CaepSessionRevoked": {"initiating_entity": "admin", "reason_admin": reason},
            "CaepCredentialChange": {
                "credential_type": "password",
                "change_type": "update",
                "initiating_entity": "user",
                "reason_admin": reason,
            },
            "CaepDeviceComplianceChange": {
                "previous_status": "compliant",
                "current_status": "not-compliant",
                "initiating_entity": "policy",
                "reason_admin": reason,
            },
            "CaepRiskLevelChange": {
                "principal": "USER",
                "previous_level": "LOW",
                "current_level": "HIGH",
                "risk_reason": "PASSWORD_FOUND_IN_DATA_BREACH",
                "initiating_entity": "system",
            },
        }
        for event_type, payload in payloads.items():
            event = caep.Event.of(event_type, {"event_timestamp": now, **payload})
            assert event is not None
            await transmitter.publish(event, _USER)
        _log.info("Published the CAEP events for stream %s", stream.stream_id)

    @staticmethod
    def accepted(module: PlanModule) -> tuple[str, ...]:
        """What a module may end with: a receiver has one stream here, so the module that asks
        for a second one, whose create is answered with 409, may end as skipped."""
        return ("PASSED", "SKIPPED") if module.name == POLL_ENDPOINT_PER_STREAM_MODULE else ("PASSED",)

    async def asgi(self, scope: MutableMapping[str, Any], receive: Any, send: Any) -> None:
        """The ASGI application: the endpoints of the transmitter of the module that runs."""
        if scope["type"] != "http":
            return
        if self._app is None:
            await send({"type": "http.response.start", "status": 503, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return
        await self._app(scope, receive, send)

    async def stop(self) -> None:
        """Stops the transmitter of the last module."""
        transmitter, self._transmitter = self._transmitter, None
        if transmitter is not None:
            await transmitter.stop()
