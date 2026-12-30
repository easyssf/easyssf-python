"""What the tests of the transmitter share: a transmitter with its endpoints, and a client that
reaches them and the push endpoint of a receiver in-process."""

from __future__ import annotations

import json
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import httpx

from easyssf.core import DeliveryMethod
from easyssf.core.signing import Signer
from easyssf.testing import ManualClock, shared_key
from easyssf.transmitter import (
    EndpointRequest,
    EndpointResponse,
    FixedTokenAuthenticator,
    InMemoryReceiverRegistrationStore,
    OutboxSettings,
    PushOutcome,
    PushResult,
    ReceiverAccess,
    Transmitter,
    TransmitterEndpoints,
    TransmitterSettings,
    any_of,
    transmitter_app,
)

ISSUER = "https://idp.example/t1"
TOKEN = "manage-token"
READ_TOKEN = "read-token"
OTHER_TOKEN = "other-token"
PUSH_URL = "https://app.example/ssf/push"
EVENTS = ["CaepSessionRevoked", "CaepCredentialChange"]


class ScriptedPusher:
    """Answers pushes as a test says, and remembers them."""

    def __init__(self) -> None:
        self.pushed: list[tuple[str, str, str]] = []
        self.answers: list[PushResult] = []

    def answer(self, outcome: PushOutcome, retry_after: timedelta | None = None, error: str = "") -> None:
        self.answers.append(PushResult(outcome, error or outcome.value, retry_after))

    async def push(self, endpoint_url: str, authorization_header: str, encoded_set: str) -> PushResult:
        self.pushed.append((endpoint_url, authorization_header, encoded_set))
        return self.answers.pop(0) if self.answers else PushResult(PushOutcome.DELIVERED)


@dataclass
class Fixture:
    """A transmitter with its endpoints, called as the receivers of the tokens above."""

    transmitter: Transmitter
    endpoints: TransmitterEndpoints
    pusher: ScriptedPusher
    clock: ManualClock
    deferred: list[Callable[[], None]] = field(default_factory=list)

    async def call(
        self, method: str, path: str, body: Any = None, *, token: str | None = TOKEN, url: str = ""
    ) -> EndpointResponse:
        headers = {"authorization": f"Bearer {token}"} if token else {}
        content = b"" if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
        return await self.endpoints.handle(EndpointRequest(method, url or ISSUER + path, headers, content))

    async def json(
        self, method: str, path: str, body: Any = None, *, token: str | None = TOKEN, status: int = 200
    ) -> Any:
        response = await self.call(method, path, body, token=token)
        assert response.status == status, (response.status, response.body)
        return json.loads(response.body) if response.body else None

    async def create(self, body: Any = None, *, token: str = TOKEN) -> dict[str, Any]:
        stream = await self.json("POST", "/streams", {} if body is None else body, token=token, status=201)
        assert isinstance(stream, dict)
        return stream

    async def push_stream(self, events: list[str] | None = None, header: str = "Bearer push-secret") -> str:
        delivery = {"method": DeliveryMethod.PUSH.uri, "endpoint_url": PUSH_URL, "authorization_header": header}
        return str((await self.create({"delivery": delivery, "events_requested": events or EVENTS}))["stream_id"])

    async def poll_stream(self, events: list[str] | None = None, *, token: str = TOKEN) -> str:
        body = {"delivery": {"method": DeliveryMethod.POLL.uri}, "events_requested": events or EVENTS}
        return str((await self.create(body, token=token))["stream_id"])

    async def poll(self, stream_id: str, body: Any = None, *, token: str = TOKEN) -> dict[str, Any]:
        answer = await self.json("POST", f"/poll/{stream_id}", {} if body is None else body, token=token)
        assert isinstance(answer, dict)
        return answer


def new_fixture(**settings: Any) -> Fixture:
    clock = ManualClock()
    pusher = ScriptedPusher()
    key = shared_key()
    deferred: list[Callable[[], None]] = []
    registrations = InMemoryReceiverRegistrationStore()
    for registration in settings.pop("registrations", ()):
        registrations.save(settings.get("issuer", ISSUER), registration)
    transmitter = Transmitter(
        TransmitterSettings(settings.pop("issuer", ISSUER), events_supported=EVENTS, **settings),
        Signer(key.key, key_id=key.key_id),
        pusher=pusher,
        outbox_settings=OutboxSettings(interval=timedelta(hours=1)),
        registrations=registrations,
        clock=clock,
    )
    authenticator = any_of(
        FixedTokenAuthenticator("receiver", TOKEN),
        FixedTokenAuthenticator("reader", READ_TOKEN, ReceiverAccess.READ),
        FixedTokenAuthenticator("other", OTHER_TOKEN),
    )
    return Fixture(transmitter, TransmitterEndpoints(transmitter, authenticator), pusher, clock, deferred)


class HostRouter(httpx.AsyncBaseTransport):
    """Routes requests to ASGI applications by host, in-process, and refuses any other host. The
    applications may be added after the client was made."""

    def __init__(self, apps: dict[str, Callable[..., Awaitable[None]]]) -> None:
        self._apps = apps
        self._transports: dict[str, httpx.ASGITransport] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        host = request.url.host
        if host not in self._apps:
            raise httpx.ConnectError(f"no route to {host}", request=request)
        if host not in self._transports:
            self._transports[host] = httpx.ASGITransport(app=self._apps[host])  # type: ignore[arg-type]
        return await self._transports[host].handle_async_request(request)


def app_of(endpoints: TransmitterEndpoints) -> Callable[..., Awaitable[None]]:
    return transmitter_app(endpoints)
