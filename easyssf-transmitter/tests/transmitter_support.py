"""What the tests of the transmitter share: a transmitter with its endpoints, and a client that
reaches them and the push endpoint of a receiver in-process."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import tempfile
import threading
from collections.abc import Awaitable, Callable, Coroutine
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import Engine, create_engine

from easyssf.core import DeliveryMethod
from easyssf.core.signing import Signer
from easyssf.core.sql import Operations, statements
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

BACKENDS = ["memory", "sqlite"]
"""Where the transmitters of the tests keep their state: in memory, and in the tables of
``easyssf.transmitter.sql``, on SQLite always and on PostgreSQL, MySQL and MariaDB in containers
with ``EASYSSF_DATABASE_TESTS=true``. Every test runs once for each."""
if os.environ.get("EASYSSF_DATABASE_TESTS", "").strip().lower() == "true":
    BACKENDS += ["postgresql", "mysql", "mariadb"]
# Oracle Database and Microsoft SQL Server are not started here: running them takes accepting a
# license. A test is told where one is with the URL of an engine.
EXTERNAL = {"oracle": "EASYSSF_TEST_ORACLE_URL", "sqlserver": "EASYSSF_TEST_SQLSERVER_URL"}
BACKENDS += [name for name in EXTERNAL if os.environ.get(EXTERNAL[name], "").strip()]
backend = "memory"
"""The backend of the test that runs, set by the fixture of ``conftest.py``."""
_containers: dict[str, Any] = {}
_external: dict[str, Engine] = {}
"""One engine for all tests of a database somebody started: a login for every test is too many."""
_engines: list[Engine] = []


def stop_containers() -> None:
    for container in _containers.values():
        container.stop()
    _containers.clear()


def dispose_engines() -> None:
    while _engines:
        _engines.pop().dispose()


def run(coroutine: Coroutine[Any, Any, Any]) -> Any:
    """Runs a coroutine to its end from code that is none, in a thread with a loop of its own:
    ``new_fixture`` is called by tests that have a loop running."""
    result: list[Any] = []
    failure: list[BaseException] = []

    def work() -> None:
        try:
            result.append(asyncio.run(coroutine))
        except BaseException as error:
            failure.append(error)

    thread = threading.Thread(target=work)
    thread.start()
    thread.join()
    if failure:
        raise failure[0]
    return result[0]


def new_database() -> Operations:
    """A database of the backend of the test with the tables of the transmitter, empty."""
    from easyssf.transmitter.sql import ORACLE_SCHEMA_SQL, SCHEMA_SQL, SQLSERVER_SCHEMA_SQL, Tables

    script = {"oracle": ORACLE_SCHEMA_SQL, "sqlserver": SQLSERVER_SCHEMA_SQL}.get(backend, SCHEMA_SQL)
    if backend in EXTERNAL:
        if backend not in _external:
            _external[backend] = create_engine(os.environ[EXTERNAL[backend]])
        engine = _external[backend]
    elif backend == "sqlite":
        directory = tempfile.mkdtemp(prefix="easyssf-transmitter-")
        engine = create_engine(f"sqlite:///{directory}/transmitter.db")
    else:
        if backend not in _containers:
            if backend == "postgresql":
                from testcontainers.community.postgres import PostgresContainer

                container: Any = PostgresContainer("postgres:17-alpine", driver="psycopg")
            else:
                from testcontainers.community.mysql import MySqlContainer

                image = "mysql:8.4" if backend == "mysql" else "mariadb:11.4"
                container = MySqlContainer(image, dialect="pymysql")
            container.start()
            _containers[backend] = container
        engine = create_engine(_containers[backend].get_connection_url())
    if backend not in EXTERNAL:
        _engines.append(engine)
    for table in Tables().all:
        with contextlib.suppress(Exception), engine.begin() as connection:
            connection.exec_driver_sql(f"DROP TABLE {table}")
    with engine.begin() as connection:
        for statement in statements(script):
            connection.exec_driver_sql(statement)
    return Operations(engine)


class ScriptedPusher:
    """Answers pushes as a test says, and remembers them."""

    def __init__(self) -> None:
        self.pushed: list[tuple[str, str, str]] = []
        self.headers: list[dict[str, str]] = []
        self.answers: list[PushResult] = []

    def answer(self, outcome: PushOutcome, retry_after: timedelta | None = None, error: str = "") -> None:
        self.answers.append(PushResult(outcome, error or outcome.value, retry_after))

    async def push(
        self, endpoint_url: str, authorization_header: str, encoded_set: str, *, headers: Any = None
    ) -> PushResult:
        self.pushed.append((endpoint_url, authorization_header, encoded_set))
        self.headers.append(dict(headers or {}))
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
    stores: dict[str, Any] = {"registrations": InMemoryReceiverRegistrationStore()}
    if backend != "memory":
        from easyssf.transmitter.sql import (
            SqlOutboxStore,
            SqlReceiverRegistrationStore,
            SqlStreamStore,
            SqlSubjectStore,
            SqlTransmitterLock,
        )

        operations = settings.pop("operations", None) or new_database()
        stores = {
            "streams": SqlStreamStore(operations, clock=clock),
            "subjects": SqlSubjectStore(operations),
            "outbox": SqlOutboxStore(operations, clock=clock),
            "registrations": SqlReceiverRegistrationStore(operations),
            "lock": SqlTransmitterLock(operations),
        }
    settings.pop("operations", None)
    for registration in settings.pop("registrations", ()):
        run(stores["registrations"].save(settings.get("issuer", ISSUER), registration))
    # what a test hands to the transmitter itself: mappers, a filter, metrics, a signer
    parts: dict[str, Any] = settings.pop("transmitter", {})
    transmitter = Transmitter(
        TransmitterSettings(settings.pop("issuer", ISSUER), events_supported=EVENTS, **settings),
        parts.pop("signer", None) or Signer(key.key, key_id=key.key_id),
        pusher=pusher,
        outbox_settings=OutboxSettings(interval=timedelta(hours=1)),
        clock=clock,
        **stores,
        **parts,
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
