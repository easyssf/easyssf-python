"""Maps HTTP requests onto the transmitters, and serves them as an ASGI application.

:meth:`TransmitterEndpoints.handle` takes a request (method, URL, headers, body) and returns
status, headers and body; whatever serves HTTP hands it every request below an issuer and the one
for ``/.well-known/ssf-configuration``. :func:`transmitter_app` does that for any ASGI server. The
port of ``SsfTransmitterEndpoints`` of the Java proof of concept.

| Endpoint, below the issuer | |
|---|---|
| ``/.well-known/ssf-configuration`` (before the path of the issuer) | transmitter metadata |
| ``/.well-known/sse-configuration`` (before the path of the issuer) | metadata of the legacy profile |
| ``/jwks`` | JWK Set |
| ``/streams`` | stream configuration: ``POST``, ``GET``, ``PATCH``, ``PUT``, ``DELETE`` |
| ``/status`` | stream status: ``GET``, ``POST`` |
| ``/subjects/add``, ``/subjects/remove`` | subjects of a stream |
| ``/verify`` | verification request |
| ``/poll/{stream_id}`` | poll delivery |
"""

from __future__ import annotations

import inspect
import json
import logging
import math
import ssl
from collections.abc import Awaitable, Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final
from urllib.parse import parse_qs, urlsplit

from easyssf.core import ErrorCode

from .auth import AuthenticatedReceiver, EndpointRequest, InvalidTokenError, ReceiverAccess, ReceiverAuthenticator
from .settings import SSE_WELL_KNOWN_PATH
from .transmitter import StreamManagementError, Transmitter

__all__ = ["MAX_REQUEST_SIZE", "EndpointResponse", "TransmitterEndpoints", "transmitter_app"]

MAX_REQUEST_SIZE: Final = 256 * 1024
"""The largest request body, in bytes; a larger one is answered with 413."""

_log: Final = logging.getLogger("easyssf.transmitter")
_WELL_KNOWN: Final = "/.well-known/ssf-configuration"
_WELL_KNOWN_PATHS: Final = (_WELL_KNOWN, SSE_WELL_KNOWN_PATH)
_JSON: Final = {"Content-Type": "application/json", "Cache-Control": "no-store"}


@dataclass(frozen=True, slots=True)
class EndpointResponse:
    """The answer to a request."""

    status: int
    headers: Mapping[str, str] = field(default_factory=dict)
    body: bytes = b""

    @classmethod
    def json(cls, status: int, body: Any) -> EndpointResponse:
        """A response with a JSON body."""
        return cls(status, dict(_JSON), json.dumps(body, separators=(",", ":")).encode())

    @classmethod
    def error(cls, status: int, code: str, description: str) -> EndpointResponse:
        """A response that says what is wrong."""
        return cls.json(status, {"err": code, "description": description})


class TransmitterEndpoints:
    """The endpoints of one or several transmitters. A request goes to the transmitter whose
    issuer its URL is below; with several transmitters under one path, the host decides.

    Args:
        transmitters: the transmitters to serve.
        authenticator: tells which receiver is calling and what it may do.
        cors_enabled: whether the metadata and the JWK Set may be read from a page of another
            origin with Cross-Origin Resource Sharing (Fetch Standard, "CORS protocol"). Both are
            public documents, and OpenID Connect Discovery 1.0, sections 3 and 4, and the draft
            of SSF 1.1, section 7.2, recommend it, so that a client in a browser can read them:
            they are answered with ``Access-Control-Allow-Origin: *``, and a preflight request
            for them is answered. The endpoints a receiver has to authenticate for never permit
            it, whatever is set here.
    """

    def __init__(
        self,
        transmitters: Transmitter | Sequence[Transmitter],
        authenticator: ReceiverAuthenticator,
        *,
        cors_enabled: bool = True,
    ) -> None:
        self._cors_enabled = cors_enabled
        served = [transmitters] if isinstance(transmitters, Transmitter) else list(transmitters)
        # the longest path first, so that /t1/sub is not taken for a path below /t1
        self._transmitters = sorted(served, key=lambda t: -len(urlsplit(t.issuer).path))
        self._authenticator = authenticator

    def _resolve(self, url: str) -> tuple[Transmitter, str] | None:
        """The transmitter a URL is for and the path of its endpoint, ``None`` if it is for none."""
        parts = urlsplit(url)
        path = parts.path
        candidates: list[tuple[Transmitter, str]] = []
        for transmitter in self._transmitters:
            issuer = urlsplit(transmitter.issuer)
            if path == _WELL_KNOWN + issuer.path:
                candidates.append((transmitter, _WELL_KNOWN))
            elif path == SSE_WELL_KNOWN_PATH + issuer.path:
                # a transmitter that does not speak the legacy profile has nothing of it
                if transmitter.settings.speaks_legacy_profile:
                    candidates.append((transmitter, SSE_WELL_KNOWN_PATH))
            elif not path.startswith("/.well-known/") and (
                issuer.path in ("", path) or path.startswith(issuer.path + "/")
            ):
                candidates.append((transmitter, path[len(issuer.path) :]))
        if not candidates:
            return None
        depth = max(len(urlsplit(transmitter.issuer).path) for transmitter, _ in candidates)
        candidates = [c for c in candidates if len(urlsplit(c[0].issuer).path) == depth or c[1] in _WELL_KNOWN_PATHS]
        for candidate in candidates:
            if urlsplit(candidate[0].issuer).netloc.lower() == parts.netloc.lower():
                return candidate
        # one transmitter behind a proxy is reached under a host of the proxy's
        return candidates[0] if len(candidates) == 1 else None

    def handles(self, url: str) -> bool:
        """Whether a request to the URL is one for a transmitter."""
        return self._resolve(url) is not None

    def permits_cross_origin(self, url: str) -> bool:
        """Whether a request from a page of another origin to the URL is permitted: it is the
        metadata or the JWK Set of a transmitter that is known, and ``cors_enabled`` is not off.
        For whatever serves HTTP and answers preflight requests itself."""
        if not self._cors_enabled or not urlsplit(url).hostname:
            return False
        resolved = self._resolve(url)
        return resolved is not None and resolved[1] in (*_WELL_KNOWN_PATHS, "/jwks")

    def _public_document(self, request: EndpointRequest, document: Callable[[], EndpointResponse]) -> EndpointResponse:
        """The metadata or the JWK Set, which anyone may read, also a page of another origin
        unless ``cors_enabled`` is off: the response permits every origin, as it is the same for
        all and no credentials are involved, and a preflight request (Fetch Standard,
        "CORS-preflight request": ``OPTIONS`` with ``Origin`` and
        ``Access-Control-Request-Method``) is answered for ``GET``, with the headers it asks
        for."""
        method = request.method.upper()
        if not self._cors_enabled:
            return _get(method, document)
        if method == "OPTIONS" and request.header("origin") and request.header("access-control-request-method"):
            headers = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET"}
            requested = request.header("access-control-request-headers")
            if requested:
                headers["Access-Control-Allow-Headers"] = requested
                headers["Vary"] = "Access-Control-Request-Headers"
            headers["Access-Control-Max-Age"] = "86400"
            return EndpointResponse(204, headers)
        response = _get(method, document)
        return EndpointResponse(
            response.status, {**response.headers, "Access-Control-Allow-Origin": "*"}, response.body
        )

    async def handle(self, request: EndpointRequest) -> EndpointResponse:
        """Answers a request."""
        resolved = self._resolve(request.url)
        if resolved is None:
            return EndpointResponse.error(404, "not_found", "There is no such endpoint")
        transmitter, path = resolved
        if len(request.body) > MAX_REQUEST_SIZE:
            return EndpointResponse.error(413, ErrorCode.INVALID_REQUEST, "The request is too large")
        method = request.method.upper()
        if path == _WELL_KNOWN:
            return self._public_document(request, lambda: EndpointResponse.json(200, transmitter.metadata))
        if path == SSE_WELL_KNOWN_PATH:
            return self._public_document(request, lambda: EndpointResponse.json(200, transmitter.sse_metadata))
        if path == "/jwks":
            return self._public_document(request, lambda: EndpointResponse.json(200, transmitter.jwks))
        try:
            receiver = self._authenticator.authenticate(transmitter.issuer, request)
            if inspect.isawaitable(receiver):
                receiver = await receiver
        except InvalidTokenError as error:
            _log.info("Refused a request to %s: %s", transmitter.issuer, error)
            return EndpointResponse(401, {"WWW-Authenticate": 'Bearer error="invalid_token"'})
        if receiver is None:
            # RFC 6750, section 3.1: a request that presented credentials is told the error
            # code, one without credentials is not
            presented = bool(request.header("authorization").strip())
            challenge = 'Bearer error="invalid_token"' if presented else "Bearer"
            return EndpointResponse(401, {"WWW-Authenticate": challenge})
        registration = await transmitter.receiver_registration(receiver.name)
        most = registration.access if registration is not None else None
        # the most the receiver may do, whatever its credentials allow
        if most is not None and receiver.access is not None and not most.allows(receiver.access):
            receiver = AuthenticatedReceiver(receiver.name, most)
        try:
            return await self._dispatch(transmitter, receiver, method, path, request)
        except StreamManagementError as error:
            response = EndpointResponse.error(error.status, error.code, error.description)
            if error.retry_after is not None:
                seconds = max(1, math.ceil(error.retry_after.total_seconds()))
                return EndpointResponse(
                    response.status, {**response.headers, "Retry-After": str(seconds)}, response.body
                )
            return response

    async def _dispatch(
        self,
        transmitter: Transmitter,
        receiver: AuthenticatedReceiver,
        method: str,
        path: str,
        request: EndpointRequest,
    ) -> EndpointResponse:
        name = receiver.name
        query = {key: values[0] for key, values in parse_qs(urlsplit(request.url).query).items()}

        def allowed(needed: ReceiverAccess) -> bool:
            return receiver.access is not None and receiver.access.allows(needed)

        forbidden = EndpointResponse(403, {"WWW-Authenticate": 'Bearer error="insufficient_scope"'})
        manage = allowed(ReceiverAccess.MANAGE)
        read = allowed(ReceiverAccess.READ)
        if path == "/streams":
            if method == "GET":
                if not read:
                    return forbidden
                if "stream_id" in query:
                    return EndpointResponse.json(200, (await transmitter.stream(name, query["stream_id"])).claims)
                return EndpointResponse.json(200, [stream.claims for stream in await transmitter.streams(name)])
            if method not in ("POST", "PATCH", "PUT", "DELETE"):
                return _not_allowed("GET, POST, PATCH, PUT, DELETE")
            if not manage:
                return forbidden
            if method == "DELETE":
                await transmitter.delete_stream(name, query.get("stream_id", ""))
                return EndpointResponse(204)
            body = _body(request)
            if method == "POST":
                return EndpointResponse.json(201, (await transmitter.create_stream(name, body)).claims)
            if method == "PATCH":
                return EndpointResponse.json(200, (await transmitter.update_stream(name, body)).claims)
            return EndpointResponse.json(200, (await transmitter.replace_stream(name, body)).claims)
        if path == "/status":
            if method == "GET":
                if not read:
                    return forbidden
                return EndpointResponse.json(200, (await transmitter.status(name, query.get("stream_id", ""))).claims)
            if method != "POST":
                return _not_allowed("GET, POST")
            if not manage:
                return forbidden
            return EndpointResponse.json(200, (await transmitter.update_status(name, _body(request))).claims)
        if path in ("/subjects/add", "/subjects/remove", "/verify"):
            if method != "POST":
                return _not_allowed("POST")
            if not manage:
                return forbidden
            body = _body(request)
            if path == "/verify":
                await transmitter.request_verification(name, body)
                return EndpointResponse(204)
            if path == "/subjects/add":
                # SSF 1.0, section 8.1.3.2: 200 for a subject that was added
                await transmitter.add_subject(name, body)
                return EndpointResponse(200)
            # section 8.1.3.3: 204 for one that was removed
            await transmitter.remove_subject(name, body)
            return EndpointResponse(204)
        if path.startswith("/poll/") and "/" not in path[len("/poll/") :]:
            if method != "POST":
                return _not_allowed("POST")
            # the profile does not name the poll endpoint: it is open to READ
            if not read:
                return forbidden
            return EndpointResponse.json(
                200, await transmitter.poll(name, path[len("/poll/") :], _body(request, empty_ok=True))
            )
        return EndpointResponse.error(404, "not_found", "There is no such endpoint")


def _get(method: str, answer: Callable[[], EndpointResponse]) -> EndpointResponse:
    return answer() if method in ("GET", "HEAD") else _not_allowed("GET")


def _not_allowed(allow: str) -> EndpointResponse:
    return EndpointResponse(405, {"Allow": allow})


def _body(request: EndpointRequest, empty_ok: bool = False) -> dict[str, Any]:
    if empty_ok and not request.body.strip():
        return {}
    try:
        body = json.loads(request.body)
    except ValueError:
        raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, "The request is not JSON") from None
    if not isinstance(body, dict):
        raise StreamManagementError(400, ErrorCode.INVALID_REQUEST, "The request must be a JSON object")
    return body


_Scope = MutableMapping[str, Any]
_Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
_Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]


def _client_certificate(scope: _Scope) -> bytes | None:
    """The certificate of the caller from the TLS extension of ASGI, where the server has it:
    the first of ``client_cert_chain``, in PEM."""
    extensions = scope.get("extensions")
    tls = extensions.get("tls") if isinstance(extensions, Mapping) else None
    chain = tls.get("client_cert_chain") if isinstance(tls, Mapping) else None
    try:
        first = next(iter(chain)) if chain else None
        return ssl.PEM_cert_to_DER_cert(first) if isinstance(first, str) else None
    except (ValueError, TypeError):
        return None


def transmitter_app(endpoints: TransmitterEndpoints) -> Callable[[_Scope, _Receive, _Send], Awaitable[None]]:
    """The endpoints as an ASGI application, to run with any ASGI server or to mount in an
    application of a framework. A request that is for no transmitter is answered with 404."""

    async def app(scope: _Scope, receive: _Receive, send: _Send) -> None:
        if scope["type"] != "http":
            return
        headers: dict[str, str] = {}
        for raw_name, raw_value in scope.get("headers", []):
            name, value = raw_name.decode("latin-1").lower(), raw_value.decode("latin-1")
            # a header that came twice is one list (RFC 9110, section 5.3): two Authorization
            # or two DPoP headers are told from one that way
            headers[name] = f"{headers[name]}, {value}" if name in headers else value
        host = headers.get("host", "")
        if not host and scope.get("server"):
            host = f"{scope['server'][0]}:{scope['server'][1]}"
        query = scope.get("query_string", b"").decode("latin-1")
        url = f"{scope.get('scheme', 'http')}://{host}{scope.get('root_path', '')}{scope['path']}"
        if query:
            url += "?" + query
        body = b""
        while True:
            message = await receive()
            if message["type"] != "http.request":
                return
            # one byte more than the limit is enough to know that it is too large
            if len(body) <= MAX_REQUEST_SIZE:
                body += message.get("body", b"")
            if not message.get("more_body"):
                break
        response = await endpoints.handle(
            EndpointRequest(scope["method"], url, headers, body, _client_certificate(scope))
        )
        out = [(name.lower().encode("latin-1"), value.encode("latin-1")) for name, value in response.headers.items()]
        out.append((b"content-length", str(len(response.body)).encode()))
        await send({"type": "http.response.start", "status": response.status, "headers": out})
        await send({"type": "http.response.body", "body": b"" if scope["method"] == "HEAD" else response.body})

    return app
