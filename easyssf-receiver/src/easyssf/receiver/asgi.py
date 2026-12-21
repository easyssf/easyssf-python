"""The push endpoint as an ASGI 3 application, for any ASGI server or framework: mount
:func:`push_app` at the push endpoint path (``/ssf/push`` by default), or serve
:func:`push_endpoints_app` for the endpoints ``easyssf.receiver.push.endpoints`` asks for. No
framework is needed; the FastAPI and Litestar distributions add the idiomatic pieces."""

from __future__ import annotations

from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from typing import Any, TypeAlias

from .push import MAX_SET_SIZE, PUSH_CONTENT_LANGUAGE, PUSH_CONTENT_TYPE, PushEndpoint, PushResponse

__all__ = ["AsgiApp", "push_app", "push_endpoints_app"]

Scope: TypeAlias = MutableMapping[str, Any]
Receive: TypeAlias = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send: TypeAlias = Callable[[MutableMapping[str, Any]], Awaitable[None]]
AsgiApp: TypeAlias = Callable[[Scope, Receive, Send], Awaitable[None]]
"""An ASGI 3 application."""

_NOT_FOUND = 404
_METHOD_NOT_ALLOWED = 405


def push_app(push_handler: PushEndpoint) -> AsgiApp:
    """An ASGI 3 application serving a push endpoint: ``POST`` with the SET as body
    (``application/secevent+jwt``), any other method is answered with 405. The ``Authorization``
    header is checked before the body is read where the endpoint can tell the expected one
    without the SET (:meth:`~easyssf.receiver.push.PushHandler.authenticate`); the body is read up
    to one byte beyond :data:`~easyssf.receiver.push.MAX_SET_SIZE`; the response carries the
    status of :meth:`~easyssf.receiver.push.PushHandler.handle` and, with an error document, the
    ``Content-Type`` and ``Content-Language`` headers of RFC 8935. Lifespan events are
    acknowledged, so the app can be served on its own.

    Args:
        push_handler: the endpoint for all transmitters, ``receiver.push_handler``, or the one of
            a single transmitter, ``receiver.push_handler_for(name)``.

    Example:
        >>> app = push_app(receiver.push_handler)   # uvicorn.run(app, port=8080)
        >>> fastapi_app.mount("/ssf/push", app)     # or under a framework
    """

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if await _lifespan(scope, receive, send):
            return
        await _serve(push_handler, scope, receive, send)

    return app


def push_endpoints_app(endpoints: Mapping[str, PushEndpoint]) -> AsgiApp:
    """An ASGI 3 application serving several push endpoints by the path of the request, what
    :attr:`Receiver.push_endpoints <easyssf.receiver.receiver.Receiver.push_endpoints>` gives for
    ``easyssf.receiver.push.endpoints``: with ``shared``, the default, the endpoint for all
    transmitters at the endpoint path; with ``per-transmitter``, an endpoint for every transmitter
    that delivers by push at the endpoint path followed by its name, ``/ssf/push/default`` and
    ``/ssf/push/<name>``; with ``both``, all of them. Any other path is answered with 404, a name
    that is not the one of a transmitter that pushes included. The paths are those of the whole
    application (``root_path`` and ``path`` of the scope), so the app is served at the root or
    mounted at the endpoint path.

    Example:
        >>> app = push_endpoints_app(receiver.push_endpoints)
        >>> starlette_app.mount(receiver.push_endpoint_path, app)
    """
    by_path = dict(endpoints)

    async def app(scope: Scope, receive: Receive, send: Send) -> None:
        if await _lifespan(scope, receive, send):
            return
        if scope["type"] != "http":
            raise RuntimeError(f"the push endpoint serves HTTP, not {scope['type']}")
        path = scope.get("path", "")
        endpoint = by_path.get(path)
        if endpoint is None:
            # a server that strips the mount point from the path (ASGI before 2.4 of the HTTP
            # specification) leaves it in root_path
            endpoint = by_path.get(scope.get("root_path", "") + path)
        if endpoint is None:
            await _respond(send, _NOT_FOUND, [], b"")
            return
        await _serve(endpoint, scope, receive, send)

    return app


async def _lifespan(scope: Scope, receive: Receive, send: Send) -> bool:
    if scope["type"] != "lifespan":
        return False
    while True:
        message = await receive()
        await send({"type": message["type"] + ".complete"})
        if message["type"] == "lifespan.shutdown":
            return True


async def _serve(endpoint: PushEndpoint, scope: Scope, receive: Receive, send: Send) -> None:
    if scope["type"] != "http":
        raise RuntimeError(f"the push endpoint serves HTTP, not {scope['type']}")
    if scope["method"] != "POST":
        await _respond(send, _METHOD_NOT_ALLOWED, [(b"allow", b"POST")], b"")
        return
    authorization = next(
        (value.decode("latin-1") for name, value in scope.get("headers", []) if name.lower() == b"authorization"),
        None,
    )
    # before the body is read: a caller without the expected header does not make the endpoint
    # read up to MAX_SET_SIZE
    unauthenticated = endpoint.authenticate(authorization)
    if unauthenticated is not None:
        await _respond_with(send, unauthenticated)
        return
    # read up to one byte beyond the limit, whatever the size of the chunks the server hands
    # over: no more is needed to reject the request, and a transmitter cannot make the endpoint
    # buffer anything it likes
    body = b""
    while len(body) <= MAX_SET_SIZE:
        message = await receive()
        if message["type"] == "http.disconnect":
            return
        body += message.get("body", b"")[: MAX_SET_SIZE + 1 - len(body)]
        if not message.get("more_body", False):
            break
    await _respond_with(send, await endpoint.handle(authorization, body))


async def _respond_with(send: Send, response: PushResponse) -> None:
    content = response.body_bytes
    headers: list[tuple[bytes, bytes]] = []
    if content is not None:
        headers = [
            (b"content-type", PUSH_CONTENT_TYPE.encode()),
            (b"content-language", PUSH_CONTENT_LANGUAGE.encode()),
        ]
    await _respond(send, response.status, headers, content or b"")


async def _respond(send: Send, status: int, headers: list[tuple[bytes, bytes]], body: bytes) -> None:
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [*headers, (b"content-length", str(len(body)).encode())],
        }
    )
    await send({"type": "http.response.body", "body": body})
