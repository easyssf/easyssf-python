"""The push endpoint as a WSGI application, for sync frameworks and servers: mount
:func:`push_wsgi_app` at the push endpoint path. The receiver is asyncio based, so the app needs a
runner that executes the coroutine of :meth:`~easyssf.receiver.push.PushHandler.handle` on the
event loop the receiver lives on; the Flask distribution provides one over a loop thread.
:func:`push_endpoints_wsgi_app` serves the endpoints ``easyssf.receiver.push.endpoints`` asks for."""

from __future__ import annotations

from collections.abc import Callable, Coroutine, Iterable, Mapping
from typing import Any, TypeAlias

from .push import MAX_SET_SIZE, PUSH_CONTENT_LANGUAGE, PUSH_CONTENT_TYPE, PushEndpoint, PushResponse

__all__ = ["CoroutineRunner", "WsgiApp", "push_endpoints_wsgi_app", "push_wsgi_app"]

StartResponse: TypeAlias = Callable[[str, list[tuple[str, str]]], Any]
WsgiApp: TypeAlias = Callable[[dict[str, Any], StartResponse], Iterable[bytes]]
"""A WSGI application (PEP 3333)."""
CoroutineRunner: TypeAlias = Callable[[Coroutine[Any, Any, PushResponse]], PushResponse]
"""Runs the coroutine of a push request to completion and returns its result: ``asyncio.run``
for a receiver without background work, or ``lambda c: asyncio.run_coroutine_threadsafe(c,
loop).result()`` for the loop thread the receiver runs on."""

_REASONS = {
    202: "Accepted",
    400: "Bad Request",
    401: "Unauthorized",
    404: "Not Found",
    405: "Method Not Allowed",
    413: "Content Too Large",
    500: "Internal Server Error",
    503: "Service Unavailable",
}


def push_wsgi_app(push_handler: PushEndpoint, run: CoroutineRunner) -> WsgiApp:
    """A WSGI application serving a push endpoint: ``POST`` with the SET as body, any other
    method is answered with 405. The ``Authorization`` header is checked before the body is read
    where the endpoint can tell the expected one without the SET. The body is read up to one byte beyond
    :data:`~easyssf.receiver.push.MAX_SET_SIZE`; the response carries the status of
    :meth:`~easyssf.receiver.push.PushHandler.handle` and, with an error document, the
    ``Content-Type`` and ``Content-Language`` headers of RFC 8935.

    Args:
        push_handler: the endpoint for all transmitters, ``receiver.push_handler``, or the one of
            a single transmitter, ``receiver.push_handler_for(name)``.
        run: executes the coroutine of a request on the receiver's event loop, see
            :data:`CoroutineRunner`. With ``asyncio.run`` every request gets a loop of its own,
            which suits a receiver that only handles pushed SETs (no poller, no stream
            management); a receiver with background work runs on a loop thread, and the runner
            submits to it with ``asyncio.run_coroutine_threadsafe``.
    """

    def app(environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        if environ.get("REQUEST_METHOD") != "POST":
            start_response(_status(405), [("Allow", "POST"), ("Content-Length", "0")])
            return [b""]
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        authorization = environ.get("HTTP_AUTHORIZATION")
        # before the body is read: a caller without the expected header does not make the
        # endpoint read up to MAX_SET_SIZE
        response = push_handler.authenticate(authorization)
        if response is None:
            limit = MAX_SET_SIZE + 1
            body = environ["wsgi.input"].read(min(length, limit) if length > 0 else limit)
            response = run(push_handler.handle(authorization, body))
        content = response.body_bytes or b""
        headers = [("Content-Length", str(len(content)))]
        if response.body is not None:
            headers = [("Content-Type", PUSH_CONTENT_TYPE), ("Content-Language", PUSH_CONTENT_LANGUAGE), *headers]
        start_response(_status(response.status), headers)
        return [content]

    return app


def push_endpoints_wsgi_app(endpoints: Mapping[str, PushEndpoint], run: CoroutineRunner) -> WsgiApp:
    """A WSGI application serving several push endpoints by the path of the request
    (``SCRIPT_NAME`` and ``PATH_INFO``), what
    :attr:`Receiver.push_endpoints <easyssf.receiver.receiver.Receiver.push_endpoints>` gives for
    ``easyssf.receiver.push.endpoints``; any other path is answered with 404. See
    :func:`easyssf.receiver.asgi.push_endpoints_app`."""
    apps = {path: push_wsgi_app(endpoint, run) for path, endpoint in endpoints.items()}

    def app(environ: dict[str, Any], start_response: StartResponse) -> Iterable[bytes]:
        served = apps.get(environ.get("SCRIPT_NAME", "") + environ.get("PATH_INFO", ""))
        if served is None:
            start_response(_status(404), [("Content-Length", "0")])
            return [b""]
        return served(environ, start_response)

    return app


def _status(status: int) -> str:
    return f"{status} {_REASONS.get(status, '')}".rstrip()
