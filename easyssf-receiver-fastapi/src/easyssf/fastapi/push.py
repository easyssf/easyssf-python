"""The push endpoint (RFC 8935) as a FastAPI router: ``push_router`` mounts a
:class:`~easyssf.receiver.push.PushHandler` at a path, ``push_router_for`` the one of a configured
:class:`~easyssf.receiver.receiver.Receiver` at ``easyssf.receiver.push.endpoint-path``. The
status and header behaviour is that of :func:`easyssf.receiver.asgi.push_app`; the Rust
``easyssf-receiver-axum`` crate is the model."""

from __future__ import annotations

import logging
from typing import Final

from fastapi import APIRouter, Request, Response

from easyssf.receiver.errors import ErrorCode
from easyssf.receiver.push import MAX_SET_SIZE, PUSH_CONTENT_LANGUAGE, PUSH_CONTENT_TYPE, PushEndpoint, PushResponse
from easyssf.receiver.receiver import Receiver

__all__ = ["DEFAULT_PUSH_PATH", "into_response", "push_router", "push_router_for"]

DEFAULT_PUSH_PATH: Final = "/ssf/push"
"""Where :func:`push_router` mounts the endpoint by default."""

_HTTP_TOO_LARGE: Final = 413
_log: Final = logging.getLogger("easyssf.fastapi")


def push_router(push_handler: PushEndpoint, path: str = DEFAULT_PUSH_PATH) -> APIRouter:
    """A router with ``POST path`` serving the push endpoint: the SET is the body
    (``application/secevent+jwt``), the transmitter authenticates with its ``Authorization`` header
    and the SET with its signature, so the route belongs outside the authentication of the
    application. The response carries the status of
    :meth:`~easyssf.receiver.push.PushHandler.handle` and, with an error document, the
    ``Content-Type`` and ``Content-Language`` headers of RFC 8935, section 2.3. A body beyond
    :data:`~easyssf.receiver.push.MAX_SET_SIZE` is answered with 413 without being read in full,
    and a request without the expected ``Authorization`` header with 401 without its body being
    read, where the endpoint can tell the header without the SET: the endpoint of a receiver with
    one transmitter, and the one of a single transmitter (``receiver.push_handler_for(name)``).
    The route is left out of the OpenAPI schema: it is for the transmitter, not for the users of
    the API.

    Example:
        >>> app.include_router(push_router(receiver.push_handler))  # POST /ssf/push
    """
    router = APIRouter()
    _add_push_route(router, push_handler, path, "easyssf-push")
    return router


def _add_push_route(router: APIRouter, push_handler: PushEndpoint, path: str, name: str) -> None:
    @router.post(path, include_in_schema=False, name=name)
    async def push(request: Request) -> Response:
        authorization = request.headers.get("authorization")
        # before the body is read: a caller without the expected header does not make the
        # endpoint read up to MAX_SET_SIZE
        unauthenticated = push_handler.authenticate(authorization)
        if unauthenticated is not None:
            return into_response(unauthenticated)
        declared = request.headers.get("content-length")
        if declared is not None and declared.isdigit() and int(declared) > MAX_SET_SIZE:
            return into_response(_too_large())
        # read up to one byte beyond the limit, as the raw ASGI app does, whatever the size of the
        # chunks the server hands over: no more is needed to reject the request, and a transmitter
        # cannot make the endpoint buffer anything it likes
        body = b""
        async for chunk in request.stream():
            body += chunk[: MAX_SET_SIZE + 1 - len(body)]
            if len(body) > MAX_SET_SIZE:
                break
        response = await push_handler.handle(authorization, body)
        return into_response(response)


def push_router_for(receiver: Receiver) -> APIRouter:
    """A router with the push endpoints of a configured receiver, the ones
    ``easyssf.receiver.push.endpoints`` asks for
    (:attr:`~easyssf.receiver.receiver.Receiver.push_endpoints`): by default the endpoint for all
    transmitters at :attr:`~easyssf.receiver.receiver.Receiver.push_endpoint_path`
    (``easyssf.receiver.push.endpoint-path``, ``/ssf/push`` by default); with ``per-transmitter``
    an endpoint for every transmitter that delivers by push at that path followed by its name,
    ``/ssf/push/default`` and ``/ssf/push/<name>``; with ``both`` all of them. A name that is not
    the one of a transmitter that pushes has no route and is answered with 404.

    Example:
        >>> app.include_router(push_router_for(receiver))
    """
    router = APIRouter()
    shared = receiver.push_endpoint_path
    for path, endpoint in receiver.push_endpoints.items():
        _log.info("Receiving SSF security events at %s", path, extra={"path": path})
        name = "easyssf-push" if path == shared else "easyssf-push-" + path.rsplit("/", 1)[-1]
        _add_push_route(router, endpoint, path, name)
    return router


def into_response(push_response: PushResponse) -> Response:
    """The response of the push handler as a FastAPI response: its status and, with an error
    document, the body as :data:`~easyssf.receiver.push.PUSH_CONTENT_TYPE` with the
    :data:`~easyssf.receiver.push.PUSH_CONTENT_LANGUAGE` header (RFC 8935, section 2.3); no
    headers of the two without a body."""
    content = push_response.body_bytes
    if content is None:
        return Response(status_code=push_response.status)
    return Response(
        content=content,
        status_code=push_response.status,
        media_type=PUSH_CONTENT_TYPE,
        headers={"Content-Language": PUSH_CONTENT_LANGUAGE},
    )


def _too_large() -> PushResponse:
    """The response of :meth:`~easyssf.receiver.push.PushHandler.handle` to a SET beyond the limit."""
    return PushResponse.error(_HTTP_TOO_LARGE, ErrorCode.INVALID_REQUEST, "The SET is too large")
