"""Push delivery (RFC 8935): the ``Authorization`` header and the body in, the status and the
error document out. ``PushHandler.handle`` is what every framework adapter calls;
``easyssf.receiver.asgi`` and ``easyssf.receiver.wsgi`` mount it. The port of ``receiver/push.go``.
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
from collections.abc import Callable
from dataclasses import dataclass
from typing import Final, Protocol, TypeAlias

from easyssf.core import Claims, DeliveryMethod
from easyssf.core.uris import reason_of

from .errors import (
    ErrorCode,
    HandlingError,
    InProgressError,
    RejectedError,
    StoreError,
    TransmitterUnavailableError,
)
from .metrics import SetOutcome
from .processor import Processor
from .verifier import MAX_SET_SIZE, unverified_issuer

__all__ = [
    "AUTHENTICATION_FAILED",
    "MAX_SET_SIZE",
    "PUSH_CONTENT_LANGUAGE",
    "PUSH_CONTENT_TYPE",
    "ExpectedAuthorizationHeaders",
    "PushEndpoint",
    "PushHandler",
    "PushResponse",
]

PUSH_CONTENT_TYPE: Final = "application/json"
"""The content type of an error document."""
PUSH_CONTENT_LANGUAGE: Final = "en"
"""The language of the description in the error document, sent as ``Content-Language`` header
(RFC 8935, section 2.3)."""
AUTHENTICATION_FAILED: Final = ErrorCode.AUTHENTICATION_FAILED
"""The error code of a push request whose transmitter could not be authenticated (RFC 8935,
section 2.4)."""

_HTTP_ACCEPTED: Final = 202
_HTTP_BAD_REQUEST: Final = 400
_HTTP_UNAUTHORIZED: Final = 401
_HTTP_TOO_LARGE: Final = 413
_HTTP_INTERNAL_ERROR: Final = 500
_HTTP_UNAVAILABLE: Final = 503


@dataclass(frozen=True, slots=True)
class PushResponse:
    """The response to a push request (RFC 8935, section 2.2 to 2.4)."""

    status: int
    """The HTTP status."""
    body: Claims | None = None
    """The JSON error document (``err`` and ``description``), ``None`` if the response has no
    body; send it with the :data:`PUSH_CONTENT_TYPE` and :data:`PUSH_CONTENT_LANGUAGE` headers."""

    @property
    def is_accepted(self) -> bool:
        """Whether the SET was accepted."""
        return self.status == _HTTP_ACCEPTED

    @property
    def body_bytes(self) -> bytes | None:
        """The error document as JSON, ``None`` if the response has no body."""
        if self.body is None:
            return None
        return json.dumps(self.body, separators=(",", ":")).encode()

    @classmethod
    def error(cls, status: int, code: str, description: str) -> PushResponse:
        """A response with an error document."""
        return cls(status, {"err": code, "description": description})


ExpectedAuthorizationHeaders: TypeAlias = Callable[[str], str]
"""The ``Authorization`` header a transmitter has to send, by the issuer of its SETs; ``""`` for
none."""


class PushEndpoint(Protocol):
    """A push endpoint as a framework adapter serves it: the one for all transmitters, a
    :class:`PushHandler`, or the one of a single transmitter, :meth:`PushHandler.for_transmitter`.
    :func:`easyssf.receiver.asgi.push_app` and :func:`easyssf.receiver.wsgi.push_wsgi_app` take
    either."""

    def authenticate(
        self, authorization_header: str | None, delivery: DeliveryMethod = DeliveryMethod.PUSH
    ) -> PushResponse | None:
        """Checks the ``Authorization`` header before the body is read: the response to send
        without reading it, or ``None`` if the body is to be read and passed to :meth:`handle`."""
        ...

    async def handle(
        self, authorization_header: str | None, body: bytes | str, delivery: DeliveryMethod = DeliveryMethod.PUSH
    ) -> PushResponse:
        """Handles a push request: the ``Authorization`` header and the body, the SET."""
        ...


class PushHandler:
    """Handles SETs delivered using HTTP push (RFC 8935). Frameworks call :meth:`handle` with the
    ``Authorization`` header and the body and send the returned response;
    :func:`easyssf.receiver.asgi.push_app` and :func:`easyssf.receiver.wsgi.push_wsgi_app` do
    that for ASGI and WSGI.

    A SET is verified and handled before it is acknowledged with 202 Accepted. Invalid SETs are
    rejected with 400 Bad Request and an error document. When the SET could not be processed for a
    reason the transmitter is not responsible for (its keys are temporarily not retrievable, an
    event handler failed) a 5xx status asks it to deliver the SET again.

    The processing runs in a task of its own, shielded from the cancellation of the caller, so
    that a transmitter that disconnects does not cancel the handlers; an exception in a handler
    becomes a 500 and the dedup store releases the claim.

    One endpoint can serve all transmitters of a receiver, as the ``iss`` of a SET tells its
    transmitter: :meth:`handle`. A receiver may as well give every transmitter an endpoint of its
    own, a path with the name of the transmitter for instance: :meth:`handle_for`, with the issuer
    of the transmitter the endpoint belongs to. Such an endpoint knows the transmitter without
    reading the SET, so it checks the ``Authorization`` header before it reads the body also where
    the receiver has several transmitters (:meth:`authenticate_for`).

    Args:
        processor: the processor the SETs go to.
        expected_authorization_header: the ``Authorization`` header every request must carry,
            exactly; ``""`` accepts any request. See :meth:`by_issuer` for several transmitters.
    """

    def __init__(self, processor: Processor, expected_authorization_header: str = "") -> None:
        self._processor = processor
        self._fixed = expected_authorization_header.strip()
        self._by_issuer: ExpectedAuthorizationHeaders | None = None
        self._metrics = processor.metrics
        self._log: logging.Logger = processor.logger
        self._tasks: set[asyncio.Task[object]] = set()

    @classmethod
    def by_issuer(cls, processor: Processor, expected: ExpectedAuthorizationHeaders) -> PushHandler:
        """A handler for a receiver with several transmitters: the ``Authorization`` header a
        transmitter has to send is looked up by the issuer of the SET, which is read before the
        SET is verified."""
        handler = cls(processor)
        handler._by_issuer = expected
        return handler

    @property
    def processor(self) -> Processor:
        """The processor the SETs go to."""
        return self._processor

    def for_transmitter(self, transmitter_issuer: str) -> PushEndpoint:
        """The endpoint of one transmitter, the one with the given issuer, see :meth:`handle_for`:
        mount it at a path of its own, POST only."""
        return _TransmitterEndpoint(self, transmitter_issuer)

    def authenticate(
        self, authorization_header: str | None, delivery: DeliveryMethod = DeliveryMethod.PUSH
    ) -> PushResponse | None:
        """Checks the ``Authorization`` header of a push request (``None`` or ``""`` if none)
        before its body is read, so that a caller that is not the transmitter cannot make the
        endpoint read a body of up to :data:`MAX_SET_SIZE`. Optional: :meth:`handle` checks the
        header as well. Returns the response to send without reading the body, or ``None`` if the
        body is to be read and passed to :meth:`handle`: the header is the expected one, none is
        expected, or the expected one depends on the issuer of the SET."""
        if self._by_issuer is None and not _authenticated(self._fixed, authorization_header or ""):
            self._metrics.set_received("", delivery, SetOutcome.UNAUTHENTICATED)
            return _unauthenticated()
        return None

    def authenticate_for(
        self,
        transmitter_issuer: str,
        authorization_header: str | None,
        delivery: DeliveryMethod = DeliveryMethod.PUSH,
    ) -> PushResponse | None:
        """Checks the ``Authorization`` header of a push request to the endpoint of one
        transmitter, the one with the given issuer, before its body is read. Returns the response
        to send without reading the body, or ``None`` if the body is to be read and passed to
        :meth:`handle_for`."""
        if not _authenticated(self._expected(transmitter_issuer), authorization_header or ""):
            self._metrics.set_received(transmitter_issuer, delivery, SetOutcome.UNAUTHENTICATED)
            return _unauthenticated()
        return None

    def _expected(self, issuer: str) -> str:
        """The ``Authorization`` header the transmitter with the given issuer has to send."""
        if self._by_issuer is None:
            return self._fixed
        if not issuer:
            return ""
        return self._by_issuer(issuer).strip()

    async def handle(
        self, authorization_header: str | None, body: bytes | str, delivery: DeliveryMethod = DeliveryMethod.PUSH
    ) -> PushResponse:
        """Handles a push request: the ``Authorization`` header of the request (``None`` or ``""``
        if none) and the body, the SET in JWS compact serialization. Never raises for a request;
        a cancellation of the caller leaves the processing running and is raised."""
        unauthenticated = self.authenticate(authorization_header, delivery)
        if unauthenticated is not None:
            return unauthenticated
        encoded_set = _decode(body)
        if isinstance(encoded_set, PushResponse):
            return encoded_set
        if self._by_issuer is not None:
            issuer = unverified_issuer(encoded_set)
            if not _authenticated(self._expected(issuer), authorization_header or ""):
                self._metrics.set_received(
                    self._processor.known_issuer(encoded_set), delivery, SetOutcome.UNAUTHENTICATED
                )
                return _unauthenticated()
        return await self._process(encoded_set, delivery)

    async def handle_for(
        self,
        transmitter_issuer: str,
        authorization_header: str | None,
        body: bytes | str,
        delivery: DeliveryMethod = DeliveryMethod.PUSH,
    ) -> PushResponse:
        """Handles a push request to the endpoint of one transmitter, the one with the given
        issuer: the header is the one of that transmitter, and the SET has to be one of that
        transmitter. A SET with the ``iss`` of another transmitter of the receiver is rejected as
        ``invalid_issuer`` although the receiver could verify it: it came to the wrong endpoint,
        with the header of another transmitter. Never raises for a request, as :meth:`handle`."""
        unauthenticated = self.authenticate_for(transmitter_issuer, authorization_header, delivery)
        if unauthenticated is not None:
            return unauthenticated
        encoded_set = _decode(body)
        if isinstance(encoded_set, PushResponse):
            return encoded_set
        issuer = unverified_issuer(encoded_set)
        if not issuer:
            # RFC 8417 requires iss: not a SET
            self._metrics.set_received(transmitter_issuer, delivery, SetOutcome.INVALID)
            return PushResponse.error(
                _HTTP_BAD_REQUEST, ErrorCode.INVALID_REQUEST, "The SET cannot be parsed or has no issuer"
            )
        if issuer != transmitter_issuer:
            self._log.debug(
                "Rejecting SET at the endpoint of another transmitter", extra={"transmitter": transmitter_issuer}
            )
            self._metrics.set_received(transmitter_issuer, delivery, SetOutcome.INVALID)
            return PushResponse.error(
                _HTTP_BAD_REQUEST,
                ErrorCode.INVALID_ISSUER,
                "The SET was not issued by the transmitter of this endpoint",
            )
        return await self._process(encoded_set, delivery)

    async def _process(self, encoded_set: str, delivery: DeliveryMethod) -> PushResponse:
        # detached from the request: a transmitter that disconnects does not cancel the handlers
        task = asyncio.create_task(self._processor.process(encoded_set, delivery), name="easyssf-push")
        self._tasks.add(task)
        task.add_done_callback(self._finished)
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            raise
        except RejectedError as rejected:
            self._log.debug("Rejecting SET", extra={"code": rejected.code, "description": rejected.description})
            return PushResponse.error(_HTTP_BAD_REQUEST, rejected.code, rejected.description)
        except TransmitterUnavailableError as error:
            self._log.warning("Could not verify SET, asking the transmitter to deliver it again: %s", error)
            return PushResponse(_HTTP_UNAVAILABLE)
        except InProgressError:
            # temporary: the transmitter delivers the SET again
            return PushResponse(_HTTP_UNAVAILABLE)
        except StoreError as error:
            self._log.error("The dedup store failed, asking the transmitter to deliver the SET again: %s", error)
            return PushResponse(_HTTP_INTERNAL_ERROR)
        except HandlingError:
            # logged per handler by the processor
            return PushResponse(_HTTP_INTERNAL_ERROR)
        except Exception as error:
            # an error wrapped by a handler or store of the application
            wrapped = RejectedError.of(error)
            if wrapped is not None:
                return PushResponse.error(_HTTP_BAD_REQUEST, wrapped.code, wrapped.description)
            if TransmitterUnavailableError.of(error) is not None:
                return PushResponse(_HTTP_UNAVAILABLE)
            self._log.error(
                "Processing the SET failed, asking the transmitter to deliver it again: %s", reason_of(error)
            )
            return PushResponse(_HTTP_INTERNAL_ERROR)
        return PushResponse(_HTTP_ACCEPTED)

    def _finished(self, task: asyncio.Task[object]) -> None:
        self._tasks.discard(task)
        if not task.cancelled():
            # retrieved, so that a result nobody awaits (the caller was cancelled) is not reported
            # by the event loop as never retrieved
            task.exception()

    def __repr__(self) -> str:
        mode = "by issuer" if self._by_issuer is not None else ("fixed header" if self._fixed else "open")
        return f"PushHandler({mode})"


class _TransmitterEndpoint:
    """The push endpoint of one transmitter: :meth:`PushHandler.authenticate_for` and
    :meth:`PushHandler.handle_for` with its issuer."""

    __slots__ = ("_handler", "_issuer")

    def __init__(self, handler: PushHandler, issuer: str) -> None:
        self._handler = handler
        self._issuer = issuer

    def authenticate(
        self, authorization_header: str | None, delivery: DeliveryMethod = DeliveryMethod.PUSH
    ) -> PushResponse | None:
        return self._handler.authenticate_for(self._issuer, authorization_header, delivery)

    async def handle(
        self, authorization_header: str | None, body: bytes | str, delivery: DeliveryMethod = DeliveryMethod.PUSH
    ) -> PushResponse:
        return await self._handler.handle_for(self._issuer, authorization_header, body, delivery)

    def __repr__(self) -> str:
        return f"PushEndpoint(transmitter={self._issuer!r})"


def _unauthenticated() -> PushResponse:
    return PushResponse.error(_HTTP_UNAUTHORIZED, AUTHENTICATION_FAILED, "The transmitter could not be authenticated")


def _decode(body: bytes | str) -> str | PushResponse:
    """The SET of a request body, or the response to a body that cannot be one."""
    raw = body.encode() if isinstance(body, str) else body
    if len(raw) > MAX_SET_SIZE:
        return PushResponse.error(_HTTP_TOO_LARGE, ErrorCode.INVALID_REQUEST, "The SET is too large")
    try:
        return raw.decode("utf-8").strip()
    except UnicodeDecodeError:
        return PushResponse.error(_HTTP_BAD_REQUEST, ErrorCode.INVALID_REQUEST, "The SET is not UTF-8")


def _authenticated(expected: str, given: str) -> bool:
    if not expected:
        return True
    return hmac.compare_digest(expected.encode(), given.encode())
