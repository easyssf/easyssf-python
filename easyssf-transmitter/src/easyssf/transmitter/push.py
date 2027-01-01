"""One RFC 8935 request: a SET pushed to the endpoint of its receiver."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from enum import Enum
from typing import Final, Protocol

import httpx

from easyssf.core import ErrorCode, known_error_code, parse_claims

__all__ = ["HttpSetPusher", "PushOutcome", "PushResult", "SetPusher"]

SECEVENT_MEDIA_TYPE: Final = "application/secevent+jwt"
"""The content type of a pushed SET (RFC 8935, section 2.1)."""

_MAX_RETRY_AFTER: Final = timedelta(hours=1)


class PushOutcome(Enum):
    """What became of a push."""

    DELIVERED = "delivered"
    """The receiver accepted the SET."""
    REFUSED = "refused"
    """The receiver refused the SET with 400 (RFC 8935, section 2.3): it would be refused again."""
    RETRY_AFTER = "retry_after"
    """The receiver asked to wait (429 or 503 with ``Retry-After``): no attempt is counted."""
    FAILED = "failed"
    """Anything else: tried again with a backoff."""


@dataclass(frozen=True, slots=True)
class PushResult:
    """The result of a push."""

    outcome: PushOutcome
    error: str = ""
    """What the receiver answered or what went wrong, for whoever operates the transmitter."""
    retry_after: timedelta | None = None
    """How long the receiver asked to wait."""


class SetPusher(Protocol):
    """Pushes one SET."""

    async def push(
        self,
        endpoint_url: str,
        authorization_header: str,
        encoded_set: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> PushResult:
        """Pushes the SET to the endpoint, with the ``Authorization`` header its receiver asked
        for (``""`` for none). It does not raise for what the receiver or the network does.

        ``headers`` are further headers of the request: the trace context for a receiver whose
        pushes carry it. The transmitter names them only when there are any, so a pusher that
        was written without them works for every receiver that is not traced."""
        ...


class HttpSetPusher:
    """A :class:`SetPusher` over an ``httpx.AsyncClient``. Redirects are not followed: the
    endpoint is the one its receiver named and the policy allowed.

    Args:
        client: the HTTP client.
        timeout: the most a push takes.
    """

    def __init__(self, client: httpx.AsyncClient, timeout: timedelta = timedelta(seconds=10)) -> None:
        self._client = client
        self._timeout = timeout.total_seconds()

    async def push(
        self,
        endpoint_url: str,
        authorization_header: str,
        encoded_set: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> PushResult:
        """Implements :class:`SetPusher`."""
        # what the request is, is not for a tracer to say: its headers come first
        headers = {**(headers or {}), "Content-Type": SECEVENT_MEDIA_TYPE, "Accept": "application/json"}
        headers = {name: value for name, value in headers.items() if name.lower() != "authorization"}
        if authorization_header:
            headers["Authorization"] = authorization_header
        try:
            response = await self._client.post(
                endpoint_url,
                content=encoded_set.encode(),
                headers=headers,
                timeout=self._timeout,
                follow_redirects=False,
            )
        except Exception as error:
            # Any exception of the HTTP client is a push that failed, also one that is no
            # httpx.HTTPError. It is named by its type: its message may name the push endpoint
            # with its query, and is kept with the entry of the outbox
            return PushResult(PushOutcome.FAILED, type_name(error))
        status = response.status_code
        if 200 <= status < 300:
            # RFC 8935, section 2.2 has 202; a receiver that answers 200 or 204 took the SET too
            return PushResult(PushOutcome.DELIVERED)
        # A receiver that refuses a SET says why in a description, which is text of the receiver
        # and may quote the push endpoint with its query: the error code is kept if it is one
        # that is known (RFC 8935, section 2.4), and nothing else
        code = _error_code(response.content)
        answer = f"{status} {code}".strip()
        if status == 400:
            return PushResult(PushOutcome.REFUSED, f"{status} {code or ErrorCode.INVALID_REQUEST}")
        if status in (429, 503):
            retry_after = _retry_after(response.headers.get("Retry-After", ""))
            if retry_after is not None:
                return PushResult(PushOutcome.RETRY_AFTER, answer, retry_after)
        return PushResult(PushOutcome.FAILED, answer)


def _retry_after(value: str) -> timedelta | None:
    """``Retry-After`` in seconds (RFC 9110, section 10.2.3), capped at an hour; a date is
    treated like no header."""
    try:
        seconds = int(value.strip())
    except ValueError:
        return None
    if seconds < 0:
        return None
    return min(timedelta(seconds=seconds), _MAX_RETRY_AFTER)


def _error_code(body: bytes) -> str:
    """The error code of the error document a receiver answered with, ``""`` unless it is one
    that is known."""
    try:
        return known_error_code(parse_claims(body).get("err")) or ""
    except ValueError:
        return ""


def type_name(error: BaseException) -> str:
    """The name of the type of an exception, with its module unless it is a builtin: what is
    kept and logged of what an HTTP client, a pusher or a store of the application throws."""
    kind = type(error)
    return kind.__qualname__ if kind.__module__ == "builtins" else f"{kind.__module__}.{kind.__qualname__}"
