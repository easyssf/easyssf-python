"""The transmitter as the receiver sees it: its metadata, how it is reached and what its URLs must
look like, the access token to call it with, and everything the receiver holds for it; a port of
``receiver/transmitter.go`` of the Go port and of ``org.easyssf.receiver.transmitter``.

Every call to a transmitter goes through :func:`send`, :func:`exchange` or :func:`get_json`: a
per-call timeout, the :class:`~easyssf.receiver.authorizer.Authorizer` of the transmitter, retries
per :class:`~easyssf.receiver.authorizer.RetryOptions`, one more try with a fresh token after a
401, and redirects followed by hand through :meth:`UriPolicy.check_redirect`.
"""

from __future__ import annotations

import asyncio
import base64
import inspect
import logging
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import TYPE_CHECKING, Any, Final, Protocol, runtime_checkable
from urllib.parse import SplitResult, quote_plus, urlencode, urlsplit

import httpx

from easyssf.core import TransmitterMetadata, as_int, parse_claims, string_member
from easyssf.core.uris import for_message, has_user_information, is_loopback, reason_of

from .authorizer import (
    Authorizer,
    Endpoint,
    RetryOptions,
    invalidate_token,
    retrying,
    with_endpoint,
)
from .clientauth import (
    CLIENT_ASSERTION_TYPE,
    ClientAssertionCallable,
    ClientAssertionKey,
    ClientAssertionProvider,
    ClientAssertionSigner,
    as_client_assertion_provider,
)
from .config import DEFAULT_TRANSMITTER_NAME, TransmitterConfig
from .errors import Clock, EasyssfError, TransmitterUnavailableError, system_clock

if TYPE_CHECKING:
    from cryptography import x509

    # jwks.py, verifier.py and poll.py are written alongside this module; the names are only
    # needed for the annotations of the Transmitter fields
    from .jwks import JwkSetSource
    from .stream import ReceiverStream, StreamClient, StreamRegistrar, StreamVerification
    from .verifier import Verifier

__all__ = [
    "DEFAULT_HTTP_TIMEOUT",
    "LONG_POLL_MARGIN",
    "MAX_REDIRECTS",
    "MAX_RESPONSE_SIZE",
    "WELL_KNOWN_PATH",
    "ClientCredentialsOptions",
    "ClientCredentialsTokenProvider",
    "FixedToken",
    "HealthStatus",
    "HttpResponse",
    "MetadataResolver",
    "NoToken",
    "ResponseTooLargeError",
    "TokenProvider",
    "Transmitter",
    "TransmitterHealth",
    "UriPolicy",
    "UriPolicyError",
    "default_client_credentials_options",
    "derive_metadata_urls",
    "exchange",
    "get_json",
    "parse_absolute",
    "send",
]

WELL_KNOWN_PATH: Final = "/.well-known/ssf-configuration"
"""Where a transmitter publishes its metadata (SSF 1.0, section 7.2)."""

DEFAULT_HTTP_TIMEOUT: Final = timedelta(seconds=5)
"""How long a call to the transmitter waits for its response when nothing else is configured: 5
seconds, as in the Java library. A long poll waits for its hold time plus :data:`LONG_POLL_MARGIN`
instead."""

LONG_POLL_MARGIN: Final = timedelta(seconds=10)
"""How much longer than the hold time of the transmitter a long poll waits for the response, so
that the transmitter answers before the receiver gives up (RFC 8936, section 2.5)."""

MAX_RESPONSE_SIZE: Final = 4 << 20
"""How large a response body may be when nothing else is configured
(``easyssf.receiver.http.max-response-size``): 4 MiB, as in the Java library. Metadata, JWK Sets,
stream configurations and poll responses stay far below it, and an endpoint must not be able to
exhaust the receiver's memory."""

MAX_REDIRECTS: Final = 10
"""How many redirects of one call are followed at most."""

_log: Final = logging.getLogger("easyssf.receiver.transmitter")
_JSON: Final = "application/json"


class UriPolicyError(EasyssfError, ValueError):
    """A URL is not acceptable to the :class:`UriPolicy`: not absolute, with a fragment where none
    is allowed, not https where https is required, or a redirect that leaves the origin. A
    ``ValueError`` as well, as any other invalid value."""


class ResponseTooLargeError(EasyssfError):
    """The response body of a call to the transmitter is larger than the maximum
    (``easyssf.receiver.http.max-response-size``). The body is not buffered and the call fails as
    if no response was received; it is not tried again, the transmitter would send the same.

    Args:
        url: where the response came from.
        max_size: the largest body accepted, in bytes.
    """

    def __init__(self, url: str, max_size: int) -> None:
        super().__init__(url, max_size)
        self.url = url
        """Where the response came from."""
        self.max_size = max_size
        """The largest body accepted, in bytes."""

    def __str__(self) -> str:
        """Which response was larger than how many bytes."""
        # where it came from is at the error for whoever handles it: a URL of the transmitter
        # may hold a token and is not named
        return f"The response of the transmitter is larger than the {self.max_size} bytes accepted"


@dataclass(frozen=True, slots=True)
class UriPolicy:
    """What the issuer of a transmitter and the endpoints it publishes must look like. SSF
    requires https and an issuer without query or fragment. Loopback addresses (localhost,
    127.0.0.1, ::1) may use http, so that a transmitter on the developer's machine works;
    ``allow_insecure_http`` extends that to every host, for test setups only: the metadata of the
    transmitter decides where keys come from, and without TLS anyone on the path can change it.
    """

    allow_insecure_http: bool = False
    """Accepts ``http`` on hosts other than loopback. For development only."""

    @staticmethod
    def is_insecure(url: str) -> bool:
        """Whether the URL uses plain http."""
        return urlsplit(url).scheme.lower() == "http"

    @staticmethod
    def is_loopback(url: str) -> bool:
        """Whether the host of the URL is a loopback address: ``localhost`` and its subdomains
        (RFC 6761, section 6.3), or a loopback IP address (``127.0.0.0/8``, ``::1``). A host name
        that merely starts with ``127.``, such as ``127.attacker.example``, is not one: it resolves
        wherever its owner points it, so it does not earn the exemption from https."""
        return is_loopback(url)

    @staticmethod
    def same_origin(a: str, b: str) -> bool:
        """Whether the URLs have the same scheme, host and effective port, the port being 443 for
        https and 80 for http when none is given (RFC 6454, section 4)."""
        first, second = urlsplit(a), urlsplit(b)
        return (
            first.scheme.lower() == second.scheme.lower()
            and (first.hostname or "").lower() == (second.hostname or "").lower()
            and UriPolicy.effective_port(a) == UriPolicy.effective_port(b)
        )

    @staticmethod
    def effective_port(url: str) -> str:
        """The port of the URL, the default of its scheme if none is given, ``""`` if the scheme
        has none."""
        parts = urlsplit(url)
        try:
            port = parts.port
        except ValueError:
            port = None
        if port is not None:
            return str(port)
        scheme = parts.scheme.lower()
        if scheme == "https":
            return "443"
        if scheme == "http":
            return "80"
        return ""

    def check_issuer(self, issuer: str) -> SplitResult:
        """Checks the issuer of a transmitter and returns it parsed.

        Raises:
            UriPolicyError: if the issuer is not an absolute https URL (http on loopback) without
                query or fragment.
        """
        parts = parse_absolute(issuer, "transmitter issuer")
        if parts.query or parts.fragment:
            raise UriPolicyError(f"transmitter issuer must not have a query or fragment: {for_message(issuer)}")
        if has_user_information(issuer):
            # nothing of SSF logs in with a password in a URL: an issuer names a transmitter
            raise UriPolicyError(f"transmitter issuer must not have user information: {for_message(issuer)}")
        # the issuer is of the configuration of the application: named, without what may be a
        # secret
        self._check_scheme(parts, issuer, "transmitter issuer", named=True)
        return parts

    def check_endpoint(self, url: str, description: str) -> None:
        """Checks an endpoint of the transmitter: its metadata, JWK Set, stream management or
        poll endpoint. ``description`` says what the endpoint is, for the message.

        Raises:
            UriPolicyError: if the endpoint is not an absolute URL without fragment and without
                user information whose scheme passes the policy. The message says what is wrong
                and does not name the URL: an endpoint the transmitter provides may hold a token.
        """
        parts = parse_absolute(url, description)
        if parts.fragment:
            raise UriPolicyError(f"{description} must not have a fragment")
        if has_user_information(url):
            # a poll and the stream management are authorized with an access token
            raise UriPolicyError(f"{description} must not have user information")
        self._check_scheme(parts, url, description)

    def check_redirect(self, target: str, original: str, followed: int = 0) -> None:
        """Decides whether a redirect of a call to the transmitter is followed: only within the
        origin of the request that was redirected, the same scheme, host and port (credentials and
        headers must not leave the transmitter, and another port is another service), only where
        the scheme passes the policy, and at most :data:`MAX_REDIRECTS` times. Every call to a
        transmitter applies it; httpx is never asked to follow redirects itself.

        Args:
            target: the ``Location`` the transmitter redirected to, resolved.
            original: the URL of the request that was redirected first.
            followed: how many redirects of this call were followed already.

        Raises:
            UriPolicyError: if the redirect is not followed.
        """
        if followed >= MAX_REDIRECTS:
            raise UriPolicyError(f"the SSF transmitter redirected more than {MAX_REDIRECTS} times")
        if not self.same_origin(target, original):
            raise UriPolicyError("the SSF transmitter redirected to another origin, which is not followed")
        self.check_endpoint(target, "the redirect target")

    def _check_scheme(self, parts: SplitResult, url: str, description: str, named: bool = False) -> None:
        scheme = parts.scheme.lower()
        if scheme == "https" or (scheme == "http" and (self.allow_insecure_http or self.is_loopback(url))):
            return
        raise UriPolicyError(f"{description} must use https" + (f": {for_message(url)}" if named else ""))


def parse_absolute(value: str, description: str) -> SplitResult:
    """Parses an absolute URL with a host.

    Raises:
        UriPolicyError: if the value is not one.
    """
    try:
        parts = urlsplit(value)
    except ValueError:
        # what the parser says ends with the text as it is: not quoted, and no cause
        raise UriPolicyError(f"{description} is not a valid URI") from None
    if not parts.scheme or not parts.netloc or not parts.hostname:
        raise UriPolicyError(f"{description} must be an absolute URI with a host")
    return parts


def derive_metadata_urls(issuer: str) -> list[str]:
    """The metadata locations of an issuer. SSF 1.0 (section 7.2) inserts
    ``/.well-known/ssf-configuration`` between the host and the path of the issuer. Transmitters
    that grew out of OpenID providers tend to append it to the issuer instead, so that location
    is used as a fallback.

    Raises:
        UriPolicyError: if the issuer is not an absolute URL.
    """
    parts = parse_absolute(issuer, "transmitter issuer")
    base = f"{parts.scheme}://{parts.netloc}"
    path = parts.path.rstrip("/")
    urls: list[str] = []
    for candidate in (base + WELL_KNOWN_PATH + path, base + path + WELL_KNOWN_PATH):
        if candidate not in urls:
            urls.append(candidate)
    return urls


class MetadataResolver:
    """Resolves the :class:`~easyssf.core.TransmitterMetadata` of the transmitter. The metadata is
    fetched on first use and cached once it was retrieved successfully, so a receiver can start
    even when the transmitter is not reachable.

    Args:
        issuer: the issuer of the transmitter.
        metadata_url: where the metadata is published, or ``None`` for the locations derived from
            the issuer (:func:`derive_metadata_urls`).
        client: the client the metadata is fetched with.
        policy: what the metadata location, the endpoints and the redirects must look like.
        logger: where the resolver logs; ``easyssf.receiver.transmitter`` by default.
        timeout: how long a fetch waits for the response; :data:`DEFAULT_HTTP_TIMEOUT` if ``None``.
        authorizer: adds what the fetch needs, for example an API key; nothing if ``None``.
        retry: how a failed fetch is tried again; not at all by default.
        max_response_size: the largest metadata document read, in bytes;
            :data:`MAX_RESPONSE_SIZE` if ``None``.

    Raises:
        UriPolicyError: if the issuer or the metadata URL is not acceptable to the policy.
    """

    def __init__(
        self,
        issuer: str,
        metadata_url: str | None,
        client: httpx.AsyncClient,
        policy: UriPolicy | None = None,
        logger: logging.Logger | None = None,
        *,
        timeout: timedelta | None = None,
        authorizer: Authorizer | None = None,
        retry: RetryOptions | None = None,
        max_response_size: int | None = None,
    ) -> None:
        self._policy = policy if policy is not None else UriPolicy()
        self._policy.check_issuer(issuer)
        if metadata_url:
            self._policy.check_endpoint(metadata_url, "transmitter metadata URL")
            urls = [metadata_url]
        else:
            urls = derive_metadata_urls(issuer)
        self._issuer = issuer
        self._urls = urls
        self._client = client
        self._log = logger if logger is not None else _log
        self.timeout = timeout
        """How long a fetch waits for the response; :data:`DEFAULT_HTTP_TIMEOUT` if ``None``."""
        self.authorizer = authorizer
        """Adds what the fetch needs, for example an API key; nothing if ``None``."""
        self.retry = retry if retry is not None else RetryOptions()
        """How a failed fetch is tried again."""
        self.max_response_size = max_response_size
        """The largest metadata document read, in bytes; :data:`MAX_RESPONSE_SIZE` if ``None``."""
        self._lock = asyncio.Lock()
        self._metadata: TransmitterMetadata | None = None
        self._warned = False

    @property
    def issuer(self) -> str:
        """The issuer of the transmitter."""
        return self._issuer

    @property
    def policy(self) -> UriPolicy:
        """The URI policy the resolver checks the metadata locations, the endpoints and the
        redirects with."""
        return self._policy

    @property
    def client(self) -> httpx.AsyncClient:
        """The client the metadata is fetched with."""
        return self._client

    @property
    def metadata_urls(self) -> list[str]:
        """The locations the metadata is looked up at, in order."""
        return list(self._urls)

    @property
    def resolved(self) -> TransmitterMetadata | None:
        """The metadata if it was retrieved already, without retrieving it."""
        return self._metadata

    async def resolve(self) -> TransmitterMetadata:
        """The metadata, fetched on first use. Concurrent callers wait for one fetch.

        Raises:
            TransmitterUnavailableError: if the metadata could not be retrieved from any location.
        """
        async with self._lock:
            if self._metadata is not None:
                return self._metadata
            failures: list[str] = []
            for url in self._urls:
                try:
                    metadata = await self._fetch(url)
                except Exception as error:
                    self._log.debug(
                        "Could not resolve SSF transmitter metadata",
                        extra={"url": for_message(url), "error": reason_of(error)},
                    )
                    failures.append(f"{for_message(url)}: {reason_of(error)}")
                    continue
                self._log.info(
                    "Resolved SSF transmitter metadata",
                    extra={"transmitter": self._issuer, "url": for_message(url)},
                )
                self._metadata = metadata
                return metadata
            raise TransmitterUnavailableError(
                None, "could not resolve SSF transmitter metadata from " + "; ".join(failures)
            )

    async def _fetch(self, url: str) -> TransmitterMetadata:
        body = await get_json(
            self._client,
            url,
            authorizer=self.authorizer,
            policy=self._policy,
            retry=self.retry,
            timeout=self.timeout,
            max_response_size=self.max_response_size,
            endpoint=Endpoint.METADATA,
        )
        try:
            claims = parse_claims(body)
        except ValueError:
            # what the parser says quotes what it stumbled over: text of the transmitter
            raise TransmitterUnavailableError(None, "the metadata is not JSON") from None
        if string_member(claims, "issuer") != self._issuer:
            # the issuer the metadata claims is text of somebody else and is not quoted
            raise TransmitterUnavailableError(
                None,
                "the issuer of the SSF transmitter metadata does not match the configured transmitter issuer "
                + for_message(self._issuer),
            )
        metadata = TransmitterMetadata(self._issuer, string_member(claims, "jwks_uri") or None, claims)
        self._check_endpoints(metadata)
        return metadata

    def _check_endpoints(self, metadata: TransmitterMetadata) -> None:
        """The metadata controls where keys and stream operations come from, so its endpoints are
        held to the same standard as the issuer."""
        endpoints = (
            (metadata.jwks_uri or "", "jwks_uri"),
            (metadata.configuration_endpoint, "configuration_endpoint"),
            (metadata.status_endpoint, "status_endpoint"),
            (metadata.add_subject_endpoint, "add_subject_endpoint"),
            (metadata.remove_subject_endpoint, "remove_subject_endpoint"),
            (metadata.verification_endpoint, "verification_endpoint"),
        )
        insecure: list[str] = []
        for url, name in endpoints:
            if not url:
                continue
            self._policy.check_endpoint(url, "SSF transmitter metadata " + name)
            if UriPolicy.is_insecure(url) and not UriPolicy.is_loopback(url):
                # by what it is: the URL is one the transmitter provides
                insecure.append(name)
        if insecure and self._policy.allow_insecure_http and not self._warned:
            self._warned = True
            self._log.warning(
                "The SSF transmitter publishes endpoints without TLS, accepted because insecure http is allowed. "
                "For development only",
                extra={"transmitter": self._issuer, "endpoints": insecure},
            )

    def __repr__(self) -> str:
        return f"MetadataResolver(issuer={self._issuer!r}, urls={self._urls!r})"


@dataclass(frozen=True, slots=True)
class HttpResponse:
    """What a call to the transmitter answered with, whatever the status."""

    status: int
    """The HTTP status."""
    headers: httpx.Headers
    """The response headers."""
    body: bytes
    """The body, at most as large as the call allowed, :data:`MAX_RESPONSE_SIZE` bytes by default."""
    sent: httpx.Headers | None = field(default=None, repr=False, compare=False)
    """The headers of the request as it was authorized and sent, ``None`` for a response that was
    not made by :func:`send`. Never logged: they carry the access token."""

    @property
    def successful(self) -> bool:
        """Whether the status is a 2xx."""
        return 200 <= self.status < 300

    @property
    def text(self) -> str:
        """The body as text, undecodable bytes replaced."""
        return self.body.decode("utf-8", errors="replace")


async def send(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    authorizer: Authorizer | None = None,
    policy: UriPolicy | None = None,
    timeout: timedelta | None = None,
    max_response_size: int | None = None,
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    endpoint: str = "",
) -> HttpResponse:
    """Performs one request and returns the response whatever its status. The request is
    authorized by ``authorizer`` if given, marked as being for ``endpoint`` (see
    :class:`~easyssf.receiver.authorizer.Endpoint`), waits ``timeout``
    (:data:`DEFAULT_HTTP_TIMEOUT` if ``None``) for the response, and its body may be at most
    ``max_response_size`` bytes (:data:`MAX_RESPONSE_SIZE` if ``None``). A redirect is followed by
    hand, only within the origin and only where the policy allows, see
    :meth:`UriPolicy.check_redirect`.

    Raises:
        httpx.TransportError: if no response was received.
        ResponseTooLargeError: if the response body is larger than ``max_response_size``.
        TimeoutError: if the response did not arrive in time.
        TransmitterUnavailableError: if the authorizer could not authorize the request.
        UriPolicyError: if the transmitter redirected to where the policy does not follow.
    """
    policy = policy if policy is not None else UriPolicy()
    wait = timeout if timeout is not None and timeout > timedelta(0) else DEFAULT_HTTP_TIMEOUT
    seconds = wait.total_seconds()
    limit = max_response_size if max_response_size is not None and max_response_size > 0 else MAX_RESPONSE_SIZE
    target = url
    followed = 0
    async with asyncio.timeout(seconds):
        while True:
            request = client.build_request(method, target, headers=headers, content=body, timeout=seconds)
            with_endpoint(request, endpoint)
            if authorizer is not None:
                await authorizer.authorize(request)
            response = await client.send(request, follow_redirects=False, stream=True)
            try:
                next_request = response.next_request
                if next_request is None:
                    data = await _read_bounded(response, limit, target)
                    return HttpResponse(response.status_code, response.headers, data, request.headers)
            finally:
                await response.aclose()
            policy.check_redirect(str(next_request.url), url, followed)
            followed += 1
            target = str(next_request.url)
            if next_request.method != method:
                method, body = next_request.method, None


async def _read_bounded(response: httpx.Response, limit: int, url: str) -> bytes:
    """The body, read only as far as ``limit`` allows: a larger one fails the call instead of being
    buffered or cut off."""
    declared = response.headers.get("Content-Length", "").strip()
    if declared.isdigit() and int(declared) > limit:
        raise ResponseTooLargeError(url, limit)
    if response.is_stream_consumed:
        # a response built with its content, as an in-process transport answers
        if len(response.content) > limit:
            raise ResponseTooLargeError(url, limit)
        return response.content
    data = bytearray()
    async for chunk in response.aiter_bytes():
        data += chunk
        if len(data) > limit:
            raise ResponseTooLargeError(url, limit)
    return bytes(data)


async def get_json(
    client: httpx.AsyncClient,
    url: str,
    *,
    authorizer: Authorizer | None = None,
    policy: UriPolicy | None = None,
    retry: RetryOptions | None = None,
    timeout: timedelta | None = None,
    max_response_size: int | None = None,
    accept: str = _JSON,
    endpoint: str = "",
) -> bytes:
    """Performs a GET, tried again per ``retry``, and returns the body of a 2xx response.

    Raises:
        TransmitterUnavailableError: if the transmitter answered with another status, or the
            request could not be authorized.
        httpx.TransportError, ResponseTooLargeError, TimeoutError, UriPolicyError: as :func:`send`.
    """
    options = retry if retry is not None else RetryOptions()

    async def call() -> HttpResponse:
        return await send(
            client,
            "GET",
            url,
            authorizer=authorizer,
            policy=policy,
            timeout=timeout,
            max_response_size=max_response_size,
            headers={"Accept": accept},
            endpoint=endpoint,
        )

    response = await retrying(options, call)
    if not response.successful:
        raise TransmitterUnavailableError(None, f"the transmitter answered with status {response.status}")
    return response.body


async def exchange(
    client: httpx.AsyncClient,
    method: str,
    url: str,
    *,
    authorizer: Authorizer | None = None,
    policy: UriPolicy | None = None,
    retry: RetryOptions | None = None,
    timeout: timedelta | None = None,
    max_response_size: int | None = None,
    json_body: bytes | None = None,
    endpoint: str = "",
) -> HttpResponse:
    """Calls an endpoint of the transmitter, authorized by ``authorizer``, with a JSON body if
    given, tried again per ``retry``, and once more when the transmitter answers 401 and the
    authorizer, told to invalidate its token
    (:class:`~easyssf.receiver.authorizer.TokenInvalidator`), authorizes the request differently:
    the access token expired or was revoked and there is a new one. An authorizer that has no
    other token, a configured one for example, is not asked the same question twice. The response
    comes back whatever its status.

    Raises:
        TransmitterUnavailableError: if the request could not be authorized.
        httpx.TransportError, ResponseTooLargeError, TimeoutError, UriPolicyError: as :func:`send`.
    """
    options = retry if retry is not None else RetryOptions()
    headers = {"Accept": _JSON}
    if json_body is not None:
        headers["Content-Type"] = _JSON

    async def call() -> HttpResponse:
        return await send(
            client,
            method,
            url,
            authorizer=authorizer,
            policy=policy,
            timeout=timeout,
            max_response_size=max_response_size,
            headers=headers,
            body=json_body,
            endpoint=endpoint,
        )

    response = await retrying(options, call)
    if (
        response.status == 401
        and authorizer is not None
        and invalidate_token(authorizer)
        and await _authorizes_differently(
            client,
            authorizer,
            method=method,
            url=url,
            headers=headers,
            body=json_body,
            endpoint=endpoint,
            sent=response.sent,
        )
    ):
        return await retrying(options, call)
    return response


async def _authorizes_differently(
    client: httpx.AsyncClient,
    authorizer: Authorizer,
    *,
    method: str,
    url: str,
    headers: dict[str, str],
    body: bytes | None,
    endpoint: str,
    sent: httpx.Headers | None,
) -> bool:
    """Whether the authorizer now sends other headers than the ones a request was sent with:
    whether trying the request again asks the transmitter another question."""
    if sent is None:
        return True
    probe = client.build_request(method, url, headers=headers, content=body)
    with_endpoint(probe, endpoint)
    await authorizer.authorize(probe)
    return probe.headers != sent


@runtime_checkable
class TokenProvider(Protocol):
    """Provides the access token the receiver authenticates with when it calls the stream
    management and poll endpoints of the transmitter. Implement it to obtain the token in another
    way than the built-in ones: :class:`NoToken`, :class:`FixedToken` and
    :class:`ClientCredentialsTokenProvider`. A provider that also implements
    :class:`~easyssf.receiver.authorizer.TokenInvalidator` is told when the transmitter rejected
    the token."""

    async def access_token(self) -> str:
        """The token to send as bearer token, ``""`` to call the transmitter without
        authentication.

        Raises:
            TransmitterUnavailableError: if the token could not be obtained.
        """
        ...


class FixedToken:
    """A :class:`TokenProvider` (and :class:`~easyssf.receiver.authorizer.Authorizer`) that
    always sends the same token, for transmitters that hand out long-lived tokens.

    Args:
        token: the access token.
    """

    __slots__ = ("_token",)

    def __init__(self, token: str) -> None:
        self._token = token

    async def access_token(self) -> str:
        """The fixed token."""
        return self._token

    async def authorize(self, request: httpx.Request) -> None:
        """Sets the fixed token as bearer token, nothing if it is ``""``."""
        if self._token:
            request.headers["Authorization"] = "Bearer " + self._token

    def __repr__(self) -> str:
        return "FixedToken(...)"


class NoToken:
    """A :class:`TokenProvider` (and :class:`~easyssf.receiver.authorizer.Authorizer`) for
    transmitters whose endpoints need no authentication."""

    __slots__ = ()

    async def access_token(self) -> str:
        """``""``: no token."""
        return ""

    async def authorize(self, request: httpx.Request) -> None:
        """Changes nothing."""


@dataclass(frozen=True, slots=True)
class ClientCredentialsOptions:
    """How a :class:`ClientCredentialsTokenProvider` obtains tokens. Start from
    :func:`default_client_credentials_options`."""

    scopes: tuple[str, ...] = ()
    """The scopes to request, none by default."""
    authenticate_with_request_body: bool = False
    """Sends the client credentials in the request body (``client_secret_post``) instead of with
    HTTP basic authentication (``client_secret_basic``, RFC 6749, section 2.3.1). Without effect
    on a client that authenticates with its certificate
    (:meth:`ClientCredentialsTokenProvider.with_tls_client_authentication`) or with a JWT
    (:meth:`~ClientCredentialsTokenProvider.with_private_key_jwt`,
    :meth:`~ClientCredentialsTokenProvider.with_client_assertion`)."""
    client_assertion_algorithm: str = ""
    """The JWS algorithm of the client assertion of
    :meth:`ClientCredentialsTokenProvider.with_private_key_jwt`, when the default for the key does
    not suit the authorization server: ``RS256``, ``RS384``, ``RS512``, ``PS256``, ``PS384`` or
    ``PS512`` for an RSA key."""
    client_assertion_audience: str = ""
    """The ``aud`` of the client assertion of
    :meth:`ClientCredentialsTokenProvider.with_private_key_jwt`, for an authorization server that
    expects its issuer identifier there instead of the token endpoint; the token endpoint if
    ``""``. Without effect on an assertion the client is given
    (:meth:`~ClientCredentialsTokenProvider.with_client_assertion`)."""
    expiry_safety_window: timedelta = timedelta(seconds=30)
    """How long before its expiry a token is renewed, 30 seconds by default; never more than a
    quarter of the token's lifetime."""
    additional_parameters: tuple[tuple[str, str], ...] = ()
    """Form parameters to send with the token request in addition to the grant, for extensions of
    the token endpoint; ``grant_type`` and ``scope`` are not replaced."""
    policy: UriPolicy = UriPolicy()
    """Decides which redirects of the token endpoint are followed; the strict one (https, or http
    on loopback) by default."""
    timeout: timedelta | None = None
    """How long the token request waits; :data:`DEFAULT_HTTP_TIMEOUT` if ``None``."""
    max_response_size: int | None = None
    """The largest token response read, in bytes; :data:`MAX_RESPONSE_SIZE` if ``None``."""
    clock: Clock = system_clock
    """The clock the expiry is measured by."""
    logger: logging.Logger | None = None
    """Where the provider warns about a key that is being deprecated;
    ``easyssf.receiver.transmitter`` by default."""


class _ClientAuthentication(Enum):
    """How a :class:`ClientCredentialsTokenProvider` authenticates."""

    SECRET = "secret"  # noqa: S105 - the name of the method
    TLS = "tls"
    PRIVATE_KEY_JWT = "private_key_jwt"
    CLIENT_ASSERTION = "client_assertion"


def default_client_credentials_options() -> ClientCredentialsOptions:
    """The defaults: basic authentication, a 30 second safety window, the strict policy."""
    return ClientCredentialsOptions()


class ClientCredentialsTokenProvider:
    """A :class:`TokenProvider` (and :class:`~easyssf.receiver.authorizer.Authorizer`) that
    obtains access tokens with the OAuth2 client credentials grant (RFC 6749, section 4.4) and
    caches them until shortly before they expire.

    The client authenticates with its secret (``client_secret_basic``, or ``client_secret_post``
    with :attr:`ClientCredentialsOptions.authenticate_with_request_body`), or with its TLS client
    certificate, see :meth:`with_tls_client_authentication`, or with a JWT it signs with its
    private key, see :meth:`with_private_key_jwt`, or with a JWT of the platform it runs on, see
    :meth:`with_client_assertion`.

    Args:
        client: the client the token endpoint is called with.
        token_url: the token endpoint.
        client_id: the client id of the receiver.
        client_secret: the client secret of the receiver.
        options: how tokens are obtained; the defaults if ``None``.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        token_url: str,
        client_id: str,
        client_secret: str,
        options: ClientCredentialsOptions | None = None,
    ) -> None:
        self._client = client
        self._token_url = token_url
        self._client_id = client_id
        self._client_secret = client_secret
        self._options = options if options is not None else default_client_credentials_options()
        self._authentication = _ClientAuthentication.SECRET
        self._assertion_signer: ClientAssertionSigner | None = None
        self._assertions: ClientAssertionProvider | None = None
        self._lock = asyncio.Lock()
        self._cached = ""
        self._expires_at: datetime | None = None

    @classmethod
    def with_tls_client_authentication(
        cls,
        client: httpx.AsyncClient,
        token_url: str,
        client_id: str,
        options: ClientCredentialsOptions | None = None,
    ) -> ClientCredentialsTokenProvider:
        """A provider for a client that authenticates with its X.509 certificate in the TLS
        handshake, OAuth 2.0 Mutual-TLS Client Authentication (RFC 8705, section 2): the methods
        ``tls_client_auth`` and ``self_signed_tls_client_auth``, which differ only in how the
        authorization server checks the certificate. The token request names the client with
        ``client_id`` (RFC 8705, section 2) and carries no secret.

        The certificate is not part of the request, the HTTP client presents it: give an
        ``httpx.AsyncClient`` whose ``verify`` is an ``ssl.SSLContext`` with the key material
        (``load_cert_chain``). The access tokens of such a client are usually bound to its
        certificate (RFC 8705, section 3), so the calls to the transmitter have to present it as
        well: give the stream client and the poller the same HTTP client. ``token_url`` is the
        token endpoint; of an authorization server that publishes ``mtls_endpoint_aliases``
        (RFC 8705, section 5) the ``token_endpoint`` of those.
        """
        provider = cls(client, token_url, client_id, "", options)
        provider._authentication = _ClientAuthentication.TLS
        return provider

    @classmethod
    def with_client_assertion(
        cls,
        client: httpx.AsyncClient,
        token_url: str,
        client_id: str,
        assertions: ClientAssertionProvider | ClientAssertionCallable,
        options: ClientCredentialsOptions | None = None,
    ) -> ClientCredentialsTokenProvider:
        """A provider for a client that authenticates with a JWT it is given instead of one it
        signs (RFC 7523, section 2.2): the token of the workload that the platform issues, such as
        the projected service account token of a Kubernetes pod, accepted by an authorization
        server that federates with the issuer of the platform. The assertion is asked for with
        every token request. ``client_id`` is sent as ``client_id``; ``""`` sends none, for an
        authorization server that tells the client by the assertion alone.
        """
        provider = cls(client, token_url, client_id.strip(), "", options)
        provider._authentication = _ClientAuthentication.CLIENT_ASSERTION
        provider._assertions = as_client_assertion_provider(assertions)
        return provider

    @classmethod
    def with_private_key_jwt(
        cls,
        client: httpx.AsyncClient,
        token_url: str,
        client_id: str,
        private_key: ClientAssertionKey,
        *,
        key_id: str = "",
        certificate: x509.Certificate | None = None,
        options: ClientCredentialsOptions | None = None,
    ) -> ClientCredentialsTokenProvider:
        """A provider for a client that authenticates with a JWT it signs with its private key,
        the method ``private_key_jwt`` (OpenID Connect Core 1.0, section 9; RFC 7523, sections 2.2
        and 3). The authorization server verifies the JWT with the public key registered for the
        client, as a certificate or in its JWK Set. Every token request carries a new assertion
        that is valid for a minute, with the client id as ``iss`` and ``sub``, a ``jti`` of its
        own and the token endpoint as ``aud``, unless
        :attr:`ClientCredentialsOptions.client_assertion_audience` names another audience.

        ``private_key`` is the RSA or EC key to sign with, see
        :func:`~easyssf.receiver.clientauth.load_private_key`. The algorithm is ``RS256`` for an
        RSA key and ``ES256``, ``ES384`` or ``ES512`` by the curve of an EC key, unless
        :attr:`ClientCredentialsOptions.client_assertion_algorithm` names another one that fits
        the key. A key of the curve P-256 is used with a warning, as ``ES256`` is being deprecated
        (draft-jones-jose-update-alg-recommendations); prefer an RSA key of 3072 bits or more or
        the curve P-384. ``key_id`` is the ``kid`` header of the assertion, by which an
        authorization server picks the key from the JWK Set of the client; ``""`` sends none.

        ``certificate`` is the certificate of the private key, for an authorization server that
        finds the key of the client by its certificate, Microsoft Entra ID for instance: the
        assertion then names it in its ``x5t#S256`` header, the SHA-256 thumbprint of its DER
        encoding (RFC 7515, section 4.1.8), next to the ``kid`` if one is set. Entra looks for the
        thumbprint and not for a ``kid``; with the algorithm ``PS256`` that is what it documents
        for its certificate credentials.

        The assertion has the ``typ`` header ``JWT`` and the claim ``nbf``, the time it was issued
        at. Both are optional in RFC 7523 and listed by Microsoft Entra ID; an authorization
        server that validates ``nbf`` and whose clock is behind the receiver's by more than it
        tolerates refuses the assertion as not yet valid.

        Raises:
            ValueError: for an empty client id, a key that is not a private RSA or EC key, an
                algorithm that does not fit the key, and a certificate that is not the one of the
                private key.
        """
        provider = cls(client, token_url, client_id, "", options)
        signer = ClientAssertionSigner(
            client_id, private_key, key_id, provider._options.client_assertion_algorithm, certificate
        )
        provider._authentication = _ClientAuthentication.PRIVATE_KEY_JWT
        provider._assertion_signer = signer
        if signer.algorithm == "ES256":
            # draft-jones-jose-update-alg-recommendations-00, section 3.1: deprecated
            (provider._options.logger or _log).warning(
                "The client assertions are signed with ES256: algorithms on 256-bit elliptic curves are being "
                "deprecated for JOSE, use an RSA key of 3072 bits or more or an EC key of the curve P-384 or P-521",
                extra={"client": client_id, "token_endpoint": token_url},
            )
        return provider

    @property
    def token_url(self) -> str:
        """The token endpoint."""
        return self._token_url

    @property
    def options(self) -> ClientCredentialsOptions:
        """How tokens are obtained."""
        return self._options

    async def access_token(self) -> str:
        """The cached token while it is valid, a new one otherwise.

        Raises:
            TransmitterUnavailableError: if the token endpoint could not be called, answered with
                an error status or without an ``access_token``.
        """
        async with self._lock:
            if self._cached and self._expires_at is not None and self._options.clock() < self._expires_at:
                return self._cached
            token, expires_at = await self._request_token()
            self._cached, self._expires_at = token, expires_at
            return token

    def invalidate(self) -> None:
        """Forgets the cached token: the next :meth:`access_token` requests a new one."""
        self._cached = ""
        self._expires_at = None

    async def authorize(self, request: httpx.Request) -> None:
        """Sets the current access token as bearer token."""
        request.headers["Authorization"] = "Bearer " + await self.access_token()

    async def _request_token(self) -> tuple[str, datetime]:
        form: dict[str, str] = {"grant_type": "client_credentials"}
        if self._options.scopes:
            form["scope"] = " ".join(self._options.scopes)
        for name, value in self._options.additional_parameters:
            if name not in ("grant_type", "scope"):
                form[name] = value
        headers = {"Accept": _JSON, "Content-Type": "application/x-www-form-urlencoded"}
        if self._authentication in (_ClientAuthentication.PRIVATE_KEY_JWT, _ClientAuthentication.CLIENT_ASSERTION):
            if self._authentication is _ClientAuthentication.CLIENT_ASSERTION:
                assertion = await self._provided_client_assertion()
            else:
                assertion = self._signed_client_assertion()
            # RFC 7523, section 2.2; client_id is not needed, but some servers ask for it
            if self._client_id:
                form["client_id"] = self._client_id
            form["client_assertion_type"] = CLIENT_ASSERTION_TYPE
            form["client_assertion"] = assertion
        elif self._authentication is _ClientAuthentication.TLS:
            # RFC 8705, section 2: the certificate authenticates, client_id tells whose
            form["client_id"] = self._client_id
        elif self._options.authenticate_with_request_body:
            form["client_id"] = self._client_id
            form["client_secret"] = self._client_secret
        else:
            # RFC 6749, section 2.3.1: the id and secret are form-urlencoded before basic auth
            credentials = quote_plus(self._client_id) + ":" + quote_plus(self._client_secret)
            headers["Authorization"] = "Basic " + base64.b64encode(credentials.encode()).decode("ascii")
        failure = f"could not obtain an access token for the SSF transmitter from {for_message(self._token_url)}"
        try:
            response = await send(
                self._client,
                "POST",
                self._token_url,
                policy=self._options.policy,
                timeout=self._options.timeout,
                max_response_size=self._options.max_response_size,
                headers=headers,
                body=urlencode(form).encode(),
                endpoint=Endpoint.TOKEN,
            )
        except (httpx.TransportError, ResponseTooLargeError, TimeoutError, UriPolicyError) as error:
            raise TransmitterUnavailableError(error, failure) from error
        if not response.successful:
            raise TransmitterUnavailableError(
                None, f"{failure}: the token endpoint answered with status {response.status}"
            )
        try:
            body = parse_claims(response.body)
        except ValueError as error:
            raise TransmitterUnavailableError(error, failure) from error
        token = body.get("access_token")
        if not isinstance(token, str) or not token.strip():
            raise TransmitterUnavailableError(
                None, f"the token response of {for_message(self._token_url)} has no access_token"
            )
        expires_in = as_int(body.get("expires_in"))
        if expires_in is None or expires_in <= 0:
            expires_in = 60
        # renew ahead of the expiry, but still use a short-lived token for most of its lifetime
        window = min(self._options.expiry_safety_window, timedelta(seconds=expires_in // 4))
        return token, self._options.clock() + timedelta(seconds=expires_in) - window

    def _signed_client_assertion(self) -> str:
        assert self._assertion_signer is not None  # set with the authentication
        audience = self._options.client_assertion_audience.strip() or self._token_url
        try:
            return self._assertion_signer.sign(audience, self._options.clock())
        except Exception as error:
            raise TransmitterUnavailableError(
                error, f"could not sign the client assertion for the token endpoint {for_message(self._token_url)}"
            ) from error

    async def _provided_client_assertion(self) -> str:
        if self._assertions is None:
            raise TransmitterUnavailableError(
                None, f"there is no client assertion provider for the token endpoint {for_message(self._token_url)}"
            )
        try:
            assertion = await self._assertions.client_assertion()
        except Exception as error:
            raise TransmitterUnavailableError(
                error, f"could not obtain the client assertion for the token endpoint {for_message(self._token_url)}"
            ) from error
        if not isinstance(assertion, str) or not assertion.strip():
            raise TransmitterUnavailableError(
                None, f"there is no client assertion for the token endpoint {for_message(self._token_url)}"
            )
        return assertion.strip()

    def __repr__(self) -> str:
        return (
            f"ClientCredentialsTokenProvider(token_url={self._token_url!r}, client_id={self._client_id!r}, "
            f"authentication={self._authentication.value!r})"
        )


class HealthStatus(Enum):
    """Whether the receiver is in contact with a transmitter."""

    HEALTHY = "healthy"
    """The transmitter was reached: its metadata was retrieved (push) or the last poll succeeded
    (poll), and its stream, if it is looked up or managed, is registered."""
    DEGRADED = "degraded"
    """No contact with the transmitter yet. The application starts without it."""
    UNHEALTHY = "unhealthy"
    """The last poll failed, or the stream cannot be used."""

    def worse(self, other: HealthStatus) -> HealthStatus:
        """The worse of the two statuses."""
        if HealthStatus.UNHEALTHY in (self, other):
            return HealthStatus.UNHEALTHY
        if HealthStatus.DEGRADED in (self, other):
            return HealthStatus.DEGRADED
        return HealthStatus.HEALTHY

    def __str__(self) -> str:
        """The lowercase name."""
        return self.value


@dataclass(frozen=True, slots=True)
class TransmitterHealth:
    """The health of one transmitter, see :meth:`Transmitter.health`."""

    status: HealthStatus
    name: str
    issuer: str
    delivery: str
    """``push`` or ``poll``."""
    metadata_resolved: bool = False
    """Whether the metadata was retrieved."""
    jwks_uri: str = ""
    """The JWK Set location from the metadata, ``""`` if unknown."""
    stream_id: str = ""
    """The identifier of the stream, once known."""
    stream_registration: str = ""
    """The state of the stream registration, ``""`` if the stream is neither looked up nor managed."""
    stream_registration_error: str = ""
    """Why the stream registration failed."""
    last_poll_at: datetime | None = None
    """When the transmitter was last polled."""
    last_successful_poll_at: datetime | None = None
    """When the transmitter was last polled successfully."""
    poll_error: str = ""
    """Why the last poll failed."""
    pending_acks: int = 0
    """The number of acknowledgements and error reports waiting for the next poll request."""
    paused_until: datetime | None = None
    """Until when the transmitter asked not to be polled."""

    def to_mapping(self) -> dict[str, Any]:
        """The health as a JSON-ready mapping with the keys of the Go port, for a health endpoint."""
        health: dict[str, Any] = {
            "status": self.status.value,
            "name": self.name,
            "issuer": self.issuer,
            "delivery": self.delivery,
            "metadataResolved": self.metadata_resolved,
            "pendingAcks": self.pending_acks,
        }
        for key, value in (
            ("jwksUri", self.jwks_uri),
            ("streamId", self.stream_id),
            ("streamRegistration", self.stream_registration),
            ("streamRegistrationError", self.stream_registration_error),
            ("pollError", self.poll_error),
        ):
            if value:
                health[key] = value
        for key, when in (
            ("lastPollAt", self.last_poll_at),
            ("lastSuccessfulPollAt", self.last_successful_poll_at),
            ("pausedUntil", self.paused_until),
        ):
            if when is not None:
                health[key] = when.isoformat()
        return health


@dataclass(eq=False)
class Transmitter:
    """One transmitter as the receiver holds it: its settings, how its SETs are verified, how it is
    called, the stream of the receiver at it, and the background work for it. The receiver builds
    one per configured transmitter, ``transmitter_customizers`` replace parts before the receiver is
    assembled, and an application that assembles a receiver by hand fills one in directly. A plain
    mutable dataclass."""

    name: str = DEFAULT_TRANSMITTER_NAME
    """The name of the transmitter, ``default`` for an unnamed one."""
    issuer: str = ""
    """The issuer of the transmitter, the ``iss`` of its SETs."""
    config: TransmitterConfig = field(default_factory=TransmitterConfig)
    """The settings the transmitter was built from, the defaults if it was not."""
    metadata: MetadataResolver | None = None
    """Resolves the metadata of the transmitter."""
    keys: JwkSetSource | None = None
    """Supplies the JWK Set the SETs are verified against."""
    verifier: Verifier | None = None
    """Verifies the SETs of the transmitter."""
    tokens: TokenProvider | None = None
    """Authenticates the receiver at the transmitter; ``None`` if the transmitter is not called."""
    authorizer: Authorizer | None = None
    """What the calls to the transmitter go through: the bearer token of :attr:`tokens` and the
    configured headers."""
    stream_client: StreamClient | None = None
    """Calls the stream management API; ``None`` if the transmitter is not called."""
    stream: ReceiverStream | None = None
    """Holds the stream of the receiver at the transmitter once it is known."""
    verification: StreamVerification | None = None
    """Validates verification events of the transmitter; one that checks the identifier of
    :attr:`stream` by default."""
    registrar: StreamRegistrar | None = None
    """Looks the stream up or registers it; ``None`` if the stream is neither looked up nor managed."""
    poller: Any = None
    """The ``Poller`` of ``easyssf.receiver.poll`` that polls the transmitter; ``None`` with push
    delivery. ``Any`` because the poller is built on top of this module."""
    auto_start_polling: bool = False
    """Whether :meth:`start` starts the poller; ``poll.auto-startup``."""
    push_authorization_header: str = field(default="", repr=False)
    """The ``Authorization`` header the transmitter has to send to the push endpoint, ``""`` if
    none is expected."""
    subject_issuers: list[str] = field(default_factory=list)
    """The issuers the transmitter is responsible for besides its own; its events take effect on
    the users, sessions and tokens of its own issuer and these only, see
    :attr:`EventContext.subject_issuers <easyssf.receiver.event.EventContext.subject_issuers>`. An
    identity provider is responsible for its own users; a transmitter that is a service of its
    own, next to the identity provider that issues the tokens, is given the issuer of that."""

    def __str__(self) -> str:
        """The name and issuer."""
        return f"{self.name} ({self.issuer})"

    async def start(self) -> None:
        """Starts the background work: looking up or registering the stream, and polling. The
        first poll follows the registration at once: the registrar wakes the poller."""
        if self.registrar is not None:
            if self.poller is not None:
                poller = self.poller
                self.registrar.add_listener(lambda _: poller.wake_up())
            await self.registrar.start()
        if self.poller is not None and self.auto_start_polling:
            await _maybe_await(self.poller.start())

    async def stop(self) -> None:
        """Stops the background work and sends the acknowledgements the poller owes. The
        registrar is stopped whatever the poller did; a failure of the poller is raised after."""
        try:
            if self.poller is not None:
                await _maybe_await(self.poller.stop())
        finally:
            if self.registrar is not None:
                await self.registrar.stop()

    @property
    def critical_subject_members(self) -> list[str]:
        """The ``critical_subject_members`` the transmitter declares in its metadata, empty if none
        or the metadata is not resolved yet: a SET of the transmitter was verified with its keys
        before, so the metadata is the resolved one."""
        if self.metadata is None:
            return []
        resolved = self.metadata.resolved
        return resolved.critical_subject_members if resolved is not None else []

    async def health(self) -> TransmitterHealth:
        """The health of the transmitter as of now, from what the receiver already knows; the
        transmitter is not called."""
        status = HealthStatus.DEGRADED
        metadata_resolved, jwks_uri = False, ""
        if self.metadata is not None and self.metadata.resolved is not None:
            status = HealthStatus.HEALTHY
            metadata_resolved = True
            jwks_uri = self.metadata.resolved.jwks_uri or ""
        stream_id = self.stream.stream_id if self.stream is not None else ""
        registration, registration_error = "", ""
        if self.registrar is not None:
            from .stream import StreamRegistrarState

            state = self.registrar.state
            registration, registration_error = str(state), self.registrar.last_error
            if state is StreamRegistrarState.FAILED:
                status = HealthStatus.UNHEALTHY
            elif state is not StreamRegistrarState.REGISTERED:
                status = HealthStatus.DEGRADED
        delivery = "push"
        last_poll_at: datetime | None = None
        last_successful_poll_at: datetime | None = None
        paused_until: datetime | None = None
        poll_error, pending_acks = "", 0
        if self.poller is not None:
            delivery = "poll"
            pending_acks = int(await _maybe_await(self.poller.pending_ack_count()) or 0)
            last_poll_at = self.poller.last_poll_at
            last_successful_poll_at = self.poller.last_successful_poll_at
            poll_error = self.poller.last_poll_error or ""
            paused_until = self.poller.paused_until
            if poll_error:
                status = HealthStatus.UNHEALTHY
            elif last_successful_poll_at is None and status is not HealthStatus.UNHEALTHY:
                status = HealthStatus.DEGRADED
        return TransmitterHealth(
            status=status,
            name=self.name,
            issuer=self.issuer,
            delivery=delivery,
            metadata_resolved=metadata_resolved,
            jwks_uri=jwks_uri,
            stream_id=stream_id,
            stream_registration=registration,
            stream_registration_error=registration_error,
            last_poll_at=last_poll_at,
            last_successful_poll_at=last_successful_poll_at,
            poll_error=poll_error,
            pending_acks=pending_acks,
            paused_until=paused_until,
        )


async def _maybe_await(result: Any) -> Any:
    """The result, awaited if it is awaitable: the poller is written on top of this module and may
    offer its methods sync or async."""
    if inspect.isawaitable(result):
        return await result
    return result
