"""Who is calling the transmitter, and what it may do there.

An authenticator says which receiver a request comes from and with what access (CAEP
Interoperability Profile 1.0, section 2.7): ``READ`` (``ssf.read``) for reading the configuration
and the status of its streams and for polling them, ``MANAGE`` (``ssf.manage``) for everything.
The port of ``SsfReceiverAuthenticator`` of the Java proof of concept, with its two first
implementations: a fixed bearer token and a JWT access token (RFC 9068).
"""

from __future__ import annotations

import hmac
import inspect
import json
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any, Final, Protocol, runtime_checkable
from urllib.parse import urlsplit

import httpx
from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import KeySet

from easyssf.core import Claims, as_int, audiences, parse_claims
from easyssf.core.uris import for_message, has_user_information, reason_of

from .settings import check_issuer

if TYPE_CHECKING:
    from .oauth2 import DpopProofVerifier

__all__ = [
    "SCOPE_MANAGE",
    "SCOPE_READ",
    "AuthenticatedReceiver",
    "AuthorizationServerKeys",
    "EndpointRequest",
    "FixedTokenAuthenticator",
    "InvalidTokenError",
    "JwtAccessTokenAuthenticator",
    "ReceiverAccess",
    "ReceiverAuthenticator",
    "any_of",
    "bearer_token",
    "credentials",
]

SCOPE_READ: Final = "ssf.read"
"""The scope of a receiver that reads its streams (CAEP Interoperability Profile 1.0, section 2.7)."""
SCOPE_MANAGE: Final = "ssf.manage"
"""The scope of a receiver that manages its streams."""

_ACCESS_TOKEN_TYPES: Final = ("at+jwt", "application/at+jwt")
_ALGORITHMS: Final = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")
_MAX_TOKEN_SIZE: Final = 16 * 1024
_KEY_REFRESH_SECONDS: Final = 30.0


class ReceiverAccess(Enum):
    """What a receiver may do at a transmitter."""

    READ = "read"
    """Read the configuration and the status of its streams, and poll them."""
    MANAGE = "manage"
    """Everything: create, change and delete streams, their status and subjects, ask for a
    verification."""

    def allows(self, needed: ReceiverAccess) -> bool:
        """Whether this access is enough for what needs ``needed``."""
        return self is ReceiverAccess.MANAGE or needed is ReceiverAccess.READ


@dataclass(frozen=True, slots=True)
class AuthenticatedReceiver:
    """The receiver a request comes from."""

    name: str
    """The name of the receiver, unique for one transmitter: what its streams belong to."""
    access: ReceiverAccess | None = ReceiverAccess.MANAGE
    """What it may do; ``None`` for a receiver that is known and may do nothing, which is
    answered with 403."""


@dataclass(frozen=True, slots=True)
class EndpointRequest:
    """A request to the transmitter, as whatever serves HTTP hands it over."""

    method: str
    """The HTTP method, in upper case."""
    url: str
    """The URL as the receiver called it, with scheme, host and query."""
    headers: Mapping[str, str]
    """The headers, by their names in lower case."""
    body: bytes = b""
    """The body."""
    client_certificate: bytes | None = None
    """The certificate the receiver presented in the TLS handshake, in DER; ``None`` if it
    presented none or whatever serves HTTP does not know. What an access token that is bound to
    a certificate is checked against (RFC 8705, section 3)."""

    def __repr__(self) -> str:
        # a receiver may have put a token into the URL (RFC 6750, section 2.3), and has one in
        # its headers: neither is for a log
        return (
            f"EndpointRequest(method={self.method!r}, url={for_message(self.url)!r}, "
            f"headers={sorted(self.headers)}, body=({len(self.body)} bytes))"
        )

    def header(self, name: str) -> str:
        """A header by its name in any case, ``""`` if absent."""
        return self.headers.get(name.lower(), "")


class InvalidTokenError(Exception):
    """The request carries credentials that are not valid: answered with 401 and
    ``invalid_token`` (RFC 6750, section 3.1). The message is for the log, not for the caller."""


@runtime_checkable
class ReceiverAuthenticator(Protocol):
    """Tells which receiver is calling which transmitter and what it may do there, from the
    request. It is asked with the issuer that is called: a token for one tenant is not a token
    for another."""

    def authenticate(
        self, issuer: str, request: EndpointRequest
    ) -> AuthenticatedReceiver | Awaitable[AuthenticatedReceiver | None] | None:
        """The receiver of the request, ``None`` for credentials this authenticator does not
        know, which is answered with 401 unless another one knows them. Sync or async.

        Raises:
            InvalidTokenError: the credentials are of this authenticator's kind and not valid.
        """
        ...


def bearer_token(request: EndpointRequest) -> str:
    """The token of the ``Authorization: Bearer`` header (RFC 6750, section 2.1), ``""`` if the
    request has none."""
    scheme, _, token = request.header("authorization").strip().partition(" ")
    return token.strip() if scheme.lower() == "bearer" else ""


def credentials(request: EndpointRequest) -> tuple[str, str]:
    """The scheme, in lower case, and the token of an ``Authorization`` header with the scheme
    ``Bearer`` (RFC 6750, section 2.1) or ``DPoP`` (RFC 9449, section 7.1); ``("", "")`` for a
    request that has neither."""
    scheme, _, token = request.header("authorization").strip().partition(" ")
    scheme, token = scheme.lower(), token.strip()
    return (scheme, token) if scheme in ("bearer", "dpop") and token else ("", "")


class FixedTokenAuthenticator:
    """Knows one receiver by one fixed bearer token, compared in constant time.

    Args:
        name: the name of the receiver.
        token: its access token.
        access: what it may do, everything by default.
        issuer: the transmitter the token is for; ``""`` for any, where there is one transmitter.

    Raises:
        ValueError: the name or the token is empty.
    """

    def __init__(self, name: str, token: str, access: ReceiverAccess = ReceiverAccess.MANAGE, issuer: str = "") -> None:
        if not name.strip() or not token.strip():
            raise ValueError("a receiver with a fixed token needs a name and a token")
        self._receiver = AuthenticatedReceiver(name, access)
        self._token = token.encode()
        self._issuer = issuer.rstrip("/")

    def authenticate(self, issuer: str, request: EndpointRequest) -> AuthenticatedReceiver | None:
        """Implements :class:`ReceiverAuthenticator`."""
        if self._issuer and issuer.rstrip("/") != self._issuer:
            return None
        token = bearer_token(request).encode()
        return self._receiver if token and hmac.compare_digest(token, self._token) else None

    def __repr__(self) -> str:
        # never the token
        return f"FixedTokenAuthenticator({self._receiver.name!r}, access={self._receiver.access})"


class _AnyOf:
    def __init__(self, authenticators: Sequence[ReceiverAuthenticator]) -> None:
        self._authenticators = tuple(authenticators)

    async def authenticate(self, issuer: str, request: EndpointRequest) -> AuthenticatedReceiver | None:
        invalid: InvalidTokenError | None = None
        for authenticator in self._authenticators:
            try:
                receiver = authenticator.authenticate(issuer, request)
                if inspect.isawaitable(receiver):
                    receiver = await receiver
            except InvalidTokenError as error:
                # another one may know the credentials: a fixed token is no JWT
                invalid = invalid or error
                continue
            if receiver is not None:
                return receiver
        if invalid is not None:
            raise invalid
        return None

    def __repr__(self) -> str:
        return f"any_of({', '.join(repr(authenticator) for authenticator in self._authenticators)})"


def any_of(*authenticators: ReceiverAuthenticator) -> ReceiverAuthenticator:
    """An authenticator that asks the given ones in order and answers with the first receiver
    one of them knows."""
    return _AnyOf(authenticators)


JwkSetProvider = Callable[[bool], "KeySet | Awaitable[KeySet]"]
"""Supplies the keys access tokens are verified with; called with whether to fetch them anew."""


class AuthorizationServerKeys:
    """The keys of an authorization server, from the ``jwks_uri`` of its metadata (RFC 8414,
    section 3) or from a given ``jwks_uri``, fetched when first needed and again for a ``kid``
    that is not among them, at most every 30 seconds.

    The metadata and the keys are fetched over ``https`` only, unless the URL is one of
    ``insecure_urls``, for development; and an issuer without a host, or with a query or a
    fragment, is refused before any URL is built from it (RFC 8414, section 2). The metadata has
    to name the issuer it was asked for (section 3.3).

    Args:
        issuer: the issuer of the authorization server.
        client: the HTTP client; redirects are not followed.
        jwks_uri: where the keys are, to skip the metadata.
        insecure_urls: the ``http`` URLs that may be called.

    Raises:
        ValueError: the issuer or the ``jwks_uri`` is refused.
    """

    def __init__(
        self, issuer: str, client: httpx.AsyncClient, *, jwks_uri: str = "", insecure_urls: Sequence[str] = ()
    ) -> None:
        self._insecure = tuple(insecure_urls)
        if issuer not in self._insecure:
            check_issuer(issuer, "the issuer of the authorization server")
        else:
            parts = urlsplit(issuer)
            if not parts.hostname or parts.query or parts.fragment:
                raise ValueError("the issuer of the authorization server must have a host and no query or fragment")
            if has_user_information(issuer):
                # an issuer names an authorization server, nothing logs in with it
                raise ValueError("the issuer of the authorization server must not have user information")
        self._issuer = issuer
        self._client = client
        self._jwks_uri = jwks_uri
        if jwks_uri:
            self._check_url(jwks_uri, "jwks_uri")
        self._keys: KeySet | None = None
        self._fetched_at = 0.0

    @property
    def metadata_url(self) -> str:
        """``/.well-known/oauth-authorization-server`` between the host and the path of the
        issuer (RFC 8414, section 3)."""
        parts = urlsplit(self._issuer)
        return f"{parts.scheme}://{parts.netloc}/.well-known/oauth-authorization-server{parts.path.rstrip('/')}"

    def _check_url(self, url: str, what: str) -> None:
        if has_user_information(url):
            raise ValueError(f"{what} of the authorization server must not have user information")
        if url in self._insecure:
            return
        parts = urlsplit(url)
        if parts.scheme != "https" or not parts.hostname:
            raise ValueError(f"{what} of the authorization server must be an https URL")

    async def __call__(self, refresh: bool) -> KeySet:
        """Implements :data:`JwkSetProvider`."""
        fresh = time.monotonic() - self._fetched_at < _KEY_REFRESH_SECONDS
        if self._keys is not None and (not refresh or fresh):
            return self._keys
        if not self._jwks_uri:
            metadata = await self._get(self.metadata_url, "the metadata")
            if metadata.get("issuer") != self._issuer:
                raise InvalidTokenError("the metadata of the authorization server names another issuer")
            jwks_uri = metadata.get("jwks_uri")
            if not isinstance(jwks_uri, str):
                raise InvalidTokenError("the metadata of the authorization server has no jwks_uri")
            try:
                self._check_url(jwks_uri, "jwks_uri")
            except ValueError as error:
                raise InvalidTokenError(str(error)) from None
            self._jwks_uri = jwks_uri
        self._keys = KeySet.import_key_set(await self._get(self._jwks_uri, "the keys"))  # type: ignore[arg-type]
        self._fetched_at = time.monotonic()
        return self._keys

    async def _get(self, url: str, what: str) -> dict[str, Any]:
        # The messages name neither the URL, which for the keys is one the authorization server
        # provides, nor what the HTTP client or the parser says, which may quote it: text of
        # somebody else is named by its type. Any exception of the HTTP client is a call that
        # failed, also one that is no httpx.HTTPError.
        try:
            response = await self._client.get(url, follow_redirects=False, headers={"Accept": "application/json"})
        except Exception as error:
            raise InvalidTokenError(f"could not read {what} of the authorization server: {reason_of(error)}") from error
        if response.status_code != 200:
            raise InvalidTokenError(f"the authorization server answered {response.status_code} for {what}")
        try:
            return parse_claims(response.content)
        except (ValueError, JoseError) as error:
            raise InvalidTokenError(f"{what} of the authorization server is no JSON object") from error


class JwtAccessTokenAuthenticator:
    """Knows receivers by a JWT access token of an authorization server (RFC 9068): typed
    ``at+jwt``, signed with a key of the server, issued by it, for this transmitter as audience,
    and not expired, with ``exp`` required. The receiver is the client the token was issued to
    (``client_id``), under the name ``receivers`` gives it, and its access follows the scopes
    ``ssf.manage`` and ``ssf.read`` (CAEP Interoperability Profile 1.0, section 2.7); a token with
    neither may do nothing, which is answered with 403.

    A token that names its holder in ``cnf`` is a token for that holder only: one that is bound
    to a certificate (RFC 8705, section 3) is accepted from the caller that presented that
    certificate in the TLS handshake (:attr:`EndpointRequest.client_certificate`), one that is
    bound to a key (RFC 9449) with the ``DPoP`` scheme and a proof the ``dpop_proof_verifier``
    accepts, and one that is bound in a way that cannot be checked here not at all. A JWT is
    verified without asking its issuer: a token that was revoked is accepted until it expires;
    :class:`~easyssf.transmitter.oauth2.IntrospectionAuthenticator` asks.

    Args:
        issuer: the issuer of the authorization server, the ``iss`` of its tokens.
        keys: its keys, a JWK Set as a mapping or a :data:`JwkSetProvider` such as
            :class:`AuthorizationServerKeys`.
        audience: the ``aud`` a token must have; the issuer of the transmitter that is called if
            ``""``.
        receivers: the name of the receiver of each client id; the client id is the name of a
            client that is not listed if ``None``, and such a client is unknown if a mapping is
            given.
        clock_skew: how far the clocks may differ, in seconds.
        client_id_claims: the claims the client is read from, ``client_id`` (RFC 9068, section
            2.2) and ``azp`` by default.
        client_credentials_only: whether only a token of the client itself is accepted (client
            credentials grant), ``True`` by default. With ``False`` a token a user got for the
            client, with the authorization code grant for example, makes that client the
            receiver as well.
        client_token_claims: how a token shows that the client got it for itself: its ``sub``
            is the client by default (RFC 9068, section 2.2), see
            :func:`~easyssf.transmitter.oauth2.is_of_the_client`.
        dpop_proof_verifier: verifies the DPoP proof of a request; without one, which is the
            default, a token that is bound to a key is refused.
    """

    def __init__(
        self,
        issuer: str,
        keys: Mapping[str, Any] | JwkSetProvider,
        *,
        audience: str = "",
        receivers: Mapping[str, str] | None = None,
        clock_skew: int = 60,
        client_id_claims: Sequence[str] = ("client_id", "azp"),
        client_credentials_only: bool = True,
        client_token_claims: Mapping[str, str] | None = None,
        dpop_proof_verifier: DpopProofVerifier | None = None,
    ) -> None:
        self._client_id_claims = tuple(client_id_claims)
        self._client_credentials_only = client_credentials_only
        self._client_token_claims = dict(client_token_claims) if client_token_claims is not None else None
        self._dpop_proof_verifier = dpop_proof_verifier
        self._issuer = issuer
        self._static = KeySet.import_key_set(dict(keys)) if isinstance(keys, Mapping) else None  # type: ignore[arg-type]
        self._provider = None if isinstance(keys, Mapping) else keys
        self._audience = audience
        self._receivers = dict(receivers) if receivers is not None else None
        self._clock_skew = clock_skew

    async def _keys(self, refresh: bool) -> KeySet:
        if self._static is not None:
            return self._static
        assert self._provider is not None
        keys = self._provider(refresh)
        return await keys if inspect.isawaitable(keys) else keys

    async def authenticate(self, issuer: str, request: EndpointRequest) -> AuthenticatedReceiver | None:
        """Implements :class:`ReceiverAuthenticator`."""
        from . import oauth2

        scheme, token = credentials(request)
        if not token or token.count(".") != 2 or len(token) > _MAX_TOKEN_SIZE:
            return None
        try:
            header = jws.extract_compact(token.encode()).protected
        except (JoseError, ValueError):
            return None
        # RFC 9068, section 2.1: the type tells an access token from an ID token or a SET
        if str(header.get("typ", "")).lower() not in _ACCESS_TOKEN_TYPES:
            raise InvalidTokenError("the token is not typed at+jwt")
        algorithm = header.get("alg")
        if algorithm not in _ALGORITHMS:
            raise InvalidTokenError("the token is signed with an algorithm that is not accepted")
        claims = await self._verified(token, str(algorithm), header.get("kid"))
        if claims.get("iss") != self._issuer:
            raise InvalidTokenError("the token is of another issuer")
        expected_audience = self._audience or issuer
        if expected_audience not in audiences(claims.get("aud")):
            raise InvalidTokenError("the token is for another audience")
        now = int(time.time())
        expires_at = as_int(claims.get("exp"))
        # RFC 9068, section 2.2: exp is required
        if expires_at is None or expires_at + self._clock_skew <= now:
            raise InvalidTokenError("the token is expired or has no exp")
        not_before = as_int(claims.get("nbf"))
        if not_before is not None and not_before - self._clock_skew > now:
            raise InvalidTokenError("the token is not yet valid")
        client_id = oauth2.client_id_of(claims, self._client_id_claims)
        if not client_id:
            raise InvalidTokenError("the token names no client")
        if self._receivers is None:
            name = client_id
        elif client_id in self._receivers:
            name = self._receivers[client_id]
        else:
            return None
        expected = self._client_token_claims
        own = oauth2.is_of_the_client(claims, client_id, *(() if expected is None else (expected,)))
        if self._client_credentials_only and not own:
            raise InvalidTokenError("the token was not issued to the client itself")
        # RFC 8705, section 3 and RFC 9449, section 7.1: a token that names its holder is a
        # token for that holder only
        if not await oauth2.is_presented_by_its_holder(
            token, claims.get("cnf"), scheme == "dpop", request, self._dpop_proof_verifier
        ):
            raise InvalidTokenError("the token is not presented by its holder")
        return AuthenticatedReceiver(name, oauth2.access_of(claims))

    async def _verified(self, token: str, algorithm: str, kid: object) -> Claims:
        for refresh in (False, True):
            keys = await self._keys(refresh)
            candidates = [key for key in keys.keys if not kid or key.kid == kid]
            for key in candidates:
                try:
                    return parse_claims(jws.deserialize_compact(token, key, algorithms=[algorithm]).payload)
                except (JoseError, ValueError, TypeError):
                    continue
            if candidates or self._static is not None:
                break
        raise InvalidTokenError("the token is not signed with a key of the authorization server")

    def __repr__(self) -> str:
        return f"JwtAccessTokenAuthenticator(issuer={self._issuer!r})"


def _dumps(value: Any) -> str:
    return json.dumps(value, separators=(",", ":"))
