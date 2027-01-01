"""Access tokens that are bound to their holder, and authorization servers that are asked about
every token.

A token that names its holder in ``cnf`` is a token for that holder only: bound to the
certificate of a mutual TLS handshake (RFC 8705, section 3) or to a key the caller proves to
have with a DPoP proof (RFC 9449). :func:`is_presented_by_its_holder` checks that for the
authenticators, :class:`DpopProofVerifier` verifies a proof, and
:class:`IntrospectionAuthenticator` knows receivers by tokens their authorization server is
asked about (RFC 7662), opaque ones included. The port of ``AccessTokenSsfReceiverAuthenticator``,
``NimbusSsfDpopProofVerifier``, ``IntrospectionSsfReceiverAuthenticator`` and
``HttpSsfTokenIntrospector`` of the Java proof of concept.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import inspect
import json
import logging
import secrets
import warnings
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Any, Final, Protocol
from urllib.parse import quote_plus, urlsplit

import httpx
from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, KeySet, OctKey, RSAKey

from easyssf.core import Claims, as_int, audiences, parse_claims
from easyssf.core.uris import for_message, has_user_information, reason_of

from .auth import (
    SCOPE_MANAGE,
    SCOPE_READ,
    AuthenticatedReceiver,
    EndpointRequest,
    InvalidTokenError,
    ReceiverAccess,
    credentials,
)

__all__ = [
    "DEFAULT_CLIENT_ID_CLAIMS",
    "DEFAULT_CLIENT_TOKEN_CLAIMS",
    "ClientAuthentication",
    "DpopProof",
    "DpopProofStore",
    "DpopProofVerifier",
    "HttpTokenIntrospector",
    "InMemoryDpopProofStore",
    "IntrospectionAuthenticator",
    "TokenIntrospector",
    "access_of",
    "client_id_of",
    "is_of_the_client",
    "is_presented_by_its_holder",
    "scopes_of",
]

_log: Final = logging.getLogger("easyssf.transmitter")

DEFAULT_CLIENT_ID_CLAIMS: Final = ("client_id", "azp")
"""The claims the client of a token is read from, in this order: ``client_id`` (RFC 9068,
section 2.2) or ``azp``, as authorization servers do not agree on it."""
DEFAULT_CLIENT_TOKEN_CLAIMS: Final[Mapping[str, str]] = {"sub": "{client_id}"}
"""How a token shows that the client got it for itself: its ``sub`` is the client (RFC 9068,
section 2.2)."""

_CERTIFICATE_THUMBPRINT: Final = "x5t#S256"
"""RFC 8705, section 3.1."""
_KEY_THUMBPRINT: Final = "jkt"
"""RFC 9449, section 6.1."""
_OTHER_CONFIRMATION_METHODS: Final = frozenset({"jwk", "jwe", "kid", "jku", "osc"})
"""The confirmation methods of the registry "JWT Confirmation Methods" (RFC 7800, section 6.2)
that cannot be checked here: a key or a reference to one (RFC 7800, sections 3.2 to 3.5) and an
OSCORE context (RFC 9203). A token that names one of them is bound in a way that is not checked
here, whatever else it names."""
_MAX_PROOF_SIZE: Final = 16 * 1024
"""A proof is a small JWT with a key in its header; what is larger is none."""
_MAX_TOKEN_SIZE: Final = 16 * 1024
_MIN_RSA_BITS: Final = 2048
_PROOF_ALGORITHMS: Final = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512")
_MAX_CACHED: Final = 10_000
"""Answers kept at most; more than that is a flood of tokens, not receivers."""
_JWT_BEARER: Final = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
"""RFC 7523, section 2.2."""
_MIN_SECRET_SIZE_FOR_JWT: Final = 32
"""RFC 7518, section 3.2: a key for HS256 has 256 bits or more."""

Clock = Callable[[], datetime]


def _now() -> datetime:
    return datetime.now(tz=UTC)


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _same(first: str, second: str) -> bool:
    return hmac.compare_digest(first.encode("utf-8", "surrogatepass"), second.encode("utf-8", "surrogatepass"))


# -- what a token says -----------------------------------------------------------------------------


def scopes_of(claims: Mapping[str, Any]) -> list[str]:
    """The scopes of a token: ``scope`` as one string (RFC 9068, section 2.2.3; RFC 7662, section
    2.2) or as an array, or ``scp``."""
    for claim in ("scope", "scp"):
        value = claims.get(claim)
        if isinstance(value, str):
            return value.split()
        if isinstance(value, list):
            return [scope for scope in value if isinstance(scope, str)]
    return []


def access_of(claims: Mapping[str, Any]) -> ReceiverAccess | None:
    """What the scopes of a token allow (CAEP Interoperability Profile 1.0, section 2.7):
    everything with ``ssf.manage``, reading with ``ssf.read``, nothing (``None``) with neither."""
    scopes = scopes_of(claims)
    if SCOPE_MANAGE in scopes:
        return ReceiverAccess.MANAGE
    if SCOPE_READ in scopes:
        return ReceiverAccess.READ
    return None


def client_id_of(claims: Mapping[str, Any], names: Sequence[str] = DEFAULT_CLIENT_ID_CLAIMS) -> str:
    """The client a token was issued to, from the first of the claims that names one; ``""`` if
    none does."""
    for name in names:
        value = claims.get(name)
        if isinstance(value, str) and value.strip():
            return value
    return ""


def is_of_the_client(
    claims: Mapping[str, Any], client_id: str, expected: Mapping[str, str] = DEFAULT_CLIENT_TOKEN_CLAIMS
) -> bool:
    """Whether the client got the token for itself (client credentials grant), which
    authorization servers show in ways of their own: it is the client's own if one of the given
    claims has the value that is expected of it, in which ``{client_id}`` stands for the client
    and ``{client_id:lowercase}`` for the client in lower case. Keycloak has
    ``preferred_username=service-account-{client_id:lowercase}``."""
    for claim, pattern in expected.items():
        value = pattern.replace("{client_id:lowercase}", client_id.lower()).replace("{client_id}", client_id)
        if claims.get(claim) == value:
            return True
    return False


# -- DPoP: RFC 9449 --------------------------------------------------------------------------------


class DpopProofStore(Protocol):
    """Remembers the DPoP proofs that were used, each until it is too old to be accepted, so that
    a proof that was overheard opens nothing a second time (RFC 9449, section 11.1). Several
    nodes need one store for all of them; :class:`InMemoryDpopProofStore` is for one process."""

    def first_use(self, proof_id: str, until: datetime) -> bool | Awaitable[bool]:
        """Whether the proof is used for the first time, and remembers it until the given time.
        ``False`` also for a proof that cannot be remembered: it is refused then. Sync or
        async."""
        ...


class InMemoryDpopProofStore:
    """Remembers the DPoP proofs that were used in the memory of this process, each until it is
    too old to be accepted. A store that is full refuses further proofs until older ones are
    forgotten, rather than forgetting one that could be used again.

    Args:
        clock: tells the time.
        max_proofs: how many proofs are remembered at a time, 100,000 by default.
    """

    def __init__(self, clock: Clock | None = None, max_proofs: int = 100_000) -> None:
        if max_proofs <= 0:
            raise ValueError("max_proofs must be positive")
        self._clock: Clock = clock if clock is not None else _now
        self._max_proofs = max_proofs
        self._used: dict[str, datetime] = {}
        self._tidied: datetime | None = None

    def first_use(self, proof_id: str, until: datetime) -> bool:
        """Implements :class:`DpopProofStore`."""
        if not proof_id:
            raise ValueError("proof_id must not be empty")
        now = self._clock()
        # once a second at most, and whenever there is no room
        if len(self._used) >= self._max_proofs or self._tidied is None or now - self._tidied > timedelta(seconds=1):
            self._tidied = now
            self._used = {proof: expiry for proof, expiry in self._used.items() if expiry > now}
        if len(self._used) >= self._max_proofs or proof_id in self._used:
            return False
        self._used[proof_id] = until
        return True

    def __len__(self) -> int:
        return len(self._used)


@dataclass(frozen=True, slots=True)
class DpopProof:
    """A DPoP proof that was verified."""

    jwk: Claims
    """The public key of its header, which signed it."""
    claims: Claims
    """Its claims."""
    key_thumbprint: str
    """The JWK SHA-256 thumbprint of that key (RFC 7638), what ``cnf.jkt`` of a token names."""


class DpopProofVerifier:
    """Verifies a DPoP proof by the rules of RFC 9449, section 4.3. A proof is accepted if

    - it is a signed JWT of the type ``dpop+jwt``;
    - its algorithm is an RSA or EC signature, and no symmetric one or none;
    - its header has the public key as ``jwk``, an RSA key of 2048 bits or more or an EC key,
      without the private part, and its signature verifies with that key;
    - it has ``jti``, ``htm``, ``htu`` and ``iat``;
    - ``htm`` is the method of the request and ``htu`` its URL without query and fragment,
      compared as RFC 3986, section 6.2 normalizes them: scheme and host whatever their case,
      the default port named or not;
    - it was made in the last minute, or as long as is set, and not in the future by more than
      that;
    - it was not used before, as the :class:`DpopProofStore` remembers.

    Whether the key is the one the access token is bound to (``cnf.jkt``) and whether the proof
    is for that token (``ath``) is checked by :func:`is_presented_by_its_holder` from what this
    returns. The transmitter gives out no nonce (RFC 9449, section 8), so a ``nonce`` in a proof
    is not looked at.

    Args:
        proofs: remembers the proofs that were used, in memory by default.
        clock: tells the time.
        max_age: for how long a proof is accepted after it was made, and how far in the future
            its ``iat`` may be, as clocks differ; 60 seconds by default.
    """

    def __init__(
        self,
        proofs: DpopProofStore | None = None,
        clock: Clock | None = None,
        max_age: timedelta = timedelta(seconds=60),
    ) -> None:
        if max_age <= timedelta(0):
            raise ValueError("max_age must be positive")
        self._clock: Clock = clock if clock is not None else _now
        self._proofs: DpopProofStore = proofs if proofs is not None else InMemoryDpopProofStore(self._clock)
        self._max_age = max_age

    async def verify(self, proof: str, method: str, target_uri: str, key_thumbprint: str = "") -> DpopProof | None:
        """The proof if it is a good one for a request with that method to that URL, ``None``
        otherwise.

        Args:
            proof: the value of the ``DPoP`` header.
            method: the HTTP method of the request.
            target_uri: its URL, without query and fragment.
            key_thumbprint: the key the token of the request is bound to, where it names one: a
                proof of another key is refused before it is remembered, so that nobody fills
                the memory of proofs with proofs of keys of their own.
        """
        if not proof or len(proof) > _MAX_PROOF_SIZE or not method or not target_uri:
            return None
        try:
            header = jws.extract_compact(proof.strip().encode("ascii"), registry=_ProofRegistry()).protected
            algorithm, jwk = header.get("alg"), header.get("jwk")
            if header.get("typ") != "dpop+jwt" or algorithm not in _PROOF_ALGORITHMS or not isinstance(jwk, dict):
                return None
            if any(member in jwk for member in ("d", "p", "q", "dp", "dq", "qi", "oth", "k")):
                return None
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                key = KeySet.registry_cls.import_key(dict(jwk))
            # RFC 9449, section 4.3, check 5 and 7: an asymmetric key, which an RSA or an EC key
            # is. NIST SP 800-131A: an RSA key of less than 2048 bits signs nothing any more
            if isinstance(key, RSAKey):
                if key.raw_value.key_size < _MIN_RSA_BITS:
                    return None
            elif not isinstance(key, ECKey):
                return None
            registry = _ProofRegistry(algorithms=[str(algorithm)])
            claims = parse_claims(jws.deserialize_compact(proof.strip(), key, registry=registry).payload)
            thumbprint = key.thumbprint()
        except (JoseError, ValueError, TypeError, KeyError, UnicodeError):
            return None
        jti, made_at = claims.get("jti"), as_int(claims.get("iat"))
        if not isinstance(jti, str) or not jti.strip() or made_at is None or claims.get("htm") != method:
            return None
        if not _is_same_uri(claims.get("htu"), target_uri):
            return None
        now = self._clock()
        try:
            made = datetime.fromtimestamp(made_at, tz=UTC)
        except (OverflowError, OSError, ValueError):
            return None
        if made < now - self._max_age or made > now + self._max_age:
            return None
        if key_thumbprint and not _same(key_thumbprint, thumbprint):
            return None
        # last, so that only a proof that is good otherwise is remembered; until it is too old
        # to be accepted anyway
        first = self._proofs.first_use(_proof_id(jti, thumbprint), made + self._max_age + timedelta(seconds=1))
        if inspect.isawaitable(first):
            first = await first
        return DpopProof(dict(jwk), claims, thumbprint) if first else None


class _ProofRegistry(jws.JWSRegistry):
    """A proof has its key in its header, and an RSA key is larger than the header joserfc takes
    by default; the proof as a whole is bounded before."""

    max_header_length = _MAX_PROOF_SIZE


def _is_same_uri(htu: object, target_uri: str) -> bool:
    """RFC 9449, section 4.3, check 9, with the normalization of RFC 3986, section 6.2.2 and
    6.2.3: the query and the fragment are left out, scheme and host are compared whatever their
    case, and the default port may be named or not."""
    if not isinstance(htu, str):
        return False
    try:
        return _normalized(htu) == _normalized(target_uri)
    except ValueError:
        return False


def _normalized(uri: str) -> str:
    parts = urlsplit(uri)
    scheme, host, port = parts.scheme.lower(), parts.hostname, parts.port
    if not scheme or not host:
        raise ValueError("not a URL")
    if (port == 443 and scheme == "https") or (port == 80 and scheme == "http"):
        port = None
    if ":" in host:
        host = f"[{host}]"
    return f"{scheme}://{host}{f':{port}' if port is not None else ''}{parts.path or '/'}"


def _proof_id(jti: str, key_thumbprint: str) -> str:
    """What a proof is remembered by: its ``jti`` with the key that signed it, as two clients
    may come to the same ``jti``. As a hash, which also keeps the store from holding what a
    client sent as it is."""
    digest = hashlib.sha256()
    for part in (key_thumbprint, jti):
        data = part.encode("utf-8", "surrogatepass")
        # with its length, so that no two lists of parts make the same input
        digest.update(f"{len(data)}:".encode())
        digest.update(data)
    return digest.hexdigest()


async def is_presented_by_its_holder(
    token: str,
    confirmation: object,
    dpop: bool,
    request: EndpointRequest,
    verifier: DpopProofVerifier | None = None,
) -> bool:
    """Whether an access token is presented by whom it was issued to (RFC 8705, section 3 and
    RFC 9449, section 7.1): a token that names its holder in ``cnf`` is a token for that holder
    only, and a token that names none is a bearer token.

    Args:
        token: the access token as it was sent.
        confirmation: its ``cnf`` claim, ``None`` for a token without one.
        dpop: whether it came with the ``DPoP`` scheme, which is for tokens that are bound to a
            key.
        request: the request it came with: its ``DPoP`` header, and the certificate its caller
            presented in the TLS handshake.
        verifier: verifies the proof; without one a token that is bound to a key is refused.
    """
    if confirmation is None:
        # RFC 9449, section 7.1: the DPoP scheme is for tokens that are bound
        return not dpop
    if not isinstance(confirmation, dict) or not confirmation:
        return False
    # bound in a way that cannot be checked here: by another confirmation method than the two,
    # or by none that is known. A member that is no confirmation method says nothing of the
    # holder and is left aside: Keycloak names what a jkt is for next to it
    # ("kc-jkt-type": "DPoP")
    if _OTHER_CONFIRMATION_METHODS & confirmation.keys() or (
        _CERTIFICATE_THUMBPRINT not in confirmation and _KEY_THUMBPRINT not in confirmation
    ):
        return False
    if _CERTIFICATE_THUMBPRINT in confirmation:
        thumbprint = confirmation[_CERTIFICATE_THUMBPRINT]
        certificate = request.client_certificate
        if not isinstance(thumbprint, str) or not certificate:
            return False
        if not _same(_b64(hashlib.sha256(certificate).digest()), thumbprint):
            return False
    if _KEY_THUMBPRINT not in confirmation:
        return not dpop
    key_thumbprint = confirmation[_KEY_THUMBPRINT]
    if not dpop or not isinstance(key_thumbprint, str) or not key_thumbprint:
        return False
    # RFC 9449, section 7.1 with section 4.3: the request has one proof, made for its method and
    # URL and for this token, not seen before, and signed with the key the token is bound to
    proof = request.header("dpop")
    if verifier is None or not proof.strip() or "," in proof:
        return False
    try:
        parts = urlsplit(request.url)
    except ValueError:
        return False
    if not parts.scheme or not parts.netloc:
        return False
    # without query and fragment, RFC 9449, section 4.2, and as it was sent
    target_uri = f"{parts.scheme}://{parts.netloc}{parts.path}"
    verified = await verifier.verify(proof, request.method.upper(), target_uri, key_thumbprint)
    if verified is None:
        return False
    # checked here, whatever the verifier made of the key it was given
    token_hash = _b64(hashlib.sha256(token.encode("ascii", "replace")).digest())
    hashed = verified.claims.get("ath")
    return _same(verified.key_thumbprint, key_thumbprint) and isinstance(hashed, str) and _same(hashed, token_hash)


# -- introspection: RFC 7662 -----------------------------------------------------------------------

TokenIntrospector = Callable[[str], Awaitable[Mapping[str, Any]]]
"""Asks an authorization server about an access token and returns the introspection response
(RFC 7662, section 2.2); raises if the call failed. :class:`HttpTokenIntrospector` asks over
HTTP."""


class ClientAuthentication(Enum):
    """How the transmitter authenticates at the introspection endpoint, as a client that has a
    secret (OpenID Connect Core 1.0, section 9)."""

    CLIENT_SECRET_BASIC = "client_secret_basic"  # noqa: S105
    """Identifier and secret in the ``Authorization`` header (RFC 6749, section 2.3.1)."""
    CLIENT_SECRET_POST = "client_secret_post"  # noqa: S105
    """Identifier and secret in the form, next to the token."""
    CLIENT_SECRET_JWT = "client_secret_jwt"  # noqa: S105
    """A JWT the client signs with its secret (RFC 7523, section 2.2), so that the secret itself
    is not sent."""

    @classmethod
    def of(cls, value: str) -> ClientAuthentication | None:
        """The method by its name as an authorization server and a client registration have it,
        in any case; ``None`` for one that is not known here."""
        return next((method for method in cls if method.value == value.strip().lower()), None)


class HttpTokenIntrospector:
    """Asks the introspection endpoint of an authorization server (RFC 7662, section 2.1): a
    ``POST`` of the token as a form, with the transmitter authenticated as a client of that
    authorization server by its identifier and secret, in one of the ways of
    :class:`ClientAuthentication`. The token leaves the application with every call, and with
    most of these ways the secret does too, so the endpoint has to be one with TLS: an ``https``
    URL, unless it is one of ``insecure_urls``, for development. A :data:`TokenIntrospector`.

    Args:
        client: the HTTP client; redirects are not followed.
        uri: the introspection endpoint.
        client_id: the client the transmitter is at the authorization server.
        client_secret: its secret.
        authentication: how the transmitter authenticates, ``client_secret_basic`` by default.
        audience: who a client assertion is for: the authorization server, which RFC 7523,
            section 3 leaves open how to name. Its issuer is what newer authorization servers
            expect, the URL of its token endpoint or of this endpoint what older ones do. Needed
            for ``client_secret_jwt`` only.
        insecure_urls: the ``http`` URLs that may be called.
        timeout: how long a call may take.
        clock: the clock a client assertion is dated by.

    Raises:
        ValueError: the endpoint is no ``https`` URL or has user information, the identifier or
            the secret is empty, or ``client_secret_jwt`` has no audience or a secret of less
            than 32 bytes.
    """

    def __init__(
        self,
        client: httpx.AsyncClient,
        uri: str,
        client_id: str,
        client_secret: str,
        *,
        authentication: ClientAuthentication = ClientAuthentication.CLIENT_SECRET_BASIC,
        audience: str = "",
        insecure_urls: Sequence[str] = (),
        timeout: timedelta = timedelta(seconds=10),
        clock: Clock | None = None,
    ) -> None:
        if not client_id.strip() or not client_secret.strip():
            raise ValueError("client_id and client_secret must not be empty")
        if has_user_information(uri):
            raise ValueError("the introspection endpoint must not have user information")
        parts = urlsplit(uri)
        if uri not in insecure_urls and (parts.scheme != "https" or not parts.hostname):
            raise ValueError("the introspection endpoint must be an https URL")
        if authentication is ClientAuthentication.CLIENT_SECRET_JWT:
            if not audience.strip():
                raise ValueError("audience must not be empty for client_secret_jwt")
            if len(client_secret.encode()) < _MIN_SECRET_SIZE_FOR_JWT:
                raise ValueError("the client secret must have 32 bytes or more for client_secret_jwt")
        self._client = client
        self._uri = uri
        self._client_id = client_id
        self._client_secret = client_secret
        self._authentication = authentication
        self._audience = audience
        self._timeout = timeout
        self._clock: Clock = clock if clock is not None else _now

    async def __call__(self, token: str) -> Mapping[str, Any]:
        """The introspection response for the token.

        Raises:
            RuntimeError: the endpoint did not answer, answered with another status than 200
                (RFC 7662, section 2.3), or not with a JSON object. The message names the
                endpoint without its query and quotes nothing of what was answered.
        """
        form = {"token": token, "token_type_hint": "access_token"}
        headers = {"Accept": "application/json"}
        if self._authentication is ClientAuthentication.CLIENT_SECRET_BASIC:
            # RFC 6749, section 2.3.1: both are form-encoded before they are joined
            pair = f"{quote_plus(self._client_id)}:{quote_plus(self._client_secret)}"
            headers["Authorization"] = "Basic " + base64.b64encode(pair.encode()).decode("ascii")
        elif self._authentication is ClientAuthentication.CLIENT_SECRET_POST:
            form["client_id"] = self._client_id
            form["client_secret"] = self._client_secret
        else:
            form["client_assertion_type"] = _JWT_BEARER
            form["client_assertion"] = self._assertion()
        where = for_message(self._uri)
        try:
            response = await self._client.post(
                self._uri,
                data=form,
                headers=headers,
                follow_redirects=False,
                timeout=self._timeout.total_seconds(),
            )
        except Exception as error:
            raise RuntimeError(f"The introspection endpoint {where} did not answer: {reason_of(error)}") from error
        # RFC 7662, section 2.2: a token that is not known is answered with 200 as well;
        # everything else is a fault of the call, section 2.3
        if response.status_code != 200:
            raise RuntimeError(f"The introspection endpoint {where} answered with status {response.status_code}")
        try:
            return parse_claims(response.content)
        except ValueError:
            raise RuntimeError(f"The introspection endpoint {where} did not answer with a JSON object") from None

    def _assertion(self) -> str:
        """RFC 7523, section 3: the client as issuer and subject, the authorization server as
        audience, good for a minute and for one use (``jti``); signed with the secret (OpenID
        Connect Core 1.0, section 9, ``client_secret_jwt``)."""
        now = int(self._clock().timestamp())
        claims = {
            "iss": self._client_id,
            "sub": self._client_id,
            "aud": self._audience,
            "jti": secrets.token_urlsafe(16),
            "iat": now,
            "exp": now + 60,
        }
        key = OctKey.import_key(self._client_secret.encode())
        return jws.serialize_compact({"alg": "HS256"}, json.dumps(claims).encode(), key, algorithms=["HS256"])

    def __repr__(self) -> str:
        # never the secret
        return f"HttpTokenIntrospector({for_message(self._uri)!r}, client_id={self._client_id!r})"


class IntrospectionAuthenticator:
    """Knows the receivers that are clients of one authorization server which is asked about
    every access token (OAuth 2.0 Token Introspection, RFC 7662): a token may be opaque, and one
    that was revoked is refused from then on. A
    :class:`~easyssf.transmitter.auth.ReceiverAuthenticator`.

    - **The token has to be active** (RFC 7662, section 2.2), and not expired or not yet valid
      where the response says when (``exp``, ``nbf``). A response that names an issuer has to
      name this one.
    - **The client has to be one of a receiver**, read from ``client_id`` of the response, or
      the claims that are set.
    - **The token has to be for the transmitter**: the ``aud`` of the response has to name the
      transmitter that is called, by its issuer, or the audience that is set. An authorization
      server that leaves ``aud`` out of its response gets no receiver in.
    - **The client got the token for itself** (``client_credentials_only``), and presents it as
      its holder where it is bound to a certificate or a key
      (:func:`is_presented_by_its_holder`).

    **Which tokens are shown to the authorization server.** Introspection hands the token to the
    authorization server, and a token of another one is none of its business (RFC 7662, section
    4). A JWT says who issued it and is shown only to that issuer; an opaque token says nothing
    and is shown.

    **Every request is a call** to the authorization server unless answers are kept
    (``cache_duration``): an active token is then not asked about again for that long, and a
    token that was revoked is accepted for that long at most.

    A fault of the call refuses the token: nobody is let in on an answer that did not come.

    Args:
        issuer: the issuer of the authorization server, what ``iss`` of its tokens is.
        receivers: the names of the receivers, by the identifier of the client each of them is
            at that authorization server.
        introspector: asks the authorization server, a :class:`HttpTokenIntrospector` for
            instance.
        audience: the ``aud`` a token must have; the issuer of the transmitter that is called if
            ``""``.
        client_id_claims: the claims the client is read from, ``client_id`` and ``azp``.
        client_credentials_only: whether only a token of the client itself is accepted; with
            ``False`` a token a user got for the client makes that client the receiver as well.
        client_token_claims: how a token shows that the client got it for itself, see
            :func:`is_of_the_client`.
        cache_duration: for how long an answer is kept, not at all by default.
        dpop_proof_verifier: verifies the DPoP proof of a request; without one a token that is
            bound to a key is refused.
        clock: tells the time.
    """

    def __init__(
        self,
        issuer: str,
        receivers: Mapping[str, str],
        introspector: TokenIntrospector,
        *,
        audience: str = "",
        client_id_claims: Sequence[str] = DEFAULT_CLIENT_ID_CLAIMS,
        client_credentials_only: bool = True,
        client_token_claims: Mapping[str, str] = DEFAULT_CLIENT_TOKEN_CLAIMS,
        cache_duration: timedelta = timedelta(0),
        dpop_proof_verifier: DpopProofVerifier | None = None,
        clock: Clock | None = None,
    ) -> None:
        if not issuer.strip():
            raise ValueError("issuer must not be empty")
        if cache_duration < timedelta(0):
            raise ValueError("cache_duration must not be negative")
        self._issuer = issuer
        self._receivers = dict(receivers)
        self._introspector = introspector
        self._audience = audience
        self._client_id_claims = tuple(client_id_claims)
        self._client_credentials_only = client_credentials_only
        self._client_token_claims = dict(client_token_claims)
        self._cache_duration = cache_duration
        self._dpop_proof_verifier = dpop_proof_verifier
        self._clock: Clock = clock if clock is not None else _now
        self._cache: dict[str, tuple[Mapping[str, Any], datetime]] = {}

    async def authenticate(self, issuer: str, request: EndpointRequest) -> AuthenticatedReceiver | None:
        """Implements :class:`~easyssf.transmitter.auth.ReceiverAuthenticator`."""
        scheme, token = credentials(request)
        if not token or len(token) > _MAX_TOKEN_SIZE:
            return None
        named = _unverified_issuer(token)
        if named is not None and named != self._issuer:
            # a token of another authorization server is none of this one's business
            return None
        claims = await self._active_claims(token)
        if claims is None:
            raise InvalidTokenError("the token is not active at the authorization server")
        client_id = client_id_of(claims, self._client_id_claims)
        if not client_id or client_id not in self._receivers:
            return None
        if (self._audience or issuer) not in audiences(claims.get("aud")):
            raise InvalidTokenError("the token is for another audience")
        if self._client_credentials_only and not is_of_the_client(claims, client_id, self._client_token_claims):
            raise InvalidTokenError("the token was not issued to the client itself")
        if not await is_presented_by_its_holder(
            token, claims.get("cnf"), scheme == "dpop", request, self._dpop_proof_verifier
        ):
            raise InvalidTokenError("the token is not presented by its holder")
        return AuthenticatedReceiver(self._receivers[client_id], access_of(claims))

    async def _active_claims(self, token: str) -> Mapping[str, Any] | None:
        """What the authorization server says of the token if it is a good one of it, from the
        answers that are kept or by asking; ``None`` otherwise."""
        now = self._clock()
        cached = self._cache_duration > timedelta(0)
        # not the token, which nothing here has to hold longer than its request
        key = hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest() if cached else ""
        if cached:
            answer = self._cache.get(key)
            if answer is not None and now < answer[1]:
                return answer[0]
        try:
            claims = await self._introspector(token)
        except Exception as error:
            _log.warning("Could not introspect an access token at %s: %s", for_message(self._issuer), reason_of(error))
            return None
        # RFC 7662, section 2.2: active is a boolean, and the one member that is required
        if not isinstance(claims, Mapping) or claims.get("active") is not True:
            return None
        expires_at, not_before = _instant(claims.get("exp")), _instant(claims.get("nbf"))
        if "exp" in claims and (expires_at is None or now >= expires_at):
            return None
        if "nbf" in claims and (not_before is None or now < not_before):
            return None
        if claims.get("iss") is not None and claims.get("iss") != self._issuer:
            return None
        if cached:
            until = now + self._cache_duration
            if len(self._cache) >= _MAX_CACHED:
                self._cache = {kept: value for kept, value in self._cache.items() if now < value[1]}
                if len(self._cache) >= _MAX_CACHED:
                    self._cache.clear()
            self._cache[key] = (claims, expires_at if expires_at is not None and expires_at < until else until)
        return claims

    def __repr__(self) -> str:
        return f"IntrospectionAuthenticator(issuer={for_message(self._issuer)!r})"


def _instant(seconds: object) -> datetime | None:
    """RFC 7662, section 2.2: seconds since the epoch, as in a JWT."""
    value = as_int(seconds)
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(value, tz=UTC)
    except (OverflowError, OSError, ValueError):
        return None


def _unverified_issuer(token: str) -> str | None:
    """The ``iss`` of a token that is a JWT, not verified; ``None`` for a token that is none, an
    opaque one, or that names no issuer."""
    if token.count(".") != 2:
        return None
    try:
        issuer = parse_claims(jws.extract_compact(token.encode("ascii")).payload).get("iss")
    except (JoseError, ValueError, TypeError, UnicodeError):
        return None
    return issuer if isinstance(issuer, str) else None
