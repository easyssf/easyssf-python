"""How the client of the test transmitter authenticates at its token endpoint: with its secret,
a JWT it signed (``private_key_jwt``), a JWT of its platform or its TLS client certificate. The
port of ``ssftest/clientauth.go`` of the Go port, which ports the client authentication of the
``TestTransmitter`` of the Java library."""

from __future__ import annotations

import base64
import binascii
import time
import warnings
from enum import Enum
from typing import TYPE_CHECKING, Final

from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import JWKRegistry

from easyssf.core import Claims, as_int, audiences, parse_claims, string_member

if TYPE_CHECKING:
    import httpx

__all__ = ["JWT_BEARER", "PEER_CERTIFICATE_EXTENSION", "ClientAuthentication", "peer_certificate"]

_CLOCK_SKEW_SECONDS: Final = 60

JWT_BEARER: Final = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
"""The ``client_assertion_type`` of a client that authenticates with a JWT (RFC 7523, section 2.2)."""

PEER_CERTIFICATE_EXTENSION: Final = "easyssf.testing.peer_certificate"
"""The key of the ``extensions`` of an ``httpx.Request`` under which the server that received it
puts the certificate the client presented in the TLS handshake, DER encoded. ``TlsServer`` does;
a request of the in-process client has none."""

_ASSERTION_ALGORITHMS: Final = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
)


class _Method(Enum):
    CLIENT_SECRET = "client-secret"  # noqa: S105
    PRIVATE_KEY_JWT = "private-key-jwt"
    CLIENT_ASSERTION = "client-assertion"
    TLS_CLIENT_AUTH = "tls-client-auth"


class ClientAuthentication:
    """How the token endpoint of a ``TestTransmitter`` authenticates the client, and what it
    refused. The transmitter owns one; tests use the methods of the transmitter.

    Args:
        client_id: the client id of the client.
        client_secret: its secret, for the default method.
    """

    def __init__(self, client_id: str, client_secret: str) -> None:
        self._client_id = client_id
        self._client_secret = client_secret
        self._method = _Method.CLIENT_SECRET
        self._keys: list[Claims] = []
        self._assertion_issuer = ""
        self._assertion_subject = ""
        self._certificate: bytes | None = None
        # the certificate the access token was issued to (RFC 8705, section 3)
        self._bound: bytes | None = None
        self._used_assertion_ids: set[str] = set()
        self.failures: list[str] = []
        """Why clients were refused, in the order of the requests."""

    def require_private_key_jwt(self, client_keys: list[Claims]) -> None:
        """Asks for a JWT signed with one of the public JWKs of the client."""
        self._method, self._keys, self._bound = _Method.PRIVATE_KEY_JWT, client_keys, None

    def require_client_assertion(self, issuer: str, subject: str, issuer_keys: list[Claims]) -> None:
        """Asks for a JWT of the platform, signed with one of its public JWKs."""
        self._method, self._keys, self._bound = _Method.CLIENT_ASSERTION, issuer_keys, None
        self._assertion_issuer, self._assertion_subject = issuer, subject

    def require_client_certificate(self, certificate: bytes) -> None:
        """Asks for the TLS client certificate, DER encoded."""
        self._method, self._certificate = _Method.TLS_CLIENT_AUTH, certificate

    def require_client_secret(self) -> None:
        """Asks for the client secret again, the default."""
        self._method, self._bound = _Method.CLIENT_SECRET, None

    def authenticate(self, request: httpx.Request, form: dict[str, str], token_url: str, issuer: str) -> str:
        """Authenticates the client of a token request. Returns why the client is refused, ``""``
        if it is authenticated; a refusal is added to :attr:`failures`."""
        failure = self._authenticate(request, form, token_url, issuer)
        if failure:
            self.failures.append(failure)
        return failure

    def _authenticate(self, request: httpx.Request, form: dict[str, str], token_url: str, issuer: str) -> str:
        if self._method is _Method.PRIVATE_KEY_JWT:
            return self._verify_assertion(form, self._client_id, self._client_id, (token_url, issuer), once=True)
        if self._method is _Method.CLIENT_ASSERTION:
            return self._verify_assertion(
                form, self._assertion_issuer, self._assertion_subject, (token_url, issuer), once=False
            )
        if self._method is _Method.TLS_CLIENT_AUTH:
            # RFC 8705, section 2: the certificate in the handshake, client_id in the request
            presented = peer_certificate(request)
            if presented is None:
                return "The client presented no certificate"
            if presented != self._certificate:
                return "The certificate " + _subject_of(presented) + " is not the one of the client"
            if form.get("client_id") != self._client_id:
                return "client_id is missing or wrong"
            return ""
        basic = _basic_auth(request.headers.get("Authorization", ""))
        if basic == (self._client_id, self._client_secret) or (
            form.get("client_id") == self._client_id and form.get("client_secret") == self._client_secret
        ):
            return ""
        return "The client secret is missing or wrong"

    def _verify_assertion(
        self, form: dict[str, str], issuer: str, subject: str, accepted_audiences: tuple[str, str], *, once: bool
    ) -> str:
        """Verifies the assertion of a client that authenticates with a JWT (RFC 7523, section 3):
        one it signed itself, ``private_key_jwt`` (OpenID Connect Core 1.0, section 9), or one the
        platform it runs on issued for it. ``issuer`` and ``subject`` are the expected ``iss`` and
        ``sub``; ``once`` says whether an assertion is taken only once, by its ``jti``: the token
        of a platform is presented until the platform replaces it."""
        assertion = form.get("client_assertion", "")
        if form.get("client_assertion_type") != JWT_BEARER or not assertion:
            return "client_assertion_type and client_assertion are required"
        if "client_id" in form and form["client_id"] != self._client_id:
            return "client_id is wrong"
        try:
            header = jws.extract_compact(assertion.encode()).protected
        except (JoseError, ValueError) as error:
            return f"The client assertion cannot be read: {error}"
        algorithm = header.get("alg")
        if algorithm not in _ASSERTION_ALGORITHMS:
            return f"The client assertion cannot be read: unexpected signature algorithm {algorithm!r}"
        key_id = header.get("kid")
        payload: bytes | None = None
        certificate_registered = certificate_named = False
        for jwk in self._keys:
            if jwk.get("x5t#S256"):
                # a certificate is found by its thumbprint alone, as Microsoft Entra ID does with
                # the x5t#S256 header (RFC 7515, section 4.1.8)
                certificate_registered = True
                if jwk["x5t#S256"] != header.get("x5t#S256"):
                    continue
                certificate_named = True
            elif key_id and jwk.get("kid") and key_id != jwk["kid"]:
                continue
            # an error: a key of another type than the algorithm of the assertion, or not this key
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    key = JWKRegistry.import_key(dict(jwk))
                    payload = jws.deserialize_compact(assertion, key, algorithms=[algorithm]).payload
                break
            except (JoseError, ValueError, TypeError):
                continue
        if payload is None and certificate_registered and not certificate_named:
            return "The client assertion does not name a certificate of the client in its x5t#S256 header"
        if payload is None:
            return "The client assertion is not signed with a key of " + ("the client" if once else issuer)
        try:
            claims = parse_claims(payload)
        except ValueError as error:
            return f"The client assertion cannot be read: {error}"
        if string_member(claims, "iss") != issuer or string_member(claims, "sub") != subject:
            if once:
                return "iss and sub of the client assertion must be the client id"
            return f"iss and sub of the client assertion must be {issuer} and {subject}"
        audience = audiences(claims.get("aud"))
        if not any(accepted in audience for accepted in accepted_audiences):
            return "aud of the client assertion must be the token endpoint or the issuer"
        expires_at = as_int(claims.get("exp"))
        if expires_at is None or expires_at <= int(time.time()):
            return "The client assertion is expired"
        not_before = as_int(claims.get("nbf"))
        if not_before is not None and not_before > int(time.time()) + _CLOCK_SKEW_SECONDS:
            return "The client assertion is not yet valid"
        if once:
            jti = string_member(claims, "jti")
            if not jti or jti in self._used_assertion_ids:
                return "The client assertion has no jti or was used before"
            self._used_assertion_ids.add(jti)
        return ""

    def bind_access_token(self, request: httpx.Request) -> None:
        """Binds the access token to the certificate it is issued to (RFC 8705, section 3), where
        the client authenticates with one."""
        self._bound = peer_certificate(request) if self._method is _Method.TLS_CLIENT_AUTH else None

    def presents_bound_certificate(self, request: httpx.Request, endpoint: str) -> bool:
        """Whether the request presents the certificate the access token is bound to, ``True`` if
        it is bound to none. A refusal is added to :attr:`failures`."""
        if self._bound is None or peer_certificate(request) == self._bound:
            return True
        self.failures.append("The access token is bound to a certificate the client did not present at " + endpoint)
        return False


def peer_certificate(request: httpx.Request) -> bytes | None:
    """The certificate the client presented in the TLS handshake, DER encoded; ``None`` if none or
    if the request did not come over TLS."""
    certificate = request.extensions.get(PEER_CERTIFICATE_EXTENSION)
    return certificate if isinstance(certificate, bytes) else None


def _subject_of(certificate: bytes) -> str:
    from cryptography import x509

    try:
        return x509.load_der_x509_certificate(certificate).subject.rfc4514_string()
    except ValueError:
        return "presented"


def _basic_auth(header: str) -> tuple[str, str] | None:
    scheme, _, credentials = header.partition(" ")
    if scheme.lower() != "basic":
        return None
    try:
        decoded = base64.b64decode(credentials.strip(), validate=True).decode()
    except (binascii.Error, ValueError):
        return None
    user, separator, password = decoded.partition(":")
    return (user, password) if separator else None
