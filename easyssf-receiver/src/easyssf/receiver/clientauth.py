"""Client authentication at the token endpoint without a secret: with the TLS client certificate
(RFC 8705), with a JWT the client signs (``private_key_jwt``, RFC 7523) or with a JWT the client is
given by the platform it runs on (RFC 7523, section 2.2). The ``ClientAssertionProvider`` protocol
and its file implementation, the signer of the assertions of ``private_key_jwt`` and the reading of
the private key; the providers themselves are the ``with_...`` factories of
:class:`~easyssf.receiver.transmitter.ClientCredentialsTokenProvider`. The port of
``receiver/clientauth.go`` of the Go port and of the additions to
``ClientCredentialsSsfTransmitterTokenProvider``, ``SsfClientAssertionProvider`` and
``FileSsfClientAssertionProvider`` of ``org.easyssf.receiver.transmitter``.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import inspect
import json
import re
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Final, Protocol, TypeAlias, runtime_checkable

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from joserfc import jws
from joserfc.jwk import ECKey, RSAKey

from easyssf.core import new_jti

__all__ = [
    "CLIENT_ASSERTION_LIFETIME",
    "CLIENT_ASSERTION_TYPE",
    "ClientAssertionCallable",
    "ClientAssertionKey",
    "ClientAssertionProvider",
    "ClientAssertionProviderFunc",
    "ClientAssertionSigner",
    "FileClientAssertionProvider",
    "as_client_assertion_provider",
    "load_certificate",
    "load_private_key",
    "parse_private_key_pem",
]

CLIENT_ASSERTION_TYPE: Final = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
"""The ``client_assertion_type`` of a JWT (RFC 7523, section 2.2)."""

CLIENT_ASSERTION_LIFETIME: Final = timedelta(minutes=1)
"""How long a client assertion the receiver signs is valid."""

ClientAssertionKey: TypeAlias = RSAKey | ECKey | rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
"""The private key a client assertion is signed with: an ``RSAKey`` or ``ECKey`` of joserfc, or an
RSA or EC private key of ``cryptography``."""

_RSA_ALGORITHMS: Final = ("RS256", "RS384", "RS512", "PS256", "PS384", "PS512")
_EC_ALGORITHM_BY_CURVE: Final = {"P-256": "ES256", "P-384": "ES384", "P-521": "ES512"}
_PRIVATE_KEY_BLOCK: Final = re.compile(
    rb"-----BEGIN ((?:ENCRYPTED |RSA |EC )?PRIVATE KEY)-----.*?-----END \1-----", re.DOTALL
)


@runtime_checkable
class ClientAssertionProvider(Protocol):
    """Provides the JWT the receiver authenticates with at the token endpoint as
    ``client_assertion`` (RFC 7523, section 2.2), when the receiver does not sign it itself: a
    token the platform issues for the workload, such as the projected service account token of a
    Kubernetes pod, which the authorization server accepts through a federation with the issuer
    of the platform. Implement it to obtain the assertion in another way than from a file
    (:class:`FileClientAssertionProvider`), for example from a metadata service or an agent of
    the platform. A plain callable, sync or async, is a provider too: see
    :func:`as_client_assertion_provider`."""

    async def client_assertion(self) -> str:
        """The assertion, a JWT in compact serialization that is valid now. It is called for
        every token request, so an implementation that caches the assertion has to mind its
        expiry. An exception, or an empty assertion, fails the token request as if the token
        endpoint were unavailable; it is tried again."""
        ...


ClientAssertionCallable: TypeAlias = Callable[[], "str | Awaitable[str]"]
"""A client assertion provider written as a function: ``async def`` is awaited, a sync ``def``
runs in a worker thread through ``asyncio.to_thread``."""


class ClientAssertionProviderFunc:
    """A :class:`ClientAssertionProvider` written as a function, sync or async.

    Args:
        func: the callable that returns the assertion.
    """

    __slots__ = ("_func", "_is_async")

    def __init__(self, func: ClientAssertionCallable) -> None:
        self._func = func
        self._is_async = inspect.iscoroutinefunction(func)

    async def client_assertion(self) -> str:
        """Calls the function, in a worker thread if it is sync."""
        result = self._func() if self._is_async else await asyncio.to_thread(self._func)
        if inspect.isawaitable(result):
            result = await result
        return result

    def __repr__(self) -> str:
        name = getattr(self._func, "__qualname__", None) or type(self._func).__name__
        return f"ClientAssertionProviderFunc({name})"


def as_client_assertion_provider(
    provider: ClientAssertionProvider | ClientAssertionCallable,
) -> ClientAssertionProvider:
    """The given provider as a :class:`ClientAssertionProvider`: an object with an async
    ``client_assertion`` method as it is, a sync or async callable wrapped in a
    :class:`ClientAssertionProviderFunc`."""
    if isinstance(provider, ClientAssertionProvider):
        return provider
    if not callable(provider):
        raise TypeError(
            "a client assertion provider is an object with an async client_assertion method or a callable, "
            f"not {type(provider).__name__}"
        )
    return ClientAssertionProviderFunc(provider)


class FileClientAssertionProvider:
    """A :class:`ClientAssertionProvider` that reads the assertion from a file, such as the
    projected service account token of a Kubernetes pod (``/var/run/secrets/tokens/<name>``). The
    file is read for every token request, as the platform replaces the token before it expires.

    Args:
        path: the file, which holds the JWT and nothing else; it need not exist yet.
    """

    __slots__ = ("_path",)

    def __init__(self, path: str | Path) -> None:
        self._path = Path(path)

    @property
    def path(self) -> Path:
        """The file the assertion is read from."""
        return self._path

    async def client_assertion(self) -> str:
        """The content of the file without surrounding whitespace, read in a worker thread.

        Raises:
            OSError: the file cannot be read.
            ValueError: the file is empty.
        """
        try:
            content = await asyncio.to_thread(self._path.read_text, "utf-8")
        except OSError as error:
            raise OSError(f"could not read the client assertion from {self._path}: {error}") from error
        assertion = content.strip()
        if not assertion:
            raise ValueError(f"the client assertion file {self._path} is empty")
        return assertion

    def __repr__(self) -> str:
        # the file, never its content
        return f"FileClientAssertionProvider({str(self._path)!r})"


class ClientAssertionSigner:
    """Signs the JWTs a client authenticates with at the token endpoint, ``private_key_jwt``
    (OpenID Connect Core 1.0, section 9; RFC 7523, sections 2.2 and 3): every assertion is new
    and valid for :data:`CLIENT_ASSERTION_LIFETIME`, with the client id as ``iss`` and ``sub``, a
    ``jti`` of its own, as the authorization server may refuse a second use, and the audience
    given to :meth:`sign`.

    Args:
        client_id: the client id of the receiver.
        private_key: the RSA or EC key to sign with, see :data:`ClientAssertionKey`.
        key_id: the ``kid`` header of the assertion, by which an authorization server picks the
            key from the JWK Set of the client; ``""`` sends none.
        algorithm: the JWS algorithm. ``""`` is ``RS256`` for an RSA key and ``ES256``, ``ES384``
            or ``ES512`` by the curve of an EC key; an RSA key also signs with ``RS384``,
            ``RS512``, ``PS256``, ``PS384`` or ``PS512`` when asked to.
        certificate: the certificate of the private key, for an authorization server that finds
            the key of the client by its certificate, Microsoft Entra ID for instance: the
            assertion names it in its ``x5t#S256`` header, the SHA-256 thumbprint of its DER
            encoding (RFC 7515, section 4.1.8), next to the ``kid`` if one is set. ``None`` names
            none.

    Raises:
        ValueError: for an empty client id, a key that is not a private RSA or EC key of the
            curves P-256, P-384 and P-521, an algorithm that does not fit the key, and a
            certificate that is not the one of the private key.
    """

    __slots__ = ("_algorithm", "_certificate_thumbprint", "_client_id", "_key", "_key_id")

    def __init__(
        self,
        client_id: str,
        private_key: ClientAssertionKey,
        key_id: str = "",
        algorithm: str = "",
        certificate: x509.Certificate | None = None,
    ) -> None:
        if not client_id.strip():
            raise ValueError("the client id must not be empty")
        key = _signing_key(private_key)
        default = _default_algorithm(key)
        requested = algorithm.strip()
        if requested and requested != default:
            if not isinstance(key, RSAKey) or requested not in _RSA_ALGORITHMS:
                raise ValueError(
                    f"the algorithm {requested} does not fit the key of the client, whose algorithm is {default}"
                )
            default = requested
        self._client_id = client_id
        self._key = key
        self._key_id = key_id.strip()
        self._algorithm = default
        self._certificate_thumbprint = ""
        if certificate is not None:
            if _public_key_der(certificate.public_key()) != _public_key_der(_public_key_of(key)):
                raise ValueError(
                    f"The certificate {certificate.subject.rfc4514_string()} is not the one of the private key "
                    "the client assertions are signed with"
                )
            digest = hashlib.sha256(certificate.public_bytes(serialization.Encoding.DER)).digest()
            self._certificate_thumbprint = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()

    @property
    def certificate_thumbprint(self) -> str:
        """The ``x5t#S256`` header of the assertions, the SHA-256 thumbprint of the certificate of
        the client (RFC 7515, section 4.1.8); ``""`` if none is named."""
        return self._certificate_thumbprint

    @property
    def algorithm(self) -> str:
        """The JWS algorithm of the assertions."""
        return self._algorithm

    @property
    def key_id(self) -> str:
        """The ``kid`` header of the assertions, ``""`` if none is sent."""
        return self._key_id

    def sign(self, audience: str, now: datetime) -> str:
        """A new assertion for the audience, issued at ``now``: RFC 7523, section 3 for the claims."""
        header = {"alg": self._algorithm, "typ": "JWT"}
        if self._key_id:
            header["kid"] = self._key_id
        if self._certificate_thumbprint:
            header["x5t#S256"] = self._certificate_thumbprint
        issued_at = int(now.timestamp())
        claims = {
            "iss": self._client_id,
            "sub": self._client_id,
            "aud": audience,
            "jti": new_jti(),
            "iat": issued_at,
            # optional in RFC 7523, section 3, and listed by Microsoft Entra ID
            "nbf": issued_at,
            "exp": issued_at + int(CLIENT_ASSERTION_LIFETIME.total_seconds()),
        }
        payload = json.dumps(claims, separators=(",", ":")).encode()
        return jws.serialize_compact(header, payload, self._key, algorithms=[self._algorithm])

    def __repr__(self) -> str:
        # never the key
        return f"ClientAssertionSigner(algorithm={self._algorithm!r}, key_id={self._key_id!r})"


def _public_key_of(key: RSAKey | ECKey) -> object:
    private = key.private_key
    assert private is not None  # the signing key is a private key
    return private.public_key()


def _public_key_der(public_key: object) -> bytes | None:
    """The key as SubjectPublicKeyInfo, by which two public keys are compared; ``None`` for a key
    of a type a client assertion is not signed with."""
    if not isinstance(public_key, rsa.RSAPublicKey | ec.EllipticCurvePublicKey):
        return None
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def load_certificate(value: str) -> x509.Certificate:
    """The certificate of ``easyssf.receiver.oauth2.private-key-jwt.certificate``: the PEM content
    itself, or its location, a path with or without the ``file:`` prefix.

    Raises:
        OSError: the file cannot be read.
        ValueError: it is no certificate in PEM format.
    """
    if "-----BEGIN " in value:
        return x509.load_pem_x509_certificate(value.encode())
    return x509.load_pem_x509_certificate(Path(value.strip().removeprefix("file:")).read_bytes())


def _signing_key(private_key: ClientAssertionKey) -> RSAKey | ECKey:
    key: object = private_key
    if isinstance(key, rsa.RSAPrivateKey):
        key = RSAKey.import_key(key)
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        key = ECKey.import_key(key)
    if not isinstance(key, RSAKey | ECKey) or not key.is_private:
        raise ValueError(
            "the private key must be an RSA key or an EC key of the curve P-256, P-384 or P-521, not a "
            + type(private_key).__name__
        )
    return key


def _default_algorithm(key: RSAKey | ECKey) -> str:
    """The algorithm a key signs client assertions with: ``RS256`` for an RSA key; for an EC key
    the curve decides (RFC 7518, section 3.4)."""
    if isinstance(key, RSAKey):
        return "RS256"
    algorithm = _EC_ALGORITHM_BY_CURVE.get(key.curve_name)
    if algorithm is None:
        raise ValueError(
            f"the private key must be an RSA key or an EC key of the curve P-256, P-384 or P-521, not {key.curve_name}"
        )
    return algorithm


def parse_private_key_pem(content: bytes | str, password: str | bytes | None = None) -> RSAKey | ECKey:
    """The RSA or EC private key of a PEM document: PKCS #8 (``PRIVATE KEY``, ``ENCRYPTED PRIVATE
    KEY``), PKCS #1 (``RSA PRIVATE KEY``) or SEC 1 (``EC PRIVATE KEY``). Other blocks before the
    key, a certificate for instance, are skipped.

    Args:
        content: the PEM document.
        password: the password of an encrypted key; ``None`` or empty for a key that is not.

    Raises:
        ValueError: the document holds no private key, the key is encrypted and the password
            missing or wrong, or the key is not an RSA or EC key of a supported curve. The message
            never contains the document.
    """
    data = content.encode() if isinstance(content, str) else content
    block = _PRIVATE_KEY_BLOCK.search(data)
    if block is None:
        raise ValueError("it holds no private key in PEM format")
    secret = password.encode() if isinstance(password, str) else password
    try:
        native = serialization.load_pem_private_key(block.group(0), secret or None)
    except TypeError as error:
        # cryptography: a password for a key that has none, or none for one that has
        raise ValueError(str(error)) from None
    except ValueError:
        raise ValueError("the private key cannot be read, or its password is wrong") from None
    if not isinstance(native, rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey):
        raise ValueError(
            "the private key must be an RSA key or an EC key of the curve P-256, P-384 or P-521, not a "
            + type(native).__name__
        )
    key = _signing_key(native)
    _default_algorithm(key)
    return key


def load_private_key(value: str, password: str | bytes | None = None) -> RSAKey | ECKey:
    """The private key of ``easyssf.receiver.oauth2.private-key-jwt.private-key``: the PEM content
    itself, or its location, a path with or without the ``file:`` prefix.

    Raises:
        OSError: the file cannot be read.
        ValueError: as :func:`parse_private_key_pem`.
    """
    if "-----BEGIN " in value:
        return parse_private_key_pem(value, password)
    path = value.strip().removeprefix("file:")
    return parse_private_key_pem(Path(path).read_bytes(), password)
