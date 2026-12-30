"""Verification of Security Event Tokens: the ``Verifier`` protocol, ``JwtVerifier`` that checks
the signature of a SET against the transmitter's JWK Set and applies every claim rule of RFC 8417
and the SSF profile with the error codes of RFC 8935, and ``IssuerRoutingVerifier`` for several
transmitters. The port of ``receiver/set.go`` (a module named ``set`` would shadow the builtin).

joserfc checks the signature only. The header is read with ``jws.extract_compact`` first so that
``typ``, ``alg`` and ``kid`` failures carry our error codes, then ``jws.deserialize_compact`` is
restricted to the one algorithm the header names and given the one key selected from the JWK Set.
Every claim rule is applied in :meth:`JwtVerifier._validate_claims`: a SET has no ``exp`` (RFC
8417, section 2.2), and a JWT library's claim validation would reject every SET.
"""

from __future__ import annotations

import base64
import binascii
import inspect
import logging
import warnings
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from typing import Final, Protocol, TypeAlias, runtime_checkable

from joserfc import jws
from joserfc.errors import BadSignatureError, JoseError
from joserfc.jwk import ECKey, Key, KeySet, OKPKey, RSAKey
from joserfc.jws import JWSRegistry

from easyssf.core import Claims, EventToken, SubjectCompatibilityMode, as_int, audiences, object_member, parse_claims
from easyssf.core import string_member as _string_member
from easyssf.core.signing import SECEVENT_JWT_TYPE
from easyssf.core.unicode import is_unicode

from .errors import Clock, ErrorCode, RejectedError, system_clock
from .jwks import JwkSetSource
from .policy import SetPolicy

__all__ = [
    "DEFAULT_ACCEPTED_ALGORITHMS",
    "MAX_JTI_LENGTH",
    "MAX_SET_SIZE",
    "SECEVENT_JWT_TYPE",
    "SUPPORTED_ALGORITHMS",
    "ExpectedAudiencesProvider",
    "IssuerRoutingVerifier",
    "JwtVerifier",
    "KnowsIssuer",
    "PolicyVerifier",
    "Verifier",
    "VerifierOptions",
    "apply_policies",
    "check_policies",
    "default_verifier_options",
    "rsa_key_bits",
    "supported_algorithm",
    "unverified_issuer",
    "unverified_payload",
    "with_policies",
]

MAX_SET_SIZE: Final = 256 * 1024
"""The maximum size of a SET in bytes. An endpoint does not need to read more than one byte
beyond it."""

SUPPORTED_ALGORITHMS: Final[tuple[str, ...]] = (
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
    "Ed25519",
)
"""The asymmetric signature algorithms SETs may be signed with: the RSA, RSA-PSS and ECDSA
algorithms of RFC 7518, section 3, and EdDSA with an Ed25519 key (RFC 8037), also under the name
``Ed25519`` that RFC 9864 gives it. ``EdDSA`` and ``Ed25519`` are one algorithm here: accepting
either accepts SETs under both names."""

MAX_JTI_LENGTH: Final = 255
"""The longest ``jti`` a SET may have, in characters. RFC 7519 sets no limit, but the ``jti`` is
what the receiver remembers a SET by, and the SQL stores of the other ports (and of
``easyssf-receiver-sqlalchemy``) keep it in a column of this length: a SET with a longer one could
neither be recorded as processed nor be acknowledged, and would be delivered again for good."""

DEFAULT_ACCEPTED_ALGORITHMS: Final[tuple[str, ...]] = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES384",
    "ES512",
)
"""The JWS algorithms a SET may be signed with unless others are configured: RSA with PKCS #1 v1.5
or PSS padding and ECDSA on the curves P-384 and P-521. Neither SSF 1.0 nor the CAEP
Interoperability Profile prescribes an algorithm; the profile required ``RS256`` in earlier
drafts. The algorithms on 256-bit elliptic curves (``ES256``, ``EdDSA``, ``Ed25519``) are left
out, as draft-jones-jose-update-alg-recommendations deprecates them; they are accepted when asked
for, with a warning."""

# draft-jones-jose-update-alg-recommendations-00, section 3: deprecated
_ALGORITHMS_ON_256_BIT_CURVES: Final = ("ES256", "EdDSA", "Ed25519")

_logger = logging.getLogger("easyssf.receiver")

_EDDSA_NAMES: Final = frozenset({"EdDSA", "Ed25519"})
_JWS_HEADER_LIMIT: Final = 8 * 1024
_JWS_SIGNATURE_LIMIT: Final = 4 * 1024


class Verifier(Protocol):
    """Verifies an encoded Security Event Token (RFC 8417): its signature and claims, in JWS
    compact serialization."""

    async def verify(self, encoded_set: str) -> EventToken:
        """The verified SET.

        Raises:
            RejectedError: the SET is invalid, with the error code of RFC 8935.
            TransmitterUnavailableError: the keys could not be obtained.
        """
        ...


@runtime_checkable
class KnowsIssuer(Protocol):
    """Implemented by a :class:`Verifier` that can tell whether it verifies the SETs of an issuer,
    that is whether the issuer is one of the transmitters of the receiver; :class:`JwtVerifier`
    and :class:`IssuerRoutingVerifier` do. The issuer of a SET that was rejected is not verified:
    before it is used for something that is kept, a metric tag for instance, it has to be a known
    one, or every caller of the push endpoint could add a value of its own. A verifier that wraps
    one of them should pass the method on, or all rejected SETs count for no transmitter."""

    def knows_issuer(self, issuer: str) -> bool:
        """Whether the issuer is one whose SETs this verifier verifies."""
        ...


def supported_algorithm(name: str) -> str | None:
    """The algorithm with the given JWS name if it is one of the :data:`SUPPORTED_ALGORITHMS`,
    ``None`` otherwise; surrounding whitespace is ignored."""
    name = name.strip()
    return name if name in SUPPORTED_ALGORITHMS else None


def _same_algorithm(one: str, other: str) -> bool:
    """Whether two algorithm names name the same algorithm: ``EdDSA`` is ``Ed25519``."""
    return one == other or (one in _EDDSA_NAMES and other in _EDDSA_NAMES)


ExpectedAudiencesProvider: TypeAlias = Callable[[], Sequence[str] | Awaitable[Sequence[str]]]
"""Supplies the audiences a SET must be addressed to, consulted for every SET: for example the
audience of a stream once it is registered. Any audience is accepted while it returns none. Sync
or async. It raises a ``TransmitterUnavailableError`` while the audiences are not known yet (the
stream is not registered), so that the SET is delivered again later, or a ``RejectedError`` for
SETs that cannot be checked at all."""


@dataclass(frozen=True, slots=True)
class VerifierOptions:
    """How a :class:`JwtVerifier` verifies SETs; the Java setters. Read for every SET. Start from
    :func:`default_verifier_options` and ``dataclasses.replace`` what differs."""

    expected_audiences: Sequence[str] = ()
    """The audiences a SET must be addressed to; it has to be addressed to at least one of them.
    Any audience is accepted while this is empty and no provider is set."""
    expected_audiences_provider: ExpectedAudiencesProvider | None = None
    """Supplies the audiences instead of :attr:`expected_audiences`."""
    accepted_algorithms: Sequence[str] = DEFAULT_ACCEPTED_ALGORITHMS
    """The JWS algorithms SETs may be signed with, the :data:`DEFAULT_ACCEPTED_ALGORITHMS` by
    default; only the :data:`SUPPORTED_ALGORITHMS` are allowed. An algorithm on a 256-bit elliptic
    curve (``ES256``, ``EdDSA``, ``Ed25519``) is accepted when listed, with a warning."""
    min_rsa_key_size: int = 2048
    """The minimum size of RSA signing keys in bits, 0 to accept any. 2048 by default; neither
    SSF 1.0 nor the CAEP Interoperability Profile prescribes a size, set 3072 where the
    transmitter signs with such a key."""
    require_type_header: bool = True
    """Whether a SET must have a ``typ`` header of ``secevent+jwt`` (RFC 8417, section 2.3)."""
    subject_compatibility: SubjectCompatibilityMode = SubjectCompatibilityMode.STRICT
    """How strictly the subject of a SET is validated: ``STRICT`` requires the top-level
    ``sub_id`` claim of SSF 1.0, ``LEGACY`` accepts SETs of transmitters following earlier
    drafts, which put the subject into the event payload."""
    clock_skew: timedelta = timedelta(minutes=1)
    """How far in the future a SET may be issued according to the local clock."""
    clock: Clock = system_clock
    """The clock ``iat`` is checked against."""
    logger: logging.Logger | None = None
    """Where the verifier warns about accepted algorithms that are being deprecated;
    ``easyssf.receiver`` by default."""
    policies: Sequence[SetPolicy] = ()
    """What the receiver demands of a SET beyond its validity, asked in this order once the
    signature and the claims are verified; :meth:`JwtVerifier.add_policy` adds one later."""


def default_verifier_options() -> VerifierOptions:
    """The defaults: the :data:`DEFAULT_ACCEPTED_ALGORITHMS`, 2048 bit keys, ``typ`` required,
    strict subjects, one minute of skew."""
    return VerifierOptions()


class JwtVerifier:
    """A :class:`Verifier` that verifies SET signatures against the transmitter's JWK Set and
    validates the claims required by RFC 8417 and the SSF profile (``NimbusSsfSetVerifier`` in
    Java, ``JwtSsfSetVerifier`` in .NET and Rust).

    Args:
        issuer: the issuer every SET must be issued by.
        keys: where the transmitter's keys come from.
        options: how SETs are verified, :func:`default_verifier_options` if ``None``.

    Raises:
        ValueError: ``options.accepted_algorithms`` is empty or names an algorithm that is not
            asymmetric.
    """

    def __init__(self, issuer: str, keys: JwkSetSource, options: VerifierOptions | None = None) -> None:
        options = options if options is not None else default_verifier_options()
        if not options.accepted_algorithms:
            raise ValueError("accepted_algorithms must not be empty")
        for algorithm in options.accepted_algorithms:
            if supported_algorithm(algorithm) is None:
                raise ValueError(f"not an asymmetric signature algorithm: {algorithm}")
        self._issuer = issuer
        self._keys = keys
        self._options = options
        self._policies: list[SetPolicy] = list(options.policies)
        deprecated = [a for a in _ALGORITHMS_ON_256_BIT_CURVES if a in options.accepted_algorithms]
        if deprecated:
            (options.logger if options.logger is not None else _logger).warning(
                "SETs may be signed with algorithms on 256-bit elliptic curves, which are being deprecated for "
                "JOSE; ask the transmitter for RSA with 3072 bits or more, ES384 or ES512",
                extra={"transmitter": issuer, "algorithms": deprecated},
            )

    def knows_issuer(self, issuer: str) -> bool:
        """Implements :class:`KnowsIssuer`: the issuer of this verifier."""
        return bool(issuer) and issuer == self._issuer

    @property
    def issuer(self) -> str:
        """The issuer every SET must be issued by."""
        return self._issuer

    @property
    def options(self) -> VerifierOptions:
        """How SETs are verified."""
        return self._options

    @property
    def keys(self) -> JwkSetSource:
        """Where the transmitter's keys come from."""
        return self._keys

    @property
    def policies(self) -> tuple[SetPolicy, ...]:
        """What the receiver demands of a SET beyond its validity, in the order they are asked."""
        return tuple(self._policies)

    def add_policy(self, policy: SetPolicy) -> JwtVerifier:
        """Adds a policy: it is asked about every SET that is verified, after the ones that are
        there, and a SET it refuses is answered like one that is not valid."""
        self._policies.append(policy)
        return self

    def remove_policy(self, policy: SetPolicy) -> bool:
        """Takes a policy out, the first that is equal to the given one; whether there was one."""
        try:
            self._policies.remove(policy)
        except ValueError:
            return False
        return True

    async def verify(self, encoded_set: str) -> EventToken:
        """Verifies the signature against the JWK Set and validates the claims.

        Raises:
            RejectedError: the SET is invalid, with the error code of RFC 8935.
            TransmitterUnavailableError: the keys could not be obtained.
        """
        encoded_set = encoded_set.strip()
        if not encoded_set:
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The SET is empty")
        parts = encoded_set.split(".")
        if len(parts) != 3 or not parts[0] or not parts[1]:
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The SET is not a JWS in compact serialization")
        if not parts[2]:
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The SET is not a signed JWT")
        try:
            compact = jws.extract_compact(encoded_set.encode("ascii"), registry=_registry(None))
        except (JoseError, ValueError) as error:
            raise RejectedError(ErrorCode.INVALID_REQUEST, f"The SET is not a signed JWT: {error}") from error
        header = compact.protected
        # RFC 8417, section 2.3
        if self._options.require_type_header and _string_member(header, "typ").lower() != SECEVENT_JWT_TYPE:
            raise RejectedError(
                ErrorCode.INVALID_REQUEST, f"The SET must be typed with a typ header of {SECEVENT_JWT_TYPE}"
            )
        named = _string_member(header, "alg")
        algorithm = supported_algorithm(named)
        if algorithm is None or not any(_same_algorithm(algorithm, a) for a in self._options.accepted_algorithms):
            raise RejectedError(
                ErrorCode.INVALID_KEY, f"The SET is signed with the algorithm {named!r}, which is not accepted"
            )
        key = await self._select_key(_string_member(header, "kid"), algorithm)
        try:
            with warnings.catch_warnings():
                # joserfc deprecates the name EdDSA (RFC 9864); the SET names it, not we
                warnings.simplefilter("ignore")
                compact = jws.deserialize_compact(encoded_set, key, registry=_registry(algorithm))
        except BadSignatureError as error:
            raise RejectedError(ErrorCode.INVALID_KEY, "The signature of the SET is invalid") from error
        except (JoseError, ValueError) as error:
            raise RejectedError(ErrorCode.INVALID_REQUEST, f"The SET is not a signed JWT: {error}") from error
        try:
            claims = parse_claims(compact.payload)
        except ValueError as error:
            raise RejectedError(
                ErrorCode.INVALID_REQUEST, f"The payload of the SET is not a JSON object: {error}"
            ) from error
        # RFC 8259, section 8.2: a surrogate without its pair is not Unicode, and json.loads
        # passes it on. An identifier with one can be neither stored nor sent back as it came,
        # so the SET is refused wherever the text is, also in what the verifier does not read
        if not is_unicode(compact.protected) or not is_unicode(claims):
            raise RejectedError(
                ErrorCode.INVALID_REQUEST,
                "The SET holds text that is not Unicode, a surrogate without its pair (RFC 8259, section 8.2)",
            )
        token = await self._validate_claims(claims)
        await check_policies(token, tuple(self._policies))
        return token

    async def _expected_audiences(self) -> Sequence[str]:
        provider = self._options.expected_audiences_provider
        if provider is None:
            return self._options.expected_audiences
        expected = provider()
        if inspect.isawaitable(expected):
            return await expected
        return expected

    async def _select_key(self, kid: str, algorithm: str) -> Key:
        keys = await self._keys.jwk_set(False)
        key = self._matching(keys, kid, algorithm)
        if key is not None:
            return key
        if kid:
            # the transmitter may have rotated its keys since the JWK Set was fetched
            keys = await self._keys.jwk_set(True)
            key = self._matching(keys, kid, algorithm)
            if key is not None:
                return key
        raise RejectedError(ErrorCode.INVALID_KEY, "The SET is signed with an unknown key")

    def _matching(self, keys: KeySet, kid: str, algorithm: str) -> Key | None:
        candidates: list[Key] = []
        for key in keys.keys:
            if kid and key.kid != kid:
                continue
            if key.get("use") == "enc":
                continue
            if key.alg and not _same_algorithm(key.alg, algorithm):
                continue
            if not _key_type_matches(key, algorithm):
                continue
            bits = rsa_key_bits(key)
            if self._options.min_rsa_key_size > 0 and 0 < bits < self._options.min_rsa_key_size:
                continue
            candidates.append(key)
        # without a kid only an unambiguous JWK Set is usable
        if (kid and candidates) or (not kid and len(candidates) == 1):
            return candidates[0]
        return None

    async def _validate_claims(self, claims: Claims) -> EventToken:
        if claims.get("iss") != self._issuer:
            raise RejectedError(ErrorCode.INVALID_ISSUER, "The SET was not issued by the expected transmitter")
        expected = await self._expected_audiences()
        if "aud" in claims and not _well_formed_audience(claims["aud"]):
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The aud claim of the SET is malformed")
        if expected and not any(audience in expected for audience in audiences(claims.get("aud"))):
            raise RejectedError(ErrorCode.INVALID_AUDIENCE, "The SET is not addressed to this receiver")
        jti = _string_member(claims, "jti")
        if not jti:
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The SET has no jti claim")
        if len(jti) > MAX_JTI_LENGTH:
            raise RejectedError(
                ErrorCode.INVALID_REQUEST, f"The jti claim of the SET is longer than {MAX_JTI_LENGTH} characters"
            )
        if "\x00" in jti:
            # Unicode, and JSON can write it (RFC 8259, section 7), but PostgreSQL does not take
            # it in a text column: the SET could not be recorded as processed. A limit of the
            # receiver like the length, not a rule of a specification
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The jti claim of the SET holds the character U+0000")
        issued_at = as_int(claims.get("iat"))
        if issued_at is None:
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The SET has no iat claim")
        if issued_at > int(self._options.clock().timestamp()) + int(self._options.clock_skew.total_seconds()):
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The SET was issued in the future")
        events = object_member(claims, "events")
        if not events:
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The SET has no events claim")
        # RFC 8417, section 2.2: the name of an event is a URI. One without a name is refused
        # here, rather than failing in every handler and coming back forever
        if any(not isinstance(event_type, str) or not event_type.strip() for event_type in events):
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The SET has an event without an event type")
        if self._options.subject_compatibility is SubjectCompatibilityMode.STRICT and not object_member(
            claims, "sub_id"
        ):
            raise RejectedError(
                ErrorCode.INVALID_REQUEST,
                "The SET has no top-level sub_id claim, which SSF 1.0 requires (the subject compatibility mode "
                "legacy accepts SETs of transmitters that put the subject into the event)",
            )
        token = EventToken.from_claims(claims)
        if token is None:
            raise RejectedError(ErrorCode.INVALID_REQUEST, "The SET lacks jti, iss, iat or events")
        return token

    def __repr__(self) -> str:
        return f"JwtVerifier(issuer={self._issuer!r})"


def rsa_key_bits(key: Key) -> int:
    """The size of an RSA key in bits, 0 for other key types."""
    if isinstance(key, RSAKey):
        return int(key.public_key.key_size)
    return 0


_EC_CURVE_BY_ALGORITHM: Final = {"ES256": "P-256", "ES384": "P-384", "ES512": "P-521", "ES256K": "secp256k1"}


def _key_type_matches(key: Key, algorithm: str) -> bool:
    kty = key.key_type
    if kty == "RSA":
        return algorithm.startswith(("RS", "PS"))
    if kty == "EC" and isinstance(key, ECKey):
        # RFC 7518, section 3.4: an ECDSA algorithm goes with one curve, ES384 with P-384 and
        # ES512 with P-521. A key of another curve is no key for the SET, which is what its
        # transmitter is told (invalid_key, RFC 8935, section 2.4), where joserfc would fail on
        # it as on a SET that cannot be read
        return _EC_CURVE_BY_ALGORITHM.get(algorithm) == key.curve_name
    if kty == "OKP" and isinstance(key, OKPKey):
        return algorithm in _EDDSA_NAMES and key.curve_name == "Ed25519"
    return False


def _well_formed_audience(aud: object) -> bool:
    if isinstance(aud, str):
        return True
    return isinstance(aud, list) and all(isinstance(element, str) for element in aud)


def _registry(algorithm: str | None) -> JWSRegistry:
    """A joserfc registry restricted to the one algorithm, with the limits of a SET instead of
    joserfc's: unknown header parameters are ignored as RFC 7515, section 4, says, and a SET may
    be as large as :data:`MAX_SET_SIZE`."""
    registry = JWSRegistry(algorithms=[algorithm] if algorithm else None, strict_check_header=False)
    registry.max_header_length = _JWS_HEADER_LIMIT
    registry.max_payload_length = MAX_SET_SIZE
    registry.max_signature_length = _JWS_SIGNATURE_LIMIT
    return registry


def unverified_payload(encoded_set: str) -> Claims | None:
    """The claims of a SET before it is verified, to decide how to verify it. Nothing read this
    way is trusted. ``None`` if the SET cannot be parsed."""
    parts = encoded_set.strip().split(".")
    if len(parts) < 2:
        return None
    try:
        raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
        return parse_claims(raw)
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def unverified_issuer(encoded_set: str) -> str:
    """The ``iss`` claim of a SET before it is verified, to decide how to verify it. Nothing read
    this way is trusted. ``""`` if the SET cannot be parsed or has no issuer."""
    return _string_member(unverified_payload(encoded_set), "iss")


async def check_policies(token: EventToken, policies: Sequence[SetPolicy]) -> None:
    """Asks the policies about a verified SET, in order; the first that refuses it raises its
    :class:`~easyssf.receiver.errors.RejectedError`."""
    for policy in policies:
        outcome = policy.check(token)
        if inspect.isawaitable(outcome):
            await outcome


class PolicyVerifier:
    """A :class:`Verifier` around another that asks policies about every SET the other verified;
    what :func:`with_policies` returns. It passes :class:`KnowsIssuer` on.

    Args:
        verifier: the verifier that verifies the SETs.
        policies: what is demanded of a verified SET, in the order they are asked.
    """

    __slots__ = ("_policies", "_verifier")

    def __init__(self, verifier: Verifier, policies: Sequence[SetPolicy]) -> None:
        self._verifier = verifier
        self._policies = tuple(policies)

    @property
    def verifier(self) -> Verifier:
        """The verifier that verifies the SETs."""
        return self._verifier

    @property
    def policies(self) -> tuple[SetPolicy, ...]:
        """What is demanded of a verified SET, in the order they are asked."""
        return self._policies

    def knows_issuer(self, issuer: str) -> bool:
        """Implements :class:`KnowsIssuer` as the verifier inside does, ``False`` if it does not."""
        return isinstance(self._verifier, KnowsIssuer) and self._verifier.knows_issuer(issuer)

    async def verify(self, encoded_set: str) -> EventToken:
        """Verifies the SET with the verifier inside and asks the policies about it."""
        token = await self._verifier.verify(encoded_set)
        await check_policies(token, self._policies)
        return token

    def __repr__(self) -> str:
        return f"PolicyVerifier({self._verifier!r}, policies={len(self._policies)})"


def with_policies(verifier: Verifier, policies: Sequence[SetPolicy]) -> Verifier:
    """The verifier with policies around it: a :class:`PolicyVerifier`, or the verifier itself
    when there are no policies."""
    return PolicyVerifier(verifier, policies) if policies else verifier


def apply_policies(verifier: Verifier, policies: Sequence[SetPolicy]) -> Verifier:
    """The verifier a transmitter is to have, with the policies of the receiver: what its
    configuration demands, the maximum age for instance, and the policies of the application.

    A :class:`JwtVerifier` takes the policies itself and is returned. It is given each policy it
    does not have yet, by ``==``: the verifier made of a configuration has the policy of that
    configuration already, and is not given it a second time if the policy is equal to the one it
    was made with, as two :class:`~easyssf.receiver.policy.MaxAgePolicy` with the same limits are.

    Any other verifier, one of the application that wraps the verifier of the receiver for
    instance, is given the policies around it (:func:`with_policies`). No verifier loses a policy
    by this: one that is wrapped keeps what it demands, as it may be used on its own as well, so a
    SET that passes through both is asked about twice, with the same answer.
    """
    if isinstance(verifier, JwtVerifier):
        for policy in policies:
            if policy not in verifier.policies:
                verifier.add_policy(policy)
        return verifier
    return with_policies(verifier, policies)


class IssuerRoutingVerifier:
    """A :class:`Verifier` for the SETs of several transmitters: the ``iss`` claim of a SET
    selects the verifier of that transmitter, which then verifies the SET, including its issuer.
    A SET of an unknown issuer is rejected.

    Args:
        verifiers: the verifier of each transmitter by its issuer.
    """

    __slots__ = ("_verifiers",)

    def __init__(self, verifiers: Mapping[str, Verifier]) -> None:
        self._verifiers = dict(verifiers)

    @property
    def issuers(self) -> list[str]:
        """The issuers the verifier knows."""
        return list(self._verifiers)

    def knows_issuer(self, issuer: str) -> bool:
        """Implements :class:`KnowsIssuer`: the issuers that have a verifier."""
        return bool(issuer) and issuer in self._verifiers

    async def verify(self, encoded_set: str) -> EventToken:
        """Verifies the SET with the verifier of its issuer."""
        verifier = self._verifiers.get(unverified_issuer(encoded_set))
        if verifier is None:
            raise RejectedError(ErrorCode.INVALID_ISSUER, "The SET was not issued by a known transmitter")
        return await verifier.verify(encoded_set)

    def __repr__(self) -> str:
        return f"IssuerRoutingVerifier(issuers={list(self._verifiers)!r})"
