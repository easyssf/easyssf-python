"""The keys of a transmitter: the one that signs, and the ones that are published besides, so
that a signing key can change while SETs signed with the one before are still on their way. The
port of the rotation of ``NimbusSsfSetSigner`` of the Java proof of concept.

A key changes in three steps: publish the next key ahead (``published=``, or :meth:`rotate` on
every node at about the same time), sign with it (:meth:`SigningKeys.rotate`), and take the old
one out when every SET signed with it was delivered or given up (:meth:`SigningKeys.retire`). A
receiver caches the JWK Set and fetches it again for a key id it does not know, which is why a
key id names one key for good.
"""

from __future__ import annotations

import json
import warnings
from collections.abc import Iterable, Mapping
from typing import Any, Final

from joserfc.errors import JoseError
from joserfc.jwk import KeySet

from easyssf.core import Claims
from easyssf.core.signing import Signer

__all__ = ["SigningKeys"]

_PUBLIC_OPERATION: Final = {"sign": "verify", "verify": "verify"}


def _published(key: Signer | Mapping[str, Any]) -> Claims:
    """The public part of a key as it is published: of a signer, or of a JWK, whose private
    members are left out."""
    if isinstance(key, Signer):
        return key.public_jwk()
    if not isinstance(key, Mapping):
        raise ValueError("a published key must be a Signer or a JWK")
    key_id = key.get("kid")
    if not isinstance(key_id, str) or not key_id.strip():
        raise ValueError("a published key must have a key id")
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            imported = KeySet.registry_cls.import_key(dict(key))
            public: Claims = imported.as_dict(private=False)
    except (JoseError, ValueError, TypeError, KeyError):
        # what the parser says may quote the key: not passed on
        raise ValueError(f"the published key {key_id} is no JWK with a public part") from None
    if "d" in public or "k" in public:
        raise ValueError(f"the published key {key_id} has no public part")
    operations = public.get("key_ops")
    if imported.is_private and operations is not None:
        # what a private key is for, its public part is not (RFC 7517, section 4.3)
        public["key_ops"] = list(dict.fromkeys(_PUBLIC_OPERATION[o] for o in operations if o in _PUBLIC_OPERATION))
    public["kid"] = key_id
    return public


class SigningKeys:
    """Signs the SETs of a transmitter with one key and publishes that key and others. Safe for
    concurrent use: the keys are replaced as a whole.

    Args:
        signer: the key that signs.
        published: the keys that are published besides: a key that signed before, or one that
            signs next, each a :class:`~easyssf.core.signing.Signer` or a JWK (of which the
            public part is published).

    Raises:
        ValueError: a published key has no key id or no public part, or two keys have the same
            key id: a receiver finds the key of a SET by it, so it has to name one key.
    """

    def __init__(self, signer: Signer, published: Iterable[Signer | Mapping[str, Any]] = ()) -> None:
        self._keys: tuple[Signer, tuple[Claims, ...]] = self._checked(signer, published)

    @staticmethod
    def _checked(signer: Signer, published: Iterable[Signer | Mapping[str, Any]]) -> tuple[Signer, tuple[Claims, ...]]:
        if not isinstance(signer, Signer):
            raise ValueError("the key that signs must be a Signer")
        others: dict[str, Claims] = {}
        for key in published:
            public = _published(key)
            key_id = public["kid"]
            if key_id == signer.key_id or key_id in others:
                raise ValueError(f"Two keys have the key id {key_id}")
            others[key_id] = public
        return signer, tuple(others.values())

    @classmethod
    def of_jwk_set(cls, jwk_set: str | bytes | Mapping[str, Any]) -> SigningKeys:
        """The keys of a JWK Set as a file or a secret holds it: the first private key signs,
        with the algorithm that fits it (its ``alg`` if it has one), and all are published, the
        others by their public part. So one file serves every node: the key before as its
        public part, the current one, and the next.

        Raises:
            ValueError: the text is no JWK Set, it has no private key that can sign, or what
                :class:`SigningKeys` refuses. The message has nothing of a private key.
        """
        try:
            document = json.loads(jwk_set) if isinstance(jwk_set, str | bytes) else jwk_set
        except ValueError:
            # the parser quotes what it stumbled over, which may be a part of a private key
            raise ValueError("the JWK Set is no JSON") from None
        entries = document.get("keys") if isinstance(document, Mapping) else None
        if not isinstance(entries, list) or not all(isinstance(entry, Mapping) for entry in entries):
            raise ValueError("the JWK Set has no keys array of JSON objects")
        signer: Signer | None = None
        others: list[Mapping[str, Any]] = []
        for entry in entries:
            if signer is None and _is_private(entry):
                signer = _signer_of(entry)
            else:
                others.append(entry)
        if signer is None:
            raise ValueError("the JWK Set has no private key to sign with")
        return cls(signer, others)

    @property
    def signer(self) -> Signer:
        """The key that signs."""
        return self._keys[0]

    @property
    def key_id(self) -> str:
        """The key id of the key that signs."""
        return self._keys[0].key_id

    @property
    def published_key_ids(self) -> list[str]:
        """The key ids of the keys in the JWK Set, the one that signs first."""
        signer, others = self._keys
        return [signer.key_id, *(other["kid"] for other in others)]

    def sign(self, claims: Claims) -> str:
        """Signs the claims as a SET with the key that signs now."""
        return self._keys[0].sign(claims)

    def jwk_set(self) -> Claims:
        """The JWK Set to publish: the public part of the key that signs, and the others. Never
        a private key."""
        signer, others = self._keys
        return {"keys": [signer.public_jwk(), *(dict(other) for other in others)]}

    def rotate(self, signer: Signer) -> None:
        """Starts signing with another key. The key that signed until now stays published, see
        :meth:`retire`. The new key has a key id that no published key has, unless it is that
        key, published ahead.

        Raises:
            ValueError: the key has the key id of the key that signs or of another key.
        """
        current, others = self._keys
        if not isinstance(signer, Signer):
            raise ValueError("the key that signs must be a Signer")
        if signer.key_id == current.key_id and signer is not current:
            raise ValueError(f"Two keys have the key id {signer.key_id}")
        if signer is current:
            return
        ahead = [other for other in others if other["kid"] == signer.key_id]
        if ahead and not _same_key(ahead[0], signer.public_jwk()):
            raise ValueError(f"Two keys have the key id {signer.key_id}")
        # without the key itself, should it have been published ahead
        remaining = [other for other in others if other["kid"] != signer.key_id]
        self._keys = (signer, (current.public_jwk(), *remaining))

    def retire(self, key_id: str) -> bool:
        """Takes a key that does not sign out of the JWK Set: every SET signed with it was
        delivered or given up, and verified. A SET that is still on its way cannot be verified
        after that. Whether the key was published; ``False`` also for the key that signs, which
        is not taken out."""
        signer, others = self._keys
        remaining = tuple(other for other in others if other["kid"] != key_id)
        if len(remaining) == len(others):
            return False
        self._keys = (signer, remaining)
        return True

    def __repr__(self) -> str:
        return f"SigningKeys(key_ids={self.published_key_ids!r})"


_PRIVATE_MEMBERS: Final = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")
"""The members of a JWK that are private: of an RSA key (RFC 7518, section 6.3.2), of an EC key
(section 6.2.2) and of an octet key pair (RFC 8037, section 2), and the key of an ``oct`` key."""
_KEY_SHAPE: Final = ("kty", "crv", "n", "e", "x", "y")


def _is_private(jwk: Mapping[str, Any]) -> bool:
    return "d" in jwk


def _same_key(first: Mapping[str, Any], second: Mapping[str, Any]) -> bool:
    return all(first.get(member) == second.get(member) for member in _KEY_SHAPE)


def _signer_of(jwk: Mapping[str, Any]) -> Signer:
    key_id = jwk.get("kid")
    name = key_id if isinstance(key_id, str) and key_id.strip() else "without a key id"
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            key = KeySet.registry_cls.import_key(dict(jwk))
    except (JoseError, ValueError, TypeError, KeyError):
        raise ValueError(f"the private key {name} of the JWK Set is no key that can be read") from None
    algorithm = jwk.get("alg")
    return Signer(key, algorithm if isinstance(algorithm, str) else "")  # type: ignore[arg-type]
