"""The keys of a transmitter: a key that changes while SETs signed with the one before are on
their way. The tests of ``SsfSetSignerRotationTests`` of the Java proof of concept that are about
rotation; what a key must be to sign is tested with ``Signer`` in easyssf-core."""

import json
from typing import Any

import pytest
from joserfc import jws
from joserfc.errors import JoseError
from joserfc.jwk import ECKey, KeySet, OKPKey
from transmitter_support import ISSUER, Fixture, new_fixture

from easyssf.core import caep
from easyssf.core.signing import Signer
from easyssf.core.subjects import iss_sub
from easyssf.testing import shared_key
from easyssf.transmitter import SigningKeys

CLAIMS = {"iss": ISSUER, "jti": "1", "iat": 1, "events": {}}
PRIVATE = ("d", "p", "q", "dp", "dq", "qi", "oth", "k")


def ec(key_id: str, curve: str = "P-256", **parameters: Any) -> ECKey:
    return ECKey.generate_key(curve, parameters={"kid": key_id, **parameters}, private=True)


def header_of(encoded: str) -> dict[str, Any]:
    return dict(jws.extract_compact(encoded.encode()).protected)


def verifies(keys: SigningKeys, encoded: str) -> bool:
    key_id = header_of(encoded)["kid"]
    published = [key for key in keys.jwk_set()["keys"] if key["kid"] == key_id]
    if not published:
        return False
    try:
        jws.deserialize_compact(
            encoded, KeySet.import_key_set({"keys": published}).keys[0], algorithms=[header_of(encoded)["alg"]]
        )
    except JoseError:
        return False
    return True


# what is refused


def test_keys_without_a_key_id_or_with_the_same_one_are_refused():
    first, same = Signer(ec("one")), Signer(ec("one"))
    with pytest.raises(ValueError, match="Two keys have the key id one"):
        SigningKeys(first, [same])
    with pytest.raises(ValueError, match="Two keys have the key id two"):
        SigningKeys(first, [Signer(ec("two")), ec("two").as_dict(private=False)])
    nameless = ec("x").as_dict(private=False)
    del nameless["kid"]
    with pytest.raises(ValueError, match="must have a key id"):
        SigningKeys(first, [nameless])
    with pytest.raises(ValueError, match="no JWK with a public part"):
        SigningKeys(first, [{"kid": "broken", "kty": "EC", "crv": "P-256", "x": "?"}])
    with pytest.raises(ValueError, match="public part"):
        SigningKeys(first, [{"kid": "secret", "kty": "oct", "k": "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0"}])
    keys = SigningKeys(first, [Signer(ec("two"))])
    # another key under the key id of the one that signs, or of one that is published
    with pytest.raises(ValueError, match="Two keys have the key id one"):
        keys.rotate(same)
    with pytest.raises(ValueError, match="Two keys have the key id two"):
        keys.rotate(Signer(ec("two")))
    assert keys.published_key_ids == ["one", "two"]


def test_reason_a_key_set_cannot_be_read_has_nothing_of_the_private_key():
    private = ec("signing").as_dict(private=True)
    secret = private["d"]
    broken = {**private, "x": "!!"}
    for text in (json.dumps({"keys": [broken]}), json.dumps({"keys": [private]})[:-9], '{"keys": 1}', "[]"):
        with pytest.raises(ValueError) as refused:
            SigningKeys.of_jwk_set(text)
        assert secret not in str(refused.value)
        # nor does a traceback show what the parser said
        assert refused.value.__cause__ is None
        assert refused.value.__context__ is None or refused.value.__suppress_context__
    with pytest.raises(ValueError, match="no private key to sign with"):
        SigningKeys.of_jwk_set({"keys": [ec("public").as_dict(private=False)]})


# what is published


def test_private_keys_are_never_published():
    retired, signing, coming = ec("retired"), ec("signing"), ec("next", "P-384")
    keys = SigningKeys(Signer(signing), [retired.as_dict(private=True), Signer(coming)])
    keys.rotate(Signer(ec("another")))
    published = keys.jwk_set()["keys"]
    assert [key["kid"] for key in published] == ["another", "signing", "retired", "next"]
    assert not any(member in key for key in published for member in PRIVATE)


def test_public_parts_of_signing_keys_are_for_verification():
    before = ec("before", key_ops=["sign"]).as_dict(private=True)
    keys = SigningKeys(Signer(ec("signing", key_ops=["sign", "verify"])), [before])
    assert [key.get("key_ops") for key in keys.jwk_set()["keys"]] == [["verify"], ["verify"]]
    # what is published as a public key says what it is for itself
    public = ec("public", key_ops=["verify"]).as_dict(private=False)
    assert SigningKeys(Signer(ec("signing")), [public]).jwk_set()["keys"][1]["key_ops"] == ["verify"]


def test_first_private_key_of_a_jwk_set_signs_and_all_are_published():
    retired, current, coming = ec("retired"), ec("current", "P-384"), ec("next")
    # as a file for all nodes: the key before as its public part, the current one, and the next
    document = {"keys": [retired.as_dict(private=False), current.as_dict(private=True), coming.as_dict(private=True)]}
    for source in (document, json.dumps(document), json.dumps(document).encode()):
        keys = SigningKeys.of_jwk_set(source)
        assert keys.key_id == "current" and keys.signer.algorithm == "ES384"
        assert keys.published_key_ids == ["current", "retired", "next"]
        assert not any(member in key for key in keys.jwk_set()["keys"] for member in PRIVATE)
        assert verifies(keys, keys.sign(CLAIMS))
    edwards = OKPKey.generate_key("Ed25519", parameters={"kid": "ed", "alg": "EdDSA"}, private=True)
    assert SigningKeys.of_jwk_set({"keys": [edwards.as_dict(private=True)]}).signer.algorithm == "EdDSA"


# a key that changes


def test_set_signed_before_the_key_changed_is_still_verified():
    first, second = Signer(ec("first")), Signer(ec("second"))
    keys = SigningKeys(first)
    old = keys.sign(CLAIMS)
    assert header_of(old)["kid"] == "first"
    keys.rotate(second)
    recent = keys.sign(CLAIMS)
    assert keys.key_id == "second" and header_of(recent)["kid"] == "second"
    assert keys.published_key_ids == ["second", "first"]
    # a SET that waited in the outbox while the key changed
    assert verifies(keys, old) and verifies(keys, recent)
    # retired when its SETs are gone: from then on it verifies nothing
    assert keys.retire("first") is True
    assert keys.retire("first") is False
    assert not verifies(keys, old) and verifies(keys, recent)
    # the key that signs stays
    assert keys.retire("second") is False
    assert verifies(keys, keys.sign(CLAIMS))
    # and rotating to the key that signs changes nothing
    keys.rotate(second)
    assert keys.published_key_ids == ["second"]


def test_key_is_published_before_it_signs_and_may_be_of_another_kind():
    first = shared_key()
    coming = Signer(ec("next", "P-384"))
    keys = SigningKeys(Signer(first.key, key_id=first.key_id), [coming])
    assert keys.published_key_ids == [first.key_id, "next"]
    keys.rotate(coming)
    encoded = keys.sign(CLAIMS)
    assert header_of(encoded)["alg"] == "ES384"
    # listed once, now as the key that signs
    assert keys.published_key_ids == ["next", first.key_id]
    assert verifies(keys, encoded)


async def test_transmitter_signs_with_the_key_it_was_changed_to_and_publishes_both(fixture: Fixture):
    event = caep.Event.of("CaepSessionRevoked", {})
    assert event is not None
    stream_id = await fixture.poll_stream()
    await fixture.transmitter.publish(event, iss_sub(ISSUER, "user-1"))
    fixture.transmitter.signing_keys.rotate(Signer(ec("second")))
    await fixture.transmitter.publish(event, iss_sub(ISSUER, "user-1"))
    sets = list((await fixture.poll(stream_id))["sets"].values())
    assert [header_of(encoded)["kid"] for encoded in sets] == [shared_key().key_id, "second"]
    published = (await fixture.json("GET", "/jwks", token=None))["keys"]
    assert [key["kid"] for key in published] == ["second", shared_key().key_id]
    assert all(verifies(fixture.transmitter.signing_keys, encoded) for encoded in sets)


def test_transmitter_takes_its_keys_as_they_are_given():
    keys = SigningKeys(Signer(ec("one")), [Signer(ec("two"))])
    fixture = new_fixture(transmitter={"signer": keys})
    assert fixture.transmitter.signing_keys is keys
    assert [key["kid"] for key in fixture.transmitter.jwks["keys"]] == ["one", "two"]
