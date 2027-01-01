"""NimbusSsfSetVerifierTests of the Java library, receiver/set_test.go of the Go port."""

import base64
import json
import re
import time
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from joserfc import jws
from joserfc.jwk import ECKey, OKPKey

from easyssf.core import (
    Claims,
    EventFamily,
    EventToken,
    EventTypes,
    SubjectCompatibilityMode,
    caep,
    event_types,
    new_jti,
    new_set,
)
from easyssf.core.subjects import complex_subject, email, iss_sub, opaque
from easyssf.receiver.errors import ErrorCode, RejectedError, TransmitterUnavailableError
from easyssf.receiver.jwks import HttpJwkSetSource, StaticJwkSet
from easyssf.receiver.policy import MaxAgePolicy, SetPolicy
from easyssf.receiver.verifier import (
    DEFAULT_ACCEPTED_ALGORITHMS,
    MAX_JTI_LENGTH,
    SUPPORTED_ALGORITHMS,
    IssuerRoutingVerifier,
    JwtVerifier,
    KnowsIssuer,
    PolicyVerifier,
    VerifierOptions,
    apply_policies,
    default_verifier_options,
    rsa_key_bits,
    supported_algorithm,
    unverified_issuer,
    unverified_payload,
    with_policies,
)
from easyssf.testing import (
    AUDIENCE,
    SECEVENT_JWT_TYPE,
    ManualClock,
    TestTransmitter,
    generate_key,
    sign,
    sign_with,
    unsigned,
)

JWKS_PATH = "/realms/test/protocol/openid-connect/certs"
INVALID_REQUEST = ErrorCode.INVALID_REQUEST


def options() -> VerifierOptions:
    return replace(default_verifier_options(), expected_audiences=[AUDIENCE])


def verifier_with(transmitter: TestTransmitter, o: VerifierOptions) -> JwtVerifier:
    keys = HttpJwkSetSource(transmitter.client, transmitter.jwks_url)
    return JwtVerifier(transmitter.issuer, keys, o)


def verifier(transmitter: TestTransmitter) -> JwtVerifier:
    return verifier_with(transmitter, options())


def alice(transmitter: TestTransmitter) -> Claims:
    return iss_sub(transmitter.issuer, "alice")


async def code(verifier: JwtVerifier, encoded_set: str) -> str:
    """The error code the verifier rejects the SET with."""
    with pytest.raises(RejectedError) as rejected:
        await verifier.verify(encoded_set)
    return rejected.value.code


# the SETs that must be rejected


async def test_rejects_malformed_set():
    v = verifier(TestTransmitter())
    for malformed in ["", "   ", "not.a.jwt", "a.b", "a.b.c.d", "eyJ.eyJ.sig"]:
        assert await code(v, malformed) == ErrorCode.INVALID_REQUEST, malformed


async def test_rejects_set_signed_with_unknown_key():
    transmitter = TestTransmitter()
    other = generate_key(2048, "other-key")
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    assert await code(verifier(transmitter), sign(other, SECEVENT_JWT_TYPE, claims)) == ErrorCode.INVALID_KEY
    # the same kid as the transmitter's key, another key: the signature does not verify
    forged = generate_key(2048, "test-key")
    assert await code(verifier(transmitter), sign(forged, SECEVENT_JWT_TYPE, claims)) == ErrorCode.INVALID_KEY


async def test_rejects_unsigned_set():
    transmitter = TestTransmitter()
    unsecured = unsigned(transmitter.set_claims("CaepSessionRevoked", alice(transmitter)))
    assert await code(verifier(transmitter), unsecured) == ErrorCode.INVALID_REQUEST


async def test_rejects_algorithm_that_is_not_accepted():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    encoded_set = sign_with(transmitter.key, "RS512", SECEVENT_JWT_TYPE, claims)
    rs256 = replace(options(), accepted_algorithms=["RS256"])
    assert await code(verifier_with(transmitter, rs256), encoded_set) == ErrorCode.INVALID_KEY
    accepting = replace(options(), accepted_algorithms=["RS256", "RS512"])
    await verifier_with(transmitter, accepting).verify(encoded_set)
    ps = sign_with(transmitter.key, "PS256", SECEVENT_JWT_TYPE, claims)
    ps_only = replace(options(), accepted_algorithms=["PS256"])
    await verifier_with(transmitter, ps_only).verify(ps)


def test_refuses_algorithms_that_are_not_asymmetric():
    keys = StaticJwkSet({"keys": []})
    for algorithms in [["HS256"], ["none"], [""], ["RS256", "HS512"], []]:
        with pytest.raises(ValueError):
            JwtVerifier("https://idp.example", keys, replace(options(), accepted_algorithms=algorithms))
    JwtVerifier("https://idp.example", keys, replace(options(), accepted_algorithms=["RS256 "]))
    assert supported_algorithm(" ES256 ") == "ES256"
    assert supported_algorithm("HS256") is None
    assert "EdDSA" in SUPPORTED_ALGORITHMS and "Ed25519" in SUPPORTED_ALGORITHMS


async def test_rejects_signing_key_below_minimum_size():
    transmitter = TestTransmitter()
    weak = generate_key(1024, "weak")
    transmitter.publish_jwks(transmitter.key, weak)
    encoded_set = sign(weak, SECEVENT_JWT_TYPE, transmitter.set_claims("CaepSessionRevoked", alice(transmitter)))
    assert await code(verifier(transmitter), encoded_set) == ErrorCode.INVALID_KEY
    any_size = replace(options(), min_rsa_key_size=0)
    await verifier_with(transmitter, any_size).verify(encoded_set)
    assert rsa_key_bits(weak.key) == 1024
    assert rsa_key_bits(ECKey.generate_key("P-256")) == 0


async def test_rejects_set_that_is_not_typed_as_security_event():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    untyped = sign(transmitter.key, "", claims)
    assert await code(verifier(transmitter), untyped) == ErrorCode.INVALID_REQUEST
    lenient = replace(options(), require_type_header=False)
    await verifier_with(transmitter, lenient).verify(untyped)
    # the type is compared ignoring case
    await verifier(transmitter).verify(sign(transmitter.key, "SECEVENT+JWT", claims))


async def test_rejects_access_token_presented_as_set():
    transmitter = TestTransmitter()
    token = transmitter.access_token_for("alice", "session-1", datetime.now(tz=UTC))
    assert await code(verifier(transmitter), token) == ErrorCode.INVALID_REQUEST


async def test_rejects_set_of_another_issuer():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["iss"] = "https://evil.example"
    assert await code(verifier(transmitter), transmitter.sign_set(claims)) == ErrorCode.INVALID_ISSUER


async def test_rejects_set_for_another_audience():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = ["https://other.example"]
    assert await code(verifier(transmitter), transmitter.sign_set(claims)) == ErrorCode.INVALID_AUDIENCE
    # one of several audiences is enough
    claims["aud"] = ["https://other.example", AUDIENCE]
    await verifier(transmitter).verify(transmitter.sign_set(claims))
    # a provider decides per SET
    provided = replace(options(), expected_audiences=[], expected_audiences_provider=lambda: ["https://other.example"])
    claims["aud"] = AUDIENCE
    assert await code(verifier_with(transmitter, provided), transmitter.sign_set(claims)) == ErrorCode.INVALID_AUDIENCE


async def test_audience_provider_may_be_async_and_may_not_know_the_audience_yet():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    known = False

    async def provider() -> list[str]:
        if not known:
            raise TransmitterUnavailableError(None, "the stream is not registered yet")
        return [AUDIENCE]

    v = verifier_with(transmitter, replace(options(), expected_audiences=[], expected_audiences_provider=provider))
    with pytest.raises(TransmitterUnavailableError):
        await v.verify(transmitter.sign_set(claims))
    known = True
    await v.verify(transmitter.sign_set(claims))


async def test_accepts_any_audience_when_none_is_expected():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://other.example"
    any_audience = replace(options(), expected_audiences=[])
    await verifier_with(transmitter, any_audience).verify(transmitter.sign_set(claims))
    del claims["aud"]
    await verifier_with(transmitter, any_audience).verify(transmitter.sign_set(claims))


async def test_rejects_set_without_required_claims():
    transmitter = TestTransmitter()
    v = verifier(transmitter)
    for claim in ["jti", "iat", "events"]:
        claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
        del claims[claim]
        assert await code(v, transmitter.sign_set(claims)) == ErrorCode.INVALID_REQUEST, claim
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["events"] = {}
    assert await code(v, transmitter.sign_set(claims)) == ErrorCode.INVALID_REQUEST
    claims["events"] = {"e": {}}
    claims["aud"] = 42
    assert await code(v, transmitter.sign_set(claims)) == ErrorCode.INVALID_REQUEST


async def test_rejects_set_without_top_level_subject_unless_allowed():
    transmitter = TestTransmitter()
    payload = {"subject": email("alice@example.com")}
    encoded_set = transmitter.sign_set(transmitter.set_claims_with_payload("CaepSessionRevoked", None, payload))
    assert await code(verifier(transmitter), encoded_set) == ErrorCode.INVALID_REQUEST
    legacy = replace(options(), subject_compatibility=SubjectCompatibilityMode.LEGACY)
    token = await verifier_with(transmitter, legacy).verify(encoded_set)
    assert token.subject_id is None


async def test_rejects_set_issued_in_the_future():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["iat"] = int(time.time()) + 120
    assert await code(verifier(transmitter), transmitter.sign_set(claims)) == ErrorCode.INVALID_REQUEST
    # within the clock skew
    claims["iat"] = int(time.time()) + 30
    await verifier(transmitter).verify(transmitter.sign_set(claims))
    # against the verifier's clock
    clock = ManualClock(datetime.fromtimestamp(claims["iat"] - 120, tz=UTC))
    assert await code(verifier_with(transmitter, replace(options(), clock=clock)), transmitter.sign_set(claims)) == (
        ErrorCode.INVALID_REQUEST
    )


async def test_rejects_set_whose_payload_is_not_an_object():
    transmitter = TestTransmitter()
    encoded = jws.serialize_compact(
        {"alg": "RS256", "kid": transmitter.key.key_id, "typ": SECEVENT_JWT_TYPE}, b"[1,2]", transmitter.key.key
    )
    assert await code(verifier(transmitter), encoded) == ErrorCode.INVALID_REQUEST


async def test_rejects_set_signed_with_key_of_another_type_than_the_algorithm():
    # an EC key published under the kid of the SET does not verify an RS256 signature
    transmitter = TestTransmitter()
    ec = ECKey.generate_key("P-256", parameters={"kid": "ec-key", "use": "sig"})
    transmitter.publish_document(JWKS_PATH, json.dumps({"keys": [ec.as_dict(private=False)]}))
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    forged = sign(transmitter.key.with_key_id("ec-key"), SECEVENT_JWT_TYPE, claims)
    assert await code(verifier(transmitter), forged) == ErrorCode.INVALID_KEY


async def test_rejects_ecdsa_signature_made_with_a_key_of_another_curve_than_the_one_of_the_algorithm():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    transmitter = TestTransmitter()
    p384 = ECKey.generate_key("P-384", parameters={"kid": "p-384", "use": "sig"})
    transmitter.publish_document(JWKS_PATH, json.dumps({"keys": [p384.as_dict(private=False)]}))
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    v = verifier_with(transmitter, replace(options(), accepted_algorithms=["ES384", "ES512"]))

    # RFC 7518, section 3.4: ES512 is ECDSA with the curve P-521. joserfc does not sign such a
    # SET, so it is signed by hand
    def b64(data: bytes) -> str:
        return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

    header = {"alg": "ES512", "typ": SECEVENT_JWT_TYPE, "kid": "p-384"}
    signing_input = b64(json.dumps(header).encode()) + "." + b64(json.dumps(claims).encode())
    private_key = p384.private_key
    assert isinstance(private_key, ec.EllipticCurvePrivateKey)
    r, s = decode_dss_signature(private_key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA512())))
    labelled_es512 = signing_input + "." + b64(r.to_bytes(48, "big") + s.to_bytes(48, "big"))
    # a key of the curve P-384 is one for ES384 only: there is no key for this SET
    assert await code(v, labelled_es512) == ErrorCode.INVALID_KEY
    await v.verify(sign_with(p384, "ES384", SECEVENT_JWT_TYPE, claims))


def not_unicode(claims: Claims) -> str:
    """The claims as JSON text in which the placeholder is an escaped surrogate without its pair,
    which no JSON writer produces (RFC 8259, section 8.2)."""
    return json.dumps(claims).replace("PLACEHOLDER", "\\uD800")


async def test_rejects_text_that_is_not_unicode_wherever_it_is():
    transmitter = TestTransmitter()
    v = verifier(transmitter)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    assert await code(v, transmitter.sign_set(not_unicode({**claims, "jti": "PLACEHOLDER"}))) == INVALID_REQUEST
    # in a claim the verifier does not read
    assert await code(v, transmitter.sign_set(not_unicode({**claims, "txn": "txn-PLACEHOLDER"}))) == INVALID_REQUEST
    # inside an event, as a value and as the name of a member
    for payload in ({"reason_admin": {"en": ["PLACEHOLDER"]}}, {"PLACEHOLDER": 1}):
        with_payload = transmitter.set_claims_with_payload("CaepSessionRevoked", alice(transmitter), payload)
        assert await code(v, transmitter.sign_set(not_unicode(with_payload))) == INVALID_REQUEST
    # in the header
    header = {"alg": "RS256", "typ": SECEVENT_JWT_TYPE, "kid": transmitter.key.key_id, "cty": "\ud800"}
    signed = jws.serialize_compact(header, json.dumps(claims).encode(), transmitter.key.key, algorithms=["RS256"])
    assert await code(v, signed) == INVALID_REQUEST


async def test_rejects_jti_that_holds_nul():
    # Unicode and valid in JSON as \u0000, but PostgreSQL keeps it in no text column
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["jti"] = "order-\x00-1"
    with pytest.raises(RejectedError, match="U\\+0000") as rejected:
        await verifier(transmitter).verify(transmitter.sign_set(claims))
    assert rejected.value.code == INVALID_REQUEST


@pytest.mark.parametrize("name", ["", "   ", "\t"])
async def test_rejects_event_without_an_event_type(name: str):
    # RFC 8417, section 2.2: the name of an event is a URI
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["events"][name] = {}
    with pytest.raises(RejectedError, match="without an event type") as rejected:
        await verifier(transmitter).verify(transmitter.sign_set(claims))
    assert rejected.value.code == INVALID_REQUEST


async def test_accepts_escaped_surrogates_that_are_a_pair():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    text = json.dumps({**claims, "txn": "PLACEHOLDER"}).replace("PLACEHOLDER", "\\uD83D\\uDE00")
    assert (await verifier(transmitter).verify(transmitter.sign_set(text))).txn == "\U0001f600"


async def test_selects_the_key_by_kid_and_needs_an_unambiguous_set_without_one():
    transmitter = TestTransmitter()
    other = generate_key(2048, "other")
    transmitter.publish_jwks(other, transmitter.key)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    await verifier(transmitter).verify(transmitter.sign_set(claims))
    # without a kid, two usable keys are ambiguous
    without_kid = sign_with(transmitter.key.key, "RS256", SECEVENT_JWT_TYPE, claims)
    assert await code(verifier(transmitter), without_kid) == ErrorCode.INVALID_KEY
    transmitter.publish_jwks(transmitter.key)
    await verifier(transmitter).verify(without_kid)
    # a key marked for encryption, or for another algorithm, is not a signing key
    enc = transmitter.key.public_jwk() | {"use": "enc"}
    rs512 = transmitter.key.public_jwk() | {"alg": "RS512"}
    transmitter.publish_document(JWKS_PATH, json.dumps({"keys": [enc, rs512]}))
    assert await code(verifier(transmitter), transmitter.sign_set(claims)) == ErrorCode.INVALID_KEY


# the SETs that are accepted


async def test_verifies_set():
    transmitter = TestTransmitter()
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    token = await verifier(transmitter).verify(encoded_set)
    assert token.issuer == transmitter.issuer
    assert token.audience[0] == AUDIENCE
    assert EventTypes.CAEP_SESSION_REVOKED in token.events
    assert token.subject_id is not None and token.subject_id["sub"] == "alice"


async def test_verifies_set_signed_with_ec_and_ed25519_keys_under_both_eddsa_names(recwarn):
    transmitter = TestTransmitter()
    ec = ECKey.generate_key("P-256", parameters={"kid": "ec", "use": "sig"})
    ed = OKPKey.generate_key("Ed25519", parameters={"kid": "ed", "use": "sig"})
    transmitter.publish_document(JWKS_PATH, json.dumps({"keys": [ec.as_dict(), ed.as_dict()]}))
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    es = verifier_with(transmitter, replace(options(), accepted_algorithms=["ES256"]))
    await es.verify(sign_with(ec, "ES256", SECEVENT_JWT_TYPE, claims))
    assert await code(es, transmitter.sign_set(claims)) == ErrorCode.INVALID_KEY
    for accepted in ["EdDSA", "Ed25519"]:
        v = verifier_with(transmitter, replace(options(), accepted_algorithms=[accepted]))
        for named in ["EdDSA", "Ed25519"]:
            await v.verify(sign_with(ed, named, SECEVENT_JWT_TYPE, claims))
    assert not [w for w in recwarn if "EdDSA" in str(w.message)], "the verifier does not warn about EdDSA"


async def test_unreachable_jwk_set_is_reported_as_unavailable():
    transmitter = TestTransmitter()
    transmitter.remove_document(JWKS_PATH)
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    v = verifier(transmitter)
    with pytest.raises(TransmitterUnavailableError):
        await v.verify(encoded_set)
    # not cached: the next SET fetches again
    transmitter.publish_jwks(transmitter.key)
    await v.verify(encoded_set)


async def test_fetches_the_jwk_set_again_for_an_unknown_key_but_rate_limited():
    transmitter = TestTransmitter()
    clock = ManualClock()
    keys = HttpJwkSetSource(
        transmitter.client, transmitter.jwks_url, refresh_rate_limit=timedelta(seconds=30), clock=clock
    )
    v = JwtVerifier(transmitter.issuer, keys, options())
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    await v.verify(encoded_set)
    fetches = transmitter.requests

    # the transmitter rotates its key: the first SET with the new kid triggers a fetch
    rotated = generate_key(2048, "rotated")
    transmitter.publish_jwks(rotated)
    signed_with_rotated = sign(
        rotated, SECEVENT_JWT_TYPE, transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    )
    assert await code(v, signed_with_rotated) == ErrorCode.INVALID_KEY
    assert transmitter.requests == fetches, "within the rate limit no fetch happens"
    clock.advance(timedelta(seconds=31))
    await v.verify(signed_with_rotated)
    assert transmitter.requests == fetches + 1
    # and the old key is gone
    assert await code(v, encoded_set) == ErrorCode.INVALID_KEY


async def test_jwk_set_location_is_resolved_from_the_metadata_on_first_use():
    transmitter = TestTransmitter()

    async def resolve() -> str:
        response = await transmitter.client.get("https://transmitter.example/.well-known/ssf-configuration/realms/test")
        return str(response.json()["jwks_uri"])

    keys = HttpJwkSetSource(transmitter.client, resolve)
    v = JwtVerifier(transmitter.issuer, keys, options())
    assert transmitter.requests == 0, "nothing is fetched before the first SET"
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    await v.verify(encoded_set)
    assert transmitter.requests == 2, "metadata and JWK Set"
    await v.verify(encoded_set)
    assert transmitter.requests == 2, "both are cached"


async def test_verifies_with_static_keys():
    transmitter = TestTransmitter()
    v = JwtVerifier(transmitter.issuer, StaticJwkSet({"keys": [transmitter.key.public_jwk()]}), options())
    token = await v.verify(transmitter.set("CaepSessionRevoked", alice(transmitter)))
    assert token.issuer == transmitter.issuer
    assert v.issuer == transmitter.issuer and v.options.expected_audiences == [AUDIENCE]


async def test_accepts_set_built_with_the_builder_and_signed_with_the_signer():
    transmitter = TestTransmitter()
    payload = (
        caep.new_payload()
        .event_timestamp(datetime.now(tz=UTC))
        .initiating_entity("admin")
        .reason_admin("en", "Policy")
        .build()
    )
    claims = (
        new_set(transmitter.issuer)
        .audience(AUDIENCE)
        .subject(complex_subject(iss_sub(transmitter.issuer, "alice"), opaque("session-1")))
        .event("CaepSessionRevoked", payload)
        .claims()
    )
    encoded = transmitter.signer.sign(claims)
    token = await verifier(transmitter).verify(encoded)
    events = caep.Event.in_token(token)
    assert len(events) == 1
    assert events[0].kind is caep.Kind.SESSION_REVOKED
    assert events[0].initiating_entity == "admin"
    assert events[0].reason_admin["en"] == "Policy"


# reading before verifying, and routing by issuer


def test_reads_the_unverified_payload_and_issuer():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    encoded_set = transmitter.sign_set(claims)
    assert unverified_issuer(encoded_set) == transmitter.issuer
    payload = unverified_payload(encoded_set)
    assert payload is not None and payload["jti"] == claims["jti"]
    for garbage in ["", "garbage", "a.!!!.c", "a." + "WyJub3QiLCJhbiIsIm9iamVjdCJd" + ".c"]:
        assert unverified_payload(garbage) is None, garbage
        assert unverified_issuer(garbage) == ""


async def test_routes_sets_to_the_verifier_of_their_issuer():
    one = TestTransmitter(host="one.example")
    two = TestTransmitter(host="two.example")
    routing = IssuerRoutingVerifier({one.issuer: verifier(one), two.issuer: verifier(two)})
    assert (await routing.verify(one.set("CaepSessionRevoked", alice(one)))).issuer == one.issuer
    assert (await routing.verify(two.set("CaepSessionRevoked", alice(two)))).issuer == two.issuer
    claims = one.set_claims("CaepSessionRevoked", alice(one))
    claims["iss"] = "https://unknown.example"
    with pytest.raises(RejectedError) as rejected:
        await routing.verify(one.sign_set(claims))
    assert rejected.value.code == ErrorCode.INVALID_ISSUER
    # the verifier of the issuer checks the issuer again: a SET that claims another known issuer
    claims["iss"] = two.issuer
    claims["aud"] = "https://other.example"
    with pytest.raises(RejectedError) as rejected:
        await routing.verify(one.sign_set(claims))
    assert rejected.value.code == ErrorCode.INVALID_AUDIENCE, "verified by the verifier of two"
    assert sorted(routing.issuers) == sorted([one.issuer, two.issuer])


async def test_accepts_rsa_and_the_larger_curves_by_default(caplog: pytest.LogCaptureFixture):
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    assert default_verifier_options().accepted_algorithms == DEFAULT_ACCEPTED_ALGORITHMS
    for algorithm in ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"]:
        await verifier(transmitter).verify(sign_with(transmitter.key, algorithm, SECEVENT_JWT_TYPE, claims))
    p384 = ECKey.generate_key("P-384", parameters={"kid": "ec", "use": "sig"})
    transmitter.publish_jwks(p384)
    await verifier(transmitter).verify(sign_with(p384, "ES384", SECEVENT_JWT_TYPE, claims))
    # the algorithms on 256-bit curves are being deprecated: only when asked for, with a warning
    p256 = ECKey.generate_key("P-256", parameters={"kid": "ec", "use": "sig"})
    transmitter.publish_jwks(p256)
    es256 = sign_with(p256, "ES256", SECEVENT_JWT_TYPE, claims)
    assert await code(verifier(transmitter), es256) == ErrorCode.INVALID_KEY
    with caplog.at_level("WARNING", logger="easyssf.receiver"):
        asked = verifier_with(transmitter, replace(options(), accepted_algorithms=["RS256", "ES256"]))
    await asked.verify(es256)
    assert "256-bit elliptic curves" in caplog.text
    assert caplog.records[-1].algorithms == ["ES256"]
    caplog.clear()
    with caplog.at_level("WARNING", logger="easyssf.receiver"):
        verifier_with(transmitter, replace(options(), accepted_algorithms=["RS256", "ES384"]))
    assert caplog.text == ""


async def test_rejects_set_with_a_jti_the_stores_cannot_keep():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["jti"] = "a" * MAX_JTI_LENGTH
    await verifier(transmitter).verify(transmitter.sign_set(claims))
    claims["jti"] = "a" * (MAX_JTI_LENGTH + 1)
    with pytest.raises(RejectedError, match="255") as rejected:
        await verifier(transmitter).verify(transmitter.sign_set(claims))
    assert rejected.value.code == ErrorCode.INVALID_REQUEST


def test_knows_its_issuer_only():
    transmitter = TestTransmitter()
    v = verifier(transmitter)
    assert isinstance(v, KnowsIssuer)
    assert v.knows_issuer(transmitter.issuer)
    assert not v.knows_issuer("https://other.example")
    assert not v.knows_issuer("")
    routing = IssuerRoutingVerifier({transmitter.issuer: v})
    assert isinstance(routing, KnowsIssuer)
    assert routing.knows_issuer(transmitter.issuer)
    assert not routing.knows_issuer("https://other.example")
    assert not routing.knows_issuer("")


# SsfSetPolicy, SsfSetMaxAgePolicy and SsfSetPolicies


NOON = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)


def token_at(issued_at: datetime, *events: str) -> EventToken:
    token = EventToken.from_claims(
        {
            "iss": "https://transmitter.example",
            "jti": new_jti(),
            "iat": int(issued_at.timestamp()),
            "events": {event_types.resolve(event): {} for event in events},
        }
    )
    assert token is not None
    return token


def refused(policy: SetPolicy, token: EventToken) -> RejectedError:
    with pytest.raises(RejectedError) as rejected:
        policy.check(token)
    assert rejected.value.code == INVALID_REQUEST
    return rejected.value


async def test_rejects_set_that_is_older_than_it_may_be():
    transmitter = TestTransmitter()
    v = verifier(transmitter)
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    hour_old = transmitter.sign_set({**claims, "iat": int(time.time()) - 3600})
    # any age unless a policy says otherwise
    await v.verify(hour_old)
    v.add_policy(MaxAgePolicy(timedelta(minutes=30)))
    assert await code(v, hour_old) == INVALID_REQUEST
    await v.verify(transmitter.sign_set(claims))


def test_set_is_held_to_the_age_of_its_event_type_then_of_its_family_then_of_all():
    clock = ManualClock(NOON)
    policy = MaxAgePolicy(
        timedelta(hours=6),
        by_family={EventFamily.CAEP: timedelta(hours=1)},
        by_event_type={"CaepSessionRevoked": timedelta(minutes=5)},
        clock=clock,
    )
    assert policy.max_age_of(EventTypes.CAEP_SESSION_REVOKED) == timedelta(minutes=5)
    assert policy.max_age_of("CaepCredentialChange") == timedelta(hours=1)
    assert policy.max_age_of("RiscAccountDisabled") == timedelta(hours=6)
    assert policy.max_age_of("https://events.example/custom") == timedelta(hours=6)

    policy.check(token_at(NOON - timedelta(seconds=299), "CaepSessionRevoked"))
    assert (
        "CaepSessionRevoked"
        in refused(policy, token_at(NOON - timedelta(seconds=301), "CaepSessionRevoked")).description
    )
    policy.check(token_at(NOON - timedelta(seconds=3599), "CaepCredentialChange"))
    refused(policy, token_at(NOON - timedelta(seconds=3601), "CaepCredentialChange"))
    policy.check(token_at(NOON - timedelta(seconds=3601), "RiscAccountDisabled"))
    refused(policy, token_at(NOON - timedelta(hours=7), "RiscAccountDisabled"))
    # a SET with several events is held to the shortest of their ages
    several = token_at(NOON - timedelta(seconds=301), "RiscAccountDisabled", "CaepSessionRevoked")
    assert "CaepSessionRevoked" in refused(policy, several).description

    # nothing said of an event: any age
    caep_only = MaxAgePolicy(by_family={EventFamily.CAEP: timedelta(hours=1)}, clock=clock)
    assert caep_only.max_age_of("RiscAccountDisabled") is None
    caep_only.check(token_at(NOON - timedelta(days=30), "RiscAccountDisabled"))
    assert not caep_only.is_empty

    # the event types of a profile the library has no family for, by what their URIs start with:
    # the longest start counts, and an event type comes before it
    wise = "https://schemas.openid.net/secevent/wise/event-type/"
    by_namespace = MaxAgePolicy(
        timedelta(hours=6),
        by_namespace={"https://schemas.openid.net/secevent/": timedelta(hours=2), wise: timedelta(minutes=10)},
        by_event_type={wise + "credential-compromised": timedelta(minutes=1)},
        clock=clock,
    )
    assert by_namespace.max_age_of(wise + "workload-disabled") == timedelta(minutes=10)
    assert by_namespace.max_age_of(wise + "credential-compromised") == timedelta(minutes=1)
    assert by_namespace.max_age_of("CaepSessionRevoked") == timedelta(hours=2)
    assert by_namespace.max_age_of("https://events.example/custom") == timedelta(hours=6)
    assert (
        "workload-disabled"
        in refused(by_namespace, token_at(NOON - timedelta(seconds=601), wise + "workload-disabled")).description
    )


def test_max_age_policy_reads_the_names_a_configuration_has():
    wise = "https://schemas.openid.net/secevent/wise/event-type/"
    # a family an application registered is named like the ones of the specifications
    EventFamily.register("wise", wise)
    by_name = MaxAgePolicy.of_names(
        None,
        {
            "caep": timedelta(hours=1),
            "WISE": timedelta(minutes=30),
            "https://events.example/billing/": timedelta(minutes=20),
            "urn:example:events:": timedelta(minutes=15),
            "CaepSessionRevoked": timedelta(minutes=5),
        },
    )
    assert by_name.max_age_of("CaepCredentialChange") == timedelta(hours=1)
    assert by_name.max_age_of(wise + "workload-disabled") == timedelta(minutes=30)
    assert by_name.max_age_of("https://events.example/billing/invoice-paid") == timedelta(minutes=20)
    assert by_name.max_age_of("urn:example:events:thing") == timedelta(minutes=15)
    assert by_name.max_age_of("CaepSessionRevoked") == timedelta(minutes=5)
    assert by_name.max_age_of("RiscAccountDisabled") is None
    # a configuration does not always keep the case of an alias
    lower = MaxAgePolicy.of_names(None, {"caepsessionrevoked": timedelta(minutes=5)})
    assert lower.max_age_of(EventTypes.CAEP_SESSION_REVOKED) == timedelta(minutes=5)
    # and a name that is no event type would be a limit for nothing
    with pytest.raises(ValueError, match="CaepSesionRevoked"):
        MaxAgePolicy.of_names(None, {"CaepSesionRevoked": timedelta(minutes=5)})
    with pytest.raises(ValueError, match="NoSuchAlias"):
        MaxAgePolicy(by_event_type={"NoSuchAlias": timedelta(minutes=5)})
    # nor is what ends like a namespace and is the start of no URI
    for no_namespace in ("foo/", "/", ":", "caep events:", "1abc:"):
        with pytest.raises(ValueError, match=re.escape(repr(no_namespace))):
            MaxAgePolicy.of_names(None, {no_namespace: timedelta(minutes=5)})
        with pytest.raises(ValueError, match="scheme"):
            MaxAgePolicy(by_namespace={no_namespace: timedelta(minutes=5)})
    with pytest.raises(ValueError, match="scheme"):
        MaxAgePolicy(by_namespace={"schemas.openid.net/secevent/": timedelta(minutes=5)})
    assert MaxAgePolicy().is_empty
    with pytest.raises(ValueError, match="positive"):
        MaxAgePolicy(timedelta(0))


def test_two_max_age_policies_with_the_same_limits_are_equal():
    clock = ManualClock(NOON)
    one = MaxAgePolicy(timedelta(hours=1), by_event_type={"CaepSessionRevoked": timedelta(minutes=5)}, clock=clock)
    same = MaxAgePolicy.of_names(timedelta(hours=1), {"caepsessionrevoked": timedelta(minutes=5)}, clock=clock)
    assert one == same and hash(one) == hash(same)
    assert one != MaxAgePolicy(timedelta(hours=2), clock=clock)
    assert one != MaxAgePolicy(timedelta(hours=1), by_event_type={"CaepSessionRevoked": timedelta(minutes=5)})


class NoCredentialChanges:
    """A policy of an application."""

    def __init__(self) -> None:
        self.asked: list[str] = []

    async def check(self, token: EventToken) -> None:
        self.asked.append(token.jti)
        if EventTypes.CAEP_CREDENTIAL_CHANGE in token.events:
            raise RejectedError(ErrorCode.ACCESS_DENIED, "No credential changes from this transmitter")


async def test_policy_of_the_application_is_asked_about_a_verified_set():
    transmitter = TestTransmitter()
    v = verifier(transmitter)
    policy = NoCredentialChanges()
    v.add_policy(policy)
    await v.verify(transmitter.set("CaepSessionRevoked", alice(transmitter)))
    assert await code(v, transmitter.set("CaepCredentialChange", alice(transmitter))) == ErrorCode.ACCESS_DENIED
    assert len(policy.asked) == 2
    # not about one that is no SET of the transmitter
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    assert await code(v, transmitter.sign_set({**claims, "iss": "https://other.example"})) == ErrorCode.INVALID_ISSUER
    assert len(policy.asked) == 2
    assert v.remove_policy(policy) and not v.remove_policy(policy)
    await v.verify(transmitter.set("CaepCredentialChange", alice(transmitter)))


class OtherVerifier:
    """A verifier of an application, which has no way of its own to take policies."""

    def knows_issuer(self, issuer: str) -> bool:
        return issuer == "https://transmitter.example"

    async def verify(self, encoded_set: str) -> EventToken:
        return token_at(datetime.now(tz=UTC), encoded_set)


async def test_policies_are_asked_about_what_another_verifier_has_verified():
    first, second = NoCredentialChanges(), NoCredentialChanges()
    v = with_policies(OtherVerifier(), [first, second])
    assert isinstance(v, PolicyVerifier) and isinstance(v, KnowsIssuer)
    assert v.knows_issuer("https://transmitter.example") and not v.knows_issuer("https://made-up.example")
    await v.verify("CaepSessionRevoked")
    assert len(first.asked) == 1 and len(second.asked) == 1, "in order, each once"
    with pytest.raises(RejectedError):
        await v.verify("CaepCredentialChange")
    assert len(first.asked) == 2 and len(second.asked) == 1, "the first refusal ends it"


async def test_policy_that_refuses_is_asked_around_a_verifier_of_another_kind():
    other = OtherVerifier()
    applied = apply_policies(other, [MaxAgePolicy(timedelta(minutes=5), clock=ManualClock(NOON + timedelta(days=900)))])
    assert applied is not other
    with pytest.raises(RejectedError):
        await applied.verify("CaepSessionRevoked")


async def test_verifier_that_another_one_is_put_around_keeps_its_policies():
    transmitter = TestTransmitter()
    inner = verifier(transmitter)
    own = NoCredentialChanges()
    inner.add_policy(own)
    outer = with_policies(inner, [NoCredentialChanges()])
    assert inner.policies == (own,), "the verifier inside lost what it demands"
    assert await code(inner, transmitter.set("CaepCredentialChange", alice(transmitter))) == ErrorCode.ACCESS_DENIED
    with pytest.raises(RejectedError):
        await outer.verify(transmitter.set("CaepCredentialChange", alice(transmitter)))


def test_verifier_of_the_library_is_not_given_an_age_limit_it_has_a_second_time():
    transmitter = TestTransmitter()
    clock = ManualClock(NOON)
    v = verifier(transmitter)
    v.add_policy(MaxAgePolicy(timedelta(hours=1), clock=clock))
    assert apply_policies(v, [MaxAgePolicy(timedelta(hours=1), clock=clock)]) is v
    assert len(v.policies) == 1


def test_verifier_of_the_library_that_has_another_age_limit_is_given_the_one_of_the_configuration_as_well():
    transmitter = TestTransmitter()
    clock = ManualClock(NOON)
    v = verifier(transmitter)
    v.add_policy(MaxAgePolicy(timedelta(hours=1), clock=clock))
    assert apply_policies(v, [MaxAgePolicy(timedelta(minutes=5), clock=clock)]) is v
    assert len(v.policies) == 2, "the limit of the configuration was dropped for another one"


def test_verifier_is_left_as_it_is_when_nothing_is_demanded():
    other = OtherVerifier()
    assert apply_policies(other, []) is other
    v = verifier(TestTransmitter())
    assert apply_policies(v, []) is v and v.policies == ()


def test_event_type_is_held_to_the_limit_of_the_family_with_the_longest_namespace_that_has_one():
    # an application may have registered a family inside another
    outer = EventFamily.register("limit-outer", "https://limits.example/events/")
    inner = EventFamily.register("limit-inner", "https://limits.example/events/billing/")
    both = MaxAgePolicy(by_family={outer: timedelta(hours=2), inner: timedelta(minutes=10)})
    assert both.max_age_of("https://limits.example/events/billing/paid") == timedelta(minutes=10)
    assert both.max_age_of("https://limits.example/events/other") == timedelta(hours=2)
    # the family of an event type has no limit, the one around it has
    outer_only = MaxAgePolicy(timedelta(days=1), by_family={outer: timedelta(hours=2)})
    assert outer_only.max_age_of("https://limits.example/events/billing/paid") == timedelta(hours=2)
    assert outer_only.max_age_of("CaepSessionRevoked") == timedelta(days=1)
    with pytest.raises(ValueError, match="limit-outer"):
        MaxAgePolicy.of_names(None, {"no-such-family": timedelta(minutes=5)})
