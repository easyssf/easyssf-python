import time
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from joserfc.jwk import ECKey

from easyssf.core import new_jti
from easyssf.testing import (
    ACCESS_TOKEN,
    CLIENT_ID,
    CLIENT_SECRET,
    JWT_BEARER,
    JWT_TYPE,
    TestTransmitter,
    generate_key,
    shared_key,
    sign,
    sign_with,
)

PLATFORM = "https://kubernetes.example"
WORKLOAD = "system:serviceaccount:apps:receiver"


@pytest.fixture
def transmitter() -> TestTransmitter:
    return TestTransmitter()


@pytest.fixture(scope="module")
def client_key() -> ECKey:
    return ECKey.generate_key("P-384", parameters={"kid": "client-key"})


@pytest.fixture(scope="module")
def other_key() -> ECKey:
    return ECKey.generate_key("P-384", parameters={"kid": "other-key"})


def assertion_claims(transmitter: TestTransmitter, **changes: object) -> dict[str, object]:
    claims: dict[str, object] = {
        "iss": CLIENT_ID,
        "sub": CLIENT_ID,
        "aud": transmitter.token_url,
        "jti": new_jti(),
        "iat": int(time.time()),
        "exp": int(time.time()) + 60,
    }
    claims.update(changes)
    return {name: value for name, value in claims.items() if value is not None}


async def token(transmitter: TestTransmitter, assertion: str | None, **form: str) -> httpx.Response:
    data = {"grant_type": "client_credentials", **form}
    if assertion is not None:
        data.update(client_assertion_type=JWT_BEARER, client_assertion=assertion)
    return await transmitter.client.post(transmitter.token_url, data=data)


async def refused(transmitter: TestTransmitter, assertion: str | None, **form: str) -> str:
    response = await token(transmitter, assertion, **form)
    assert response.status_code == 401
    assert response.json()["error"] == "invalid_client"
    description: str = response.json()["error_description"]
    assert transmitter.client_authentication_failures()[-1] == description
    return description


# -- private_key_jwt ----------------------------------------------------------------------------------------


async def test_private_key_jwt_refuses_a_client_without_an_assertion_or_with_its_secret(
    transmitter: TestTransmitter, client_key: ECKey
):
    transmitter.require_private_key_jwt(client_key)
    required = "client_assertion_type and client_assertion are required"
    assert await refused(transmitter, None) == required
    assert await refused(transmitter, None, client_id=CLIENT_ID, client_secret=CLIENT_SECRET) == required
    assertion = sign_with(client_key, "ES384", JWT_TYPE, assertion_claims(transmitter))
    wrong_type = await transmitter.client.post(
        transmitter.token_url,
        data={"grant_type": "client_credentials", "client_assertion_type": "jwt", "client_assertion": assertion},
    )
    assert wrong_type.status_code == 401
    assert await refused(transmitter, assertion, client_id="another") == "client_id is wrong"
    assert transmitter.token_requests == 0


async def test_private_key_jwt_refuses_an_assertion_that_is_not_a_jws_of_the_client(
    transmitter: TestTransmitter, client_key: ECKey, other_key: ECKey
):
    transmitter.require_private_key_jwt(client_key)
    assert (await refused(transmitter, "not-a-jwt")).startswith("The client assertion cannot be read")
    not_signed = "The client assertion is not signed with a key of the client"
    claims = assertion_claims(transmitter)
    assert await refused(transmitter, sign_with(other_key, "ES384", JWT_TYPE, claims)) == not_signed
    # the kid of the client, the key of another
    forged = ECKey.import_key(other_key.as_dict(private=True), parameters={"kid": "client-key"})
    assert await refused(transmitter, sign_with(forged, "ES384", JWT_TYPE, claims)) == not_signed
    # a key of another type than the one of the client
    assert await refused(transmitter, sign(shared_key(), JWT_TYPE, claims)) == not_signed
    assert transmitter.token_requests == 0


async def test_private_key_jwt_refuses_wrong_issuer_subject_audience_expiry_and_a_replay(
    transmitter: TestTransmitter, client_key: ECKey
):
    transmitter.require_private_key_jwt(client_key)

    def signed(**changes: object) -> str:
        return sign_with(client_key, "ES384", JWT_TYPE, assertion_claims(transmitter, **changes))

    identity = "iss and sub of the client assertion must be the client id"
    assert await refused(transmitter, signed(iss="another")) == identity
    assert await refused(transmitter, signed(sub="another")) == identity
    audience = "aud of the client assertion must be the token endpoint or the issuer"
    assert await refused(transmitter, signed(aud="https://other.example/token")) == audience
    assert await refused(transmitter, signed(aud=None)) == audience
    expired = "The client assertion is expired"
    assert await refused(transmitter, signed(exp=int(time.time()) - 1)) == expired
    assert await refused(transmitter, signed(exp=None)) == expired
    replay = "The client assertion has no jti or was used before"
    assert await refused(transmitter, signed(jti=None)) == replay
    once = signed()
    assert (await token(transmitter, once)).status_code == 200
    assert await refused(transmitter, once) == replay
    assert transmitter.token_requests == 1
    assert len(transmitter.client_authentication_failures()) == 8


async def test_private_key_jwt_issues_a_token_for_an_assertion_of_the_client(
    transmitter: TestTransmitter, client_key: ECKey, other_key: ECKey
):
    transmitter.require_private_key_jwt(other_key, client_key)
    response = await token(transmitter, sign_with(client_key, "ES384", JWT_TYPE, assertion_claims(transmitter)))
    assert response.status_code == 200
    assert response.json()["access_token"] == ACCESS_TOKEN
    # the issuer as audience, in a list, with client_id, and a key without kid in the header
    no_kid = ECKey.import_key(client_key.as_dict(private=True))
    claims = assertion_claims(transmitter, aud=[transmitter.issuer, "https://other.example"])
    assert (await token(transmitter, sign_with(no_kid, "ES384", JWT_TYPE, claims), client_id=CLIENT_ID)).is_success
    # an RSA key of the client
    rsa = generate_key(2048, "rsa-client")
    transmitter.require_private_key_jwt(rsa)
    assert (await token(transmitter, sign_with(rsa, "PS256", JWT_TYPE, assertion_claims(transmitter)))).is_success
    assert transmitter.client_authentication_failures() == []
    assert transmitter.token_requests == 3


async def test_another_grant_is_unsupported_once_the_client_is_authenticated(
    transmitter: TestTransmitter, client_key: ECKey
):
    transmitter.require_private_key_jwt(client_key)
    assertion = sign_with(client_key, "ES384", JWT_TYPE, assertion_claims(transmitter))
    response = await transmitter.client.post(
        transmitter.token_url,
        data={"grant_type": "password", "client_assertion_type": JWT_BEARER, "client_assertion": assertion},
    )
    assert response.status_code == 400
    assert response.json() == {"error": "unsupported_grant_type"}
    assert transmitter.token_requests == 0


# -- an assertion of the platform ---------------------------------------------------------------------------


async def test_client_assertion_refuses_another_issuer_subject_key_audience_or_an_expired_one(
    transmitter: TestTransmitter,
):
    platform = generate_key(2048, "platform")
    transmitter.require_client_assertion(PLATFORM, WORKLOAD, platform)
    soon = datetime.now(UTC) + timedelta(minutes=5)
    identity = f"iss and sub of the client assertion must be {PLATFORM} and {WORKLOAD}"
    wrong_issuer = transmitter.sign_client_assertion(platform, "https://other.example", WORKLOAD, soon)
    assert await refused(transmitter, wrong_issuer) == identity
    wrong_subject = transmitter.sign_client_assertion(platform, PLATFORM, "system:serviceaccount:apps:other", soon)
    assert await refused(transmitter, wrong_subject) == identity
    # private_key_jwt of the client is not what is asked for
    own = sign(platform, JWT_TYPE, assertion_claims(transmitter))
    assert await refused(transmitter, own) == identity
    wrong_key = transmitter.sign_client_assertion(shared_key(), PLATFORM, WORKLOAD, soon)
    assert await refused(transmitter, wrong_key) == "The client assertion is not signed with a key of " + PLATFORM
    expired = transmitter.sign_client_assertion(platform, PLATFORM, WORKLOAD, datetime.now(UTC) - timedelta(seconds=1))
    assert await refused(transmitter, expired) == "The client assertion is expired"
    elsewhere = sign(platform, JWT_TYPE, assertion_claims(transmitter, iss=PLATFORM, sub=WORKLOAD, aud="https://x"))
    assert await refused(transmitter, elsewhere) == (
        "aud of the client assertion must be the token endpoint or the issuer"
    )
    assert await refused(transmitter, None, client_id=CLIENT_ID, client_secret=CLIENT_SECRET) == (
        "client_assertion_type and client_assertion are required"
    )
    assert transmitter.token_requests == 0


async def test_client_assertion_is_accepted_again_until_it_expires_and_needs_no_client_id(
    transmitter: TestTransmitter,
):
    platform = generate_key(2048, "platform")
    transmitter.require_client_assertion(PLATFORM, WORKLOAD, platform)
    assertion = transmitter.sign_client_assertion(platform, PLATFORM, WORKLOAD, datetime.now(UTC) + timedelta(hours=1))
    assert (await token(transmitter, assertion)).status_code == 200
    assert (await token(transmitter, assertion)).status_code == 200
    assert (await token(transmitter, assertion, client_id=CLIENT_ID)).status_code == 200
    assert await refused(transmitter, assertion, client_id="another") == "client_id is wrong"
    assert transmitter.token_requests == 3


async def test_require_client_secret_restores_the_default_and_reset_keeps_the_method(
    transmitter: TestTransmitter, client_key: ECKey
):
    transmitter.require_private_key_jwt(client_key)
    secret = {"grant_type": "client_credentials", "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}
    assert (await transmitter.client.post(transmitter.token_url, data=secret)).status_code == 401
    transmitter.reset()
    assert transmitter.client_authentication_failures() == []
    assert (await transmitter.client.post(transmitter.token_url, data=secret)).status_code == 401
    transmitter.require_client_secret()
    assert (await transmitter.client.post(transmitter.token_url, data=secret)).status_code == 200
    failures = transmitter.client_authentication_failures()
    failures.clear()  # a snapshot
    assert len(transmitter.client_authentication_failures()) == 1
