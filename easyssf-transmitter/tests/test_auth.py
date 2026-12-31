"""Who is calling the transmitter: a fixed token, and a JWT access token (RFC 9068)."""

import json
import time
from typing import Any

import httpx
import pytest
from transmitter_support import ISSUER

from easyssf.core.signing import JWT_TYPE, SECEVENT_JWT_TYPE
from easyssf.testing import generate_key, shared_key, sign
from easyssf.testing.keys import public_jwk
from easyssf.transmitter import (
    AuthorizationServerKeys,
    EndpointRequest,
    FixedTokenAuthenticator,
    InvalidTokenError,
    JwtAccessTokenAuthenticator,
    ReceiverAccess,
    any_of,
)

AS = "https://login.example/realms/demo"
KEY = shared_key()
JWKS = {"keys": [public_jwk(KEY)]}


def request(token: str) -> EndpointRequest:
    return EndpointRequest("GET", ISSUER + "/streams", {"authorization": f"Bearer {token}"} if token else {})


def access_token(typ: str | None = "at+jwt", key: Any = KEY, **claims: Any) -> str:
    payload = {
        "iss": AS,
        "aud": ISSUER,
        "sub": "receiver-1",
        "client_id": "receiver-1",
        "exp": int(time.time()) + 300,
        "iat": int(time.time()),
        "scope": "ssf.manage",
        **claims,
    }
    return sign(key, typ, {name: value for name, value in payload.items() if value is not None})


def authenticator(**options: Any) -> JwtAccessTokenAuthenticator:
    return JwtAccessTokenAuthenticator(AS, JWKS, **options)


# what must be refused


@pytest.mark.parametrize(
    "token",
    [
        access_token(typ=None),  # RFC 9068, section 2.1: the type is required
        access_token(typ=JWT_TYPE),  # an ID token
        access_token(typ=SECEVENT_JWT_TYPE),  # a SET of the transmitter
        access_token(exp=None),  # section 2.2: exp is required
        access_token(exp=int(time.time()) - 600),
        access_token(nbf=int(time.time()) + 600),
        access_token(iss="https://other.example"),
        access_token(aud="https://other.example"),
        access_token(aud=None),
        access_token(client_id=None),
        access_token(key=generate_key(2048, KEY.key_id)),  # signed by somebody else under the kid
        access_token(key=generate_key(2048, "unknown")),
    ],
)
async def test_access_token_that_is_not_valid_is_refused(token: str):
    with pytest.raises(InvalidTokenError):
        await authenticator().authenticate(ISSUER, request(token))


async def test_token_signed_with_a_secret_or_not_at_all_is_refused():
    from joserfc import jws
    from joserfc.jwk import OctKey

    claims = json.dumps({"iss": AS, "aud": ISSUER, "client_id": "r", "exp": int(time.time()) + 300}).encode()
    symmetric = jws.serialize_compact({"alg": "HS256", "typ": "at+jwt"}, claims, OctKey.import_key("s" * 32))
    with pytest.raises(InvalidTokenError):
        await authenticator().authenticate(ISSUER, request(symmetric))
    unsigned = symmetric.rsplit(".", 1)[0] + "."
    with pytest.raises(InvalidTokenError):
        await authenticator().authenticate(ISSUER, request(unsigned))


async def test_what_is_no_jwt_is_not_this_authenticators_to_judge():
    assert await authenticator().authenticate(ISSUER, request("")) is None
    assert await authenticator().authenticate(ISSUER, request("an-opaque-token")) is None
    assert await authenticator().authenticate(ISSUER, request("a.b.c")) is None


async def test_token_without_a_scope_of_the_profile_may_do_nothing():
    # CAEP Interoperability Profile 1.0, section 2.7
    receiver = await authenticator().authenticate(ISSUER, request(access_token(scope="openid profile")))
    assert receiver is not None and receiver.access is None


async def test_client_that_is_no_receiver_is_unknown_where_the_receivers_are_named():
    named = authenticator(receivers={"receiver-1": "app"})
    known = await named.authenticate(ISSUER, request(access_token()))
    assert known is not None and known.name == "app"
    assert await named.authenticate(ISSUER, request(access_token(client_id="somebody-else"))) is None


@pytest.mark.parametrize(
    "issuer",
    ["http://login.example", "https://", "login.example", "https://login.example?x=1", "https://login.example#x", ""],
)
def test_issuer_of_an_authorization_server_urls_must_not_be_built_from_is_refused(issuer: str):
    # RFC 8414, section 2: https, a host, neither query nor fragment
    with pytest.raises(ValueError):
        AuthorizationServerKeys(issuer, httpx.AsyncClient())
    with pytest.raises(ValueError):
        AuthorizationServerKeys(AS, httpx.AsyncClient(), jwks_uri="http://login.example/jwks")


async def test_metadata_of_another_issuer_or_keys_without_tls_are_refused():
    def serve(metadata: dict[str, Any]) -> httpx.AsyncClient:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json=metadata)

        return httpx.AsyncClient(transport=httpx.MockTransport(handler))

    for metadata in (
        {"issuer": "https://other.example", "jwks_uri": AS + "/jwks"},  # RFC 8414, section 3.3
        {"issuer": AS, "jwks_uri": "http://login.example/jwks"},
        {"issuer": AS},
    ):
        keys = AuthorizationServerKeys(AS, serve(metadata))
        with pytest.raises(InvalidTokenError):
            await JwtAccessTokenAuthenticator(AS, keys).authenticate(ISSUER, request(access_token()))


# what is accepted


@pytest.mark.parametrize(
    ("scope", "access"),
    [
        ("ssf.manage", ReceiverAccess.MANAGE),
        ("ssf.read", ReceiverAccess.READ),
        ("openid ssf.read ssf.manage", ReceiverAccess.MANAGE),
        (["ssf.read"], ReceiverAccess.READ),
    ],
)
async def test_access_follows_the_scopes_of_the_token(scope: Any, access: ReceiverAccess):
    receiver = await authenticator().authenticate(ISSUER, request(access_token(scope=scope)))
    assert receiver is not None and receiver.name == "receiver-1" and receiver.access is access
    assert access.allows(ReceiverAccess.READ) and access.allows(ReceiverAccess.MANAGE) == (
        access is ReceiverAccess.MANAGE
    )


async def test_keys_are_read_from_the_metadata_of_the_authorization_server_and_again_for_an_unknown_kid():
    requests: list[str] = []
    published = {"keys": [public_jwk(KEY)]}

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(str(request.url))
        if request.url.path == "/.well-known/oauth-authorization-server/realms/demo":
            return httpx.Response(200, json={"issuer": AS, "jwks_uri": AS + "/jwks"})
        if request.url.path == "/realms/demo/jwks":
            return httpx.Response(200, json=published)
        return httpx.Response(404)

    keys = AuthorizationServerKeys(AS, httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    # RFC 8414, section 3: the well-known part goes between the host and the path of the issuer
    assert keys.metadata_url == "https://login.example/.well-known/oauth-authorization-server/realms/demo"
    jwt = JwtAccessTokenAuthenticator(AS, keys)
    assert await jwt.authenticate(ISSUER, request(access_token())) is not None
    assert await jwt.authenticate(ISSUER, request(access_token())) is not None
    assert len(requests) == 2, "metadata and keys, once"
    # a key the server did not have then: read again, but not with every token
    rotated = generate_key(2048, "rotated")
    published["keys"].append(public_jwk(rotated))
    with pytest.raises(InvalidTokenError):
        await jwt.authenticate(ISSUER, request(access_token(key=rotated)))
    assert len(requests) == 2, "the keys were fetched a moment ago"


async def test_fixed_token_is_one_receiver_and_for_one_transmitter_where_it_says_so():
    fixed = FixedTokenAuthenticator("app", "s3cr3t", ReceiverAccess.READ, issuer=ISSUER)
    receiver = fixed.authenticate(ISSUER, request("s3cr3t"))
    assert receiver is not None and receiver.name == "app" and receiver.access is ReceiverAccess.READ
    assert fixed.authenticate(ISSUER, request("s3cr3t ")) is not None
    assert fixed.authenticate(ISSUER, request("other")) is None and fixed.authenticate(ISSUER, request("")) is None
    # a token for one tenant is not a token for another
    assert fixed.authenticate("https://idp.example/t2", request("s3cr3t")) is None
    assert "s3cr3t" not in repr(fixed)
    with pytest.raises(ValueError):
        FixedTokenAuthenticator("app", " ")


async def test_several_authenticators_are_asked_in_order():
    both = any_of(FixedTokenAuthenticator("app", "s3cr3t"), authenticator())
    fixed = await both.authenticate(ISSUER, request("s3cr3t"))  # type: ignore[misc]
    assert fixed is not None and fixed.name == "app"
    jwt = await both.authenticate(ISSUER, request(access_token()))  # type: ignore[misc]
    assert jwt is not None and jwt.name == "receiver-1"
    with pytest.raises(InvalidTokenError):
        await both.authenticate(ISSUER, request(access_token(exp=1)))  # type: ignore[misc]


async def test_authorization_server_that_cannot_be_read_is_named_without_its_urls_and_without_foreign_text():
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.startswith("/.well-known"):
            return httpx.Response(200, json={"issuer": AS, "jwks_uri": AS + "/jwks?key=s3cr3t"})
        raise RuntimeError(f"could not call {request.url}")

    keys = AuthorizationServerKeys(AS, httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    with pytest.raises(InvalidTokenError) as failed:
        await keys(False)
    assert str(failed.value) == "could not read the keys of the authorization server: RuntimeError"
    not_json = httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, text="{s3cr3t")))
    with pytest.raises(InvalidTokenError) as failed:
        await AuthorizationServerKeys(AS, not_json)(False)
    assert "s3cr3t" not in str(failed.value) and "no JSON object" in str(failed.value)


def test_issuer_and_urls_of_an_authorization_server_with_user_information_are_refused():
    client = httpx.AsyncClient()
    for issuer in ("https://user:s3cr3t@login.example", "http://user@localhost:8080"):
        with pytest.raises(ValueError) as refused:
            AuthorizationServerKeys(issuer, client, insecure_urls=[issuer])
        assert "s3cr3t" not in str(refused.value)
    with pytest.raises(ValueError, match="user information"):
        AuthorizationServerKeys(AS, client, jwks_uri="https://user:s3cr3t@login.example/jwks")
