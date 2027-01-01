"""Access tokens that are bound to their holder (RFC 8705, RFC 9449) and authorization servers
that are asked about every token (RFC 7662). The tests of ``NimbusSsfDpopProofVerifierTests``,
``IntrospectionSsfReceiverAuthenticatorTests`` and the tests of bound tokens of
``IssuerSsfReceiverAuthenticatorTests`` of the Java proof of concept."""

import base64
import hashlib
import json
import logging
import time
from datetime import timedelta
from typing import Any
from urllib.parse import parse_qs

import httpx
import pytest
from joserfc import jws
from joserfc.jwk import ECKey, OctKey, OKPKey, RSAKey
from transmitter_support import ISSUER

from easyssf.core import Claims
from easyssf.testing import ManualClock, shared_key, sign
from easyssf.testing.keys import claims_of, public_jwk
from easyssf.transmitter import (
    ClientAuthentication,
    DpopProofVerifier,
    EndpointRequest,
    FixedTokenAuthenticator,
    HttpTokenIntrospector,
    InMemoryDpopProofStore,
    IntrospectionAuthenticator,
    InvalidTokenError,
    JwtAccessTokenAuthenticator,
    ReceiverAccess,
    TransmitterEndpoints,
    any_of,
    is_of_the_client,
    transmitter_app,
)
from easyssf.transmitter.oauth2 import access_of, client_id_of, scopes_of

AS = "https://login.example/realms/demo"
KEY = shared_key()
JWKS = {"keys": [public_jwk(KEY)]}
URL = ISSUER + "/streams"
HOLDER = ECKey.generate_key("P-256", private=True)
OTHER = ECKey.generate_key("P-256", private=True)
CERTIFICATE = b"the certificate of the receiver, in DER"
INTROSPECTION = "https://login.example/realms/demo/introspect"


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def thumbprint_of(certificate: bytes) -> str:
    return b64(hashlib.sha256(certificate).digest())


def proof(
    key: Any = HOLDER,
    method: str = "GET",
    url: str = URL,
    *,
    token: str = "",
    header: dict[str, Any] | None = None,
    clock: ManualClock | None = None,
    **claims: Any,
) -> str:
    """A DPoP proof (RFC 9449, section 4.2); a member that is ``None`` is left out."""
    now = int(clock().timestamp()) if clock is not None else int(time.time())
    payload = {"jti": b64(hashlib.sha256(str(time.monotonic_ns()).encode()).digest()), "htm": method, "htu": url}
    payload["iat"] = now  # type: ignore[assignment]
    if token:
        payload["ath"] = b64(hashlib.sha256(token.encode()).digest())
    payload.update(claims)
    algorithm = "RS256" if isinstance(key, RSAKey) else ("EdDSA" if isinstance(key, OKPKey) else "ES256")
    protected = {"typ": "dpop+jwt", "alg": algorithm, "jwk": key.as_dict(private=False), **(header or {})}
    protected = {name: value for name, value in protected.items() if value is not None}
    body = json.dumps({name: value for name, value in payload.items() if value is not None}).encode()
    return jws.serialize_compact(protected, body, key, algorithms=[protected["alg"]])


def access_token(**claims: Any) -> str:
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
    return sign(KEY, "at+jwt", {name: value for name, value in payload.items() if value is not None})


def request(
    token: str, scheme: str = "Bearer", dpop: str = "", certificate: bytes | None = None, url: str = URL
) -> EndpointRequest:
    headers = {"authorization": f"{scheme} {token}"}
    if dpop:
        headers["dpop"] = dpop
    return EndpointRequest("GET", url, headers, b"", certificate)


def jwt(**options: Any) -> JwtAccessTokenAuthenticator:
    return JwtAccessTokenAuthenticator(AS, JWKS, **options)


async def refused(authenticator: Any, call: EndpointRequest) -> bool:
    try:
        return await authenticator.authenticate(ISSUER, call) is None
    except InvalidTokenError:
        return True


# -- the proof -------------------------------------------------------------------------------------


async def test_what_is_no_proof_is_refused():
    verifier = DpopProofVerifier()
    for candidate in (
        "",
        "not a jwt",
        "a.b.c",
        "x" * 20_000,
        proof(header={"typ": "JWT"}),
        proof(header={"typ": None}),
        proof(jti=None),
        proof(jti=" "),
        proof(iat=None),
        proof(iat="now"),
        proof(iat=True),
        proof(htm=None),
        proof(htu=None),
    ):
        assert await verifier.verify(candidate, "GET", URL) is None
    assert await verifier.verify(proof(), "", URL) is None
    assert await verifier.verify(proof(), "GET", "") is None


async def test_proof_that_is_not_signed_with_the_key_it_names_is_refused():
    verifier = DpopProofVerifier()
    forged = proof(HOLDER, header={"jwk": OTHER.as_dict(private=False)})
    assert await verifier.verify(forged, "GET", URL) is None
    head, body, signature = proof().split(".")
    changed = b64(json.dumps({**claims_of(f"{head}.{body}.{signature}"), "htm": "DELETE"}).encode())
    assert await verifier.verify(f"{head}.{changed}.{signature}", "DELETE", URL) is None


async def test_proof_without_a_public_asymmetric_key_is_refused():
    verifier = DpopProofVerifier()
    secret = OctKey.generate_key(256)
    symmetric = jws.serialize_compact(
        {"typ": "dpop+jwt", "alg": "HS256", "jwk": secret.as_dict()},
        json.dumps({"jti": "1", "htm": "GET", "htu": URL, "iat": int(time.time())}).encode(),
        secret,
        algorithms=["HS256"],
    )
    weak = RSAKey.generate_key(1024, private=True, auto_kid=False)
    edwards = OKPKey.generate_key("Ed25519", private=True)
    for candidate in (
        symmetric,
        proof(header={"jwk": None}),
        # the private key in the header: whoever sends that has given it away
        proof(header={"jwk": HOLDER.as_dict(private=True)}),
        proof(weak),
        proof(edwards),
    ):
        assert await verifier.verify(candidate, "GET", URL) is None


async def test_proof_for_another_request_is_refused():
    verifier = DpopProofVerifier()
    assert await verifier.verify(proof(method="POST"), "GET", URL) is None
    assert await verifier.verify(proof(method="get"), "GET", URL) is None
    assert await verifier.verify(proof(url=ISSUER + "/status"), "GET", URL) is None
    assert await verifier.verify(proof(url="https://other.example/t1/streams"), "GET", URL) is None
    assert await verifier.verify(proof(url="/t1/streams"), "GET", URL) is None
    assert await verifier.verify(proof(url="not a url"), "GET", URL) is None


async def test_proof_that_is_too_old_or_from_the_future_is_refused():
    clock = ManualClock()
    verifier = DpopProofVerifier(clock=clock, max_age=timedelta(seconds=60))
    now = int(clock().timestamp())
    assert await verifier.verify(proof(iat=now - 61), "GET", URL) is None
    assert await verifier.verify(proof(iat=now + 61), "GET", URL) is None
    assert await verifier.verify(proof(iat=10**30), "GET", URL) is None
    assert await verifier.verify(proof(iat=now - 59), "GET", URL) is not None
    assert await verifier.verify(proof(iat=now + 59), "GET", URL) is not None
    with pytest.raises(ValueError, match="max_age"):
        DpopProofVerifier(max_age=timedelta(0))


async def test_proof_is_good_once():
    clock = ManualClock()
    store = InMemoryDpopProofStore(clock)
    verifier = DpopProofVerifier(store, clock)
    first = proof(clock=clock, jti="one")
    assert await verifier.verify(first, "GET", URL) is not None
    assert await verifier.verify(first, "GET", URL) is None
    # the same jti of another key is another proof
    assert await verifier.verify(proof(OTHER, clock=clock, jti="one"), "GET", URL) is not None
    assert len(store) == 2
    # remembered until it is too old to be accepted anyway, and no longer
    clock.advance(timedelta(seconds=62))
    assert await verifier.verify(proof(clock=clock, jti="two"), "GET", URL) is not None
    assert len(store) == 1


async def test_store_that_is_full_refuses_rather_than_forgets():
    clock = ManualClock()
    store = InMemoryDpopProofStore(clock, max_proofs=2)
    verifier = DpopProofVerifier(store, clock)
    first = proof(clock=clock)
    assert await verifier.verify(first, "GET", URL) is not None
    assert await verifier.verify(proof(clock=clock), "GET", URL) is not None
    assert await verifier.verify(proof(clock=clock), "GET", URL) is None
    # and what it remembers is still refused
    assert await verifier.verify(first, "GET", URL) is None
    clock.advance(timedelta(seconds=62))
    assert await verifier.verify(proof(clock=clock), "GET", URL) is not None
    with pytest.raises(ValueError, match="max_proofs"):
        InMemoryDpopProofStore(max_proofs=0)


async def test_proof_of_a_key_the_token_is_not_bound_to_is_not_remembered():
    store = InMemoryDpopProofStore()
    verifier = DpopProofVerifier(store)
    assert await verifier.verify(proof(OTHER), "GET", URL, HOLDER.thumbprint()) is None
    assert len(store) == 0
    assert await verifier.verify(proof(HOLDER), "GET", URL, HOLDER.thumbprint()) is not None
    assert len(store) == 1


async def test_url_is_compared_as_it_is_normalized():
    verifier = DpopProofVerifier()
    target = "https://idp.example/t1/streams"
    for htu in (
        "HTTPS://IDP.EXAMPLE/t1/streams",
        "https://idp.example:443/t1/streams",
        "https://idp.example/t1/streams?stream_id=1#fragment",
    ):
        assert await verifier.verify(proof(url=htu), "GET", target) is not None
    for htu in (
        "https://idp.example:8443/t1/streams",
        "http://idp.example/t1/streams",
        "https://idp.example/T1/streams",
    ):
        assert await verifier.verify(proof(url=htu), "GET", target) is None
    assert await verifier.verify(proof(url="https://idp.example"), "GET", "https://idp.example/") is not None


async def test_proof_of_an_rsa_key_is_accepted_and_returned_with_its_key_and_claims():
    verified = await DpopProofVerifier().verify(proof(KEY.key, jti="rsa"), "GET", URL)
    assert verified is not None
    assert verified.jwk == KEY.key.as_dict(private=False)
    assert verified.claims["jti"] == "rsa" and verified.claims["htm"] == "GET"
    assert verified.key_thumbprint == KEY.key.thumbprint()


# -- a token that is bound to a key ----------------------------------------------------------------


async def test_token_bound_to_a_key_is_refused_where_nothing_verifies_its_proof():
    token = access_token(cnf={"jkt": HOLDER.thumbprint()})
    # as a bearer token, and with a proof nobody looks at
    assert await refused(jwt(), request(token))
    assert await refused(jwt(), request(token, "DPoP", proof(token=token)))
    # a token that is bound to nothing is no token for the DPoP scheme (RFC 9449, section 7.1)
    assert await refused(jwt(dpop_proof_verifier=DpopProofVerifier()), request(access_token(), "DPoP", proof()))
    with pytest.raises(InvalidTokenError, match="not presented by its holder"):
        await jwt().authenticate(ISSUER, request(token))


async def test_token_bound_to_a_key_is_accepted_with_a_proof_of_that_key_for_that_token():
    authenticator = jwt(dpop_proof_verifier=DpopProofVerifier())
    token = access_token(cnf={"jkt": HOLDER.thumbprint()})
    receiver = await authenticator.authenticate(ISSUER, request(token, "DPoP", proof(token=token)))
    assert receiver is not None and receiver.name == "receiver-1" and receiver.access is ReceiverAccess.MANAGE
    # the scheme in any case (RFC 9110, section 11.1)
    assert await authenticator.authenticate(ISSUER, request(token, "dpop", proof(token=token))) is not None
    for call in (
        # as a bearer token: whoever stole it has no key
        request(token),
        request(token, "Bearer", proof(token=token)),
        # without a proof, with two, with one of another key, for another token, for none
        request(token, "DPoP"),
        request(token, "DPoP", f"{proof(token=token)}, {proof(token=token)}"),
        request(token, "DPoP", proof(OTHER, token=token)),
        request(token, "DPoP", proof(token=access_token())),
        request(token, "DPoP", proof()),
        # for another method or another endpoint
        request(token, "DPoP", proof(method="POST", token=token)),
        request(token, "DPoP", proof(url=ISSUER + "/status", token=token)),
    ):
        assert await refused(authenticator, call)
    # a proof is good once
    again = proof(token=token)
    assert not await refused(authenticator, request(token, "DPoP", again))
    assert await refused(authenticator, request(token, "DPoP", again))


async def test_proof_is_for_the_url_without_its_query_and_with_the_escapes_of_its_path():
    authenticator = jwt(dpop_proof_verifier=DpopProofVerifier(), audience=ISSUER)
    token = access_token(cnf={"jkt": HOLDER.thumbprint()})
    called = "https://idp.example/tenants/a%2Fb/streams"
    call = request(token, "DPoP", proof(url=called, token=token), url=called + "?stream_id=1")
    assert await authenticator.authenticate(ISSUER, call) is not None
    unescaped = request(token, "DPoP", proof(url="https://idp.example/tenants/a/b/streams", token=token), url=called)
    assert await refused(authenticator, unescaped)


async def test_members_of_the_confirmation_that_are_no_method_are_left_aside_and_other_methods_refused():
    authenticator = jwt(dpop_proof_verifier=DpopProofVerifier())

    async def accepted(confirmation: Any, scheme: str = "DPoP") -> bool:
        token = access_token(cnf=confirmation)
        return not await refused(authenticator, request(token, scheme, proof(token=token), CERTIFICATE))

    jkt = HOLDER.thumbprint()
    # Keycloak names what a jkt is for next to it
    assert await accepted({"jkt": jkt, "kc-jkt-type": "DPoP"})
    for confirmation in (
        # bound by a method that is not checked here, whatever else it names
        {"jkt": jkt, "jwk": HOLDER.as_dict(private=False)},
        {"jkt": jkt, "kid": "1"},
        {"jku": "https://keys.example", "kid": "1"},
        {"osc": {}},
        # by none that is known, by nothing, or by something that is no object
        {"kc-jkt-type": "DPoP"},
        {},
        "jkt",
        [jkt],
        {"jkt": 1},
        {"jkt": ""},
        {"jkt": OTHER.thumbprint()},
    ):
        assert not await accepted(confirmation), confirmation
        assert not await accepted(confirmation, "Bearer"), confirmation


# -- a token that is bound to a certificate --------------------------------------------------------


async def test_token_bound_to_a_certificate_is_accepted_from_whoever_presented_it_only():
    authenticator = jwt(dpop_proof_verifier=DpopProofVerifier())
    token = access_token(cnf={"x5t#S256": thumbprint_of(CERTIFICATE)})
    assert await authenticator.authenticate(ISSUER, request(token, certificate=CERTIFICATE)) is not None
    for call in (
        request(token),
        request(token, certificate=b""),
        request(token, certificate=b"another certificate"),
        # the DPoP scheme is for a token that is bound to a key
        request(token, "DPoP", proof(token=token), CERTIFICATE),
    ):
        assert await refused(authenticator, call)
    assert await refused(authenticator, request(access_token(cnf={"x5t#S256": 1}), certificate=CERTIFICATE))
    # bound to both: both are checked
    both = access_token(cnf={"x5t#S256": thumbprint_of(CERTIFICATE), "jkt": HOLDER.thumbprint()})
    assert not await refused(authenticator, request(both, "DPoP", proof(token=both), CERTIFICATE))
    assert await refused(authenticator, request(both, "DPoP", proof(token=both)))
    assert await refused(authenticator, request(both, "Bearer", "", CERTIFICATE))


async def test_certificate_and_a_header_that_came_twice_reach_the_authenticator_of_an_asgi_application():
    seen: list[EndpointRequest] = []

    class Remembering:
        def authenticate(self, issuer: str, call: EndpointRequest) -> None:
            seen.append(call)

    from transmitter_support import new_fixture

    app = transmitter_app(TransmitterEndpoints(new_fixture().transmitter, Remembering()))
    pem = "-----BEGIN CERTIFICATE-----\n" + base64.encodebytes(CERTIFICATE).decode() + "-----END CERTIFICATE-----\n"

    async def call(extensions: dict[str, Any]) -> None:
        sent: list[Any] = []

        async def receive() -> dict[str, Any]:
            return {"type": "http.request", "body": b""}

        async def send(message: Any) -> None:
            sent.append(message)

        scope = {
            "type": "http",
            "method": "GET",
            "scheme": "https",
            "path": "/t1/streams",
            "headers": [(b"host", b"idp.example"), (b"dpop", b"one"), (b"DPoP", b"two")],
            "extensions": extensions,
        }
        await app(scope, receive, send)
        assert sent[0]["status"] == 401

    await call({"tls": {"client_cert_chain": [pem, "an issuer"]}})
    await call({"tls": {"client_cert_chain": []}})
    await call({"tls": {"client_cert_chain": ["no certificate"]}})
    await call({})
    assert [call.client_certificate for call in seen] == [CERTIFICATE, None, None, None]
    # two proofs are told from one
    assert seen[0].header("dpop") == "one, two"


# -- whose token it is -----------------------------------------------------------------------------


async def test_token_a_user_got_for_the_client_is_refused_unless_that_is_allowed():
    token = access_token(sub="alice")
    with pytest.raises(InvalidTokenError, match="not issued to the client itself"):
        await jwt().authenticate(ISSUER, request(token))
    receiver = await jwt(client_credentials_only=False).authenticate(ISSUER, request(token))
    assert receiver is not None and receiver.name == "receiver-1"


async def test_token_that_shows_in_another_way_whose_it_is_is_refused_unless_that_way_is_set():
    # Keycloak: the sub is the user of the service account
    token = access_token(sub="f81d4fae", client_id="Receiver-1", preferred_username="service-account-receiver-1")
    assert await refused(jwt(), request(token))
    keycloak = {"preferred_username": "service-account-{client_id:lowercase}"}
    receiver = await jwt(client_token_claims=keycloak).authenticate(ISSUER, request(token))
    assert receiver is not None and receiver.name == "Receiver-1"
    assert is_of_the_client({"sub": "a"}, "a") and not is_of_the_client({"sub": "b"}, "a")
    assert not is_of_the_client({}, "a") and not is_of_the_client({"sub": "a"}, "a", {})


async def test_client_is_read_from_the_claims_authorization_servers_use():
    by_azp = access_token(client_id=None, azp="receiver-1")
    receiver = await jwt().authenticate(ISSUER, request(by_azp))
    assert receiver is not None and receiver.name == "receiver-1"
    # the first that names one
    assert client_id_of({"client_id": " ", "azp": "b"}) == "b"
    assert client_id_of({"client_id": "a", "azp": "b"}) == "a"
    assert client_id_of({"cid": "c"}, ["cid"]) == "c" and client_id_of({"client_id": 1}) == ""
    with pytest.raises(InvalidTokenError, match="names no client"):
        await jwt(client_id_claims=["cid"]).authenticate(ISSUER, request(access_token()))
    assert scopes_of({"scope": " a  b "}) == ["a", "b"] and scopes_of({"scp": ["a", 1]}) == ["a"]
    assert scopes_of({"scope": 1}) == [] and access_of({"scp": ["ssf.read"]}) is ReceiverAccess.READ


# -- introspection ---------------------------------------------------------------------------------


class Server:
    """An authorization server that answers what a test says, and remembers what it was asked."""

    def __init__(self, **answer: Any) -> None:
        self.answer: Any = {
            "active": True,
            "iss": AS,
            "aud": ISSUER,
            "sub": "receiver-1",
            "client_id": "receiver-1",
            "scope": "ssf.manage",
            **answer,
        }
        self.asked: list[str] = []
        self.fault: Exception | None = None

    async def __call__(self, token: str) -> Claims:
        self.asked.append(token)
        if self.fault is not None:
            raise self.fault
        return self.answer  # type: ignore[no-any-return]

    def authenticator(self, **options: Any) -> IntrospectionAuthenticator:
        return IntrospectionAuthenticator(AS, {"receiver-1": "acme"}, self, **options)


async def test_token_the_authorization_server_does_not_know_or_that_is_not_active_is_refused():
    for answer in ({"active": False}, {"active": "true"}, {"active": 1}, {}):
        server = Server()
        server.answer = answer
        with pytest.raises(InvalidTokenError, match="not active"):
            await server.authenticator().authenticate(ISSUER, request("opaque"))
    server = Server()
    server.answer = ["active"]
    assert await refused(server.authenticator(), request("opaque"))


async def test_token_is_refused_when_the_authorization_server_does_not_answer(caplog: pytest.LogCaptureFixture):
    server = Server()
    server.fault = RuntimeError("could not reach https://login.example/introspect?token=secret")
    with caplog.at_level(logging.WARNING, logger="easyssf.transmitter"):
        assert await refused(server.authenticator(), request("opaque"))
    # by its type: what an introspector raises may quote the URL it called
    assert "secret" not in caplog.text and "RuntimeError" in caplog.text


async def test_expired_and_not_yet_valid_tokens_are_refused_whatever_active_says():
    clock = ManualClock()
    now = int(clock().timestamp())
    for answer in ({"exp": now}, {"exp": now - 1}, {"exp": "later"}, {"nbf": now + 1}, {"nbf": "sooner"}):
        assert await refused(Server(**answer).authenticator(clock=clock), request("opaque"))
    assert not await refused(Server(exp=now + 1, nbf=now).authenticator(clock=clock), request("opaque"))


async def test_token_that_is_not_for_the_transmitter_is_refused():
    for answer in ({"aud": "https://other.example"}, {"aud": None}, {"aud": []}):
        with pytest.raises(InvalidTokenError, match="another audience"):
            await Server(**answer).authenticator().authenticate(ISSUER, request("opaque"))
    api = Server(aud=["https://api.example", "other"]).authenticator(audience="https://api.example")
    assert await api.authenticate(ISSUER, request("opaque")) is not None


async def test_token_of_a_client_that_is_no_receiver_is_refused():
    assert await Server(client_id="somebody").authenticator().authenticate(ISSUER, request("opaque")) is None
    assert await Server(client_id=None).authenticator().authenticate(ISSUER, request("opaque")) is None
    by_azp = Server(client_id=None, azp="receiver-1").authenticator()
    assert await by_azp.authenticate(ISSUER, request("opaque")) is not None


async def test_token_a_user_got_for_the_client_is_refused_by_introspection_unless_that_is_allowed():
    server = Server(sub="alice")
    assert await refused(server.authenticator(), request("opaque"))
    assert not await refused(server.authenticator(client_credentials_only=False), request("opaque"))


async def test_response_of_another_issuer_is_refused():
    assert await refused(Server(iss="https://other.example").authenticator(), request("opaque"))
    # a response that names none is one of the server that was asked
    assert not await refused(Server(iss=None).authenticator(), request("opaque"))


async def test_jwt_of_another_issuer_is_not_shown_to_the_authorization_server():
    server = Server()
    foreign = access_token(iss="https://other.example")
    assert await server.authenticator().authenticate(ISSUER, request(foreign)) is None
    assert server.asked == []
    own = access_token()
    assert await server.authenticator().authenticate(ISSUER, request(own)) is not None
    # and a token that says nothing is shown, as is a request without one not
    assert await server.authenticator().authenticate(ISSUER, request("opaque")) is not None
    assert await server.authenticator().authenticate(ISSUER, EndpointRequest("GET", URL, {})) is None
    assert await server.authenticator().authenticate(ISSUER, request("x" * 20_000)) is None
    assert server.asked == [own, "opaque"]


async def test_token_bound_to_a_key_is_refused_as_a_bearer_token_by_introspection():
    server = Server(cnf={"jkt": HOLDER.thumbprint()})
    assert await refused(server.authenticator(), request("opaque"))
    assert await refused(server.authenticator(), request("opaque", "DPoP", proof(token="opaque")))
    bound = server.authenticator(dpop_proof_verifier=DpopProofVerifier())
    assert await refused(bound, request("opaque"))
    assert not await refused(bound, request("opaque", "DPoP", proof(token="opaque")))
    certificate = Server(cnf={"x5t#S256": thumbprint_of(CERTIFICATE)}).authenticator()
    assert await refused(certificate, request("opaque"))
    assert not await refused(certificate, request("opaque", certificate=CERTIFICATE))


async def test_opaque_token_of_a_receiver_is_accepted_under_the_name_of_the_receiver():
    receiver = await Server().authenticator().authenticate(ISSUER, request("opaque"))
    assert receiver is not None and receiver.name == "acme" and receiver.access is ReceiverAccess.MANAGE
    reader = await Server(scope="ssf.read openid").authenticator().authenticate(ISSUER, request("opaque"))
    assert reader is not None and reader.access is ReceiverAccess.READ
    nobody = await Server(scope="openid").authenticator().authenticate(ISSUER, request("opaque"))
    assert nobody is not None and nobody.access is None
    # next to a fixed token: the one that knows the credentials answers
    both = any_of(Server(active=False).authenticator(), FixedTokenAuthenticator("fixed", "opaque"))
    known = both.authenticate(ISSUER, request("opaque"))
    assert (await known).name == "fixed"  # type: ignore[misc, union-attr]


async def test_every_request_asks_unless_answers_are_kept():
    server = Server()
    authenticator = server.authenticator()
    for _ in range(3):
        assert await authenticator.authenticate(ISSUER, request("opaque")) is not None
    assert len(server.asked) == 3
    with pytest.raises(ValueError, match="cache_duration"):
        server.authenticator(cache_duration=timedelta(seconds=-1))
    with pytest.raises(ValueError, match="issuer"):
        IntrospectionAuthenticator(" ", {}, server)


async def test_kept_answer_is_used_for_its_time_and_not_beyond_the_expiry_of_the_token():
    clock = ManualClock()
    server = Server(exp=int(clock().timestamp()) + 90)
    authenticator = server.authenticator(cache_duration=timedelta(seconds=60), clock=clock)
    for _ in range(3):
        assert await authenticator.authenticate(ISSUER, request("opaque")) is not None
    assert len(server.asked) == 1
    # another token is another answer
    assert await authenticator.authenticate(ISSUER, request("other")) is not None
    assert len(server.asked) == 2
    clock.advance(timedelta(seconds=61))
    assert await authenticator.authenticate(ISSUER, request("opaque")) is not None
    assert len(server.asked) == 3
    # kept for 60 seconds, but the token expires in 29: asked again then, and refused
    clock.advance(timedelta(seconds=30))
    assert await refused(authenticator, request("opaque"))
    assert len(server.asked) == 4
    # the token itself is not what an answer is kept under
    assert all("opaque" not in key for key in authenticator._cache)


async def test_refusal_is_not_kept():
    server = Server(active=False)
    authenticator = server.authenticator(cache_duration=timedelta(minutes=5))
    assert await refused(authenticator, request("opaque"))
    server.answer["active"] = True
    assert not await refused(authenticator, request("opaque"))
    assert len(server.asked) == 2


# -- the call to the introspection endpoint --------------------------------------------------------


def introspection_client(answers: list[Any], seen: list[httpx.Request]) -> httpx.AsyncClient:
    def handle(call: httpx.Request) -> httpx.Response:
        seen.append(call)
        answer = answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        return answer  # type: ignore[no-any-return]

    return httpx.AsyncClient(transport=httpx.MockTransport(handle))


async def test_fault_of_the_introspection_endpoint_is_no_answer():
    seen: list[httpx.Request] = []
    answers = [
        httpx.Response(500, json={"error": "server_error", "error_description": "token=secret"}),
        httpx.Response(302, headers={"Location": "https://other.example/introspect"}),
        httpx.Response(200, content=b"<html>token=secret</html>"),
        httpx.Response(200, json=["active"]),
        httpx.ConnectError("could not reach https://login.example/introspect?token=secret"),
    ]
    async with introspection_client(answers, seen) as client:
        introspector = HttpTokenIntrospector(client, INTROSPECTION + "?key=secret", "transmitter", "s3cret")
        for expected in ("status 500", "status 302", "JSON object", "JSON object", "ConnectError"):
            with pytest.raises(RuntimeError, match=expected) as fault:
                await introspector("opaque")
            assert "secret" not in str(fault.value) and "s3cret" not in str(fault.value)
            assert "https://login.example/realms/demo/introspect" in str(fault.value)
        assert "s3cret" not in repr(introspector) and "key=secret" not in repr(introspector)
    # a redirect is not followed
    assert len(seen) == 5


async def test_endpoint_without_tls_or_with_user_information_and_a_client_without_a_secret_are_refused():
    async with httpx.AsyncClient() as client:
        for uri in ("http://login.example/introspect", "login.example/introspect", "ftp://login.example/i"):
            with pytest.raises(ValueError, match="https URL"):
                HttpTokenIntrospector(client, uri, "transmitter", "s3cret")
        with pytest.raises(ValueError, match="user information"):
            HttpTokenIntrospector(client, "https://user:pw@login.example/introspect", "transmitter", "s3cret")
        for client_id, secret in (("", "s3cret"), ("transmitter", " ")):
            with pytest.raises(ValueError, match="must not be empty"):
                HttpTokenIntrospector(client, INTROSPECTION, client_id, secret)
        local = "http://localhost:8080/introspect"
        assert HttpTokenIntrospector(client, local, "transmitter", "s3cret", insecure_urls=[local]) is not None


async def test_client_assertion_needs_a_secret_that_is_long_enough_and_an_audience():
    way = ClientAuthentication.CLIENT_SECRET_JWT
    async with httpx.AsyncClient() as client:
        with pytest.raises(ValueError, match="audience"):
            HttpTokenIntrospector(client, INTROSPECTION, "transmitter", "x" * 32, authentication=way)
        with pytest.raises(ValueError, match="32 bytes"):
            HttpTokenIntrospector(client, INTROSPECTION, "transmitter", "x" * 31, authentication=way, audience=AS)
    assert ClientAuthentication.of("Client_Secret_Post") is ClientAuthentication.CLIENT_SECRET_POST
    assert ClientAuthentication.of("private_key_jwt") is None


async def test_client_authenticates_with_its_secret_in_the_header_by_default_and_in_the_form_where_that_is_its_way():
    seen: list[httpx.Request] = []
    answers = [httpx.Response(200, json={"active": True}) for _ in range(2)]
    async with introspection_client(answers, seen) as client:
        basic = HttpTokenIntrospector(client, INTROSPECTION, "trans mitter", "s3:cr et")
        assert await basic("opa que+token") == {"active": True}
        post = HttpTokenIntrospector(
            client, INTROSPECTION, "transmitter", "s3cret", authentication=ClientAuthentication.CLIENT_SECRET_POST
        )
        await post("opaque")
    first, second = seen
    assert first.method == "POST" and str(first.url) == INTROSPECTION
    assert first.headers["content-type"] == "application/x-www-form-urlencoded"
    # RFC 6749, section 2.3.1: both are form-encoded before they are joined
    assert base64.b64decode(first.headers["authorization"].removeprefix("Basic ")) == b"trans+mitter:s3%3Acr+et"
    assert parse_qs(first.content.decode()) == {"token": ["opa que+token"], "token_type_hint": ["access_token"]}
    assert "authorization" not in second.headers
    assert parse_qs(second.content.decode()) == {
        "token": ["opaque"],
        "token_type_hint": ["access_token"],
        "client_id": ["transmitter"],
        "client_secret": ["s3cret"],
    }


async def test_client_authenticates_with_an_assertion_signed_with_its_secret_where_that_is_its_way():
    seen: list[httpx.Request] = []
    clock = ManualClock()
    secret = "0123456789abcdef0123456789abcdef"
    async with introspection_client([httpx.Response(200, json={"active": False})], seen) as client:
        introspector = HttpTokenIntrospector(
            client,
            INTROSPECTION,
            "transmitter",
            secret,
            authentication=ClientAuthentication.CLIENT_SECRET_JWT,
            audience=AS,
            clock=clock,
        )
        assert await introspector("opaque") == {"active": False}
    form = parse_qs(seen[0].content.decode())
    assert "authorization" not in seen[0].headers and "client_secret" not in form
    assert form["client_assertion_type"] == ["urn:ietf:params:oauth:client-assertion-type:jwt-bearer"]
    assertion = jws.deserialize_compact(
        form["client_assertion"][0], OctKey.import_key(secret.encode()), algorithms=["HS256"]
    )
    claims = json.loads(assertion.payload)
    now = int(clock().timestamp())
    assert claims["iss"] == claims["sub"] == "transmitter" and claims["aud"] == AS and claims["jti"]
    assert claims["iat"] == now and claims["exp"] == now + 60
    # the secret itself is not sent
    assert secret.encode() not in seen[0].content
