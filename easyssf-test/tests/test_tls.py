import ssl

import httpx
import pytest
from cryptography import x509

from easyssf.core import POLL_URI
from easyssf.testing import (
    ACCESS_TOKEN,
    CLIENT_ID,
    CLIENT_SECRET,
    TestTransmitter,
    TlsIdentity,
    new_tls_identity,
)

AUTH = {"Authorization": "Bearer " + ACCESS_TOKEN}
FORM = {"grant_type": "client_credentials", "client_id": CLIENT_ID}


@pytest.fixture
def transmitter() -> TestTransmitter:
    return TestTransmitter()


@pytest.fixture(scope="module")
def server_identity() -> TlsIdentity:
    return new_tls_identity("transmitter", "transmitter.example")


@pytest.fixture(scope="module")
def receiver_identity() -> TlsIdentity:
    return new_tls_identity("receiver")


@pytest.fixture(scope="module")
def other_identity() -> TlsIdentity:
    return new_tls_identity("other")


def test_tls_identity_is_a_self_signed_certificate_for_its_hosts():
    identity = new_tls_identity("transmitter", "transmitter.example", "other.example")
    certificate = identity.certificate
    assert certificate.subject == certificate.issuer
    assert certificate.subject.rfc4514_string() == "CN=transmitter"
    names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert names.get_values_for_type(x509.DNSName) == ["transmitter.example", "other.example"]
    assert identity.certificate_pem.startswith("-----BEGIN CERTIFICATE-----")
    assert identity.key_pem.startswith("-----BEGIN PRIVATE KEY-----")
    assert x509.load_der_x509_certificate(identity.certificate_der) == certificate
    assert new_tls_identity("transmitter").certificate_der != identity.certificate_der
    assert isinstance(identity.client_context(identity), ssl.SSLContext)
    assert identity.key_pem not in repr(identity)


async def test_tls_client_refuses_other_hosts_and_an_untrusted_server(
    transmitter: TestTransmitter, server_identity: TlsIdentity, other_identity: TlsIdentity
):
    async with await transmitter.start_tls(server_identity) as server:
        client = server.client()
        with pytest.raises(httpx.ConnectError, match="no route"):
            await client.get("https://elsewhere.example/")
        with pytest.raises(httpx.ConnectError, match="no route"):
            await client.get("http://transmitter.example/")
        # a client that trusts another certificate than the one of the server
        async with httpx.AsyncClient(
            transport=httpx.AsyncHTTPTransport(verify=other_identity.client_context(other_identity))
        ) as distrusting:
            with pytest.raises(httpx.ConnectError):
                await distrusting.get(
                    f"https://127.0.0.1:{server.port}/", extensions={"sni_hostname": transmitter.host}
                )
    assert transmitter.requests == 0


async def test_tls_handshake_fails_for_a_client_certificate_that_is_not_trusted(
    transmitter: TestTransmitter,
    server_identity: TlsIdentity,
    receiver_identity: TlsIdentity,
    other_identity: TlsIdentity,
):
    async with await transmitter.start_tls(server_identity, receiver_identity) as server:
        with pytest.raises(httpx.TransportError):
            await server.client(other_identity).get(transmitter.jwks_url)
        assert transmitter.requests == 0
        assert (await server.client(receiver_identity).get(transmitter.jwks_url)).status_code == 200


async def test_tls_client_auth_refuses_a_client_without_or_with_another_certificate(
    transmitter: TestTransmitter,
    server_identity: TlsIdentity,
    receiver_identity: TlsIdentity,
    other_identity: TlsIdentity,
):
    transmitter.require_client_certificate(receiver_identity.certificate)
    async with await transmitter.start_tls(server_identity, receiver_identity, other_identity) as server:
        none = await server.client().post(transmitter.token_url, data=FORM)
        assert none.status_code == 401
        assert none.json() == {"error": "invalid_client", "error_description": "The client presented no certificate"}
        other = await server.client(other_identity).post(transmitter.token_url, data=FORM)
        assert other.status_code == 401
        assert other.json()["error_description"] == "The certificate CN=other is not the one of the client"
        receiver = server.client(receiver_identity)
        no_client_id = await receiver.post(transmitter.token_url, data={"grant_type": "client_credentials"})
        assert no_client_id.json()["error_description"] == "client_id is missing or wrong"
        # the secret is of no use
        secret = await server.client().post(
            transmitter.token_url, data={"grant_type": "client_credentials"}, auth=(CLIENT_ID, CLIENT_SECRET)
        )
        assert secret.status_code == 401
    # nor is the in-process client, which has no handshake
    assert (await transmitter.client.post(transmitter.token_url, data=FORM)).status_code == 401
    assert transmitter.token_requests == 0
    assert len(transmitter.client_authentication_failures()) == 5


async def test_tls_client_auth_binds_the_access_token_to_the_certificate(
    transmitter: TestTransmitter,
    server_identity: TlsIdentity,
    receiver_identity: TlsIdentity,
    other_identity: TlsIdentity,
):
    transmitter.require_client_certificate(receiver_identity)
    streams = transmitter.issuer + "/ssf/streams"
    async with await transmitter.start_tls(server_identity, receiver_identity, other_identity) as server:
        receiver = server.client(receiver_identity)
        issued = await receiver.post(transmitter.token_url, data=FORM)
        assert issued.status_code == 200
        assert issued.json()["access_token"] == ACCESS_TOKEN
        assert issued.http_version == "HTTP/1.1"
        # RFC 8705, section 3: the token without the certificate, or with another
        for client in (server.client(), server.client(other_identity), transmitter.client):
            stolen = await client.get(streams, headers=AUTH)
            assert stolen.status_code == 401
            assert stolen.headers["WWW-Authenticate"] == 'Bearer error="invalid_token"'
        polled = await transmitter.client.post(transmitter.poll_url, json={}, headers=AUTH)
        assert polled.status_code == 401
        assert transmitter.poll_requests == 0
        assert transmitter.client_authentication_failures() == [
            "The access token is bound to a certificate the client did not present at ssf/streams",
            "The access token is bound to a certificate the client did not present at ssf/streams",
            "The access token is bound to a certificate the client did not present at ssf/streams",
            "The access token is bound to a certificate the client did not present at ssf/poll",
        ]
        # with the certificate, over several requests of one connection
        created = await receiver.post(streams, json={"delivery": {"method": POLL_URI}}, headers=AUTH)
        assert created.status_code == 201
        assert created.json()["delivery"]["endpoint_url"] == transmitter.poll_url
        transmitter.queue_set(transmitter.set("CaepSessionRevoked", None))
        sets = await receiver.post(transmitter.poll_url, json={"returnImmediately": True}, headers=AUTH)
        assert len(sets.json()["sets"]) == 1
        # documents need neither token nor certificate
        assert (await server.client().get(transmitter.jwks_url)).status_code == 200
    # the secret again: the token is bound to no certificate
    transmitter.require_client_secret()
    assert (await transmitter.client.get(streams, headers=AUTH)).status_code == 200


async def test_closed_tls_server_refuses_connections(transmitter: TestTransmitter, server_identity: TlsIdentity):
    server = await transmitter.start_tls(server_identity)
    port = server.port
    transport = server.transport()
    await server.aclose()
    async with httpx.AsyncClient(transport=transport) as client:
        with pytest.raises(httpx.ConnectError):
            await client.get(transmitter.jwks_url)
    assert port > 0
