"""SsfTransmittersTests and SsfTransmitterTests of the Java library, receiver/transmitter_test.go
of the Go port: the URI policy, the metadata locations, redirects, the client credentials token
provider, and the transmitters of a configured receiver."""

from __future__ import annotations

import base64
import json
import logging
import threading
from collections.abc import AsyncIterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, quote

import httpx
import pytest
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption, Encoding, NoEncryption, PrivateFormat
from joserfc.jwk import ECKey, OKPKey, RSAKey

from easyssf.core import PUSH_URI, SPEC_VERSION_1_0, Claims, StreamRequest, audiences
from easyssf.core.subjects import iss_sub
from easyssf.receiver.authorizer import default_retry_options
from easyssf.receiver.clientauth import FileClientAssertionProvider, load_private_key, parse_private_key_pem
from easyssf.receiver.config import (
    STREAM_MANAGEMENT_RECEIVER,
    ReceiverConfig,
    default_receiver_config,
    default_transmitter_config,
)
from easyssf.receiver.dedup import InMemoryJtiDedupStore
from easyssf.receiver.errors import ConfigurationError, ErrorCode, TransmitterUnavailableError
from easyssf.receiver.event import EventContext
from easyssf.receiver.jwks import HttpJwkSetSource
from easyssf.receiver.poll import Poller, default_poller_options
from easyssf.receiver.processor import Processor
from easyssf.receiver.receiver import Receiver
from easyssf.receiver.revocation import TokenClaims, is_revoked
from easyssf.receiver.stream import ReceiverStream, StreamClient, StreamError, StreamRegistrar, StreamRegistrarState
from easyssf.receiver.transmitter import (
    MAX_RESPONSE_SIZE,
    ClientCredentialsTokenProvider,
    FixedToken,
    HealthStatus,
    MetadataResolver,
    ResponseTooLargeError,
    Transmitter,
    UriPolicy,
    UriPolicyError,
    default_client_credentials_options,
    derive_metadata_urls,
)
from easyssf.receiver.verifier import JwtVerifier, default_verifier_options
from easyssf.testing import (
    ACCESS_TOKEN,
    AUDIENCE,
    CLIENT_ID,
    CLIENT_SECRET,
    ManualClock,
    MetadataLocation,
    TestTransmitter,
    TlsIdentity,
    TlsServer,
    claims_of,
    client_for,
    eventually,
    generate_key,
    new_tls_identity,
    shared_key,
)


def test_inserts_well_known_path_between_host_and_issuer_path():
    assert derive_metadata_urls("https://idp.example/realms/demo/") == [
        "https://idp.example/.well-known/ssf-configuration/realms/demo",
        "https://idp.example/realms/demo/.well-known/ssf-configuration",
    ]
    assert derive_metadata_urls("https://idp.example") == ["https://idp.example/.well-known/ssf-configuration"]
    for relative in ("/realms/demo", "idp.example"):
        with pytest.raises(UriPolicyError):
            derive_metadata_urls(relative)


def test_uri_policy_requires_https_except_on_loopback():
    policy = UriPolicy()
    assert policy.check_issuer("https://idp.example/realms/demo").path == "/realms/demo"
    with pytest.raises(UriPolicyError, match="must use https"):
        policy.check_issuer("http://idp.example/realms/demo")
    for issuer in (
        "http://localhost:8080/realms/demo",
        "http://127.0.0.1:8080/x",
        "http://[::1]:8080/x",
        "http://app.localhost/x",
    ):
        policy.check_issuer(issuer)
    insecure = UriPolicy(allow_insecure_http=True)
    insecure.check_issuer("http://idp.example/realms/demo")
    with pytest.raises(UriPolicyError):
        insecure.check_issuer("ftp://idp.example/realms/demo")
    for bad in (
        "https://idp.example/x?y=1",
        "https://idp.example/x#frag",
        "https://",
        "mailto:alice@example.com",
        "not a uri",
    ):
        with pytest.raises(UriPolicyError):
            policy.check_issuer(bad)
    # endpoints follow the same rules but may have a query
    policy.check_endpoint("https://idp.example/jwks?x=1", "The JWK Set URL")
    with pytest.raises(UriPolicyError, match="fragment"):
        policy.check_endpoint("https://idp.example/jwks#f", "The JWK Set URL")
    with pytest.raises(UriPolicyError):
        policy.check_endpoint("http://idp.example/jwks", "The JWK Set URL")
    policy.check_endpoint("http://localhost/jwks", "The JWK Set URL")
    # a policy error is a ValueError as well
    with pytest.raises(ValueError, match="https"):
        policy.check_endpoint("http://idp.example/jwks", "The JWK Set URL")


def test_metadata_resolver_checks_issuer_and_metadata_url():
    transmitter = TestTransmitter()
    with pytest.raises(UriPolicyError):
        MetadataResolver("http://idp.example", None, transmitter.client, UriPolicy())
    with pytest.raises(UriPolicyError):
        MetadataResolver(transmitter.issuer, "http://idp.example/meta", transmitter.client, UriPolicy())
    resolver = MetadataResolver(transmitter.issuer, None, transmitter.client)
    assert resolver.metadata_urls == derive_metadata_urls(transmitter.issuer)
    assert resolver.resolved is None
    explicit = MetadataResolver(transmitter.issuer, "https://transmitter.example/meta", transmitter.client)
    assert explicit.metadata_urls == ["https://transmitter.example/meta"]


async def test_metadata_is_resolved_once_and_cached():
    transmitter = TestTransmitter()
    resolver = MetadataResolver(transmitter.issuer, None, transmitter.client)
    metadata = await resolver.resolve()
    assert metadata.issuer == transmitter.issuer
    assert metadata.jwks_uri == transmitter.jwks_url
    assert resolver.resolved is metadata
    assert await resolver.resolve() is metadata
    assert transmitter.requests == 1


async def test_metadata_resolution_fails_as_unavailable_and_is_tried_again_later():
    transmitter = TestTransmitter()
    transmitter.remove_document("/.well-known/ssf-configuration/realms/test")
    resolver = MetadataResolver(transmitter.issuer, None, transmitter.client)
    with pytest.raises(TransmitterUnavailableError, match="could not resolve SSF transmitter metadata"):
        await resolver.resolve()
    assert resolver.resolved is None
    from easyssf.testing import MetadataLocation

    transmitter.publish_metadata(MetadataLocation.SSF)
    assert (await resolver.resolve()).issuer == transmitter.issuer


async def test_metadata_with_another_issuer_is_refused():
    transmitter = TestTransmitter()
    transmitter.publish_document(
        "/.well-known/ssf-configuration/realms/test",
        '{"issuer": "https://other.example", "jwks_uri": "' + transmitter.jwks_url + '"}',
    )
    resolver = MetadataResolver(transmitter.issuer, None, transmitter.client)
    with pytest.raises(TransmitterUnavailableError, match="does not match"):
        await resolver.resolve()


async def test_metadata_with_insecure_endpoint_is_refused_unless_allowed():
    transmitter = TestTransmitter()
    transmitter.publish_document(
        "/.well-known/ssf-configuration/realms/test",
        '{"issuer": "' + transmitter.issuer + '", "jwks_uri": "http://transmitter.example/jwks"}',
    )
    strict = MetadataResolver(transmitter.issuer, None, transmitter.client)
    with pytest.raises(TransmitterUnavailableError, match="jwks_uri must use https"):
        await strict.resolve()
    lenient = MetadataResolver(transmitter.issuer, None, transmitter.client, UriPolicy(allow_insecure_http=True))
    assert (await lenient.resolve()).jwks_uri == "http://transmitter.example/jwks"


async def test_client_credentials_token_is_cached_until_shortly_before_it_expires():
    test = TestTransmitter()
    clock = ManualClock()
    options = replace(default_client_credentials_options(), clock=clock, scopes=("ssf.read",))
    provider = ClientCredentialsTokenProvider(test.client, test.token_url, CLIENT_ID, CLIENT_SECRET, options)
    assert await provider.access_token() == ACCESS_TOKEN
    # the transmitter issues tokens for 300 seconds, renewed 30 seconds ahead
    clock.advance(timedelta(seconds=260))
    await provider.access_token()
    assert test.token_requests == 1, "cached"
    clock.advance(timedelta(seconds=20))
    await provider.access_token()
    assert test.token_requests == 2, "renewed ahead of the expiry"
    provider.invalidate()
    await provider.access_token()
    assert test.token_requests == 3, "invalidated"
    # client_secret_post and wrong credentials
    options = replace(options, authenticate_with_request_body=True)
    post = ClientCredentialsTokenProvider(test.client, test.token_url, CLIENT_ID, CLIENT_SECRET, options)
    assert await post.access_token() == ACCESS_TOKEN
    wrong = ClientCredentialsTokenProvider(test.client, test.token_url, CLIENT_ID, "nope", options)
    with pytest.raises(TransmitterUnavailableError):
        await wrong.access_token()
    assert "nope" not in repr(wrong)
    assert "nope" not in repr(provider)


async def test_token_provider_reports_unreachable_token_endpoint_as_unavailable():
    test = TestTransmitter()
    provider = ClientCredentialsTokenProvider(test.client, "https://nowhere.example/token", CLIENT_ID, CLIENT_SECRET)
    with pytest.raises(TransmitterUnavailableError):
        await provider.access_token()
    test.set_available(False)
    unavailable = ClientCredentialsTokenProvider(test.client, test.token_url, CLIENT_ID, CLIENT_SECRET)
    with pytest.raises(TransmitterUnavailableError, match="503"):
        await unavailable.access_token()


# -- redirects ----------------------------------------------------------------------------------------


class Redirecting(httpx.AsyncBaseTransport):
    """Answers requests under /redirect/ with a 302 to the location the query names; everything
    else goes to the transmitter."""

    def __init__(self, next_transport: httpx.AsyncBaseTransport) -> None:
        self.next = next_transport

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if not request.url.path.startswith("/redirect/"):
            return await self.next.handle_async_request(request)
        return httpx.Response(302, headers={"Location": request.url.params.get("to", "")}, request=request)


METADATA_PATH = "/.well-known/ssf-configuration/realms/test"


def redirecting_resolver(transmitter: TestTransmitter, to: str, policy: UriPolicy) -> MetadataResolver:
    client = httpx.AsyncClient(transport=Redirecting(transmitter.transport))
    metadata_url = "https://transmitter.example/redirect/metadata?to=" + quote(to, safe="")
    return MetadataResolver(transmitter.issuer, metadata_url, client, policy)


async def test_follows_redirect_to_the_same_host_over_https():
    transmitter = TestTransmitter()
    resolver = redirecting_resolver(transmitter, "https://transmitter.example" + METADATA_PATH, UriPolicy())
    metadata = await resolver.resolve()
    assert metadata.issuer == transmitter.issuer


async def test_refuses_redirect_from_https_to_http():
    transmitter = TestTransmitter()
    resolver = redirecting_resolver(transmitter, "http://transmitter.example" + METADATA_PATH, UriPolicy())
    with pytest.raises(TransmitterUnavailableError, match="another origin"):
        await resolver.resolve()


def test_redirect_stays_within_the_origin():
    policy = UriPolicy(allow_insecure_http=True)
    for from_, to, followed in (
        ("https://transmitter.example/a", "https://transmitter.example/b", True),
        ("https://transmitter.example:443/a", "https://transmitter.example/b", True),
        ("https://transmitter.example/a", "https://transmitter.example:443/b", True),
        ("https://transmitter.example/a", "https://TRANSMITTER.example/b", True),
        ("http://transmitter.example:8080/a", "http://transmitter.example:8080/b", True),
        ("https://transmitter.example/a", "https://transmitter.example:8443/b", False),
        ("https://transmitter.example:8443/a", "https://transmitter.example/b", False),
        ("https://transmitter.example/a", "http://transmitter.example/b", False),
        ("http://transmitter.example/a", "https://transmitter.example/b", False),
        ("https://transmitter.example/a", "https://other.example/b", False),
        ("https://transmitter.example/a", "https://sub.transmitter.example/b", False),
    ):
        try:
            policy.check_redirect(to, from_)
            was_followed = True
        except UriPolicyError:
            was_followed = False
        assert was_followed == followed, f"{from_} -> {to}: followed {was_followed}, want {followed}"
    with pytest.raises(UriPolicyError, match="more than"):
        policy.check_redirect("https://transmitter.example/b", "https://transmitter.example/a", followed=10)
    assert UriPolicy.same_origin("https://a.example", "https://a.example:443/x")
    assert UriPolicy.effective_port("https://a.example") == "443"
    assert UriPolicy.effective_port("http://a.example") == "80"
    assert UriPolicy.effective_port("http://a.example:8080") == "8080"
    assert UriPolicy.effective_port("ftp://a.example") == ""
    assert UriPolicy.is_insecure("http://a.example") and not UriPolicy.is_insecure("https://a.example")
    assert UriPolicy.is_loopback("http://[::1]:8080/x") and not UriPolicy.is_loopback("http://a.example")


@pytest.mark.parametrize(
    "url",
    [
        "http://127.attacker.example/x",
        "http://127.0.0.1.attacker.example/x",
        "http://localhost.attacker.example/x",
        "http://xlocalhost/x",
        "http://127/x",
        "http://[::2]/x",
        "http://10.0.0.1/x",
    ],
)
def test_host_that_merely_looks_like_loopback_must_use_https(url: str):
    # 127.attacker.example resolves wherever its owner points it: no exemption from https
    assert not UriPolicy.is_loopback(url)
    with pytest.raises(UriPolicyError, match="must use https"):
        UriPolicy().check_issuer(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/x",
        "http://127.255.255.254:8080/x",
        "http://[::1]/x",
        "http://[0:0:0:0:0:0:0:1]/x",
        "http://LOCALHOST/x",
        "http://app.localhost/x",
    ],
)
def test_loopback_addresses_are_exempt_from_https(url: str):
    assert UriPolicy.is_loopback(url)
    UriPolicy().check_issuer(url)


async def test_refuses_redirect_to_another_port_of_the_same_host():
    transmitter = TestTransmitter()
    resolver = redirecting_resolver(transmitter, "https://transmitter.example:8443" + METADATA_PATH, UriPolicy())
    with pytest.raises(TransmitterUnavailableError, match="another origin"):
        await resolver.resolve()


async def test_follows_redirect_from_the_explicit_default_port():
    transmitter = TestTransmitter()
    client = httpx.AsyncClient(transport=Redirecting(transmitter.transport))
    metadata_url = "https://transmitter.example:443/redirect/metadata?to=" + quote(
        "https://transmitter.example" + METADATA_PATH, safe=""
    )
    resolver = MetadataResolver(transmitter.issuer, metadata_url, client, UriPolicy())
    assert (await resolver.resolve()).issuer == transmitter.issuer


async def test_refuses_redirect_to_another_host():
    transmitter = TestTransmitter()
    resolver = redirecting_resolver(
        transmitter, "https://other.example" + METADATA_PATH, UriPolicy(allow_insecure_http=True)
    )
    with pytest.raises(TransmitterUnavailableError, match="another origin"):
        await resolver.resolve()


async def test_redirect_check_ignores_the_clients_own_policy():
    transmitter = TestTransmitter()
    # a client that would follow every redirect itself: the receiver never lets it
    client = httpx.AsyncClient(transport=Redirecting(transmitter.transport), follow_redirects=True)
    metadata_url = "https://transmitter.example/redirect/metadata?to=" + quote(
        "http://transmitter.example" + METADATA_PATH, safe=""
    )
    resolver = MetadataResolver(transmitter.issuer, metadata_url, client, UriPolicy())
    with pytest.raises(TransmitterUnavailableError, match="another origin"):
        await resolver.resolve()
    assert client.follow_redirects is True, "the caller's client was changed"


async def test_stream_management_calls_refuse_redirect_to_http():
    transmitter = TestTransmitter()
    client = httpx.AsyncClient(transport=Redirecting(transmitter.transport))
    # the configuration endpoint of the metadata redirects to http
    configuration_endpoint = "https://transmitter.example/redirect/streams?to=" + quote(
        "http://transmitter.example/realms/test/ssf/streams", safe=""
    )
    import json

    transmitter.publish_document(
        METADATA_PATH,
        json.dumps(
            {
                "issuer": transmitter.issuer,
                "jwks_uri": transmitter.jwks_url,
                "spec_version": SPEC_VERSION_1_0,
                "delivery_methods_supported": [PUSH_URI],
                "configuration_endpoint": configuration_endpoint,
            }
        ),
    )
    resolver = MetadataResolver(transmitter.issuer, None, client, UriPolicy())
    streams = StreamClient(resolver, client, FixedToken(ACCESS_TOKEN))
    with pytest.raises(StreamError, match="another origin"):
        await streams.streams()


# -- the Transmitter ----------------------------------------------------------------------------------


async def test_transmitter_reports_its_health_from_what_it_knows():
    test = TestTransmitter()
    resolver = MetadataResolver(test.issuer, None, test.client)
    transmitter = Transmitter(
        name="default", issuer=test.issuer, metadata=resolver, push_authorization_header="Bearer x"
    )
    assert str(transmitter) == f"default ({test.issuer})"
    assert "Bearer x" not in repr(transmitter)
    assert transmitter.critical_subject_members == []
    health = await transmitter.health()
    assert health.status is HealthStatus.DEGRADED
    assert health.delivery == "push"
    assert not health.metadata_resolved
    await resolver.resolve()
    health = await transmitter.health()
    assert health.status is HealthStatus.HEALTHY
    assert health.metadata_resolved
    assert health.jwks_uri == test.jwks_url
    assert health.to_mapping()["status"] == "healthy"
    assert HealthStatus.HEALTHY.worse(HealthStatus.DEGRADED) is HealthStatus.DEGRADED
    assert HealthStatus.DEGRADED.worse(HealthStatus.UNHEALTHY) is HealthStatus.UNHEALTHY
    # without any part, start and stop do nothing
    await Transmitter().start()
    await Transmitter().stop()


async def test_transmitter_starts_and_stops_its_registrar():
    from easyssf.receiver.stream import ReceiverStream, StreamRegistrar

    test = TestTransmitter()
    resolver = MetadataResolver(test.issuer, None, test.client)
    stream = ReceiverStream()
    client = StreamClient(resolver, test.client, FixedToken(ACCESS_TOKEN))
    registrar = StreamRegistrar.for_managed_stream(client, stream, StreamRequest.poll(["CaepSessionRevoked"]))
    transmitter = Transmitter(name="default", issuer=test.issuer, metadata=resolver, stream=stream, registrar=registrar)
    await transmitter.start()
    from easyssf.testing import eventually

    await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED)
    health = await transmitter.health()
    assert health.status is HealthStatus.HEALTHY
    assert health.stream_id == stream.stream_id
    assert health.stream_registration == "registered"
    await transmitter.stop()
    assert not registrar.is_running


# -- the transmitters of a configured receiver ------------------------------------------------------------


class Recorder:
    """Counts the SETs it handled."""

    def __init__(self) -> None:
        self.count = 0

    async def handle(self, context: object) -> None:
        self.count += 1


def two() -> tuple[TestTransmitter, TestTransmitter, Receiver]:
    first = TestTransmitter.with_metadata(MetadataLocation.SSF, "first.example")
    second = TestTransmitter.with_metadata(MetadataLocation.SSF, "second.example")
    config = default_receiver_config()
    config.transmitter_issuer = first.issuer
    config.expected_audience = AUDIENCE
    config.push.expected_auth_header = "Bearer first"
    other = default_transmitter_config()
    other.transmitter_issuer = second.issuer
    other.expected_audience = AUDIENCE
    config.transmitters = {"second": other}
    return first, second, Receiver(config, http_client=client_for(first, second))


async def test_verifies_sets_of_every_transmitter_by_issuer():
    first, second, receiver = two()
    recorder = Recorder()
    receiver.processor.add_handler(recorder)
    push = receiver.push_handler
    encoded_set = first.set("CaepSessionRevoked", iss_sub(first.issuer, "alice"))
    assert (await push.handle("", encoded_set)).status == 401
    assert (await push.handle("Bearer first", encoded_set)).status == 202, "first"
    encoded_set = second.set("CaepSessionRevoked", iss_sub(second.issuer, "bob"))
    assert (await push.handle("", encoded_set)).status == 202, "the second expects no header"
    assert recorder.count == 2, "both handled"
    claims = first.set_claims("CaepSessionRevoked", iss_sub(first.issuer, "alice"))
    claims["iss"] = "https://unknown.example"
    response = await push.handle("", first.sign_set(claims))
    assert response.status == 400
    assert response.body is not None and response.body["err"] == ErrorCode.INVALID_ISSUER


async def test_looks_up_transmitters_by_name_and_issuer():
    first, second, receiver = two()
    by_name = receiver.transmitter("second")
    assert by_name is not None and by_name.issuer == second.issuer
    by_issuer = receiver.transmitter_by_issuer(first.issuer)
    assert by_issuer is not None and by_issuer.name == "default"
    assert receiver.transmitter("third") is None
    assert receiver.name_of(second.issuer) == "second"
    assert receiver.name_of("https://unknown.example") == "https://unknown.example"
    assert by_issuer.push_authorization_header == "Bearer first"
    second_transmitter = receiver.transmitter_by_issuer(second.issuer)
    assert second_transmitter is not None and second_transmitter.push_authorization_header == ""
    assert by_issuer.critical_subject_members == [], "metadata not resolved yet"
    transmitters = receiver.transmitters
    assert len(transmitters) == 2 and transmitters[0].name == "default", "default first"
    assert str(transmitters[0]) == "default (" + first.issuer + ")"


def test_rejects_duplicate_issuers():
    test = TestTransmitter()
    config = default_receiver_config()
    config.transmitter_issuer = test.issuer
    config.expected_audience = AUDIENCE
    same = default_transmitter_config()
    same.transmitter_issuer = test.issuer
    same.expected_audience = AUDIENCE
    config.transmitters = {"y": same}
    with pytest.raises(ConfigurationError, match="same issuer"):
        config.validate()
    config.transmitters = {"default": same}
    with pytest.raises(ConfigurationError, match=r"transmitters\.default"):
        config.validate()
    # the default transmitter is not needed when others are configured
    config.transmitter_issuer = ""
    config.transmitters = {"okta": same}
    config.validate()
    receiver = Receiver(config, http_client=test.client)
    assert len(receiver.transmitters) == 1 and receiver.transmitters[0].name == "okta"
    # a customizer that gives two transmitters the same issuer is refused as well
    config.transmitter_issuer = test.issuer
    other = default_transmitter_config()
    other.transmitter_issuer = "https://other.example"
    other.expected_audience = AUDIENCE
    config.transmitters = {"other": other}

    def same_issuer(transmitter: Transmitter) -> None:
        transmitter.issuer = test.issuer

    with pytest.raises(ConfigurationError, match="two transmitters have the issuer"):
        Receiver(config, http_client=test.client, transmitter_customizers=[same_issuer])


async def test_poller_fetches_as_soon_as_the_stream_is_registered():
    test = TestTransmitter()
    resolver = MetadataResolver(test.issuer, None, test.client)
    tokens = FixedToken(ACCESS_TOKEN)
    client = StreamClient(resolver, test.client, tokens)
    stream = ReceiverStream()
    registrar = StreamRegistrar.for_managed_stream(client, stream, StreamRequest.poll(["CaepSessionRevoked"]))
    options = replace(default_poller_options(), interval=timedelta(minutes=1), endpoint_retry=timedelta(minutes=1))
    keys = HttpJwkSetSource(test.client, test.jwks_url)
    verifier = JwtVerifier(test.issuer, keys, replace(default_verifier_options(), expected_audiences=[AUDIENCE]))
    processor = Processor(verifier, InMemoryJtiDedupStore(10))
    poller = Poller(test.client, tokens, lambda: stream.poll_endpoint_url, processor, options)
    built = Transmitter(
        name="default",
        issuer=test.issuer,
        metadata=resolver,
        verifier=verifier,
        stream=stream,
        registrar=registrar,
        poller=poller,
        auto_start_polling=True,
    )
    await built.start()
    # the poller looked once without an endpoint and would wait a minute; the registration wakes it
    await eventually(lambda: test.poll_requests >= 1, what="a poll right after the registration")
    await built.stop()
    assert not poller.is_running and not registrar.is_running, "stopped"


class Sized:
    """Answers every request with metadata padded to ``size`` bytes, with a Content-Length or
    chunked."""

    def __init__(self, size: int, content_length: bool) -> None:
        self.size = size
        self.content_length = content_length
        self.requests = 0

    async def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests += 1
        prefix = '{"issuer":"https://transmitter.example","pad":"'
        body = (prefix + "x" * max(self.size - len(prefix) - 2, 0) + '"}').encode()
        assert len(body) == self.size
        if self.content_length:
            return httpx.Response(200, headers={"Content-Type": "application/json"}, content=body)

        async def chunks():
            for start in range(0, len(body), 64 << 10):
                yield body[start : start + (64 << 10)]

        return httpx.Response(200, headers={"Content-Type": "application/json"}, content=chunks())


def sized_resolver(transport: Sized, max_response_size: int | None) -> MetadataResolver:
    return MetadataResolver(
        "https://transmitter.example",
        "https://transmitter.example/metadata",
        httpx.AsyncClient(transport=httpx.MockTransport(transport)),
        retry=replace(default_retry_options(), initial_backoff=timedelta(milliseconds=1)),
        max_response_size=max_response_size,
    )


@pytest.mark.parametrize("content_length", [True, False])
async def test_rejects_response_larger_than_the_maximum(content_length):
    transport = Sized(101, content_length)
    with pytest.raises(TransmitterUnavailableError) as raised:
        await sized_resolver(transport, 100).resolve()
    assert "larger than the 100 bytes accepted" in str(raised.value)
    assert transport.requests == 1, "not tried again, a larger response comes again"


@pytest.mark.parametrize("content_length", [True, False])
async def test_accepts_response_of_the_maximum_size(content_length):
    metadata = await sized_resolver(Sized(100, content_length), 100).resolve()
    assert metadata.issuer == "https://transmitter.example"


async def test_bounds_responses_to_four_mib_by_default():
    transport = Sized(MAX_RESPONSE_SIZE + 1, False)
    with pytest.raises(TransmitterUnavailableError, match="larger than the 4194304 bytes"):
        await sized_resolver(transport, None).resolve()


async def test_response_too_large_error_names_the_url_and_the_maximum():
    error = ResponseTooLargeError("https://transmitter.example/metadata", 100)
    # a URL of the transmitter may hold a token: at the error, not in its message
    assert str(error) == "The response of the transmitter is larger than the 100 bytes accepted"
    assert error.url == "https://transmitter.example/metadata"


# -- client authentication without a secret ------------------------------------------------------------
# ClientCredentialsSsfTransmitterTokenProviderTests and ClientAuthenticationEndToEndTests


class TokenRequests(httpx.AsyncBaseTransport):
    """Records the form and the ``Authorization`` header of every token request on its way to the
    transmitter."""

    def __init__(self, test: TestTransmitter) -> None:
        self._test = test
        self._transport = test.transport
        self.forms: list[dict[str, str]] = []
        self.basics: list[str] = []

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self)

    @property
    def last(self) -> dict[str, str]:
        return self.forms[-1]

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        if str(request.url) == self._test.token_url:
            self.forms.append(dict(parse_qsl(request.content.decode(), keep_blank_values=True)))
            self.basics.append(request.headers.get("Authorization", ""))
        return await self._transport.handle_async_request(request)


def assertion_of(form: dict[str, str]) -> tuple[dict[str, Any], Claims]:
    """The header and the claims of the client assertion of a token request."""
    assert form["client_assertion_type"] == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    assertion = form["client_assertion"]
    header = json.loads(base64.urlsafe_b64decode(assertion.split(".")[0] + "=="))
    return header, claims_of(assertion)


def pem_of(key: RSAKey | ECKey, password: bytes | None = None, fmt: PrivateFormat = PrivateFormat.PKCS8) -> str:
    encryption = BestAvailableEncryption(password) if password else NoEncryption()
    return key.raw_value.private_bytes(Encoding.PEM, fmt, encryption).decode()


CLUSTER = "https://kubernetes.example"
ACCOUNT = "system:serviceaccount:apps:receiver"


def in_an_hour() -> datetime:
    return datetime.now(tz=UTC) + timedelta(hours=1)


async def test_basic_credentials_are_form_encoded_before_they_are_joined():
    test = TestTransmitter()
    requests = TokenRequests(test)
    provider = ClientCredentialsTokenProvider(requests.client(), test.token_url, "app/1:x", "s+c%r t")
    with pytest.raises(TransmitterUnavailableError):
        await provider.access_token()
    # RFC 6749, section 2.3.1
    assert requests.basics[0] == "Basic " + base64.b64encode(b"app%2F1%3Ax:s%2Bc%25r+t").decode()


async def test_client_authenticating_with_its_certificate_sends_its_id_and_no_secret():
    test = TestTransmitter()
    requests = TokenRequests(test)
    provider = ClientCredentialsTokenProvider.with_tls_client_authentication(
        requests.client(), test.token_url, CLIENT_ID
    )
    # the in-process client has no handshake and so no certificate: refused, but asked properly
    with pytest.raises(TransmitterUnavailableError):
        await provider.access_token()
    form = requests.last
    assert form["client_id"] == CLIENT_ID and form["grant_type"] == "client_credentials"
    assert "client_secret" not in form and "client_assertion" not in form and requests.basics[0] == ""


def test_private_key_jwt_needs_a_key_and_an_algorithm_that_fits_it():
    test = TestTransmitter()

    def new_provider(key: Any, algorithm: str = "") -> ClientCredentialsTokenProvider:
        options = replace(default_client_credentials_options(), client_assertion_algorithm=algorithm)
        return ClientCredentialsTokenProvider.with_private_key_jwt(
            test.client, test.token_url, CLIENT_ID, key, options=options
        )

    rsa_key, p384 = shared_key().key, ECKey.generate_key("P-384")
    public = RSAKey.import_key(rsa_key.as_dict(private=False))
    for key in (None, OKPKey.generate_key("Ed25519"), "secret", public):
        with pytest.raises(ValueError, match="RSA key or an EC key"):
            new_provider(key)
    for key, algorithm in ((rsa_key, "ES256"), (p384, "RS256"), (p384, "ES256"), (rsa_key, "HS256")):
        with pytest.raises(ValueError, match="does not fit the key"):
            new_provider(key, algorithm)
    for algorithm in ("", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"):
        new_provider(rsa_key, algorithm)
    new_provider(p384, "ES384")
    # the keys of cryptography as well
    new_provider(rsa_key.raw_value)
    new_provider(p384.raw_value)
    with pytest.raises(ValueError, match="client id"):
        ClientCredentialsTokenProvider.with_private_key_jwt(test.client, test.token_url, " ", rsa_key)


# private_key_jwt for a server that finds the key by its certificate (Microsoft Entra ID)


def test_certificate_of_the_client_assertion_has_to_be_the_one_of_the_key():
    test = TestTransmitter()
    receiver, other = new_tls_identity("receiver"), new_tls_identity("other")
    with pytest.raises(ValueError, match=r"CN=other.*not the one of the private key"):
        ClientCredentialsTokenProvider.with_private_key_jwt(
            test.client, test.token_url, CLIENT_ID, receiver.key, certificate=other.certificate
        )
    # a certificate for a key of another type
    with pytest.raises(ValueError, match="not the one of the private key"):
        ClientCredentialsTokenProvider.with_private_key_jwt(
            test.client, test.token_url, CLIENT_ID, shared_key().key, certificate=receiver.certificate
        )


async def test_assertion_that_does_not_name_the_certificate_of_the_client_is_refused():
    test = TestTransmitter()
    receiver, stranger = new_tls_identity("receiver"), new_tls_identity("stranger")
    test.require_private_key_jwt(receiver.certificate)
    # signed with the right key, but only a kid tells which
    with_key_id = ClientCredentialsTokenProvider.with_private_key_jwt(
        test.client, test.token_url, CLIENT_ID, receiver.key, key_id="receiver"
    )
    with pytest.raises(TransmitterUnavailableError):
        await with_key_id.access_token()
    # a certificate the client has not registered, with its key
    of_a_stranger = ClientCredentialsTokenProvider.with_private_key_jwt(
        test.client, test.token_url, CLIENT_ID, stranger.key, certificate=stranger.certificate
    )
    with pytest.raises(TransmitterUnavailableError):
        await of_a_stranger.access_token()
    assert test.client_authentication_failures() == [
        "The client assertion does not name a certificate of the client in its x5t#S256 header",
        "The client assertion does not name a certificate of the client in its x5t#S256 header",
    ]


async def test_private_key_jwt_names_the_certificate_of_its_key_by_its_thumbprint():
    import base64
    import hashlib

    test = TestTransmitter()
    receiver, stranger = new_tls_identity("receiver"), new_tls_identity("stranger")
    test.require_private_key_jwt(stranger, receiver)
    requests = TokenRequests(test)
    provider = ClientCredentialsTokenProvider.with_private_key_jwt(
        requests.client(), test.token_url, CLIENT_ID, receiver.key, key_id="key-1", certificate=receiver.certificate
    )
    assert await provider.access_token() == ACCESS_TOKEN, test.client_authentication_failures()
    header, claims = assertion_of(requests.last)
    # RFC 7515, section 4.1.8: the SHA-256 digest of the DER encoding, base64url
    thumbprint = base64.urlsafe_b64encode(hashlib.sha256(receiver.certificate_der).digest()).rstrip(b"=").decode()
    assert header == {"alg": "ES256", "typ": "JWT", "kid": "key-1", "x5t#S256": thumbprint}
    # RFC 7523, section 3: optional, and listed by Microsoft Entra ID
    assert claims["nbf"] == claims["iat"]
    assert test.client_authentication_failures() == []


async def test_receiver_reads_the_certificate_of_its_client_assertion_from_the_configuration(tmp_path):
    test = TestTransmitter()
    receiver = new_tls_identity("receiver")
    test.require_private_key_jwt(receiver.certificate)
    certificate = tmp_path / "receiver.crt"
    certificate.write_text(receiver.certificate_pem)

    def config(certificate_setting: str) -> ReceiverConfig:
        c = default_receiver_config()
        c.transmitter_issuer = test.issuer
        c.expected_audience = AUDIENCE
        c.delivery_method = "poll"
        c.poll.endpoint_url = test.poll_url
        c.oauth2.token_uri = test.token_url
        c.oauth2.client_id = CLIENT_ID
        c.oauth2.client_authentication_method = "private-key-jwt"
        c.oauth2.private_key_jwt.private_key = receiver.key_pem
        c.oauth2.private_key_jwt.certificate = certificate_setting
        return c

    for setting in (f"file:{certificate}", str(certificate), receiver.certificate_pem):
        built = Receiver(config(setting), http_client=test.client)
        provider = built.transmitters[0].tokens
        assert provider is not None
        assert await provider.access_token() == ACCESS_TOKEN, test.client_authentication_failures()
    with pytest.raises(ConfigurationError, match=r"oauth2.private-key-jwt.certificate: The certificate could not be"):
        Receiver(config(str(tmp_path / "missing.crt")), http_client=test.client)
    with pytest.raises(ConfigurationError, match="not the one of the private key"):
        Receiver(config(new_tls_identity("other").certificate_pem), http_client=test.client)


async def test_private_key_jwt_sends_a_new_signed_assertion_with_every_token_request():
    test = TestTransmitter()
    key = shared_key().with_key_id("receiver-key")
    test.require_private_key_jwt(key)
    requests = TokenRequests(test)
    provider = ClientCredentialsTokenProvider.with_private_key_jwt(
        requests.client(), test.token_url, CLIENT_ID, key.key, key_id="receiver-key"
    )
    assert await provider.access_token() == ACCESS_TOKEN, test.client_authentication_failures()
    header, claims = assertion_of(requests.last)
    assert header == {"alg": "RS256", "typ": "JWT", "kid": "receiver-key"}
    assert claims["iss"] == CLIENT_ID and claims["sub"] == CLIENT_ID
    assert claims["aud"] == test.token_url and claims["jti"]
    assert claims["exp"] - claims["iat"] == 60
    assert claims["nbf"] == claims["iat"], "not valid before it was issued"
    assert requests.last["client_id"] == CLIENT_ID
    assert "client_secret" not in requests.last and requests.basics[0] == ""
    # the transmitter takes an assertion once: the next token request carries a new one
    provider.invalidate()
    await provider.access_token()
    assert assertion_of(requests.last)[1]["jti"] != claims["jti"], "a new jti"
    assert test.client_authentication_failures() == []
    assert "PRIVATE" not in repr(provider) and "private_key_jwt" in repr(provider)


async def test_private_key_jwt_algorithm_follows_the_key_and_audience_and_algorithm_are_configurable(
    caplog: pytest.LogCaptureFixture,
):
    test = TestTransmitter()
    for curve, algorithm in (("P-256", "ES256"), ("P-384", "ES384"), ("P-521", "ES512")):
        key = ECKey.generate_key(curve)  # type: ignore[arg-type]
        test.require_private_key_jwt(key)
        requests = TokenRequests(test)
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            provider = ClientCredentialsTokenProvider.with_private_key_jwt(
                requests.client(), test.token_url, CLIENT_ID, key
            )
        assert await provider.access_token() == ACCESS_TOKEN, (algorithm, test.client_authentication_failures())
        header, _ = assertion_of(requests.last)
        assert header["alg"] == algorithm and "kid" not in header
        # ES256 is being deprecated: used with a warning
        warned = any("256-bit elliptic curves" in record.getMessage() for record in caplog.records)
        assert warned == (algorithm == "ES256"), algorithm
    key = shared_key()
    test.require_private_key_jwt(key)
    requests = TokenRequests(test)
    # an authorization server that expects its issuer as the audience
    options = replace(
        default_client_credentials_options(), client_assertion_algorithm="PS384", client_assertion_audience=test.issuer
    )
    provider = ClientCredentialsTokenProvider.with_private_key_jwt(
        requests.client(), test.token_url, CLIENT_ID, key.key, options=options
    )
    assert await provider.access_token() == ACCESS_TOKEN, test.client_authentication_failures()
    header, claims = assertion_of(requests.last)
    assert header["alg"] == "PS384" and claims["aud"] == test.issuer


async def test_assertion_signed_with_another_key_than_the_one_of_the_client_is_refused():
    test = TestTransmitter()
    test.require_private_key_jwt(ECKey.generate_key("P-384"))
    provider = ClientCredentialsTokenProvider.with_private_key_jwt(
        test.client, test.token_url, CLIENT_ID, ECKey.generate_key("P-384")
    )
    with pytest.raises(TransmitterUnavailableError):
        await provider.access_token()
    # nor is a client with a secret taken where an assertion is required
    with_secret = ClientCredentialsTokenProvider(test.client, test.token_url, CLIENT_ID, CLIENT_SECRET)
    with pytest.raises(TransmitterUnavailableError):
        await with_secret.access_token()
    failures = test.client_authentication_failures()
    assert len(failures) == 2, failures
    assert "not signed with a key of the client" in failures[0] and "client_assertion" in failures[1]
    # an assertion for another audience
    key = ECKey.generate_key("P-384")
    test.require_private_key_jwt(key)
    options = replace(default_client_credentials_options(), client_assertion_audience="https://another-server.example")
    elsewhere = ClientCredentialsTokenProvider.with_private_key_jwt(
        test.client, test.token_url, CLIENT_ID, key, options=options
    )
    with pytest.raises(TransmitterUnavailableError):
        await elsewhere.access_token()
    assert "aud" in test.client_authentication_failures()[-1]


async def test_fails_without_client_assertion_and_asks_for_it_again():
    test = TestTransmitter()
    platform = generate_key(2048, "cluster")
    test.require_client_assertion(CLUSTER, ACCOUNT, platform)
    asked = 0
    assertion: str | None = None

    async def assertions() -> str:
        nonlocal asked
        asked += 1
        if assertion is None:
            raise RuntimeError("the platform has not issued the token yet")
        return assertion

    requests = TokenRequests(test)
    provider = ClientCredentialsTokenProvider.with_client_assertion(requests.client(), test.token_url, "", assertions)
    with pytest.raises(TransmitterUnavailableError, match="could not obtain the client assertion"):
        await provider.access_token()
    assert test.requests == 0, "fails like an unavailable token endpoint, without a request"
    assertion = "  "
    with pytest.raises(TransmitterUnavailableError, match="there is no client assertion"):
        await provider.access_token()
    assert test.requests == 0
    assertion = issued = test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour())
    assert await provider.access_token() == ACCESS_TOKEN, test.client_authentication_failures()
    assert asked == 3
    # the assertion alone tells the client: no client_id
    assert "client_id" not in requests.last and requests.last["client_assertion"] == issued
    # the token of a platform is presented until the platform replaces it
    provider.invalidate()
    assert await provider.access_token() == ACCESS_TOKEN, test.client_authentication_failures()


async def test_client_assertion_is_read_from_the_file_for_every_token_request(tmp_path: Path):
    test = TestTransmitter()
    platform = generate_key(2048, "cluster")
    test.require_client_assertion(CLUSTER, ACCOUNT, platform)
    file = tmp_path / "token"
    requests = TokenRequests(test)
    assertions = FileClientAssertionProvider(file)
    provider = ClientCredentialsTokenProvider.with_client_assertion(
        requests.client(), test.token_url, CLIENT_ID, assertions
    )
    # the file need not exist yet
    with pytest.raises(TransmitterUnavailableError):
        await provider.access_token()
    # an expired token, an empty file, the token of another workload, of another platform
    other = generate_key(2048, "other-cluster")
    for content in (
        test.sign_client_assertion(platform, CLUSTER, ACCOUNT, datetime.now(tz=UTC) - timedelta(minutes=1)),
        "\n",
        test.sign_client_assertion(platform, CLUSTER, "system:serviceaccount:apps:other", in_an_hour()),
        test.sign_client_assertion(other, CLUSTER, ACCOUNT, in_an_hour()),
    ):
        file.write_text(content)
        with pytest.raises(TransmitterUnavailableError):
            await provider.access_token()
    # the platform replaces the token
    replaced = test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour())
    file.write_text(replaced + "\n")
    assert await provider.access_token() == ACCESS_TOKEN, test.client_authentication_failures()
    assert requests.last["client_assertion"] == replaced and requests.last["client_id"] == CLIENT_ID
    # the file, never its content
    assert str(file) in repr(assertions) and replaced not in repr(assertions)


@pytest.fixture
async def mutual_tls() -> AsyncIterator[tuple[TestTransmitter, TlsServer, TlsIdentity]]:
    """A transmitter that serves over TLS and requires the certificate of the receiver."""
    test = TestTransmitter()
    identity = new_tls_identity("receiver")
    test.require_client_certificate(identity)
    async with await test.start_tls(new_tls_identity("transmitter", test.host), identity) as server:
        yield test, server, identity


async def test_client_without_certificate_gets_no_token(mutual_tls: tuple[TestTransmitter, TlsServer, TlsIdentity]):
    test, server, _ = mutual_tls
    provider = ClientCredentialsTokenProvider.with_tls_client_authentication(
        server.client(None), test.token_url, CLIENT_ID
    )
    with pytest.raises(TransmitterUnavailableError):
        await provider.access_token()
    assert test.client_authentication_failures() == ["The client presented no certificate"]


async def test_client_with_a_certificate_the_transmitter_does_not_trust_gets_no_token(
    mutual_tls: tuple[TestTransmitter, TlsServer, TlsIdentity],
):
    test, server, _ = mutual_tls
    stranger = new_tls_identity("stranger")
    provider = ClientCredentialsTokenProvider.with_tls_client_authentication(
        server.client(stranger), test.token_url, CLIENT_ID
    )
    # the handshake fails
    with pytest.raises(TransmitterUnavailableError):
        await provider.access_token()
    assert test.token_requests == 0


async def test_access_token_is_of_no_use_to_a_client_without_the_certificate_it_is_bound_to(
    mutual_tls: tuple[TestTransmitter, TlsServer, TlsIdentity],
):
    test, server, identity = mutual_tls
    tokens = ClientCredentialsTokenProvider.with_tls_client_authentication(
        server.client(identity), test.token_url, CLIENT_ID
    )
    token = await tokens.access_token()
    # RFC 8705, section 3: with the token, but without the certificate
    without = server.client(None)
    resolver = MetadataResolver(test.issuer, None, without)
    with pytest.raises(StreamError) as refused:
        await StreamClient(resolver, without, FixedToken(token)).streams()
    assert refused.value.status == 401
    assert await StreamClient(resolver, server.client(identity), FixedToken(token)).streams() == []


def receiver_that_polls(test: TestTransmitter) -> ReceiverConfig:
    """The configuration of a receiver that registers its stream and polls."""
    config = default_receiver_config()
    config.transmitter_issuer = test.issuer
    config.delivery_method = "poll"
    config.oauth2.token_uri = test.token_url
    config.oauth2.client_id = CLIENT_ID
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.poll.interval = timedelta(milliseconds=50)
    return config


async def registers_its_stream_and_polls(test: TestTransmitter, config: ReceiverConfig, **parts: Any) -> None:
    """Runs a receiver from the token request to an acknowledged SET."""
    recorder = Recorder()
    async with Receiver(config, handlers=[recorder], **parts):
        await eventually(lambda: len(test.streams) > 0, what="the stream")
        claims = test.set_claims("CaepSessionRevoked", iss_sub(test.issuer, "alice"))
        claims["aud"] = audiences(test.streams[0]["aud"])[0]
        test.queue_set(test.sign_set(claims))
        await eventually(lambda: recorder.count == 1 and len(test.acknowledged_sets) == 1, what="the acknowledged SET")
    assert test.client_authentication_failures() == []


async def test_receiver_with_a_certificate_registers_its_stream_and_polls(
    mutual_tls: tuple[TestTransmitter, TlsServer, TlsIdentity],
):
    test, server, identity = mutual_tls
    config = receiver_that_polls(test)
    config.oauth2.client_authentication_method = "tls-client-auth"
    # the HTTP client presents the certificate, to the token endpoint and to the transmitter
    await registers_its_stream_and_polls(test, config, http_client=server.client(identity))


async def test_receiver_with_an_rsa_key_registers_its_stream_and_polls():
    test = TestTransmitter()
    key = shared_key().with_key_id("receiver-key")
    test.require_private_key_jwt(key)
    config = receiver_that_polls(test)
    config.oauth2.client_authentication_method = "private-key-jwt"
    # the PEM content itself, PKCS #1
    config.oauth2.private_key_jwt.private_key = pem_of(key.key, fmt=PrivateFormat.TraditionalOpenSSL)
    config.oauth2.private_key_jwt.key_id = "receiver-key"
    config.oauth2.private_key_jwt.algorithm = "PS256"
    await registers_its_stream_and_polls(test, config, http_client=test.client)


async def test_receiver_with_an_ec_key_registers_its_stream_and_polls(tmp_path: Path):
    test = TestTransmitter()
    key = ECKey.generate_key("P-384")
    test.require_private_key_jwt(key)
    # the location of the key
    file = tmp_path / "receiver.key"
    file.write_text(pem_of(key))
    config = receiver_that_polls(test)
    config.oauth2.client_authentication_method = "private_key_jwt"
    config.oauth2.private_key_jwt.private_key = f"file:{file}"
    await registers_its_stream_and_polls(test, config, http_client=test.client)


async def test_receiver_with_an_encrypted_key_and_its_password_registers_its_stream_and_polls(tmp_path: Path):
    test = TestTransmitter()
    key = ECKey.generate_key("P-384")
    test.require_private_key_jwt(key)
    file = tmp_path / "receiver.key"
    file.write_text(pem_of(key, b"s3same"))
    config = receiver_that_polls(test)
    config.oauth2.client_authentication_method = "private-key-jwt"
    config.oauth2.private_key_jwt.private_key = str(file)
    # without the password, and with a wrong one: the start fails, and shows neither
    for password in ("", "wr0ng"):
        config.oauth2.private_key_jwt.private_key_password = password
        with pytest.raises(ConfigurationError, match=r"oauth2\.private-key-jwt\.private-key") as failed:
            Receiver(config, http_client=test.client)
        assert "wr0ng" not in str(failed.value) and "BEGIN" not in str(failed.value)
    config.oauth2.private_key_jwt.private_key_password = "s3same"
    assert "s3same" not in repr(config)
    await registers_its_stream_and_polls(test, config, http_client=test.client)


async def test_receiver_with_an_assertion_of_the_platform_registers_its_stream_and_polls(tmp_path: Path):
    test = TestTransmitter()
    platform = generate_key(2048, "cluster")
    test.require_client_assertion(CLUSTER, ACCOUNT, platform)
    file = tmp_path / "token"
    file.write_text(test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour()))
    config = receiver_that_polls(test)
    config.oauth2.client_authentication_method = "client-assertion"
    config.oauth2.client_assertion.file = str(file)
    await registers_its_stream_and_polls(test, config, http_client=test.client)
    # or from a provider of the application, without a client id
    test.reset()
    config.oauth2.client_assertion.file, config.oauth2.client_id = "", ""
    with pytest.raises(ConfigurationError, match=r"oauth2\.client-assertion\.file"):
        Receiver(config, http_client=test.client)

    async def provider() -> str:
        return test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour())

    await registers_its_stream_and_polls(test, config, http_client=test.client, client_assertion_provider=provider)


async def test_sync_callable_provides_the_client_assertion_from_a_worker_thread():
    test = TestTransmitter()
    platform = generate_key(2048, "cluster")
    test.require_client_assertion(CLUSTER, ACCOUNT, platform)
    threads: list[str] = []

    def provider() -> str:
        threads.append(threading.current_thread().name)
        return test.sign_client_assertion(platform, CLUSTER, ACCOUNT, in_an_hour())

    config = receiver_that_polls(test)
    config.oauth2.client_authentication_method = "client_assertion"
    await registers_its_stream_and_polls(test, config, http_client=test.client, client_assertion_provider=provider)
    assert threads and threading.current_thread().name not in threads


def test_private_key_that_cannot_be_read_fails_the_start_without_showing_it(tmp_path: Path):
    test = TestTransmitter()
    config = receiver_that_polls(test)
    config.oauth2.client_authentication_method = "private-key-jwt"
    with pytest.raises(ConfigurationError, match=r"oauth2\.private-key-jwt\.private-key"):
        config.validate()
    for key in (
        "-----BEGIN PRIVATE KEY-----\nc2VjcmV0\n-----END PRIVATE KEY-----\n",
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\nc2VjcmV0\n-----END ENCRYPTED PRIVATE KEY-----\n",
        "-----BEGIN CERTIFICATE-----\nc2VjcmV0\n-----END CERTIFICATE-----\n",
        pem_of(OKPKey.generate_key("Ed25519")),  # type: ignore[arg-type]
        str(tmp_path / "missing.key"),
    ):
        config.oauth2.private_key_jwt.private_key = key
        with pytest.raises(ConfigurationError, match=r"oauth2\.private-key-jwt\.private-key") as failed:
            Receiver(config, http_client=test.client)
        assert "c2VjcmV0" not in str(failed.value) and "BEGIN" not in str(failed.value)
    # a key that does not fit the configured algorithm
    config.oauth2.private_key_jwt.private_key = pem_of(ECKey.generate_key("P-384"))
    config.oauth2.private_key_jwt.algorithm = "RS256"
    with pytest.raises(ConfigurationError, match=r"oauth2\.private-key-jwt: the algorithm RS256 does not fit"):
        Receiver(config, http_client=test.client)
    config.oauth2.private_key_jwt.algorithm = "HS256"
    with pytest.raises(ConfigurationError, match=r"oauth2\.private-key-jwt\.algorithm"):
        config.validate()
    assert "PRIVATE KEY" not in repr(config)


def test_private_key_is_read_from_a_pem_document_with_a_certificate_before_it():
    identity = new_tls_identity("receiver")
    key = parse_private_key_pem(identity.certificate_pem + identity.key_pem)
    assert isinstance(key, ECKey) and key.is_private and key.curve_name == "P-256"
    rsa_key = shared_key().key
    for fmt in (PrivateFormat.PKCS8, PrivateFormat.TraditionalOpenSSL):
        read = load_private_key(pem_of(rsa_key, fmt=fmt))
        assert isinstance(read, RSAKey) and read.as_dict(private=False) == rsa_key.as_dict(private=False)
    encrypted = pem_of(rsa_key, b"s3same")
    assert isinstance(parse_private_key_pem(encrypted, "s3same"), RSAKey)
    for password in (None, "", "wr0ng"):
        with pytest.raises(ValueError) as failed:
            parse_private_key_pem(encrypted, password)
        assert "BEGIN" not in str(failed.value)
    with pytest.raises(ValueError, match="no private key"):
        parse_private_key_pem(identity.certificate_pem)


# -- SsfTransmittersTests: the issuers a transmitter is responsible for --------------------------------


async def test_transmitter_is_responsible_for_its_own_issuer_unless_given_others():
    idp = "https://idp.example"
    first = TestTransmitter.with_metadata(MetadataLocation.SSF, "first.example")
    second = TestTransmitter.with_metadata(MetadataLocation.SSF, "second.example")
    config = default_receiver_config()
    config.transmitter_issuer = first.issuer
    config.expected_audience = AUDIENCE
    other = default_transmitter_config()
    other.transmitter_issuer = second.issuer
    other.expected_audience = AUDIENCE
    # an SSF service next to the identity provider that issues the tokens
    other.subject_issuers = [idp, " "]
    config.transmitters = {"second": other}
    told: dict[str, tuple[str, ...]] = {}

    async def handler(event: EventContext) -> None:
        told[event.event_token.issuer] = event.subject_issuers

    receiver = Receiver(config, http_client=client_for(first, second), handlers=[handler])
    default, named = receiver.transmitter("default"), receiver.transmitter("second")
    assert default is not None and default.subject_issuers == []
    assert named is not None and named.subject_issuers == [idp]
    # both transmitters name alice of the identity provider; only the second speaks for it
    for transmitter in (first, second):
        encoded_set = transmitter.set("CaepSessionRevoked", iss_sub(idp, "alice-of-" + transmitter.host))
        assert (await receiver.push_handler.handle("", encoded_set)).is_accepted
    assert told == {first.issuer: (first.issuer,), second.issuer: (second.issuer, idp)}
    store = receiver.token_revocation_store
    assert not await is_revoked(store, TokenClaims(issuer=idp, subject="alice-of-first.example")), (
        "the tenant of the first transmitter revoked the tokens of a user of another issuer"
    )
    assert await is_revoked(store, TokenClaims(issuer=idp, subject="alice-of-second.example"))


def test_url_the_policy_refuses_is_named_without_its_query():
    policy = UriPolicy()
    for refused in (
        lambda: policy.check_endpoint("http://idp.example/poll?token=s3cr3t", "the poll endpoint"),
        lambda: policy.check_endpoint("https://idp.example/poll?token=s3cr3t#fragment", "the poll endpoint"),
        lambda: policy.check_endpoint("https://user:s3cr3t@/poll", "the poll endpoint"),
        lambda: policy.check_issuer("https://idp.example?token=s3cr3t"),
        lambda: policy.check_redirect(
            "https://evil.example/poll?token=s3cr3t", "https://idp.example/poll?token=s3cr3t", 0
        ),
    ):
        with pytest.raises(UriPolicyError) as error:
            refused()
        assert "s3cr3t" not in str(error.value), str(error.value)


async def test_failed_token_request_names_the_token_endpoint_without_its_query():
    transmitter = TestTransmitter()
    transmitter.set_available(False)
    provider = ClientCredentialsTokenProvider(
        transmitter.client, transmitter.token_url + "?tenant=s3cr3t", CLIENT_ID, CLIENT_SECRET
    )
    with pytest.raises(TransmitterUnavailableError) as failed:
        await provider.access_token()
    assert "s3cr3t" not in str(failed.value)
    assert transmitter.token_url + " (the rest of the URL is left out)" in str(failed.value)


def test_error_of_the_http_client_is_quoted_without_the_secrets_of_the_url_it_names():
    cause = OSError("GET https://idp.example/.well-known/ssf-configuration?key=s3cr3t failed")
    assert "s3cr3t" not in str(TransmitterUnavailableError(cause, "could not resolve the metadata"))
