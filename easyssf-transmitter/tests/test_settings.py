"""The settings of a transmitter, its metadata and where it may call out."""

import pytest

from easyssf.core import POLL_URI, PUSH_URI, DeliveryMethod, EventTypes, SpecVersion, TransmitterMetadata
from easyssf.transmitter import (
    EndpointRequest,
    TransmitterSettings,
    check_issuer,
    standard_push_endpoint_policy,
    validate_push_endpoint_patterns,
)

# what must be refused


@pytest.mark.parametrize(
    "issuer",
    [
        "idp.example",  # no scheme, no host
        "https://",  # no host
        "https:///t1",
        "http://idp.example",  # no TLS
        "ftp://idp.example",
        "https://idp.example?tenant=1",
        "https://idp.example/t1#x",
        "https://idp.example/t1?",
        "https://user:secret@idp.example",
        "https://idp.example/a b",
        "",
    ],
)
def test_issuer_urls_must_not_be_built_from_is_refused(issuer: str):
    # RFC 8414, section 2, and SSF 1.0, section 7.2: https, a host, no query, no fragment
    with pytest.raises(ValueError):
        check_issuer(issuer)
    with pytest.raises(ValueError):
        TransmitterSettings(issuer)


@pytest.mark.parametrize(
    "endpoint",
    [
        "http://app.example/push",
        "http://localhost:9001/push",
        "https://",
        "/push",
        "app.example/push",
        "https://user:secret@app.example/push",
        "https://app.example/push#x",
        "ftp://app.example/push",
        "https://app.example/a b",
        # a path that names another place than it looks like (RFC 3986, section 5.2.4)
        "https://app.example/ssf/../admin",
        "https://app.example/ssf/..",
        "https://app.example/ssf/./push",
        "https://app.example/ssf/.",
        "https://app.example/ssf/push/.",
        "https://app.example/ssf/%2e%2e/admin",
        "https://app.example/ssf/%2E./admin",
        "https://app.example/ssf\\admin",
        "https://app.example/ssf/..%5cadmin",
        "https://app.example/ssf/%5C..%5Cadmin",
    ],
)
def test_push_endpoint_without_tls_or_without_a_host_is_refused(endpoint: str):
    assert standard_push_endpoint_policy()(endpoint, "receiver") != ""


def test_settings_refuse_what_no_transmitter_has():
    with pytest.raises(ValueError, match="delivery method"):
        TransmitterSettings("https://idp.example", delivery_methods=())
    with pytest.raises(ValueError, match="ALL or NONE"):
        TransmitterSettings("https://idp.example", default_subjects="SOME")


# what is accepted


def test_push_endpoint_with_tls_is_accepted_and_one_without_only_where_it_is_named():
    assert standard_push_endpoint_policy()("https://app.example/ssf/push?x=1", "receiver") == ""
    development = standard_push_endpoint_policy(["http://localhost:9001/*"])
    assert development("http://localhost:9001/ssf/push", "receiver") == ""
    assert development("http://localhost:9002/ssf/push", "receiver") != ""
    assert standard_push_endpoint_policy(["http://*"])("http://app.internal/push", "receiver") == ""


def test_issuer_on_a_loopback_address_may_be_http():
    settings = TransmitterSettings("http://localhost:9000")
    assert settings.metadata_url == "http://localhost:9000/.well-known/ssf-configuration"
    assert settings.jwks_url == "http://localhost:9000/jwks"


def test_metadata_of_an_issuer_without_a_path():
    settings = TransmitterSettings("https://idp.example/")
    assert settings.issuer == "https://idp.example"
    assert settings.metadata_url == "https://idp.example/.well-known/ssf-configuration"
    metadata = TransmitterMetadata.parse(settings.metadata.claims)
    assert metadata.issuer == "https://idp.example"
    assert metadata.version is SpecVersion.SSF_1_0
    assert metadata.jwks_uri == "https://idp.example/jwks"
    assert metadata.configuration_endpoint == "https://idp.example/streams"
    assert metadata.status_endpoint == "https://idp.example/status"
    # without the colon of the examples of the specification
    assert metadata.add_subject_endpoint == "https://idp.example/subjects/add"
    assert metadata.remove_subject_endpoint == "https://idp.example/subjects/remove"
    assert metadata.verification_endpoint == "https://idp.example/verify"
    assert metadata.delivery_methods_supported == [PUSH_URI, POLL_URI]
    assert metadata.default_subjects == "ALL"
    assert metadata.authorization_schemes == [{"spec_urn": "urn:ietf:rfc:6750"}]


def test_metadata_of_an_issuer_with_a_path_is_before_the_path():
    # SSF 1.0, section 7.2
    settings = TransmitterSettings("https://idp.example/tenants/t1", delivery_methods=[DeliveryMethod.POLL])
    assert settings.metadata_url == "https://idp.example/.well-known/ssf-configuration/tenants/t1"
    assert settings.configuration_url == "https://idp.example/tenants/t1/streams"
    assert settings.poll_url("s1") == "https://idp.example/tenants/t1/poll/s1"
    assert settings.metadata.delivery_methods_supported == [POLL_URI]


def test_subject_endpoints_are_left_out_when_receivers_do_not_manage_subjects():
    metadata = TransmitterSettings("https://idp.example", subject_management_enabled=False).metadata
    assert "add_subject_endpoint" not in metadata.claims and "remove_subject_endpoint" not in metadata.claims


def test_events_supported_are_resolved_and_the_audience_is_the_receiver_unless_said():
    settings = TransmitterSettings("https://idp.example", events_supported=["CaepSessionRevoked", "CaepSessionRevoked"])
    assert settings.events_supported == (EventTypes.CAEP_SESSION_REVOKED,)
    assert settings.audience_of("receiver") == ["receiver"]
    by_name = TransmitterSettings("https://idp.example", audience=lambda name: [f"https://{name}.example"])
    assert by_name.audience_of("app") == ["https://app.example"]


def test_url_in_a_message_of_the_transmitter_has_no_query():
    # a receiver may have put a token into the URL of a request (RFC 6750, section 2.3)
    request = EndpointRequest(
        "GET", "https://idp.example/t1/streams?access_token=s3cr3t", {"authorization": "Bearer s3cr3t"}, b"s3cr3t"
    )
    assert "s3cr3t" not in repr(request) and "s3cr3t" not in str(request)
    assert "https://idp.example/t1/streams" in repr(request) and "authorization" in repr(request)
    for pattern in ("https://receiver.example/push?token=s3cr3t*", "https://user:s3cr3t@receiver.example/push"):
        with pytest.raises(ValueError) as refused:
            validate_push_endpoint_patterns([pattern])
        assert "s3cr3t" not in str(refused.value)
