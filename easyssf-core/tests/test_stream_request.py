"""SsfStreamRequestTests and SsfStreamStatusTests of the Java library."""

from datetime import timedelta
from typing import Any

import pytest

from easyssf.core import (
    LEGACY_POLL_URI,
    LEGACY_PUSH_URI,
    POLL_URI,
    PUSH_URI,
    DeliveryMethod,
    EventFamily,
    EventTypes,
    Profile,
    SpecVersion,
    StreamConfiguration,
    StreamDelivery,
    StreamRequest,
    StreamRequestError,
    StreamState,
    StreamStatus,
    TransmitterMetadata,
    event_types,
)

PUSH_ENDPOINT = "https://receiver.example/push"
PUSH: dict[str, Any] = {"method": PUSH_URI, "endpoint_url": PUSH_ENDPOINT}
PRIORITY = "https://vendor.example/priority"


def refused(claims: dict[str, Any]) -> str:
    with pytest.raises(StreamRequestError) as error:
        StreamRequest.parse(claims)
    assert str(error.value).startswith(error.value.member + " ")
    return error.value.member


# what must be refused


def test_parse_refuses_members_of_the_wrong_type():
    assert refused({"delivery": "poll"}) == "delivery"
    assert refused({"delivery": {}}) == "delivery.method"
    assert refused({"delivery": {"method": 8936}}) == "delivery.method"
    assert refused({"events_requested": "CaepSessionRevoked"}) == "events_requested"
    assert refused({"events_requested": ["CaepSessionRevoked", 1]}) == "events_requested"
    assert refused({"description": 1}) == "description"


@pytest.mark.parametrize("endpoint", ["", "receiver.example/push", "/push", "https://", "not a url", 1])
def test_parse_refuses_a_push_delivery_without_an_absolute_endpoint(endpoint: object):
    assert refused({"delivery": {"method": PUSH_URI}}) == "delivery.endpoint_url"
    assert refused({"delivery": {"method": PUSH_URI, "endpoint_url": endpoint}}) == "delivery.endpoint_url"
    with_header = {"delivery": {**PUSH, "authorization_header": ["Bearer secret"]}}
    assert refused(with_header) == "delivery.authorization_header"


def test_parse_asks_for_the_endpoint_of_a_push_delivery_under_its_legacy_name_as_well():
    assert refused({"delivery": {"method": LEGACY_PUSH_URI}}) == "delivery.endpoint_url"
    polled = StreamRequest.parse({"delivery": {"method": LEGACY_POLL_URI}}).delivery
    assert polled is not None and polled.is_poll and polled.has_legacy_method


def test_property_the_specification_defines_is_no_additional_one():
    for name in (
        "stream_id",
        "iss",
        "aud",
        "events_supported",
        "events_requested",
        "events_delivered",
        "delivery",
        "min_verification_interval",
        "inactivity_timeout",
        "description",
    ):
        with pytest.raises(ValueError, match=name):
            StreamRequest(properties={name: "value"})
        with pytest.raises(ValueError, match=name):
            StreamRequest().with_property(name, "value")
    with pytest.raises(ValueError):
        StreamRequest().with_property(" ", "value")
    for name in ("method", "endpoint_url", "authorization_header"):
        with pytest.raises(ValueError, match=name):
            StreamDelivery.poll().with_property(name, "value")


def test_configuration_needs_its_stream_and_issuer():
    request = StreamRequest.poll()
    with pytest.raises(ValueError, match="stream_id"):
        StreamConfiguration.of(request, stream_id="", issuer="https://transmitter.example")
    with pytest.raises(ValueError, match="issuer"):
        StreamConfiguration.of(request, stream_id="stream-1", issuer=" ")


# what is read and written


def test_parse_does_not_look_at_what_the_transmitter_supplies():
    request = StreamRequest.parse({"stream_id": 1, "iss": [], "events_delivered": "all", "delivery": PUSH})
    assert set(request.claims) == {"delivery"}


def test_parse_keeps_a_delivery_method_it_does_not_know():
    delivery = StreamRequest.parse({"delivery": {"method": "urn:example:other"}}).delivery
    assert delivery is not None and delivery.method == "urn:example:other"
    assert delivery.delivery_method is None and not delivery.is_push and not delivery.is_poll


def test_what_is_not_named_is_not_the_same_as_empty():
    empty = StreamRequest.parse({})
    assert empty.delivery is None and empty.events_requested is None and empty.description is None
    assert empty.claims == {}
    none = StreamRequest.parse({"events_requested": []})
    assert none.events_requested == ()
    assert set(none.claims) == {"events_requested"}


def test_factories_build_what_a_receiver_sends():
    push = StreamRequest.push(
        PUSH_ENDPOINT, "Bearer secret", ["CaepSessionRevoked", EventTypes.CAEP_SESSION_REVOKED], "test"
    )
    assert push.claims == {
        "delivery": {**PUSH, "authorization_header": "Bearer secret"},
        "events_requested": [EventTypes.CAEP_SESSION_REVOKED],
        "description": "test",
    }
    assert StreamRequest.parse(push.claims) == push
    poll = StreamRequest.poll(["RiscAccountDisabled"])
    assert poll.claims == {"delivery": {"method": POLL_URI}, "events_requested": [EventTypes.RISC_ACCOUNT_DISABLED]}


def test_merge_replaces_only_what_the_changes_name():
    current = StreamRequest.push(PUSH_ENDPOINT, "Bearer secret", ["CaepSessionRevoked"], "first")
    described = current.merge(StreamRequest(description="second"))
    assert described.description == "second"
    assert described.delivery == current.delivery and described.events_requested == current.events_requested
    # the delivery is replaced as a whole: the header does not survive a new one
    polled = current.merge(StreamRequest(delivery=StreamDelivery.poll()))
    assert polled.delivery is not None and polled.delivery.authorization_header == ""
    assert polled.description == "first"


def test_additional_properties_are_sent_as_they_are():
    """What a transmitter defines for itself: sent as it is, with the request and with its
    delivery, and not read from what a peer sent."""
    request = StreamRequest(
        delivery=StreamDelivery.push(PUSH_ENDPOINT).with_property("https://vendor.example/batch", 10),
        events_requested=["CaepSessionRevoked"],
        properties={PRIORITY: "high", "https://vendor.example/labels": ["a", "b"]},
    )
    assert set(request.additional_properties) == {PRIORITY, "https://vendor.example/labels"}
    assert request.claims[PRIORITY] == "high" and request.claims["https://vendor.example/labels"] == ["a", "b"]
    assert request.claims["delivery"] == {**PUSH, "https://vendor.example/batch": 10}

    # taken out again, and added to a request a factory made
    assert set(request.with_property(PRIORITY, None).additional_properties) == {"https://vendor.example/labels"}
    low = StreamRequest.poll(["CaepSessionRevoked"]).with_property(PRIORITY, "low")
    assert low.claims[PRIORITY] == "low" and "events_requested" in low.claims
    assert StreamDelivery.poll().with_property("x", 1).with_property("x", None) == StreamDelivery.poll()

    # an update changes the ones it names
    merged = request.merge(StreamRequest(properties={PRIORITY: "low"})).additional_properties
    assert merged[PRIORITY] == "low" and "https://vendor.example/labels" in merged

    # what a peer sent is read without them
    assert StreamRequest.from_claims(request.claims).additional_properties == {}
    assert StreamRequest.parse(request.claims).additional_properties == {}
    read = StreamDelivery.from_claims(request.claims["delivery"])
    assert read is not None and read.additional_properties == {}
    # their values may be secrets
    assert PRIORITY in repr(request) and "high" not in repr(request)


def test_authorization_header_is_not_printed():
    request = StreamRequest.push(PUSH_ENDPOINT, "Bearer secret")
    assert "secret" not in repr(request) and "(set)" in repr(request)
    assert "secret" not in repr(request.delivery)
    assert "secret" not in repr(StreamConfiguration(request.claims))


def test_configuration_is_built_from_the_request_and_leaves_the_header_out():
    request = StreamRequest.push(
        PUSH_ENDPOINT, "Bearer secret", ["CaepSessionRevoked", "https://example.com/unknown"], "test"
    )
    configuration = StreamConfiguration.of(
        request,
        stream_id="stream-1",
        issuer="https://transmitter.example",
        audience=["https://receiver.example"],
        events_supported=["CaepSessionRevoked", "CaepCredentialChange"],
        min_verification_interval=timedelta(seconds=30),
    )
    assert set(configuration.claims) == {
        "stream_id",
        "iss",
        "aud",
        "delivery",
        "events_supported",
        "events_requested",
        "events_delivered",
        "description",
        "min_verification_interval",
    }
    assert configuration.stream_id == "stream-1"
    assert configuration.delivery == StreamDelivery.push(PUSH_ENDPOINT)
    assert configuration.events_requested == [EventTypes.CAEP_SESSION_REVOKED, "https://example.com/unknown"]
    assert configuration.events_delivered == [EventTypes.CAEP_SESSION_REVOKED]
    assert configuration.min_verification_interval == timedelta(seconds=30)
    assert configuration.inactivity_timeout is None
    # the request read back is the one of the receiver, but for the header
    assert configuration.request == StreamRequest.push(PUSH_ENDPOINT, "", list(request.events_requested or ()), "test")


def test_stream_without_requested_events_delivers_what_is_supported_and_is_polled():
    configuration = StreamConfiguration.of(
        StreamRequest(),
        stream_id="stream-1",
        issuer="https://transmitter.example",
        events_supported=["CaepSessionRevoked"],
    )
    assert "events_requested" not in configuration.claims and "description" not in configuration.claims
    assert configuration.events_delivered == [EventTypes.CAEP_SESSION_REVOKED]
    assert configuration.delivery == StreamDelivery.poll()


def test_stream_does_not_satisfy_a_request_that_differs():
    stream = StreamConfiguration(
        {"delivery": PUSH, "events_requested": [EventTypes.CAEP_SESSION_REVOKED], "description": "first"}
    )
    assert not stream.satisfies(StreamRequest.poll(["CaepSessionRevoked"]))
    assert not stream.satisfies(StreamRequest.push("https://other.example/push", "", ["CaepSessionRevoked"]))
    assert not stream.satisfies(StreamRequest.push(PUSH_ENDPOINT, "", ["CaepCredentialChange"]))
    # the transmitter does not say which header it sends
    assert not stream.satisfies(StreamRequest.push(PUSH_ENDPOINT, "Bearer secret", ["CaepSessionRevoked"]))
    assert not StreamConfiguration({}).satisfies(StreamRequest.poll())
    # or sends another one than the receiver asks for, of the same length or not
    authorized = StreamConfiguration(
        {
            "delivery": {**PUSH, "authorization_header": "Bearer secret"},
            "events_requested": [EventTypes.CAEP_SESSION_REVOKED],
        }
    )
    for other in ("Bearer secreT", "Bearer secret2", "Bearer", "Bearer s\u00e9cret", "Bearer secre\ud800"):
        assert not authorized.satisfies(StreamRequest.push(PUSH_ENDPOINT, other, ["CaepSessionRevoked"])), other
    assert authorized.satisfies(StreamRequest.push(PUSH_ENDPOINT, "Bearer secret", ["CaepSessionRevoked"]))
    # a header with a surrogate without its pair, which JSON can hold, is compared like any other
    broken = StreamConfiguration(
        {
            "delivery": {**PUSH, "authorization_header": "Bearer secre\ud800"},
            "events_requested": [EventTypes.CAEP_SESSION_REVOKED],
        }
    )
    assert not broken.satisfies(StreamRequest.push(PUSH_ENDPOINT, "Bearer secret", ["CaepSessionRevoked"]))
    assert broken.satisfies(StreamRequest.push(PUSH_ENDPOINT, "Bearer secre\ud800", ["CaepSessionRevoked"]))


def test_stream_does_not_satisfy_a_request_with_other_additional_properties():
    options = "https://vendor.example/options"
    batch = "https://vendor.example/batch"
    stream = StreamConfiguration(
        {
            "delivery": {**PUSH, batch: 10},
            "events_requested": [],
            PRIORITY: "high",
            options: {"retries": 3, "regions": ["eu", "us"], "strict": True},
        }
    )
    request = StreamRequest.push(PUSH_ENDPOINT)
    assert not stream.satisfies(request.with_property(PRIORITY, "low"))
    # one the transmitter does not return may be another than the one it has
    assert not stream.satisfies(request.with_property("https://vendor.example/unknown", "x"))
    assert not stream.satisfies(request.with_property(options, {"retries": 4, "regions": ["eu", "us"], "strict": True}))
    assert not stream.satisfies(request.with_property(options, {"retries": 3, "regions": ["us", "eu"], "strict": True}))
    # true is not the number 1
    assert not stream.satisfies(request.with_property(options, {"retries": 3, "regions": ["eu", "us"], "strict": 1}))
    push = StreamDelivery.push(PUSH_ENDPOINT)
    assert not stream.satisfies(StreamRequest(delivery=push.with_property(batch, 20)))
    assert not stream.satisfies(StreamRequest(delivery=push.with_property("https://vendor.example/unknown", True)))

    # as they are, whatever type a number was read as
    same = {"strict": True, "regions": ["eu", "us"], "retries": 3.0}
    assert stream.satisfies(request.with_property(PRIORITY, "high").with_property(options, same))
    assert stream.satisfies(StreamRequest(delivery=push.with_property(batch, 10.0)))


def test_stream_satisfies_a_request_for_what_it_is():
    stream = StreamConfiguration(
        {
            "delivery": {**PUSH, "authorization_header": "Bearer secret"},
            "events_requested": [EventTypes.CAEP_SESSION_REVOKED],
            "description": "first",
        }
    )
    assert stream.satisfies(StreamRequest.push(PUSH_ENDPOINT, "Bearer secret", ["CaepSessionRevoked"], "other"))
    assert stream.satisfies(StreamRequest.push(PUSH_ENDPOINT, "", ["CaepSessionRevoked"]))
    # what the request does not name is not compared
    assert stream.satisfies(StreamRequest())
    # the poll endpoint is the transmitter's
    polled = StreamConfiguration(
        {"delivery": {"method": POLL_URI, "endpoint_url": "https://transmitter.example/poll/1"}, "events_requested": []}
    )
    assert polled.satisfies(StreamRequest.poll())


def test_transmitter_supplied_members_of_an_update_have_to_match():
    stream = StreamConfiguration.of(
        StreamRequest.poll(),
        stream_id="stream-1",
        issuer="https://transmitter.example",
        audience=["https://receiver.example"],
        events_supported=["CaepSessionRevoked"],
    )
    assert stream.mismatch_of_transmitter_supplied({"iss": "https://other.example"}) == "iss"
    assert stream.mismatch_of_transmitter_supplied({"aud": "https://other.example"}) == "aud"
    assert stream.mismatch_of_transmitter_supplied({"events_supported": []}) == "events_supported"
    assert stream.mismatch_of_transmitter_supplied({"events_delivered": ["x"]}) == "events_delivered"
    assert stream.mismatch_of_transmitter_supplied(stream.claims) == ""
    # an audience may come back as a string
    assert stream.mismatch_of_transmitter_supplied({"aud": "https://receiver.example"}) == ""
    assert stream.mismatch_of_transmitter_supplied({"description": "other"}) == ""


def test_lenient_reading_leaves_out_what_it_cannot_read():
    stream = StreamConfiguration(
        {
            "delivery": {"method": PUSH_URI, "endpoint_url": 7},
            "events_requested": "CaepSessionRevoked",
            "min_verification_interval": "soon",
            "inactivity_timeout": True,
        }
    )
    assert stream.delivery_method_uri == PUSH_URI
    assert stream.delivery_endpoint_url == ""
    assert stream.events_requested == []
    assert stream.min_verification_interval is None and stream.inactivity_timeout is None
    assert StreamConfiguration({"delivery": "poll"}).delivery is None
    assert StreamConfiguration(None).request.claims == {}
    assert StreamConfiguration({"inactivity_timeout": 3600}).inactivity_timeout == timedelta(hours=1)


def test_property_that_is_null_is_one_that_is_not_asked_for():
    # of a delivery, however it is made
    delivery = StreamDelivery(POLL_URI, properties={"option": None, "other": "value"})
    assert set(delivery.additional_properties) == {"other"}
    assert delivery.with_property("other", None).additional_properties == {}
    # and of a stream
    claims = {"delivery": {"method": POLL_URI}, "https://vendor.example/option": None}
    assert StreamRequest.parse(claims).additional_properties == {}
    request = StreamRequest(properties={"https://vendor.example/option": None})
    assert request.additional_properties == {} and request.claims == {}
    # so a stream that has no such member satisfies the request
    assert StreamConfiguration({"delivery": {"method": POLL_URI}}).satisfies(
        StreamRequest(
            delivery=delivery.with_property("other", None), properties={"https://vendor.example/option": None}
        )
    )


def test_deprecated_factories_of_the_configuration_build_what_the_request_does():
    with pytest.warns(DeprecationWarning, match="StreamRequest.push"):
        push = StreamConfiguration.push(PUSH_ENDPOINT, "Bearer secret", ["CaepSessionRevoked"], "test")
    assert push.claims == StreamRequest.push(PUSH_ENDPOINT, "Bearer secret", ["CaepSessionRevoked"], "test").claims
    with pytest.warns(DeprecationWarning, match="StreamRequest.poll"):
        poll = StreamConfiguration.poll(["CaepSessionRevoked"])
    assert poll.claims == StreamRequest.poll(["CaepSessionRevoked"]).claims


# delivery methods, profile and version


def test_legacy_delivery_method_names_are_push_and_poll():
    assert DeliveryMethod.from_uri(LEGACY_PUSH_URI) is DeliveryMethod.PUSH
    assert DeliveryMethod.from_uri(LEGACY_POLL_URI) is DeliveryMethod.POLL
    assert DeliveryMethod.PUSH.legacy_uri == "https://schemas.openid.net/secevent/risc/delivery-method/push"
    assert DeliveryMethod.POLL.legacy_uri == "https://schemas.openid.net/secevent/risc/delivery-method/poll"
    legacy = StreamConfiguration({"delivery": {"method": LEGACY_PUSH_URI, "endpoint_url": PUSH_ENDPOINT}}).delivery
    assert legacy is not None and legacy.is_push and not legacy.is_poll and legacy.has_legacy_method
    assert legacy.delivery_method is DeliveryMethod.PUSH
    assert not StreamDelivery.poll().has_legacy_method
    assert {profile.name for profile in Profile} == {"SSF_1_0", "SSE_CAEP"}


def test_spec_version_of_a_transmitter():
    def version(spec_version: str | None) -> SpecVersion | None:
        claims = {} if spec_version is None else {"spec_version": spec_version}
        return TransmitterMetadata("https://transmitter.example", None, claims).version

    assert version("1_0") is SpecVersion.SSF_1_0 and not SpecVersion.SSF_1_0.is_draft
    assert version("1_0-ID2") is SpecVersion.SSF_1_0_ID2 and SpecVersion.SSF_1_0_ID2.is_draft
    # a transmitter that names none is taken to implement the first draft (SSF 1.0, section 7.1)
    assert version(None) is SpecVersion.SSF_1_0_ID1
    assert version("2_0") is None
    assert str(SpecVersion.SSF_1_0_ID3) == "1_0-ID3"


# SsfStreamStatusTests


def test_status_that_is_none_of_the_specification_has_no_state():
    status = StreamStatus("stream-1", "suspended", "maintenance")
    assert status.status == "suspended"
    assert status.state is None
    assert not status.is_enabled and not status.is_paused and not status.is_disabled


def test_status_of_the_specification_is_its_state():
    assert StreamStatus("s", "enabled").state is StreamState.ENABLED and StreamStatus("s", "enabled").is_enabled
    assert StreamStatus("s", "paused").is_paused and StreamStatus("s", "disabled").is_disabled
    assert StreamState.names() == ["enabled", "paused", "disabled"]
    assert StreamState.of("Enabled") is None


def test_status_is_read_from_the_members_of_a_response_and_written_back():
    status = StreamStatus.from_claims({"stream_id": "stream-1", "status": "paused", "reason": "maintenance"})
    assert status == StreamStatus("stream-1", "paused", "maintenance")
    assert status is not None and status.claims == {
        "stream_id": "stream-1",
        "status": "paused",
        "reason": "maintenance",
    }
    assert StreamStatus("stream-1", "enabled").claims == {"stream_id": "stream-1", "status": "enabled"}
    assert StreamStatus.from_claims(None) is None
    assert StreamStatus.from_claims({"status": 1}) == StreamStatus("", "")


def test_name_of_an_event_family_asks_for_all_its_event_types_and_is_no_event_type_from_a_peer():
    # what an application asks for
    request = StreamRequest(events_requested=["risc", "CaepSessionRevoked"])
    assert request.events_requested is not None
    assert set(event_types.of_family(EventFamily.RISC)) < set(request.events_requested)
    assert EventTypes.CAEP_SESSION_REVOKED in request.events_requested and "risc" not in request.events_requested
    assert StreamRequest.poll(["risc"]).events_requested == tuple(event_types.of_family(EventFamily.RISC))
    # what a peer sent is event types: the name of a family is not expanded
    claims = {"delivery": {"method": POLL_URI}, "events_requested": ["risc", "CaepSessionRevoked"]}
    as_sent = ("risc", EventTypes.CAEP_SESSION_REVOKED)
    assert StreamRequest.parse(claims).events_requested == as_sent
    assert StreamRequest.from_claims(claims).events_requested == as_sent
    # and stays what it is when the request is changed
    parsed = StreamRequest.parse(claims)
    assert parsed.with_property("vendor", 1).events_requested == as_sent
    assert parsed.merge(StreamRequest(description="x")).events_requested == as_sent
    assert StreamRequest(description="x").merge(parsed).events_requested == as_sent


def test_endpoint_with_user_information_is_refused_and_read_as_not_named_from_what_is_kept():
    # nothing of SSF logs in with a password in a URL: a push is authorized with the
    # authorization_header of the stream (SSF 1.0, section 6.1.1)
    url = "https://user:s3cr3t@receiver.example/push"
    with pytest.raises(ValueError, match="user information"):
        StreamRequest.push(url)
    with pytest.raises(ValueError, match="user information"):
        StreamDelivery.push(url)
    with pytest.raises(ValueError, match="user information"):
        StreamDelivery.poll().with_endpoint_url(url)
    with pytest.raises(ValueError, match="user information"):
        StreamRequest(delivery=StreamDelivery(PUSH_URI, url))
    claims = {"delivery": {"method": PUSH_URI, "endpoint_url": url, "authorization_header": "Bearer x"}}
    with pytest.raises(StreamRequestError) as refused:
        StreamRequest.parse(claims)
    assert refused.value.member == "delivery.endpoint_url" and "s3cr3t" not in str(refused.value)
    # leniently: a stream that was taken before such an endpoint was refused is still read
    kept = StreamRequest.from_claims(claims)
    assert kept.delivery is not None and kept.delivery.is_push and kept.delivery.endpoint_url == ""
    assert kept.delivery.authorization_header == "Bearer x"
    # what a transmitter returns is read as it is
    returned = StreamConfiguration({"delivery": {"method": POLL_URI, "endpoint_url": "https://u:p@idp.example/poll"}})
    assert returned.delivery is not None and returned.delivery.endpoint_url == "https://u:p@idp.example/poll"


def test_name_that_is_no_event_type_is_refused_where_event_types_are_asked_for():
    # a misspelled alias would be asked of a transmitter as an event type that is no URI
    for name in ("CaepSesionRevoked", "not an event type", ""):
        with pytest.raises(ValueError, match="is no event type"):
            StreamRequest.poll([name])
    # an alias is found in any case
    assert StreamRequest.poll(["caepsessionrevoked"]).events_requested == (EventTypes.CAEP_SESSION_REVOKED,)
