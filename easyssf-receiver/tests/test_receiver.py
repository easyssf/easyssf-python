"""The configured receiver: SsfReceiverOptionsValidator, SsfTransmitterFactory and the hosting
integration tests of the .NET port, receiver/receiver_test.go of the Go port. The two tests of
the configuration alone are in test_config.py."""

from __future__ import annotations

import asyncio
import time
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx
import pytest

from easyssf.core import (
    POLL_URI,
    Claims,
    Event,
    EventFamily,
    EventFamilySettings,
    EventToken,
    EventTypes,
    Subject,
    audiences,
    event_types,
    object_member,
    string_member,
)
from easyssf.core.subjects import complex_subject, iss_sub, opaque
from easyssf.receiver.asgi import push_endpoints_app
from easyssf.receiver.config import (
    STREAM_MANAGEMENT_RECEIVER,
    DataSize,
    OAuth2Config,
    ReceiverConfig,
    TransmitterConfig,
    default_receiver_config,
)
from easyssf.receiver.errors import ConfigurationError, TransmitterUnavailableError
from easyssf.receiver.event import EventContext, for_event
from easyssf.receiver.metrics import NoopMetrics
from easyssf.receiver.poll import InMemoryPollAckStore
from easyssf.receiver.receiver import Receiver, ReceiverDisabledError, ReceiverHealth
from easyssf.receiver.revocation import TokenClaims, is_revoked
from easyssf.receiver.stream import StreamRegistrarState
from easyssf.receiver.transmitter import ClientCredentialsTokenProvider, HealthStatus, Transmitter
from easyssf.receiver.verifier import JwtVerifier, Verifier, default_verifier_options
from easyssf.testing import (
    ACCESS_TOKEN,
    AUDIENCE,
    CLIENT_ID,
    CLIENT_SECRET,
    MetadataLocation,
    TestTransmitter,
    client_for,
    eventually,
)

SECRET = "Bearer s3cr3t"


class Recorder:
    """Counts the SETs it handled."""

    def __init__(self) -> None:
        self.count = 0

    async def handle(self, context: EventContext) -> None:
        self.count += 1


def alice(transmitter: TestTransmitter) -> Claims:
    return iss_sub(transmitter.issuer, "alice")


def push_config(transmitter: TestTransmitter) -> ReceiverConfig:
    config = default_receiver_config()
    config.transmitter_issuer = transmitter.issuer
    config.expected_audience = AUDIENCE
    config.push.expected_auth_header = SECRET
    return config


async def test_builds_a_push_receiver_and_handles_sets_end_to_end():
    transmitter = TestTransmitter()
    recorder = Recorder()
    receiver = Receiver(
        push_config(transmitter), http_client=transmitter.client, handlers=[for_event("CaepSessionRevoked", recorder)]
    )
    async with receiver:
        assert receiver.started
        assert receiver.push_endpoint_path == "/ssf/push"
        assert len(receiver.transmitters) == 1
        push = receiver.push_handler
        encoded_set = transmitter.set("CaepSessionRevoked", complex_subject(alice(transmitter), opaque("s1")))
        assert (await push.handle("", encoded_set)).status == 401
        assert (await push.handle(SECRET, encoded_set)).status == 202
        assert recorder.count == 1, "handled"
        # the built-in revocation handler filled the store
        token = TokenClaims(issuer=transmitter.issuer, subject="alice", session_id="s1", issued_at=datetime.now(tz=UTC))
        assert await is_revoked(receiver.token_revocation_store, token), "revoked"
        # a duplicate is accepted but not handled again
        assert (await push.handle(SECRET, encoded_set)).status == 202
        assert recorder.count == 1, "duplicate"
        health = await receiver.health()
        assert health.status is HealthStatus.HEALTHY
        assert health.transmitters[0].delivery == "push"
        assert health.transmitters[0].metadata_resolved
        assert health.to_mapping()["transmitters"][0]["name"] == "default"
        assert health.to_mapping()["status"] == "healthy"
    assert not receiver.started
    assert receiver.jti_dedup_store is not None
    assert isinstance(receiver.poll_ack_store, InMemoryPollAckStore)
    assert receiver.config is not None and receiver.processor is not None
    assert receiver.http_client is transmitter.client, "the application's client is used as it is"


async def test_health_is_degraded_until_the_transmitter_was_reached():
    transmitter = TestTransmitter.with_metadata(MetadataLocation.NONE)
    receiver = Receiver(push_config(transmitter), http_client=transmitter.client)
    health = await receiver.health()
    assert isinstance(health, ReceiverHealth)
    assert health.status is HealthStatus.DEGRADED
    assert health.description == "No contact with an SSF transmitter yet"
    assert not health.transmitters[0].metadata_resolved
    assert health.transmitters[0].name == "default"
    # a SET cannot be verified without the keys: 503, the transmitter delivers it again
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    assert (await receiver.push_handler.handle(SECRET, encoded_set)).status == 503


async def test_polling_receiver_registers_its_stream_and_polls():
    transmitter = TestTransmitter()
    config = default_receiver_config()
    config.transmitter_issuer = transmitter.issuer
    config.delivery_method = "poll"
    config.oauth2 = OAuth2Config(token_uri=transmitter.token_url, client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.poll.interval = timedelta(milliseconds=100)
    recorder = Recorder()
    receiver = Receiver(config, http_client=transmitter.client, handlers=[recorder])
    await receiver.start()
    await eventually(lambda: len(transmitter.streams) > 0, what="the stream")
    stream = transmitter.streams[0]
    assert string_member(object_member(stream, "delivery"), "method") == POLL_URI, "poll stream"
    # the audience of the stream is the audience the verifier expects
    audience = audiences(stream["aud"])[0]
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = audience
    transmitter.queue_set(transmitter.sign_set(claims))
    await eventually(lambda: recorder.count == 1, what="the SET")
    await eventually(lambda: len(transmitter.acknowledged_sets) == 1, what="the acknowledgement")
    # a SET for another audience is reported
    transmitter.queue_set(transmitter.set("CaepSessionRevoked", iss_sub(transmitter.issuer, "bob")))
    await eventually(lambda: len(transmitter.reported_errors) == 1, what="the error report")
    assert transmitter.reported_errors[0].code == "invalid_audience"
    health = await receiver.health()
    assert health.status is HealthStatus.HEALTHY, health
    assert health.description == "In contact with the SSF transmitter(s)"
    assert health.transmitters[0].delivery == "poll"
    assert health.transmitters[0].stream_id != ""
    assert health.transmitters[0].last_successful_poll_at is not None
    assert "lastSuccessfulPollAt" in health.to_mapping()["transmitters"][0]
    await receiver.stop()
    poller = receiver.transmitters[0].poller
    assert poller is not None and not poller.is_running, "stopped"


async def test_sets_are_left_for_redelivery_until_the_stream_tells_the_audience():
    transmitter = TestTransmitter()
    transmitter.set_available(False)
    config = default_receiver_config()
    config.transmitter_issuer = transmitter.issuer
    config.transmitter_access_token = ACCESS_TOKEN
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.push.delivery_endpoint_url = "https://app.example/ssf/push"
    receiver = Receiver(config, http_client=transmitter.client)
    push = receiver.push_handler
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    assert (await push.handle("", encoded_set)).status == 503, "the stream is not registered yet"
    transmitter.set_available(True)
    async with receiver:
        await eventually(lambda: len(transmitter.streams) > 0, what="the stream")
        assert (await push.handle("", encoded_set)).status == 400, "wrong audience now that the stream tells it"
        claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
        claims["aud"] = audiences(transmitter.streams[0]["aud"])[0]
        assert (await push.handle("", transmitter.sign_set(claims))).status == 202, "accepted"


async def test_customizer_replaces_parts_before_the_transmitter_is_built():
    transmitter = TestTransmitter()
    seen: list[str] = []

    def customize(built: Transmitter) -> None:
        seen.append(built.name)
        built.push_authorization_header = "Bearer custom"

    receiver = Receiver(push_config(transmitter), http_client=transmitter.client, transmitter_customizers=[customize])
    assert seen == ["default"]
    encoded_set = transmitter.set("CaepSessionRevoked", alice(transmitter))
    assert (await receiver.push_handler.handle("Bearer custom", encoded_set)).status == 202, "custom header"


async def test_set_older_than_the_configuration_allows_is_refused_whoever_made_the_verifier():
    transmitter = TestTransmitter()
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    hour_old = transmitter.sign_set({**claims, "iat": int(time.time()) - 3600, "jti": "old"})
    fresh = transmitter.sign_set(claims)

    # any age by default
    receiver = Receiver(push_config(transmitter), http_client=transmitter.client)
    assert (await receiver.push_handler.handle(SECRET, hour_old)).status == 202

    config = push_config(transmitter)
    config.set_validation.event_max_age = {"caep": timedelta(minutes=30)}
    receiver = Receiver(config, http_client=transmitter.client)
    assert (await receiver.push_handler.handle(SECRET, hour_old)).status == 400
    assert (await receiver.push_handler.handle(SECRET, fresh)).status == 202
    verifier = receiver.transmitters[0].verifier
    assert isinstance(verifier, JwtVerifier) and len(verifier.policies) == 1, "the policy was added a second time"

    # a verifier a customizer made of other options has no age limit: it is given the one of the
    # configuration, and the policy of the application
    asked: list[str] = []

    class Application:
        def check(self, token: EventToken) -> None:
            asked.append(token.jti)

    def replace_verifier(built: Transmitter) -> None:
        assert built.keys is not None
        built.verifier = JwtVerifier(built.issuer, built.keys, replace(default_verifier_options(), policies=()))

    receiver = Receiver(
        config, http_client=transmitter.client, transmitter_customizers=[replace_verifier], policies=[Application()]
    )
    assert (await receiver.push_handler.handle(SECRET, hour_old)).status == 400
    assert asked == [], "asked about a SET the configuration refuses"
    assert (await receiver.push_handler.handle(SECRET, fresh)).status == 202
    assert asked == [claims["jti"]]

    # a verifier of another kind gets the policies around it
    class Wrapping:
        def __init__(self, inner: Verifier) -> None:
            self.inner = inner

        async def verify(self, encoded_set: str) -> EventToken:
            return await self.inner.verify(encoded_set)

    def wrap(built: Transmitter) -> None:
        assert built.verifier is not None
        built.verifier = Wrapping(JwtVerifier(built.issuer, built.keys))  # type: ignore[arg-type]

    receiver = Receiver(config, http_client=transmitter.client, transmitter_customizers=[wrap])
    assert (await receiver.push_handler.handle(SECRET, hour_old)).status == 400


async def test_family_of_the_configuration_is_registered_and_named_where_a_setting_names_one():
    transmitter = TestTransmitter()
    namespace = "https://events.configured.example/"
    config = push_config(transmitter)
    config.event_families = {"configured": namespace}
    config.event_aliases = {"ConfiguredThing": namespace + "thing"}
    config.set_validation.event_max_age = {"CONFIGURED": timedelta(minutes=30)}
    receiver = Receiver(config, http_client=transmitter.client)
    family = EventFamily.named("configured")
    assert family is not None and family.namespace == namespace
    claims = transmitter.set_claims_with_payload("ConfiguredThing", alice(transmitter), {})
    hour_old = transmitter.sign_set({**claims, "iat": int(time.time()) - 3600})
    assert (await receiver.push_handler.handle(SECRET, hour_old)).status == 400
    assert (await receiver.push_handler.handle(SECRET, transmitter.sign_set({**claims, "jti": "fresh"}))).status == 202


def test_family_or_alias_that_is_refused_fails_the_start_and_registers_nothing():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.event_families = {"refused-one": EventFamily.CAEP.namespace, "refused-two": "no-namespace"}
    config.event_aliases = {"caep": "https://events.refused.example/x", "Refused-One": "urn:refused:one"}
    with pytest.raises(ConfigurationError) as refused:
        Receiver(config, http_client=transmitter.client)
    failures = refused.value.failures
    assert [failure.split(":")[0] for failure in failures] == [
        "easyssf.receiver.event-families.refused-one",
        "easyssf.receiver.event-families.refused-two",
        "easyssf.receiver.event-aliases.caep",
        "easyssf.receiver.event-aliases.Refused-One",
    ], failures
    assert EventFamily.named("refused-two") is None and not event_types.is_alias("Refused-One")


def test_family_without_event_types_cannot_be_asked_for_and_a_refused_event_type_fails_the_start():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.event_families = {
        "asked-empty": "urn:asked:empty:",
        "asked-broken": EventFamilySettings("urn:asked:broken:", ["fine", "bro%zzken"]),
    }
    config.stream.events_requested = ["asked-empty", "ASKED-BROKEN", "caep"]
    with pytest.raises(ConfigurationError) as refused:
        Receiver(config, http_client=transmitter.client)
    failures = refused.value.failures
    assert any(
        failure.startswith("easyssf.receiver.stream.events-requested") and "asked-empty" in failure
        for failure in failures
    ), failures
    assert any(failure.startswith("easyssf.receiver.event-families.asked-broken") for failure in failures), failures
    assert len(failures) == 2, failures
    assert EventFamily.named("asked-empty") is None and not event_types.is_alias("AskedBrokenFine")


def test_family_mapping_of_the_configuration_with_what_is_no_setting_is_reported():
    config = ReceiverConfig.from_mapping(
        {
            "transmitter-issuer": "https://idp.example",
            "expected-audience": "app",
            "event-families": {
                "bound-a": {"namespace": "urn:bound:a:", "event-typs": ["x"]},
                "bound-b": {"event-types": ["x"]},
                "bound-c": {"namespace": "urn:bound:c:", "event-types": "x"},
                "bound-d": 7,
            },
        }
    )
    with pytest.raises(ConfigurationError) as refused:
        config.validate()
    keys = [failure.split(":")[0] for failure in refused.value.failures]
    assert keys == [
        "easyssf.receiver.event-families.bound-a.event-typs",
        "easyssf.receiver.event-families.bound-b.namespace",
        "easyssf.receiver.event-families.bound-c.event-types",
        "easyssf.receiver.event-families.bound-d",
    ], refused.value.failures


async def test_family_of_the_configuration_names_its_event_types_and_stands_for_them_in_what_is_requested():
    transmitter = TestTransmitter()
    namespace = "https://events.fleet-config.example/v1/"
    config = ReceiverConfig.from_mapping(
        {
            "transmitter-issuer": transmitter.issuer,
            "transmitter-access-token": ACCESS_TOKEN,
            "delivery-method": "poll",
            "event-families": {
                "fleet-config": {"namespace": namespace, "event_types": ["vehicle-parked", "vehicle-moved"]},
                "fleet-plain": "urn:fleet:plain:",
            },
            "event-aliases": {"FleetPlainThing": "urn:fleet:plain:thing"},
            "event-actions": {"FleetConfigVehicleParked": "log"},
            "set-validation": {"event-max-age": {"fleetconfigvehiclemoved": "1h"}},
            "stream": {
                "management": "receiver",
                "events-requested": ["Fleet-Config", "fleet-plain", "CaepSessionRevoked"],
            },
        }
    )
    assert config.event_families["fleet-config"] == EventFamilySettings(namespace, ["vehicle-parked", "vehicle-moved"])
    assert ReceiverConfig.from_mapping(config.to_mapping()) == config
    receiver = Receiver(config, http_client=transmitter.client)
    assert event_types.resolve("FleetConfigVehicleParked") == namespace + "vehicle-parked"
    registrar = receiver.transmitters[0].registrar
    assert registrar is not None
    await receiver.start()
    await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED, what="the stream")
    await receiver.stop()
    assert transmitter.streams[0]["events_requested"] == [
        namespace + "vehicle-moved",
        namespace + "vehicle-parked",
        "urn:fleet:plain:thing",
        EventTypes.CAEP_SESSION_REVOKED,
    ]


def test_limit_for_a_name_that_is_no_event_type_fails_the_start():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.event_aliases = {"AcmeLogin": "https://events.acme.example/login"}
    config.set_validation.event_max_age = {
        "CaepSesionRevoked": timedelta(minutes=5),
        "acmelogin": timedelta(minutes=5),
        "https://events.acme.example/": timedelta(hours=1),
        "urn:acme:events:": timedelta(hours=1),
        "foo/": timedelta(hours=1),
        "risc": timedelta(0),
    }
    with pytest.raises(ConfigurationError) as refused:
        Receiver(config, http_client=transmitter.client)
    failures = "\n".join(refused.value.failures)
    assert "set-validation.event-max-age.CaepSesionRevoked: is no event type" in failures
    assert "set-validation.event-max-age.risc: must be positive" in failures
    # what ends like a namespace and is the start of no URI is a limit for nothing as well
    assert "set-validation.event-max-age.foo/: is no event type" in failures
    assert "acmelogin" not in failures, "an alias of the configuration is an event type"
    assert len(refused.value.failures) == 3


async def test_session_terminator_is_called_for_session_events():
    transmitter = TestTransmitter()
    terminated: list[Subject] = []
    within: list[Sequence[str]] = []

    async def terminate(subject: Subject, issuers: Sequence[str]) -> int:
        terminated.append(subject)
        within.append(issuers)
        return 1

    receiver = Receiver(push_config(transmitter), http_client=transmitter.client, session_terminator=terminate)
    encoded_set = transmitter.set("CaepSessionRevoked", complex_subject(alice(transmitter), opaque("s1")))
    assert (await receiver.push_handler.handle(SECRET, encoded_set)).status == 202
    assert len(terminated) == 1 and terminated[0].session_id == "s1", "terminated"
    assert list(within[0]) == [transmitter.issuer], "within the issuer of the transmitter"


# easyssf.receiver.event-actions


class EndingSessions:
    """A session terminator that can take the login out of a session as well."""

    def __init__(self) -> None:
        self.terminated: list[Subject] = []
        self.asked: list[Subject] = []

    async def terminate_sessions(self, subject: Subject, issuers: Sequence[str]) -> int:
        self.terminated.append(subject)
        return 1

    async def require_authentication(self, subject: Subject, issuers: Sequence[str]) -> int:
        self.asked.append(subject)
        return 1


class Recorded:
    """An action of the application."""

    def __init__(self, name: str) -> None:
        self.name = name
        self.applied: list[str] = []

    def apply(self, event: Event, context: EventContext) -> None:
        self.applied.append(event.alias)


async def push(receiver: Receiver, transmitter: TestTransmitter, event_type: str) -> None:
    encoded_set = transmitter.set(event_type, complex_subject(alice(transmitter), opaque("s1")))
    assert (await receiver.push_handler.handle(SECRET, encoded_set)).status == 202


async def test_events_do_what_the_configuration_maps_them_to():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    # as an environment variable has the key, which takes the default away
    config.event_actions = {
        "caepsessionrevoked": "ignore",
        "CaepAssuranceLevelChange": "require-authentication",
        "RiscAccountDisabled": "LOGOUT_USER",
        "CaepDeviceComplianceChange": "quarantine",
    }
    sessions = EndingSessions()
    quarantine = Recorded("quarantine")
    receiver = Receiver(config, http_client=transmitter.client, session_terminator=sessions, event_actions=[quarantine])
    await push(receiver, transmitter, "CaepSessionRevoked")
    assert sessions.terminated == [], "ignored"
    await push(receiver, transmitter, "CaepAssuranceLevelChange")
    assert len(sessions.asked) == 1 and sessions.terminated == [], "the login is taken out, the session stays"
    await push(receiver, transmitter, "RiscAccountDisabled")
    assert [s.session_id for s in sessions.terminated] == ["s1", ""], "the session, then the sessions of the user"
    # the default that nothing was said of
    sessions.terminated = []
    await push(receiver, transmitter, "CaepCredentialChange")
    assert len(sessions.terminated) == 2
    await push(receiver, transmitter, "CaepDeviceComplianceChange")
    assert quarantine.applied == ["CaepDeviceComplianceChange"]


async def test_action_of_the_application_replaces_the_one_of_the_receiver_of_that_name():
    transmitter = TestTransmitter()
    sessions = EndingSessions()
    own = Recorded("terminate-session")
    receiver = Receiver(
        push_config(transmitter), http_client=transmitter.client, session_terminator=sessions, event_actions=[own]
    )
    await push(receiver, transmitter, "CaepSessionRevoked")
    assert own.applied == ["CaepSessionRevoked"] and sessions.terminated == []


async def test_deprecated_lists_replace_the_events_mapped_to_their_action():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.session_termination.user_event_types = ["RiscAccountDisabled"]
    config.session_termination.session_event_types = ["CaepSessionEstablished", "RiscAccountDisabled"]
    resolved = config.resolved_event_actions()
    assert resolved == {
        event_types.resolve("RiscAccountDisabled"): "logout-user",  # of both lists: it keeps logging the user out
        event_types.resolve("CaepSessionEstablished"): "terminate-session",
    }
    sessions = EndingSessions()
    receiver = Receiver(config, http_client=transmitter.client, session_terminator=sessions)
    await push(receiver, transmitter, "CaepSessionRevoked")
    await push(receiver, transmitter, "CaepCredentialChange")
    assert sessions.terminated == [], "the lists replace the defaults"
    await push(receiver, transmitter, "CaepSessionEstablished")
    assert [s.session_id for s in sessions.terminated] == ["s1"]


def test_event_action_for_something_that_is_no_event_type_or_no_action_fails_the_start():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.event_aliases = {"AcmeLogin": "https://events.acme.example/login"}
    config.event_actions = {"CaepSessionRevokd": "ignore", "acmelogin": "log"}
    with pytest.raises(ConfigurationError) as refused:
        Receiver(config, http_client=transmitter.client)
    assert refused.value.failures == [
        "easyssf.receiver.event-actions.CaepSessionRevokd: is no event type: neither the URI of one nor an alias"
    ]
    config.event_actions = {"CaepSessionRevoked": "lock-account"}
    with pytest.raises(ConfigurationError, match="There is no action 'lock-account'") as refused:
        Receiver(config, http_client=transmitter.client)
    assert "log, logout-user, require-authentication, terminate-session" in refused.value.failures[0]


async def test_action_for_sessions_is_not_applied_where_there_are_none_and_a_warning_says_so(
    caplog: pytest.LogCaptureFixture,
):
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.event_actions = {"RiscAccountDisabled": "logout-user", "CaepRiskLevelChange": "log"}
    with caplog.at_level("INFO"):
        receiver = Receiver(config, http_client=transmitter.client)
        warnings = [record.getMessage() for record in caplog.records if record.levelname == "WARNING"]
        assert len([w for w in warnings if "event-actions maps" in w]) == 1, "not for the defaults"
        assert "RiscAccountDisabled to 'logout-user'" in "".join(warnings)
        # log applies in any application
        await push(receiver, transmitter, "CaepRiskLevelChange")
    assert "CaepRiskLevelChange event of SET" in caplog.text and "logged by the action 'log'" in caplog.text


async def test_user_agent_is_sent_when_configured():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.http.user_agent = "my-app/1.0"
    client = transmitter.client
    receiver = Receiver(config, http_client=client)
    await receiver.push_handler.handle(SECRET, transmitter.set("CaepSessionRevoked", alice(transmitter)))
    assert transmitter.last_user_agent == "my-app/1.0"
    assert transmitter.requests == 2, "metadata and JWK Set, through the application's client"
    # the application's client is not changed
    assert client.headers.get("User-Agent", "").startswith("python-httpx")
    assert receiver.http_client is not client


async def test_max_response_size_bounds_every_call_to_the_transmitter():
    transmitter = TestTransmitter()
    config = default_receiver_config()
    config.transmitter_issuer = transmitter.issuer
    config.delivery_method = "poll"
    config.oauth2 = OAuth2Config(token_uri=transmitter.token_url, client_id=CLIENT_ID, client_secret=CLIENT_SECRET)
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.http.max_response_size = DataSize(100)
    receiver = Receiver(config, http_client=transmitter.client)
    built = receiver.transmitters[0]
    assert built.metadata is not None and built.metadata.max_response_size == 100
    assert built.stream_client is not None and built.stream_client.max_response_size == 100
    assert isinstance(built.tokens, ClientCredentialsTokenProvider)
    assert built.tokens.options.max_response_size == 100
    assert built.poller is not None and built.poller.options.max_response_size == 100
    # the metadata of the test transmitter is larger than 100 bytes
    with pytest.raises(TransmitterUnavailableError, match="larger than the 100 bytes accepted"):
        await built.metadata.resolve()
    assert transmitter.requests == len(built.metadata.metadata_urls), "each location once, not tried again"


async def test_receiver_registers_the_aliases_only_after_the_whole_configuration_passed():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.event_aliases = {"AcmeLoginRcv": "https://events.acme.example/login"}
    config.push.endpoint_path = "no-slash"
    with pytest.raises(ConfigurationError, match=r"push\.endpoint-path"):
        Receiver(config, http_client=transmitter.client)
    assert not event_types.is_alias("AcmeLoginRcv"), "a failed validation registered the alias"
    config.push.endpoint_path = "/ssf/push"
    Receiver(config, http_client=transmitter.client)
    assert event_types.resolve("AcmeLoginRcv") == "https://events.acme.example/login", (
        "the receiver registers the aliases"
    )


def test_disabled_receiver_is_refused():
    config = default_receiver_config()
    config.enabled = False
    with pytest.raises(ReceiverDisabledError):
        Receiver(config)
    with pytest.raises(ConfigurationError):
        Receiver(default_receiver_config())


async def test_receiver_starts_again_after_the_context_of_start_was_cancelled():
    # there is no context to cancel in asyncio: stop ends the work of start, and start works again
    transmitter = TestTransmitter()
    config = default_receiver_config()
    config.transmitter_issuer = transmitter.issuer
    config.transmitter_access_token = ACCESS_TOKEN
    config.stream.management = STREAM_MANAGEMENT_RECEIVER
    config.stream.events_requested = ["CaepSessionRevoked"]
    config.push.delivery_endpoint_url = "https://app.example/ssf/push"
    config.push.expected_auth_header = SECRET
    receiver = Receiver(config, http_client=transmitter.client)
    registrar = receiver.transmitters[0].registrar
    assert registrar is not None
    await receiver.start()
    await receiver.start()  # a second start while started does nothing
    await eventually(lambda: registrar.state is StreamRegistrarState.REGISTERED, what="the stream")
    await receiver.stop()
    await eventually(lambda: not registrar.is_running, what="the registrar to end")
    transmitter.set_available(False)
    await receiver.start()
    assert registrar.is_running, "not started again"
    await receiver.stop()
    assert not registrar.is_running, "not stopped"


async def test_receiver_without_a_given_client_makes_its_own_and_closes_it():
    transmitter = TestTransmitter()
    receiver = Receiver(push_config(transmitter))
    assert isinstance(receiver.http_client, httpx.AsyncClient)
    assert receiver.transmitter("default") is receiver.transmitters[0]
    assert receiver.transmitter("other") is None
    assert receiver.transmitter_by_issuer(transmitter.issuer) is receiver.transmitters[0]
    assert receiver.name_of(transmitter.issuer) == "default"
    assert receiver.name_of("https://unknown.example") == "https://unknown.example"
    assert "default" in repr(receiver)
    assert not receiver.closed
    async with receiver:
        assert receiver.started and not receiver.http_client.is_closed
    assert receiver.closed and not receiver.started
    assert receiver.http_client.is_closed, "the receiver's own client is closed with it"
    await receiver.aclose()  # a second close has no effect
    with pytest.raises(RuntimeError, match="closed"):
        await receiver.start()


async def test_receiver_leaves_a_given_client_open_and_closes_the_user_agent_wrapper():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.http.user_agent = "app/1"
    receiver = Receiver(config, http_client=transmitter.client)
    assert receiver.http_client is not transmitter.client, "the client of the receiver's own adds the user agent"
    async with receiver:
        pass
    assert receiver.http_client.is_closed, "the wrapper is the receiver's to close"
    assert not transmitter.client.is_closed, "the given client is the caller's"
    plain = Receiver(push_config(transmitter), http_client=transmitter.client)
    await plain.aclose()
    assert not transmitter.client.is_closed


async def test_stop_leaves_the_clients_open_for_a_later_start():
    transmitter = TestTransmitter()
    receiver = Receiver(push_config(transmitter))
    await receiver.start()
    await receiver.stop()
    assert not receiver.http_client.is_closed and not receiver.closed
    await receiver.start()
    await receiver.aclose()
    assert receiver.http_client.is_closed


async def test_stop_stops_every_transmitter_although_one_fails_and_aclose_closes_the_client_regardless():
    first, second, third = TestTransmitter(), TestTransmitter(host="two.example"), TestTransmitter(host="three.example")
    config = default_receiver_config()
    for name, transmitter in (("a", first), ("b", second), ("c", third)):
        polling = TransmitterConfig(
            transmitter_issuer=transmitter.issuer,
            expected_audience=AUDIENCE,
            delivery_method="poll",
            transmitter_access_token=ACCESS_TOKEN,
        )
        polling.poll.endpoint_url = transmitter.poll_url
        config.transmitters[name] = polling
    receiver = Receiver(config)
    pollers = [t.poller for t in receiver.transmitters]
    failing = receiver.transmitter("b")
    assert failing is not None
    original_stop = failing.poller.stop

    async def refuse() -> None:
        await original_stop()
        raise OSError("flush failed")

    failing.poller.stop = refuse  # type: ignore[method-assign]
    await receiver.start()
    with pytest.raises(OSError, match="flush failed"):
        await receiver.aclose()
    assert not receiver.started and receiver.closed
    assert not any(poller.is_running for poller in pollers), "the transmitters after the failing one were stopped too"
    assert receiver.http_client.is_closed, "the client is closed although stop failed"


async def test_aclose_closes_every_owned_client_although_one_fails():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.http.user_agent = "app/1"  # two owned clients: the receiver's own and the wrapper
    receiver = Receiver(config)
    wrapper, own = receiver.http_client, receiver._owned_clients[0]
    assert wrapper is not own

    async def refuse() -> None:
        raise OSError("close failed")

    wrapper.aclose = refuse  # type: ignore[method-assign]
    with pytest.raises(OSError, match="close failed"):
        await receiver.aclose()
    assert receiver.closed
    assert own.is_closed, "the client behind the failing one was closed too"


async def test_failed_start_stops_the_transmitters_started_before_and_leaves_the_receiver_stopped():
    first, second, third = TestTransmitter(), TestTransmitter(host="two.example"), TestTransmitter(host="three.example")
    config = default_receiver_config()
    for name, transmitter in (("a", first), ("b", second), ("c", third)):
        polling = TransmitterConfig(
            transmitter_issuer=transmitter.issuer,
            expected_audience=AUDIENCE,
            delivery_method="poll",
            transmitter_access_token=ACCESS_TOKEN,
        )
        polling.poll.endpoint_url = transmitter.poll_url
        config.transmitters[name] = polling
    receiver = Receiver(config, http_client=client_for(first, second, third))
    pollers = [t.poller for t in receiver.transmitters]
    assert all(pollers)
    failing = receiver.transmitter("b")
    assert failing is not None

    async def refuse() -> None:
        raise OSError("no socket")

    failing.poller.start = refuse  # type: ignore[method-assign]
    with pytest.raises(OSError, match="no socket"):
        await receiver.start()
    assert not receiver.started
    assert not pollers[0].is_running, "the poller started before the failure was stopped again"
    assert not pollers[2].is_running, "the poller after the failure was never started"
    failing.poller.start = type(failing.poller).start.__get__(failing.poller)  # type: ignore[method-assign]
    await receiver.start()  # start works again after the rollback
    assert receiver.started and all(poller.is_running for poller in pollers)
    await receiver.aclose()
    assert not any(poller.is_running for poller in pollers)


async def test_stop_during_a_start_waits_for_it_and_stops_every_transmitter():
    first, second = TestTransmitter(), TestTransmitter(host="two.example")
    config = default_receiver_config()
    for name, transmitter in (("a", first), ("b", second)):
        polling = TransmitterConfig(
            transmitter_issuer=transmitter.issuer,
            expected_audience=AUDIENCE,
            delivery_method="poll",
            transmitter_access_token=ACCESS_TOKEN,
        )
        polling.poll.endpoint_url = transmitter.poll_url
        config.transmitters[name] = polling
    receiver = Receiver(config, http_client=client_for(first, second))
    pollers = [t.poller for t in receiver.transmitters]
    assert all(pollers)
    slow = receiver.transmitter("a")
    assert slow is not None
    entered, proceed = asyncio.Event(), asyncio.Event()
    start_of_poller = slow.poller.start

    async def start_slowly() -> None:
        entered.set()
        await proceed.wait()
        await start_of_poller()

    slow.poller.start = start_slowly  # type: ignore[method-assign]
    starting = asyncio.create_task(receiver.start())
    await entered.wait()
    # the first transmitter is being started, the second is not started yet
    stopping = asyncio.create_task(receiver.stop())
    closing = asyncio.create_task(receiver.aclose())
    await asyncio.sleep(0.01)
    assert not stopping.done(), "stop did not wait for the start"
    proceed.set()
    await asyncio.gather(starting, stopping, closing)
    assert not receiver.started and receiver.closed
    assert not any(poller.is_running for poller in pollers), "a poller runs in a stopped receiver"


# PerTransmitterPushEndpointIntegrationTests of the Spring Boot starter


def pushing(endpoints: str) -> tuple[TestTransmitter, TestTransmitter, Receiver]:
    """A receiver with two transmitters that push and one that is polled."""
    first, second = TestTransmitter(host="first.example"), TestTransmitter(host="second.example")
    polled = TestTransmitter(host="polled.example")
    config = default_receiver_config()
    config.transmitter_issuer = first.issuer
    config.expected_audience = AUDIENCE
    config.push.expected_auth_header = "Bearer first"
    config.push.endpoints = endpoints
    other = TransmitterConfig(transmitter_issuer=second.issuer, expected_audience=AUDIENCE)
    other.push.expected_auth_header = "Bearer second"
    poll = TransmitterConfig(transmitter_issuer=polled.issuer, expected_audience=AUDIENCE, delivery_method="poll")
    poll.poll.endpoint_url = polled.poll_url
    poll.poll.auto_startup = False
    config.transmitters = {"second": other, "polled": poll}
    return first, second, Receiver(config, http_client=client_for(first, second, polled))


def set_of(transmitter: TestTransmitter) -> str:
    return transmitter.set("CaepSessionRevoked", alice(transmitter))


async def post(receiver: Receiver, path: str, authorization: str, body: str) -> httpx.Response:
    app = push_endpoints_app(receiver.push_endpoints)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://receiver.example") as client:
        return await client.post(path, content=body, headers={"Authorization": authorization})


async def test_serves_an_endpoint_per_transmitter_next_to_the_shared_one():
    first, second, receiver = pushing("both")
    assert list(receiver.push_endpoints) == ["/ssf/push", "/ssf/push/default", "/ssf/push/second"]
    # the shared endpoint tells the transmitters apart by the issuer of the SET
    assert (await post(receiver, "/ssf/push", "Bearer first", set_of(first))).status_code == 202
    assert (await post(receiver, "/ssf/push", "Bearer second", set_of(second))).status_code == 202
    # the endpoint of a transmitter
    assert (await post(receiver, "/ssf/push/default", "Bearer first", set_of(first))).status_code == 202
    assert (await post(receiver, "/ssf/push/second", "Bearer second", set_of(second))).status_code == 202
    # the header of the transmitter of the endpoint, checked before the body is read
    endpoint = receiver.push_endpoints["/ssf/push/second"]
    unauthenticated = endpoint.authenticate("Bearer first")
    assert unauthenticated is not None and unauthenticated.status == 401
    assert receiver.push_handler.authenticate("Bearer first") is None, "the shared endpoint cannot tell yet"
    # a valid SET of another transmitter of the receiver
    wrong = await post(receiver, "/ssf/push/second", "Bearer second", set_of(first))
    assert wrong.status_code == 400 and wrong.json()["err"] == "invalid_issuer"
    # no transmitter of that name, one that is polled, and paths below
    for path in [
        "/ssf/push/unknown",
        "/ssf/push/polled",
        "/ssf/push/",
        "/ssf/push/second/more",
        "/ssf/pushy",
        "/other",
    ]:
        assert (await post(receiver, path, "Bearer second", set_of(second))).status_code == 404, path
    assert receiver.push_handler_for("second") is not None
    assert receiver.push_handler_for("polled") is None, "a handler per transmitter that pushes"
    assert receiver.push_handler_for("unknown") is None


async def test_serves_the_endpoints_the_configuration_asks_for():
    first, _, shared = pushing("")
    assert list(shared.push_endpoints) == ["/ssf/push"], "shared, the default: the endpoint for all transmitters"
    assert (await post(shared, "/ssf/push", "Bearer first", set_of(first))).status_code == 202
    assert (await post(shared, "/ssf/push/default", "Bearer first", set_of(first))).status_code == 404
    _, _, per_transmitter = pushing("per-transmitter")
    assert list(per_transmitter.push_endpoints) == ["/ssf/push/default", "/ssf/push/second"], "no shared endpoint"
    assert (await post(per_transmitter, "/ssf/push", "Bearer first", set_of(first))).status_code == 404
    assert (await post(per_transmitter, "/ssf/push/default", "Bearer first", set_of(first))).status_code == 202
    config = push_config(first)
    config.push.endpoints = "each"
    with pytest.raises(ConfigurationError, match=r"push\.endpoints"):
        Receiver(config, http_client=first.client)
    # a single transmitter has its endpoint as well
    config.push.endpoints = "PER_TRANSMITTER"
    single = Receiver(config, http_client=first.client)
    assert (await post(single, "/ssf/push/default", SECRET, set_of(first))).status_code == 202
    assert (await post(single, "/ssf/push/default", "Bearer wrong", set_of(first))).status_code == 401


async def test_rejected_set_of_a_made_up_issuer_counts_for_no_transmitter():
    transmitter = TestTransmitter()
    counted: list[str] = []

    class Counting(NoopMetrics):
        def set_received(self, transmitter: str, delivery: object, outcome: str) -> None:
            counted.append(transmitter)

    receiver = Receiver(push_config(transmitter), http_client=transmitter.client, metrics=Counting())
    claims = transmitter.set_claims("CaepSessionRevoked", alice(transmitter))
    claims["aud"] = "https://another-receiver.example"
    assert (await receiver.push_handler.handle(SECRET, transmitter.sign_set(claims))).status == 400
    claims["iss"] = "https://made-up.example"
    assert (await receiver.push_handler.handle(SECRET, transmitter.sign_set(claims))).status == 400
    assert counted == [transmitter.issuer, ""]


def test_name_that_is_no_event_type_cannot_be_requested_of_a_transmitter():
    transmitter = TestTransmitter()
    config = push_config(transmitter)
    config.event_aliases = {"AcmeLoginRequested": "https://events.acme.example/login-requested"}
    config.stream.events_requested = ["CaepSesionRevoked", "acmeloginrequested", "caep"]
    with pytest.raises(ConfigurationError) as refused:
        Receiver(config, http_client=transmitter.client)
    assert len(refused.value.failures) == 1 and "'CaepSesionRevoked' is no event type" in refused.value.failures[0]
