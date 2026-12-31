from datetime import UTC, datetime

import pytest

from easyssf.core import (
    ErrorCode,
    EventTypes,
    GenericEvent,
    InitiatingEntity,
    caep,
    event_types,
    known_error_code,
)
from easyssf.core.event_types import (
    EventFamily,
    alias_of,
    aliases,
    check_alias,
    check_family,
    deliverable,
    family_of,
    is_alias,
    is_caep_event,
    is_risc_event,
    is_scim_event,
    is_ssf_event,
    of_family,
    register_alias,
    resolve,
    resolve_all,
    resolve_name,
)


def test_resolves_built_in_aliases_and_passes_uris_through():
    assert resolve("CaepSessionRevoked") == EventTypes.CAEP_SESSION_REVOKED
    assert resolve(EventTypes.CAEP_SESSION_REVOKED) == EventTypes.CAEP_SESSION_REVOKED
    assert resolve("https://events.acme.example/login") == "https://events.acme.example/login"
    assert alias_of(EventTypes.RISC_ACCOUNT_DISABLED) == "RiscAccountDisabled"
    assert alias_of("https://events.acme.example/unaliased") == "https://events.acme.example/unaliased"
    assert is_alias("CaepCredentialChange")
    assert not is_alias("Nope")
    assert is_caep_event("CaepSessionRevoked")
    assert is_caep_event("https://schemas.openid.net/secevent/caep/event-type/future")
    assert not is_caep_event("RiscAccountDisabled")
    assert is_risc_event(EventTypes.RISC_SESSIONS_REVOKED)
    assert is_ssf_event("SsfStreamVerification")


def test_scim_event_types_are_urns_with_aliases():
    assert resolve("ScimProvCreateFull") == "urn:ietf:params:scim:event:prov:create:full"
    assert alias_of(EventTypes.SCIM_PROV_DEACTIVATE) == "ScimProvDeactivate"
    assert is_scim_event("ScimFeedAdd")
    assert sum(1 for alias, _ in aliases() if alias.startswith("Scim")) == 12


def test_registered_alias_resolves_like_a_built_in_one():
    register_alias("AcmeLoginTest", "https://events.acme.example/login")
    assert resolve("AcmeLoginTest") == "https://events.acme.example/login"
    assert alias_of("https://events.acme.example/login") == "AcmeLoginTest"
    # registering the same mapping again does nothing
    register_alias("AcmeLoginTest", "https://events.acme.example/login")
    check_alias("AcmeLoginTest", "https://events.acme.example/login")


def test_alias_cannot_be_mapped_to_another_uri():
    with pytest.raises(ValueError, match="already mapped"):
        register_alias("CaepSessionRevoked", "https://events.acme.example/other")
    register_alias("AcmeOnce", "https://events.acme.example/once")
    with pytest.raises(ValueError, match="already mapped"):
        register_alias("AcmeOnce", "https://events.acme.example/twice")
    with pytest.raises(ValueError, match="already mapped"):
        check_alias("AcmeOnce", "https://events.acme.example/twice")
    assert resolve("AcmeOnce") == "https://events.acme.example/once"


def test_uri_may_have_several_aliases_and_keeps_the_first_for_display():
    register_alias("AcmeFirst", "https://events.acme.example/several")
    register_alias("AcmeSecond", "https://events.acme.example/several")
    assert resolve("AcmeSecond") == "https://events.acme.example/several"
    assert alias_of("https://events.acme.example/several") == "AcmeFirst"


@pytest.mark.parametrize(
    ("alias", "uri"),
    [
        ("", "https://x.example/e"),
        ("has:colon", "https://x.example/e"),
        ("has/slash", "https://x.example/e"),
        (" padded", "https://x.example/e"),
        ("Ok", "not-a-uri"),
        ("Ok", ""),
    ],
)
def test_rejects_malformed_aliases_and_uris(alias, uri):
    with pytest.raises(ValueError):
        register_alias(alias, uri)
    assert not is_alias("Ok")


def test_the_module_is_reachable_from_the_package():
    assert event_types.resolve("SsfStreamUpdated") == EventTypes.SSF_STREAM_UPDATED


def test_event_type_is_of_the_family_whose_namespace_it_is_in():
    assert family_of("CaepSessionRevoked") is EventFamily.CAEP
    assert family_of(EventTypes.RISC_ACCOUNT_DISABLED) is EventFamily.RISC
    assert family_of("ScimProvDeactivate") is EventFamily.SCIM
    assert family_of(EventTypes.SSF_STREAM_VERIFICATION) is EventFamily.SSF
    # a later event of a specification, before there is a constant for it
    assert family_of(EventFamily.CAEP.namespace + "something-new") is EventFamily.CAEP
    assert is_caep_event(EventFamily.CAEP.namespace + "something-new")
    # and what is of no specification
    assert family_of("https://vendor.example/events/thing") is None
    assert family_of("NoSuchAlias") is None
    assert EventFamily.named("CAEP") is EventFamily.CAEP and EventFamily.named("caep") is EventFamily.CAEP
    assert EventFamily.named("oidc") is None


def test_event_types_are_listed_by_family_in_the_order_of_their_specifications():
    assert of_family(EventFamily.SSF) == [EventTypes.SSF_STREAM_VERIFICATION, EventTypes.SSF_STREAM_UPDATED]
    caep = of_family(EventFamily.CAEP)
    assert caep[:2] == [EventTypes.CAEP_SESSION_REVOKED, EventTypes.CAEP_TOKEN_CLAIMS_CHANGE]
    assert len(caep) == 8 and all(is_caep_event(event_type) for event_type in caep)
    risc = of_family(EventFamily.RISC)
    assert EventTypes.RISC_ACCOUNT_DISABLED in risc and all(is_risc_event(event_type) for event_type in risc)
    assert EventTypes.SCIM_PROV_DEACTIVATE in of_family(EventFamily.SCIM)


def test_what_a_stream_can_deliver_is_without_the_events_about_the_stream_and_without_aliases_of_the_application():
    register_alias("VendorThingHappened", "https://vendor.example/events/thing-happened")
    everything = deliverable()
    assert EventTypes.SSF_STREAM_VERIFICATION not in everything
    assert EventTypes.SSF_STREAM_UPDATED not in everything
    assert "https://vendor.example/events/thing-happened" not in everything
    # family by family
    assert everything == of_family(EventFamily.CAEP) + of_family(EventFamily.RISC) + of_family(EventFamily.SCIM)
    # the alias is there to be named all the same
    assert resolve("VendorThingHappened") == "https://vendor.example/events/thing-happened"


@pytest.mark.parametrize("name", ["CaepSessionRevokd", "not a uri", "", "  "])
def test_name_of_a_configuration_that_is_no_event_type_is_told_from_one(name: str):
    assert resolve_name(name) is None


def test_name_of_a_configuration_is_found_whatever_its_case_is():
    assert resolve_name("CaepSessionRevoked") == EventTypes.CAEP_SESSION_REVOKED
    # as an environment variable has it
    assert resolve_name("caepsessionrevoked") == EventTypes.CAEP_SESSION_REVOKED
    assert resolve_name("https://vendor.example/events/other") == "https://vendor.example/events/other"
    assert resolve_name("urn:ietf:params:scim:event:prov:delete") == EventTypes.SCIM_PROV_DELETE
    # two aliases that differ by their case only name two event types: neither
    register_alias("VendorCaseOne", "https://vendor.example/events/case-one")
    register_alias("vendorcaseone", "https://vendor.example/events/case-two")
    assert resolve_name("VENDORCASEONE") is None
    assert resolve_name("VendorCaseOne") == "https://vendor.example/events/case-one"


WISE = "https://schemas.openid.net/secevent/wise/event-type/"


def test_family_of_an_application_is_registered_and_found_like_the_ones_of_the_specifications():
    # a profile that is still a draft has no constant: its namespace may change
    wise = EventFamily.register("wise", WISE)
    assert wise.name == "wise" and wise.namespace == WISE
    assert not wise.is_built_in and EventFamily.CAEP.is_built_in
    # once more is the same family
    assert EventFamily.register("wise", WISE) is wise
    assert EventFamily.named("WISE") is wise
    assert EventFamily.named("no-such-family") is None
    assert EventFamily.values()[:4] == [EventFamily.SSF, EventFamily.CAEP, EventFamily.RISC, EventFamily.SCIM]
    assert wise in EventFamily.values()
    assert "caep" in EventFamily.names() and "wise" in EventFamily.names()
    assert family_of(WISE + "credential-revoked") is wise
    # its event types are the ones the application has an alias for
    assert of_family(wise) == []
    register_alias("WiseCredentialRevoked", WISE + "credential-revoked")
    assert of_family(wise) == [WISE + "credential-revoked"]
    # and none of what a stream delivers by default
    assert WISE + "credential-revoked" not in deliverable()
    assert check_family("wise", WISE) is wise and check_family("not-yet", "urn:not-yet:") is None
    assert EventFamily.named("not-yet") is None, "checked, not registered"


@pytest.mark.parametrize(
    ("name", "namespace"),
    [
        ("vendor-one", "https://elsewhere.example/events/"),  # the name of another family
        ("vendor-two", "https://vendor-one.example/events/"),  # the namespace of another
        ("caep", "https://vendor.example/caep/"),  # of a specification
        ("mine", "https://schemas.openid.net/secevent/caep/event-type/"),
        ("open", "https://vendor.example/events"),  # no namespace: it ends where an event type begins
        ("relative", "events/"),
        ("two words", "urn:x:"),
        ("", "urn:x:"),
        # a family is not named like a URI
        ("https://schemas.openid.net/secevent/caep/event-type/session-revoked", "urn:example:other:"),
        ("urn:x", "urn:example:x:"),
    ],
)
def test_family_that_would_take_the_name_or_the_namespace_of_another_is_refused(name: str, namespace: str):
    EventFamily.register("vendor-one", "https://vendor-one.example/events/")
    with pytest.raises(ValueError):
        EventFamily.register(name, namespace)
    with pytest.raises(ValueError):
        check_family(name, namespace)


def test_event_type_is_of_the_family_with_the_longer_namespace():
    outer = EventFamily.register("nested-outer", "https://nested.example/events/")
    inner = EventFamily.register("nested-inner", "https://nested.example/events/billing/")
    assert EventFamily.of("https://nested.example/events/billing/paid") is inner
    assert EventFamily.of("https://nested.example/events/other") is outer


def test_a_name_is_a_family_or_an_alias_and_never_both():
    # where a configuration names a family or an event type, a family of the name of an event
    # type would take what is said of the event type
    with pytest.raises(ValueError, match="alias of an event type"):
        EventFamily.register("caepsessionrevoked", "urn:example:unrelated:")
    assert EventFamily.named("CaepSessionRevoked") is None
    register_alias("AcmeTaken", "https://taken.example/events/taken")
    with pytest.raises(ValueError):
        EventFamily.register("ACMETAKEN", "https://taken.example/other/")

    EventFamily.register("acme-first", "https://first.example/events/")
    with pytest.raises(ValueError, match="event family"):
        register_alias("Acme-First", "https://first.example/events/one")
    with pytest.raises(ValueError, match="event family"):
        check_alias("caep", "https://first.example/events/two")
    assert not is_alias("Acme-First")


def test_a_name_is_the_same_name_for_families_and_aliases_whatever_letters_it_has():
    # the two are compared in one way, so that no name is a family for one and an alias for the
    # other: the sharp s folds to ss for both
    EventFamily.register("strasse", "urn:family:strasse:")
    assert EventFamily.named("STRA\u00dfE") is EventFamily.named("strasse")
    with pytest.raises(ValueError, match="event family"):
        register_alias("Stra\u00dfe", "urn:vendor:street-closed")
    # and the other way round
    register_alias("Ma\u00dfe", "urn:vendor:measured")
    with pytest.raises(ValueError, match="alias"):
        EventFamily.register("MASSE", "urn:family:masse:")
    assert resolve_name("masse") == "urn:vendor:measured"


def test_names_of_the_families_are_ones_they_are_found_by():
    # lower case is not the same name for every letter: the dotted capital I
    dotted = EventFamily.register("D\u0130SK", "urn:family:disk:")
    names = EventFamily.names()
    assert "caep" in names and "ssf" in names
    assert all(EventFamily.named(name) is not None for name in names), names
    assert EventFamily.named("D\u0130SK") is dotted


def test_event_type_of_a_family_that_is_no_uri_is_refused_before_its_alias_is_registered():
    family = EventFamily.register("bad-uri-demo", "https://events.example.org/bad-uri-demo/")
    with pytest.raises(ValueError, match="absolute URI"):
        family.register_event_types("broken%zz")
    assert not is_alias("BadUriDemoBrokenZz")
    assert family.event_type("value%20changed") == family.namespace + "value%20changed"


def test_event_type_of_another_namespace_or_without_a_name_is_none_of_a_family():
    family = EventFamily.register("fleet-refusals", "https://events.fleet-refusals.example/v1/")
    with pytest.raises(ValueError, match="fleet-refusals"):
        family.register_event_types("https://events.other.example/v1/vehicle-parked")
    with pytest.raises(ValueError, match="fleet-refusals"):
        family.register_event_types("URN:other:thing")
    for name in ("/", "with space", " ", ""):
        with pytest.raises(ValueError):
            family.register_event_types(name)
    assert of_family(family) == []


def test_alias_of_a_family_event_type_that_is_taken_is_refused():
    register_alias("TakenDemoThing", "urn:taken:elsewhere")
    family = EventFamily.register("taken-demo", "urn:taken-demo:")
    with pytest.raises(ValueError, match="already mapped"):
        family.register_event_types("thing")
    # and one that is the name of a family
    EventFamily.register("TakenDemoOther", "urn:taken-demo-other:")
    with pytest.raises(ValueError, match="event family"):
        family.register_event_types("other")


def test_family_that_names_no_event_types_stands_for_nothing_in_a_list():
    EventFamily.register("listed-empty", "urn:example:listed-empty:")
    with pytest.raises(ValueError, match="listed-empty"):
        resolve_all(["listed-empty"])


def test_event_types_of_a_family_get_the_aliases_the_ones_of_the_specifications_have():
    # as the built-in ones are named
    assert EventFamily.CAEP.alias_of("session-revoked") == "CaepSessionRevoked"
    assert EventFamily.SCIM.alias_of("prov:create:full") == "ScimProvCreateFull"
    assert resolve(EventFamily.RISC.alias_of("account-disabled")) == EventTypes.RISC_ACCOUNT_DISABLED

    family = EventFamily.register("fleet-ops", "https://events.fleet.example/v1/").register_event_types(
        "vehicle-parked", "vehicle:moved"
    )
    assert family.event_type("vehicle-parked") == "https://events.fleet.example/v1/vehicle-parked"
    assert family.alias_of("vehicle-parked") == "FleetOpsVehicleParked"
    assert resolve("FleetOpsVehicleParked") == "https://events.fleet.example/v1/vehicle-parked"
    assert resolve("FleetOpsVehicleMoved") == "https://events.fleet.example/v1/vehicle:moved"
    assert of_family(family) == [
        "https://events.fleet.example/v1/vehicle-parked",
        "https://events.fleet.example/v1/vehicle:moved",
    ]
    # once more is the same, also with the separator in front and as the whole URI
    family.register_event_types("vehicle-parked", "/vehicle-parked", "https://events.fleet.example/v1/vehicle-parked")
    assert family.event_type("/vehicle-parked") == "https://events.fleet.example/v1/vehicle-parked"
    assert family.alias_of("https://events.fleet.example/v1/vehicle-parked") == "FleetOpsVehicleParked"
    assert len(of_family(family)) == 2


def test_family_aliases_resolve_back_to_the_built_in_event_types():
    # some have another alias than the convention makes: SsfStreamVerification
    assert EventFamily.SSF.alias_of("verification") == "SsfStreamVerification"
    for family in EventFamily.values():
        if family.is_built_in:
            for uri in of_family(family):
                assert resolve(family.alias_of(uri)) == uri, uri


def test_name_of_a_family_stands_for_its_event_types_where_several_are_listed():
    family = EventFamily.register("listed", "urn:example:listed:").register_event_types("one", "two")
    assert resolve_all(["CaepSessionRevoked", "LISTED", "urn:other:thing", "ListedOne"]) == [
        EventTypes.CAEP_SESSION_REVOKED,
        "urn:example:listed:one",
        "urn:example:listed:two",
        "urn:other:thing",
    ]
    # a family of a specification is the event types easyssf has a constant for
    assert resolve_all(["caep"]) == of_family(EventFamily.CAEP)
    assert family.name == "listed"


def test_adding_a_language_keeps_the_reasons_of_the_caller_unchanged():
    original = {"en": "Hello"}
    event = (
        GenericEvent.builder("urn:example:localized")
        .members({"reason_user": original, "reason_admin": {"en": "Done"}})
        .reason_user("fr", "Bonjour")
        .reason_admin("fr", "Fini")
        .build()
    )
    assert original == {"en": "Hello"}
    assert event.payload["reason_user"] == {"en": "Hello", "fr": "Bonjour"}
    assert event.payload["reason_admin"] == {"en": "Done", "fr": "Fini"}
    # the builder of the CAEP payload as well
    payload = caep.new_payload().claim("reason_user", original).reason_user("de", "Hallo").build()
    assert original == {"en": "Hello"} and payload["reason_user"] == {"en": "Hello", "de": "Hallo"}


def test_event_without_a_model_is_built_member_by_member():
    with pytest.raises(ValueError):
        GenericEvent.builder(" ")
    with pytest.raises(ValueError):
        GenericEvent.builder("urn:example:built").member(" ", 1)
    with pytest.raises(ValueError):
        GenericEvent.builder("urn:example:built").reason_admin("", "Because")
    event = (
        GenericEvent.builder("urn:example:built:thing-happened")
        .event_timestamp(datetime.fromtimestamp(1_700_000_000.999, tz=UTC))
        .initiating_entity(InitiatingEntity.POLICY)
        .reason_admin("en", "Because")
        .reason_admin("de", "Darum")
        .reason_user("en", "Sorry")
        .member("credential_type", "wit")
        .member("gone", "x")
        .member("gone", None)
        .members({"severity": "high"})
        .build()
    )
    assert event.event_type == "urn:example:built:thing-happened"
    assert event.payload == {
        "event_timestamp": 1_700_000_000,
        "initiating_entity": "policy",
        "reason_admin": {"en": "Because", "de": "Darum"},
        "reason_user": {"en": "Sorry"},
        "credential_type": "wit",
        "severity": "high",
    }
    assert event.initiator is InitiatingEntity.POLICY
    # by an alias as well
    register_alias("BuiltThingHappened", "urn:example:built:thing-happened")
    assert GenericEvent.builder("BuiltThingHappened").build().event_type == "urn:example:built:thing-happened"


def test_alias_is_registered_for_an_absolute_uri_only():
    # RFC 8417, section 2.2: an event type is a URI; a text with a colon and a blank is none
    for uri in ("not a uri: at all", "urn:with blank", "no-colon", "broken:%zz", " urn:x", ""):
        with pytest.raises(ValueError, match="absolute URI"):
            register_alias("AliasForNoUri", uri)
        with pytest.raises(ValueError, match="absolute URI"):
            check_alias("AliasForNoUri", uri)
    assert not is_alias("AliasForNoUri")


def test_name_that_is_no_event_type_is_refused_where_event_types_are_listed():
    for name in ("CaepSesionRevoked", "some words", "x y:z", ""):
        with pytest.raises(ValueError, match="is no event type"):
            resolve_all(["CaepSessionRevoked", name])
    register_alias("ListedInAnyCase", "urn:example:listed-in-any-case")
    assert resolve_all(["listedinanycase", "CAEPSESSIONREVOKED", "urn:any:uri"]) == [
        "urn:example:listed-in-any-case",
        EventTypes.CAEP_SESSION_REVOKED,
        "urn:any:uri",
    ]


def test_error_code_of_the_other_side_is_taken_only_if_it_is_one_that_is_known():
    for code in ("invalid_request", "invalid_key", "invalid_state", "access_denied", "invalid_token", "not_found"):
        assert known_error_code(code) == code
    # what the other side puts where a code belongs may be anything, a credential it echoes
    for code in ("Bearer-s3cr3t", "invalid_stream", "", None, 7, ["invalid_request"]):
        assert known_error_code(code) is None
    # every code of the receiver is one a transmitter of easyssf knows
    codes = [value for name, value in vars(ErrorCode).items() if name.isupper() and isinstance(value, str)]
    assert codes and all(known_error_code(code) == code for code in codes)
