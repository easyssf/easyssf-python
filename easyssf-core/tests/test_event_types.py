import pytest

from easyssf.core import EventTypes, event_types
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
