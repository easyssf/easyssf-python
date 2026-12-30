import pytest

from easyssf.core import EventTypes, event_types
from easyssf.core.event_types import (
    EventFamily,
    alias_of,
    aliases,
    check_alias,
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
    # a profile that is a draft: its family is known, its event types are the application's to name
    wise = "https://schemas.openid.net/secevent/wise/event-type/credential-revoked"
    assert family_of(wise) is EventFamily.WISE
    assert of_family(EventFamily.WISE) == []
    assert not any(EventFamily.of(event_type) is EventFamily.WISE for event_type in deliverable())
    # and what is of no specification
    assert family_of("https://vendor.example/events/thing") is None
    assert family_of("NoSuchAlias") is None
    assert EventFamily.of_name("wise") is EventFamily.WISE and EventFamily.of_name("CAEP") is EventFamily.CAEP
    assert EventFamily.of_name("oidc") is None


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
