"""SsfSettingsTests of the Java library."""

import dataclasses

import pytest

from easyssf.core import EventFamily, EventFamilySettings, Setting, Settings, SettingsError, event_types


def test_registers_families_and_aliases_and_applying_twice_is_applying_once():
    settings = Settings(
        event_families={"settings-acme": "https://settings.acme.example/events/"},
        event_aliases={"SettingsAcmeLogin": "https://settings.acme.example/events/login"},
    )
    assert settings.check() == []
    settings.apply()
    settings.apply()
    family = EventFamily.named("settings-acme")
    assert family is not None and family is event_types.family_of("SettingsAcmeLogin")
    assert event_types.resolve("SettingsAcmeLogin") == "https://settings.acme.example/events/login"
    assert settings.check() == [], "what is registered with the same value is left as it is"


def test_names_the_family_that_is_refused():
    settings = Settings(event_families={"settings-mine": EventFamily.CAEP.namespace})
    with pytest.raises(SettingsError, match="CAEP") as refused:
        settings.apply()
    assert refused.value.setting is Setting.EVENT_FAMILY
    assert refused.value.name == "settings-mine" and refused.value.value == EventFamily.CAEP.namespace
    assert EventFamily.named("settings-mine") is None
    (checked,) = settings.check()
    assert checked.setting is Setting.EVENT_FAMILY and checked.name == "settings-mine"


def test_names_the_alias_that_is_refused():
    settings = Settings(event_aliases={"CaepSessionRevoked": "https://settings.acme.example/events/other"})
    with pytest.raises(SettingsError) as refused:
        settings.apply()
    assert refused.value.setting is Setting.EVENT_ALIAS
    assert refused.value.name == "CaepSessionRevoked"
    assert refused.value.value == "https://settings.acme.example/events/other"


def test_refuses_an_alias_with_the_name_of_a_family_of_the_same_settings():
    # families first: an alias with the name of a family is refused, whatever the order they
    # were given in
    settings = Settings(
        event_aliases={"settings-clash": "https://settings.clash.example/events/one"},
        event_families={"Settings-Clash": "https://settings.clash.example/events/"},
    )
    (checked,) = settings.check()
    assert checked.setting is Setting.EVENT_ALIAS and checked.name == "settings-clash"
    assert EventFamily.named("settings-clash") is None, "checked, not registered"
    with pytest.raises(SettingsError) as refused:
        settings.apply()
    assert refused.value.setting is Setting.EVENT_ALIAS


def test_is_immutable():
    settings = Settings(event_families={"a": "urn:a:"})
    with pytest.raises(dataclasses.FrozenInstanceError):
        settings.event_families = {}  # type: ignore[misc]
    assert settings.event_aliases == {}


def test_event_type_of_a_family_that_is_refused_is_reported_with_the_family():
    settings = Settings(
        event_families={
            "settings-broken": EventFamilySettings("urn:settings:broken:", ["fine", "bro ken", "fine-too"]),
            "settings-twice": EventFamilySettings("urn:settings:twice:", ["a-b", "a:b"]),
        },
        event_aliases={"SettingsBrokenFine": "urn:settings:other"},
    )
    errors = settings.check()
    assert [(error.setting, error.name, error.value) for error in errors] == [
        (Setting.EVENT_FAMILY, "settings-broken", "bro ken"),
        (Setting.EVENT_FAMILY, "settings-twice", "a:b"),
        (Setting.EVENT_ALIAS, "SettingsBrokenFine", "urn:settings:other"),
    ]
    assert EventFamily.named("settings-broken") is None
    with pytest.raises(SettingsError) as refused:
        Settings(event_families={"settings-broken": EventFamilySettings("urn:settings:broken:", ["bro ken"])}).apply()
    assert (refused.value.name, refused.value.value) == ("settings-broken", "bro ken")


def test_family_is_registered_with_its_event_types_and_their_aliases():
    settings = Settings(
        event_families={
            "settings-fleet": EventFamilySettings("urn:settings:fleet:", ["parked", "moved"]),
            "settings-plain": "urn:settings:plain:",
        }
    )
    assert settings.event_families["settings-fleet"].event_types == ("parked", "moved")
    assert settings.event_families["settings-plain"] == EventFamilySettings("urn:settings:plain:")
    assert settings.check() == []
    settings.apply()
    settings.apply()
    assert event_types.resolve("SettingsFleetParked") == "urn:settings:fleet:parked"
    assert event_types.resolve_all(["settings-fleet"]) == ["urn:settings:fleet:moved", "urn:settings:fleet:parked"]
