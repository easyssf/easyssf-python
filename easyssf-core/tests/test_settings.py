"""SsfSettingsTests of the Java library."""

import dataclasses

import pytest

from easyssf.core import EventFamily, Setting, Settings, SettingsError, event_types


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
