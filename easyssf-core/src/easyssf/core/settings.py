"""What an application settles once for all of easyssf in it, for its receiver and its
transmitter alike."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import Enum

from . import event_types
from .event_types import EventFamily

__all__ = ["EventFamilySettings", "Setting", "Settings", "SettingsError"]


class Setting(Enum):
    """Which setting an entry is of."""

    EVENT_FAMILY = "event-families"
    """A family of event types, see :meth:`EventFamily.register <easyssf.core.EventFamily.register>`."""
    EVENT_ALIAS = "event-aliases"
    """An alias of an event type, see :func:`easyssf.core.event_types.register_alias`."""


class SettingsError(ValueError):
    """A setting that was refused, with the entry it is, so that an integration can say it with
    the name of its key."""

    def __init__(self, setting: Setting, name: str, value: str, message: str) -> None:
        super().__init__(message)
        self.setting = setting
        """Which setting."""
        self.name = name
        """The name of the entry: of the family, or the alias."""
        self.value = value
        """Its value: the namespace, or the event type URI; for an event type of a family that
        was refused, what names it."""


@dataclass(frozen=True)
class EventFamilySettings:
    """A family of event types of the application."""

    namespace: str
    """What the URIs of its event types begin with."""
    event_types: Sequence[str] = ()
    """The names of its event types, as they end their URIs; each gets the alias
    :meth:`EventFamily.alias_of <easyssf.core.EventFamily.alias_of>` makes of it."""

    def __post_init__(self) -> None:
        object.__setattr__(self, "event_types", tuple(self.event_types))


@dataclass(frozen=True)
class Settings:
    """What an application settles once for all of easyssf in it: so far the event types of its
    own, the families and the aliases. They are kept once for a process, so what a receiver
    registers is there for a transmitter in the same application as well.

    An integration reads these settings from its configuration and :meth:`applies <apply>` them
    before anything resolves an event type. Applying them twice, by the receiver and by the
    transmitter of one application for instance, is the same as applying them once.
    """

    event_families: Mapping[str, EventFamilySettings] = field(default_factory=dict)
    """The families of event types of the application by their name. A family may be given by
    its namespace alone, as text, and is kept as :class:`EventFamilySettings`."""
    event_aliases: Mapping[str, str] = field(default_factory=dict)
    """The aliases of event types of the application: their URIs by the alias."""

    def __init__(
        self,
        event_families: Mapping[str, str | EventFamilySettings] | None = None,
        event_aliases: Mapping[str, str] | None = None,
    ) -> None:
        families = {
            name: family if isinstance(family, EventFamilySettings) else EventFamilySettings(family)
            for name, family in (event_families or {}).items()
        }
        object.__setattr__(self, "event_families", families)
        object.__setattr__(self, "event_aliases", dict(event_aliases or {}))

    def check(self) -> list[SettingsError]:
        """What :meth:`apply` would refuse, as far as that can be told without registering
        anything: every entry is checked against what is registered now, and an alias against
        the families of these settings as well. Empty if nothing is wrong."""
        errors: list[SettingsError] = []
        folded = {name.casefold() for name in self.event_families}
        planned: dict[str, str] = {}
        for name, family in self.event_families.items():
            try:
                event_types.check_family(name, family.namespace)
            except ValueError as error:
                errors.append(SettingsError(Setting.EVENT_FAMILY, name, family.namespace, str(error)))
                continue
            for event_type in family.event_types:
                try:
                    alias, uri = event_types.check_family_event_type(name, family.namespace, event_type)
                    _plan(planned, folded, alias, uri)
                except ValueError as error:
                    # the entry is the family, what was refused is one of its event types
                    errors.append(SettingsError(Setting.EVENT_FAMILY, name, event_type, str(error)))
        for alias, uri in self.event_aliases.items():
            try:
                event_types.check_alias(alias, uri)
                if planned.get(alias, uri) != uri:
                    raise ValueError(
                        f"the event type alias {alias!r} is already mapped to {planned[alias]}, not to {uri}"
                    )
                if alias.casefold() in folded:
                    raise ValueError(
                        f"the name {alias!r} is the one of an event family and cannot be an alias of an event "
                        "type as well"
                    )
            except ValueError as error:
                errors.append(SettingsError(Setting.EVENT_ALIAS, alias, uri, str(error)))
        return errors

    def apply(self) -> None:
        """Makes the settings those of the application: registers the families, then the aliases,
        in the order they were given, a family with its event types. What is registered with
        the same value already is left as it is.

        Raises:
            SettingsError: for the first setting that is refused, a family with the name or the
                namespace of another or an alias that is taken for instance; what came before it
                stays registered.
        """
        for name, family in self.event_families.items():
            try:
                registered = EventFamily.register(name, family.namespace)
            except ValueError as error:
                raise SettingsError(Setting.EVENT_FAMILY, name, family.namespace, str(error)) from error
            for event_type in family.event_types:
                try:
                    registered.register_event_types(event_type)
                except ValueError as error:
                    # the entry is the family, what was refused is one of its event types
                    raise SettingsError(Setting.EVENT_FAMILY, name, event_type, str(error)) from error
        for alias, uri in self.event_aliases.items():
            try:
                event_types.register_alias(alias, uri)
            except ValueError as error:
                raise SettingsError(Setting.EVENT_ALIAS, alias, uri, str(error)) from error


def _plan(planned: dict[str, str], families: set[str], alias: str, uri: str) -> None:
    """Notes the alias an event type of a family of these settings would get, and refuses one
    that another entry of them has taken: the name of a family, or the alias of another event
    type."""
    if alias.casefold() in families:
        raise ValueError(
            f"the name {alias!r} is the one of an event family and cannot be an alias of an event type as well"
        )
    if planned.setdefault(alias, uri) != uri:
        raise ValueError(f"the event type alias {alias!r} is already mapped to {planned[alias]}, not to {uri}")
