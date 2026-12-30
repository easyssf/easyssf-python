"""What the events of all families have in common, and the events that have no family.

One event of a SET (RFC 8417, section 2.2) is its type and the members that go with it.
:class:`Event` is that as a protocol, so that an event can be published or handled without knowing
its family: :class:`easyssf.core.caep.Event`, :class:`easyssf.core.risc.Event` and
:class:`easyssf.core.scim.Event` satisfy it, and so do the two classes here, :class:`StreamEvent`
for the events about a stream itself and :class:`GenericEvent` for every other type. The subject
of an event is not part of it: SSF 1.0 names it once for the SET (``sub_id``).
"""

from __future__ import annotations

import math
from collections.abc import Mapping
from datetime import datetime
from enum import Enum
from typing import Any, Final, Protocol, runtime_checkable

from . import event_types
from .claims import Claims, string_member
from .event_types import EventTypes
from .token import EventToken

__all__ = [
    "INITIATING_ENTITY",
    "Event",
    "EventMembers",
    "GenericEvent",
    "GenericEventBuilder",
    "InitiatingEntity",
    "StreamEvent",
    "events_of",
]

INITIATING_ENTITY: Final = "initiating_entity"
"""The member of an event that says who invoked it (CAEP 1.0, section 2)."""


class InitiatingEntity(Enum):
    """Who invoked an event, the ``initiating_entity`` of CAEP 1.0, section 2."""

    ADMIN = "admin"
    """An administrative action."""
    USER = "user"
    """An action of the end user."""
    POLICY = "policy"
    """A policy evaluation."""
    SYSTEM = "system"
    """A system or platform assertion."""

    @classmethod
    def of(cls, value: object) -> InitiatingEntity | None:
        """The entity of the value of an ``initiating_entity`` member, ``None`` if it is none of
        them: a transmitter may send what CAEP does not define."""
        for entity in cls:
            if entity.value == value:
                return entity
        return None

    def __str__(self) -> str:
        return self.value


@runtime_checkable
class Event(Protocol):
    """One event of a SET: its type and the members that go with it."""

    @property
    def event_type(self) -> str:
        """The event type, a URI."""
        ...

    @property
    def payload(self) -> Claims:
        """The members of the event, the value of its type in the ``events`` claim."""
        ...

    @property
    def alias(self) -> str:
        """The alias of the event type, such as ``CaepSessionRevoked``; ``""`` for a type that
        has none."""
        ...

    @property
    def initiator(self) -> InitiatingEntity | None:
        """Who invoked the event, the ``initiating_entity`` of CAEP 1.0, section 2, which events
        of other families may carry as well; ``None`` if the event does not say, or says
        something else than CAEP knows."""
        ...


class EventMembers:
    """What an :class:`Event` says from its type and payload alone, for the event classes to
    inherit: :attr:`alias` and :attr:`initiator`."""

    __slots__ = ()

    @property
    def alias(self: Event) -> str:
        """The alias of the event type, such as ``CaepSessionRevoked``; ``""`` for a type that
        has none."""
        alias = event_types.alias_of(self.event_type)
        return "" if alias == self.event_type else alias

    @property
    def initiator(self: Event) -> InitiatingEntity | None:
        """Who invoked the event, the ``initiating_entity`` of CAEP 1.0, section 2; ``None`` if
        the event does not say, or says something else than CAEP knows."""
        return InitiatingEntity.of(self.payload.get(INITIATING_ENTITY))


class GenericEvent(EventMembers):
    """An event of any type, for the types easyssf has no model of: the events of an application
    or of a profile that is not known here. It has a type and members, and no accessors for them.

    Args:
        event_type: the event type, a URI.
        payload: the members of the event.

    Raises:
        ValueError: the event type is empty.
    """

    __slots__ = ("_event_type", "_payload")

    def __init__(self, event_type: str, payload: Claims | None = None) -> None:
        if not event_type.strip():
            raise ValueError("the event type must not be empty")
        self._event_type = event_type
        self._payload: Claims = {} if payload is None else payload

    @classmethod
    def of(cls, event_type: str, payload: Claims | None = None) -> GenericEvent:
        """The event of the given type, as URI or as an alias that is registered."""
        return cls(event_types.resolve(event_type), payload)

    @classmethod
    def builder(cls, event_type: str) -> GenericEventBuilder:
        """Builds an event of a type easyssf has no model of, member by member; the event type
        as URI or as an alias that is registered.

        Raises:
            ValueError: the event type is empty.
        """
        if not event_type.strip():
            raise ValueError("the event type must not be empty")
        return GenericEventBuilder(event_types.resolve(event_type))

    @classmethod
    def in_token(cls, token: EventToken) -> list[GenericEvent]:
        """All events of a SET, whatever their type, in the order of its ``events`` claim."""
        return [cls(event_type, _payload_of(payload)) for event_type, payload in token.events.items()]

    @property
    def event_type(self) -> str:
        """The event type URI."""
        return self._event_type

    @property
    def payload(self) -> Claims:
        """The members of the event."""
        return self._payload

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, GenericEvent)
            and other._event_type == self._event_type
            and other._payload == self._payload
        )

    def __hash__(self) -> int:
        return hash(self._event_type)

    def __repr__(self) -> str:
        return f"GenericEvent({self._event_type!r}, {self._payload!r})"


_STREAM_EVENT_TYPES: Final = (EventTypes.SSF_STREAM_VERIFICATION, EventTypes.SSF_STREAM_UPDATED)


class GenericEventBuilder:
    """Builds a :class:`GenericEvent`, see :meth:`GenericEvent.builder`. Besides :meth:`member`
    for any member it has the members CAEP 1.0, section 2 defines for all its events, which other
    profiles take over for theirs: when the event happened, who caused it, and why, for
    administrators and for users."""

    __slots__ = ("_event_type", "_payload")

    def __init__(self, event_type: str) -> None:
        self._event_type = event_type
        self._payload: Claims = {}

    def event_timestamp(self, at: datetime) -> GenericEventBuilder:
        """When the event happened (``event_timestamp``), which is written in seconds since the
        epoch."""
        return self.member("event_timestamp", math.floor(at.timestamp()))

    def initiating_entity(self, entity: InitiatingEntity | None) -> GenericEventBuilder:
        """Who invoked the event (``initiating_entity``); ``None`` to take the member out."""
        return self.member(INITIATING_ENTITY, entity.value if entity is not None else None)

    def reason_admin(self, language: str, reason: str) -> GenericEventBuilder:
        """Adds the reason for administrators in a language (``reason_admin``), a BCP 47 tag
        such as ``en``; call it once per language."""
        return self._localized("reason_admin", language, reason)

    def reason_user(self, language: str, reason: str) -> GenericEventBuilder:
        """Adds the reason for display to the end user in a language (``reason_user``); call it
        once per language."""
        return self._localized("reason_user", language, reason)

    def member(self, name: str, value: Any) -> GenericEventBuilder:
        """A member of the event by its name, with its value as JSON has it: a string, a number,
        a boolean, a list or a dict of these; ``None`` to take the member out."""
        if not name.strip():
            raise ValueError("the name of a member must not be empty")
        if value is not None:
            self._payload[name] = value
        else:
            self._payload.pop(name, None)
        return self

    def members(self, members: Mapping[str, Any] | None) -> GenericEventBuilder:
        """Members of the event by their names, added to the ones given before; ``None`` for
        none."""
        for name, value in (members or {}).items():
            self.member(name, value)
        return self

    def _localized(self, name: str, language: str, reason: str) -> GenericEventBuilder:
        if not language.strip():
            raise ValueError("the language must not be empty")
        if not reason.strip():
            raise ValueError("the reason must not be empty")
        # A copy: a member() before may have given the mapping of the caller, which stays as it is.
        by_language = self._payload.get(name)
        self._payload[name] = (
            {**by_language, language: reason} if isinstance(by_language, Mapping) else {language: reason}
        )
        return self

    def build(self) -> GenericEvent:
        """The event, with the members given so far."""
        return GenericEvent(self._event_type, dict(self._payload))


class StreamEvent(EventMembers):
    """An event about a stream itself, which a transmitter sends without anything having happened
    to a subject: the verification event (SSF 1.0, section 8.1.4.1) and the stream updated event
    (section 8.1.5). Their subject is the stream.

    Args:
        event_type: :attr:`EventTypes.SSF_STREAM_VERIFICATION` or
            :attr:`EventTypes.SSF_STREAM_UPDATED`.
        payload: the members of the event.

    Raises:
        ValueError: the event type is neither of the two.
    """

    __slots__ = ("_event_type", "_payload")

    def __init__(self, event_type: str, payload: Claims | None = None) -> None:
        if event_type not in _STREAM_EVENT_TYPES:
            raise ValueError("the event type must be the verification or the stream updated event")
        self._event_type = event_type
        self._payload: Claims = {} if payload is None else payload

    @classmethod
    def verification(cls, state: str | None = None) -> StreamEvent:
        """A verification event (SSF 1.0, section 8.1.4.1) with the ``state`` of the verification
        request it answers, ``None`` for an event nobody asked for."""
        return cls(EventTypes.SSF_STREAM_VERIFICATION, {} if state is None else {"state": state})

    @classmethod
    def updated(cls, status: str, reason: str | None = None) -> StreamEvent:
        """A stream updated event (SSF 1.0, section 8.1.5): the transmitter changed the status of
        the stream to ``enabled``, ``paused`` or ``disabled``, for the given reason if any."""
        if not status.strip():
            raise ValueError("the status must not be empty")
        payload: Claims = {"status": status}
        if reason is not None:
            payload["reason"] = reason
        return cls(EventTypes.SSF_STREAM_UPDATED, payload)

    @classmethod
    def in_token(cls, token: EventToken) -> list[StreamEvent]:
        """The events about the stream in a SET, in the order of its ``events`` claim; empty if it
        carries none."""
        return [
            cls(event_type, _payload_of(payload))
            for event_type, payload in token.events.items()
            if event_type in _STREAM_EVENT_TYPES
        ]

    @property
    def event_type(self) -> str:
        """The event type URI."""
        return self._event_type

    @property
    def payload(self) -> Claims:
        """The members of the event."""
        return self._payload

    @property
    def is_verification(self) -> bool:
        """Whether this is the verification event."""
        return self._event_type == EventTypes.SSF_STREAM_VERIFICATION

    @property
    def is_updated(self) -> bool:
        """Whether this is the stream updated event."""
        return self._event_type == EventTypes.SSF_STREAM_UPDATED

    @property
    def state(self) -> str:
        """The ``state`` of a verification event, ``""`` if absent."""
        return string_member(self._payload, "state")

    @property
    def status(self) -> str:
        """The ``status`` of a stream updated event, ``""`` if absent."""
        return string_member(self._payload, "status")

    @property
    def reason(self) -> str:
        """The ``reason`` of a stream updated event, ``""`` if absent."""
        return string_member(self._payload, "reason")

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, StreamEvent) and other._event_type == self._event_type and other._payload == self._payload
        )

    def __hash__(self) -> int:
        return hash(self._event_type)

    def __repr__(self) -> str:
        return f"StreamEvent({self._event_type!r}, {self._payload!r})"


def _payload_of(value: object) -> Claims:
    return value if isinstance(value, dict) else {}


def events_of(token: EventToken) -> list[Event]:
    """The events of a SET, each as the type of its family: :class:`easyssf.core.caep.Event`,
    :class:`easyssf.core.risc.Event`, :class:`easyssf.core.scim.Event`, :class:`StreamEvent` for
    the events about the stream itself, and :class:`GenericEvent` for an event type that has no
    model here. In the order of the ``events`` claim, which is one event in most cases. A payload
    that is not a JSON object is read as an empty one."""
    from . import caep, risc, scim  # they build on this module
    from .subject import Subject

    events: list[Event] = []
    scim_subject: scim.ScimSubject | None = None
    scim_subject_read = False
    for event_type, value in token.events.items():
        payload = _payload_of(value)
        typed: Event | None = caep.Event.of(event_type, payload) or risc.Event.of(event_type, payload)
        if typed is None and scim.Operation.of(event_type) is not scim.Operation.UNKNOWN:
            if not scim_subject_read:
                scim_subject = scim.ScimSubject.of(Subject.from_claims(token.subject_id))
                scim_subject_read = True
            typed = scim.Event.of(event_type, scim_subject, payload)
        if typed is None and event_type in _STREAM_EVENT_TYPES:
            typed = StreamEvent(event_type, payload)
        events.append(typed if typed is not None else GenericEvent(event_type, payload))
    return events
