"""What a receiver demands of a SET beyond what makes it a valid SET of its transmitter.

A :class:`SetPolicy` is asked about every SET once its signature and claims are verified, and a
SET a policy refuses is answered like one that is not valid: it is not handled, not recorded as
processed, and a transmitter that pushes it is told the error (RFC 8935, section 2.4).
:class:`MaxAgePolicy` is the policy of the library for the age of a SET. The port of
``SsfSetPolicy`` and ``SsfSetMaxAgePolicy`` of the Java library.
"""

from __future__ import annotations

import re
from collections.abc import Awaitable, Mapping
from datetime import timedelta
from typing import Final, Protocol, runtime_checkable

from easyssf.core import EventToken, event_types
from easyssf.core.event_types import EventFamily

from .errors import Clock, ErrorCode, RejectedError, system_clock

__all__ = ["MaxAgePolicy", "SetPolicy"]

# the scheme an absolute URI starts with (RFC 3986, section 3.1)
_URI_START: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:")


def starts_event_types(namespace: str) -> bool:
    """Whether event types can start with the text: an event type is an absolute URI (RFC 8417,
    section 2.2), which starts with a scheme (RFC 3986, section 3.1). What starts otherwise,
    ``foo/`` for instance, is the start of no event type, and a limit for it one for nothing.
    For the configuration of the receiver, which is why it is not exported."""
    return _URI_START.match(namespace) is not None


@runtime_checkable
class SetPolicy(Protocol):
    """What a receiver demands of a verified SET: that its events are not older than their kind
    may be, that an event type comes with the members a profile requires, anything the application
    decides by the event type, the event family or the transmitter."""

    def check(self, token: EventToken) -> Awaitable[None] | None:
        """Checks a SET that was verified; sync or async.

        Raises:
            RejectedError: the SET is refused, with one of the error codes of RFC 8935, section
                2.4; ``invalid_request`` where no other fits.
        """
        ...


class MaxAgePolicy:
    """Refuses a SET that was issued longer ago (``iat``) than its events may be old: by the event
    type, by the namespace its URI starts with, by the family of the event type, or for every
    event. What is said of an event type comes before what is said of a namespace, the longest
    first, that before its family, and that before what holds for all; an event nothing is said of
    may have any age. A SET with several events is held to the shortest of their ages. A SET that
    is too old is refused with ``invalid_request``.

    RFC 8417 does not limit the age of a SET, and a transmitter delivers one again that could not
    be delivered, for hours or days, with the ``iat`` it had: a limit has to be longer than the
    transmitter keeps trying, or SETs are lost that way. It is for events that are worth nothing,
    or do harm, when they come late, and for profiles that demand fresh ones. The age is taken as
    it is, without a clock skew: the limit is to be chosen with room for one.

    Two policies that say the same of every event, by the same clock, are equal, so that a policy
    made of a configuration a second time is not added to a verifier a second time.

    Args:
        max_age: how old a SET may be whose events nothing else is said of, ``None`` for any age.
        by_family: how old a SET with an event of a family may be.
        by_event_type: how old a SET with an event of a type (alias or URI) may be.
        by_namespace: how old a SET may be with an event whose type URI starts with the text: the
            event types of a profile the library has no family for, or of an application.
        clock: tells the time, for a test that lets it pass.

    Raises:
        ValueError: an age is not positive, a namespace is empty or does not start with the scheme
            of a URI (``foo/``), as it is the start of no event type, or an event type is neither an
            absolute URI nor a known alias, which would be a limit for nothing.
    """

    __slots__ = ("_by_event_type", "_by_family", "_by_namespace", "_clock", "_max_age")

    def __init__(
        self,
        max_age: timedelta | None = None,
        *,
        by_family: Mapping[EventFamily, timedelta] | None = None,
        by_event_type: Mapping[str, timedelta] | None = None,
        by_namespace: Mapping[str, timedelta] | None = None,
        clock: Clock | None = None,
    ) -> None:
        self._max_age = _positive(max_age) if max_age is not None else None
        self._by_family = {family: _positive(age) for family, age in (by_family or {}).items()}
        self._by_event_type: dict[str, timedelta] = {}
        for event_type, age in (by_event_type or {}).items():
            resolved = event_types.resolve(event_type)
            # an alias nobody registered would be a limit for nothing
            if not event_type.strip() or event_types.resolve_name(resolved) != resolved:
                raise ValueError(f"an event type must be an event type URI or an alias of one: {event_type!r}")
            self._by_event_type[resolved] = _positive(age)
        for namespace in by_namespace or {}:
            if not namespace.strip():
                raise ValueError("a namespace must not be empty")
            if not starts_event_types(namespace):
                raise ValueError(f"a namespace must be what absolute URIs start with, a scheme at least: {namespace!r}")
        # the longest first
        self._by_namespace = dict(
            sorted(
                ((namespace, _positive(age)) for namespace, age in (by_namespace or {}).items()),
                key=lambda entry: (-len(entry[0]), entry[0]),
            )
        )
        self._clock: Clock = clock if clock is not None else system_clock

    @classmethod
    def of_names(
        cls, max_age: timedelta | None, by_name: Mapping[str, timedelta], *, clock: Clock | None = None
    ) -> MaxAgePolicy:
        """A policy from the names a configuration has: the name of a family (``caep``, ``risc``,
        ``scim``, ``ssf`` or a registered one, in any case), what the URIs of some event types
        start with if it ends with ``/`` or ``:``, and an event type otherwise, by URI or by
        alias. A configuration does not always keep the case of a name, an environment variable
        for instance: an alias is found whatever its case is, if only one alias is written that
        way.

        Raises:
            ValueError: a name is none of these, so that a limit is never one for nothing: what
                URIs start with begins with a scheme, so ``foo/`` is refused as well; or an age
                is not positive.
        """
        by_family: dict[EventFamily, timedelta] = {}
        by_event_type: dict[str, timedelta] = {}
        by_namespace: dict[str, timedelta] = {}
        for name, age in by_name.items():
            family = EventFamily.named(name)
            if family is not None:
                by_family[family] = age
            elif name.endswith(("/", ":")):
                by_namespace[name] = age
            else:
                resolved = event_types.resolve_name(name)
                if resolved is None:
                    raise ValueError(
                        f"{name!r} is no event type: not the URI of one, no alias, no family "
                        f"({', '.join(EventFamily.names())}) and not what URIs start with, which ends in / or :"
                    )
                by_event_type[resolved] = age
        return cls(max_age, by_family=by_family, by_event_type=by_event_type, by_namespace=by_namespace, clock=clock)

    def max_age_of(self, event_type: str) -> timedelta | None:
        """How old a SET with an event of that type (alias or URI) may be, ``None`` for any age."""
        resolved = event_types.resolve(event_type)
        of_type = self._by_event_type.get(resolved)
        if of_type is not None:
            return of_type
        for namespace, age in self._by_namespace.items():
            if resolved.startswith(namespace):
                return age
        # of the families that have a limit, the one with the longest namespace: an application
        # may have registered one inside another
        family: EventFamily | None = None
        for limited in self._by_family:
            if resolved.startswith(limited.namespace) and (
                family is None or len(limited.namespace) > len(family.namespace)
            ):
                family = limited
        return self._by_family[family] if family is not None else self._max_age

    @property
    def is_empty(self) -> bool:
        """Whether nothing is said of any event, so that no SET is refused."""
        return self._max_age is None and not self._by_family and not self._by_event_type and not self._by_namespace

    def check(self, token: EventToken) -> None:
        """Implements :class:`SetPolicy`."""
        shortest: timedelta | None = None
        strictest = ""
        for event_type in token.events:
            max_age = self.max_age_of(event_type)
            if max_age is not None and (shortest is None or max_age < shortest):
                shortest = max_age
                strictest = event_type
        if shortest is not None and token.issued_at < self._clock() - shortest:
            raise RejectedError(
                ErrorCode.INVALID_REQUEST,
                f"The SET was issued more than {_text(shortest)} ago, which is how old one with the event "
                f"{event_types.alias_of(strictest)} may be",
            )

    def _state(self) -> tuple[object, ...]:
        return (
            self._max_age,
            frozenset(self._by_family.items()),
            frozenset(self._by_event_type.items()),
            frozenset(self._by_namespace.items()),
            self._clock,
        )

    def __eq__(self, other: object) -> bool:
        return isinstance(other, MaxAgePolicy) and other._state() == self._state()

    def __hash__(self) -> int:
        return hash(self._state())

    def __repr__(self) -> str:
        return (
            f"MaxAgePolicy(max_age={self._max_age}, by_family={self._by_family}, "
            f"by_event_type={self._by_event_type}, by_namespace={self._by_namespace})"
        )


def _positive(age: timedelta) -> timedelta:
    if age <= timedelta(0):
        raise ValueError(f"a maximum age must be positive: {age}")
    return age


def _text(age: timedelta) -> str:
    seconds = age.total_seconds()
    return f"{int(seconds)}s" if seconds == int(seconds) else f"{seconds}s"
