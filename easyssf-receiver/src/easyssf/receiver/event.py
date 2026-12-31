"""The context a handler receives and the handlers themselves: the ``Handler`` protocol, plain
callables as handlers, and ``for_event`` to react to one event type only."""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable, Iterable
from datetime import datetime
from typing import Any, Protocol, TypeAlias, TypeVar, overload, runtime_checkable

from easyssf.core import (
    Claims,
    DeliveryMethod,
    Event,
    EventToken,
    GenericEvent,
    StreamEvent,
    Subject,
    caep,
    event_timestamp,
    event_types,
    events_of,
    object_member,
    risc,
    scim,
)

from ._threads import run_in_thread

__all__ = [
    "EventContext",
    "Handler",
    "HandlerCallable",
    "HandlerFunc",
    "TypedEventCallable",
    "TypedEventHandler",
    "as_handler",
    "for_event",
    "for_events",
    "handler_name",
]


_E = TypeVar("_E")


class EventContext:
    """A verified :class:`~easyssf.core.EventToken` together with convenient, alias-aware access
    to its events and subjects. Passed to every :class:`Handler`. Immutable, so a handler can hand
    it to a task.

    Args:
        token: the verified SET.
        delivery: how the SET arrived.
        subject_issuers: the issuers the transmitter of the SET is responsible for besides its
            own, see :attr:`subject_issuers`; none by default.
    """

    __slots__ = ("_delivery", "_events", "_subject", "_subject_issuers", "_token")

    def __init__(
        self, token: EventToken, delivery: DeliveryMethod, subject_issuers: Iterable[str] | None = None
    ) -> None:
        self._token = token
        self._subject = Subject.from_claims(token.subject_id)
        self._delivery = delivery
        issuers = [token.issuer] if token.issuer else []
        for issuer in subject_issuers or ():
            if issuer.strip() and issuer not in issuers:
                issuers.append(issuer)
        self._subject_issuers = tuple(issuers)
        self._events: tuple[Event, ...] | None = None

    @property
    def event_token(self) -> EventToken:
        """The verified SET."""
        return self._token

    @property
    def delivery_method(self) -> DeliveryMethod:
        """How the SET arrived."""
        return self._delivery

    @property
    def idempotency_key(self) -> str:
        """The key for making the side effects of a handler idempotent, the issuer and ``jti`` of
        the SET: a SET is handled at least once, not exactly once (see :class:`Handler`)."""
        return self._token.idempotency_key

    @property
    def subject_issuers(self) -> tuple[str, ...]:
        """The issuers the transmitter of the SET is responsible for: its own, the ``iss`` of the
        SET, first, and those the receiver was told it may name subjects of
        (``easyssf.receiver.subject-issuers``). A handler acts on the users, sessions and tokens
        of these issuers only, whatever the subject of the event names: the signature of a SET
        proves who sent it, not that the sender is responsible for the subject. With several
        transmitters, the identity providers of the tenants of an application for instance, this
        keeps one from ending the sessions of the users of another."""
        return self._subject_issuers

    def is_subject_issuer(self, issuer: str) -> bool:
        """Whether ``issuer`` is one of the :attr:`subject_issuers`."""
        return issuer in self._subject_issuers

    @property
    def event_types(self) -> list[str]:
        """The event type URIs contained in the SET, in the order received."""
        return list(self._token.events)

    @overload
    def events(self) -> list[Event]: ...

    @overload
    def events(self, kind: type[_E]) -> list[_E]: ...

    def events(self, kind: type[Any] | None = None) -> list[Any]:
        """The events of the SET, each as the type of its family: :class:`easyssf.core.caep.Event`,
        :class:`easyssf.core.risc.Event`, :class:`easyssf.core.scim.Event`,
        :class:`~easyssf.core.StreamEvent` for the events about the stream itself, and
        :class:`~easyssf.core.GenericEvent` for an event type that has no model here. An event
        knows its type, alias and payload, and has the accessors of its family; its subject is
        :meth:`subject_for` of its type. In the order of the SET, which is one event in most
        cases.

        With ``kind``, the events that are of that class only: ``context.events(caep.Event)`` for
        the CAEP events, empty if there is none.
        """
        if self._events is None:
            self._events = tuple(events_of(self._token))
        if kind is None:
            return list(self._events)
        return [event for event in self._events if isinstance(event, kind)]

    def has_event(self, alias_or_uri: str) -> bool:
        """Whether the SET contains an event of the given type, named by alias (such as
        ``CaepSessionRevoked``) or URI."""
        return event_types.resolve(alias_or_uri) in self._token.events

    def event(self, alias_or_uri: str) -> Claims | None:
        """The payload of the event of the given type (alias or URI), ``None`` if the SET has no
        such event or its payload is not a JSON object."""
        payload = self._token.events.get(event_types.resolve(alias_or_uri))
        return payload if isinstance(payload, dict) else None

    @property
    def subject(self) -> Subject:
        """The subject of the SET, taken from its top-level ``sub_id`` claim; empty if the SET
        has none."""
        return self._subject

    def subject_for(self, alias_or_uri: str) -> Subject:
        """The subject of the event of the given type: the top-level ``sub_id`` claim of the SET
        or, for transmitters following earlier SSF drafts, the ``subject`` member of the event
        payload. SETs without the top-level claim reach a handler only in the
        :attr:`~easyssf.core.SubjectCompatibilityMode.LEGACY` subject compatibility mode of the
        verifier."""
        if not self._subject.is_empty:
            return self._subject
        legacy = object_member(self.event(alias_or_uri), "subject")
        if legacy is not None:
            return Subject.from_claims(legacy)
        return Subject.empty()

    def event_timestamp(self, alias_or_uri: str) -> datetime:
        """The time the event of the given type occurred: its ``event_timestamp`` or, if absent,
        the time the SET was issued."""
        payload = self.event(alias_or_uri)
        if payload is not None:
            timestamp = event_timestamp(payload.get("event_timestamp"))
            if timestamp is not None:
                return timestamp
        return self._token.issued_at

    def __repr__(self) -> str:
        return f"EventContext(token={self._token!r}, delivery={self._delivery})"


@runtime_checkable
class Handler(Protocol):
    """Reacts to verified security events. Every handler given to the processor is invoked for
    every SET.

    A SET is handled at least once, not exactly once, so handlers must be idempotent. A SET is
    delivered again if any handler failed, and all handlers run again, possibly on another
    instance of the application; with a shared dedup store a SET is claimed while its handlers
    run and another instance leaves it alone meanwhile, but an instance that dies after a
    handler's side effects and before the success is recorded hands the SET to the next instance
    after a lease. Side effects outside the receiver's stores should be keyed by
    :attr:`EventContext.idempotency_key`.

    An exception leaves the SET unacknowledged, the transmitter delivers it again. A plain
    callable, sync or async, is a handler too: see :func:`as_handler`.
    """

    async def handle(self, context: EventContext) -> None:
        """Handles a SET; raises to have it delivered again."""
        ...


HandlerCallable: TypeAlias = Callable[[EventContext], Awaitable[None] | None]
"""A handler written as a function: ``async def`` is awaited, a sync ``def`` runs in a worker
thread through ``asyncio.to_thread``."""


class HandlerFunc:
    """A :class:`Handler` written as a function, sync or async.

    An ``async def`` is awaited; a sync ``def`` runs in a worker thread through
    ``asyncio.to_thread`` so that it does not block the event loop (and is awaited after all if
    it returned an awaitable).

    Args:
        func: the callable, taking the :class:`EventContext`.
        name: the name for the log, that of the callable by default.
    """

    __slots__ = ("_func", "_is_async", "_name")

    def __init__(self, func: HandlerCallable, name: str | None = None) -> None:
        self._func = func
        self._is_async = _is_coroutine_function(func)
        self._name = name if name is not None else _callable_name(func)

    @property
    def name(self) -> str:
        """The name of the function, for the log."""
        return self._name

    async def handle(self, context: EventContext) -> None:
        """Calls the function, in a worker thread if it is sync."""
        if self._is_async:
            result = self._func(context)
        else:
            result = await run_in_thread(self._func, context)
        if inspect.isawaitable(result):
            await result

    def __repr__(self) -> str:
        return f"HandlerFunc({self._name})"


def as_handler(handler: Handler | HandlerCallable) -> Handler:
    """The given handler as a :class:`Handler`: an object with an async ``handle`` method as it
    is, a sync or async callable wrapped in a :class:`HandlerFunc`."""
    if isinstance(handler, Handler):
        return handler
    if not callable(handler):
        raise TypeError(
            f"a handler is an object with an async handle method or a callable, not {type(handler).__name__}"
        )
    return HandlerFunc(handler)


class _ForEvent:
    """Calls a handler only for SETs with an event of the given type."""

    __slots__ = ("_event_type", "_handler")

    def __init__(self, event_type: str, handler: Handler) -> None:
        self._event_type = event_type
        self._handler = handler

    @property
    def name(self) -> str:
        """The alias of the event type and the name of the handler, for the log."""
        return f"for_event({event_types.alias_of(self._event_type)}, {handler_name(self._handler)})"

    async def handle(self, context: EventContext) -> None:
        if context.has_event(self._event_type):
            await self._handler.handle(context)

    def __repr__(self) -> str:
        return self.name


TypedEventCallable: TypeAlias = Callable[[Any, EventContext], Awaitable[None] | None]
"""A handler of one type of event written as a function, taking the event and the context of its
SET: ``async def`` is awaited, a sync ``def`` runs in a worker thread."""


def _event_classes() -> tuple[type[Any], ...]:
    """The classes the receiver makes events of (:func:`easyssf.core.events_of`), for whatever is
    asked for the events of a class and has to tell a class that never comes."""
    return (caep.Event, risc.Event, scim.Event, StreamEvent, GenericEvent)


class TypedEventHandler:
    """A :class:`Handler` that calls a function for each event of a SET that is of a type; what
    :func:`for_events` returns.

    Args:
        kind: the class of the events, of a family or :class:`~easyssf.core.Event` for all.
        func: called with each such event and the context, sync or async.

    Raises:
        ValueError: for a class the receiver makes no events of, a class of the application for
            instance: its handler would never be called.
    """

    __slots__ = ("_func", "_is_async", "_kind")

    def __init__(self, kind: type[Any], func: TypedEventCallable) -> None:
        if kind is not Event and not any(issubclass(made, kind) for made in _event_classes()):
            raise ValueError(
                f"the receiver makes no events of the type {getattr(kind, '__qualname__', kind)}, so a handler for "
                "it would never be called; the types are caep.Event, risc.Event, scim.Event, StreamEvent and, for "
                "an event type without a model, GenericEvent"
            )
        self._kind = kind
        self._func = func
        self._is_async = _is_coroutine_function(func)

    @property
    def name(self) -> str:
        """The class of the events and the name of the function, for the log."""
        kind = f"{self._kind.__module__.rsplit('.', 1)[-1]}.{self._kind.__name__}"
        return f"for_events({kind}, {_callable_name(self._func)})"

    async def handle(self, context: EventContext) -> None:
        """Calls the function for each event of the type, in the order of the SET."""
        for event in context.events(self._kind):
            if self._is_async:
                result = self._func(event, context)
            else:
                result = await run_in_thread(self._func, event, context)
            if inspect.isawaitable(result):
                await result

    def __repr__(self) -> str:
        return self.name


def for_events(kind: type[_E], handler: Callable[[_E, EventContext], Awaitable[None] | None]) -> Handler:
    """A handler that calls ``handler`` for each event of a SET that is of the given class, with
    the event and the context of its SET: ``for_events(caep.Event, on_caep)`` for the CAEP events,
    ``for_events(StreamEvent, ...)`` for the events about the stream. A sync function runs in a
    worker thread."""
    return TypedEventHandler(kind, handler)


def for_event(alias_or_uri: str, handler: Handler | HandlerCallable) -> Handler:
    """A handler that calls ``handler`` only for SETs with an event of the given type (alias or
    URI); ``handler`` is a :class:`Handler` or a sync or async callable (see :func:`as_handler`)."""
    return _ForEvent(event_types.resolve(alias_or_uri), as_handler(handler))


def handler_name(handler: object) -> str:
    """The name of a handler for the log: its ``name`` if it has one (a :class:`HandlerFunc`
    names its function), the name of its type otherwise."""
    name = getattr(handler, "name", None)
    if isinstance(name, str) and name:
        return name
    return type(handler).__name__


def _is_coroutine_function(func: Callable[..., Any]) -> bool:
    """Whether calling ``func`` gives a coroutine: an ``async def``, a partial of one, or an
    object whose ``__call__`` is one."""
    while isinstance(func, functools.partial):
        func = func.func
    if inspect.iscoroutinefunction(func):
        return True
    call = getattr(type(func), "__call__", None)  # noqa: B004 - the method, to inspect it
    return not inspect.isfunction(func) and not inspect.ismethod(func) and inspect.iscoroutinefunction(call)


def _callable_name(func: Callable[..., Any]) -> str:
    while isinstance(func, functools.partial):
        func = func.func
    name = getattr(func, "__qualname__", None) or getattr(func, "__name__", None)
    return name if isinstance(name, str) and name else type(func).__name__
