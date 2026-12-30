"""Actions: what an application does when an event arrives, under a name a configuration maps
event types to ("this event logs the user out, that one is only logged").

The port of ``SsfEventAction``, ``SsfEventActionHandler`` and ``SsfLoggingEventAction`` of the
Java library. The actions for sessions are applied by the
:class:`~easyssf.receiver.session.SessionTerminationHandler`; their names are constants here.
"""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Mapping
from typing import Final, Protocol, runtime_checkable

from easyssf.core import Event, Subject, event_types

from .event import EventContext

__all__ = [
    "IGNORE",
    "LOG",
    "LOGOUT_USER",
    "REQUIRE_AUTHENTICATION",
    "SESSION_ACTIONS",
    "TERMINATE_SESSION",
    "EventAction",
    "EventActionHandler",
    "LoggingEventAction",
    "UnknownEventTypeError",
    "resolve_action_names",
]

TERMINATE_SESSION: Final = "terminate-session"
"""The action that ends the session an event names, or all sessions of its user if it names none."""
LOGOUT_USER: Final = "logout-user"
"""The action that ends the session an event names, if any, and all sessions of its user."""
REQUIRE_AUTHENTICATION: Final = "require-authentication"
"""The action that takes the login out of the session an event names, which stays."""
LOG: Final = "log"
"""The action that logs an event with its subject and does nothing else."""
IGNORE: Final = "ignore"
"""Maps an event type to nothing, which takes a default away."""
SESSION_ACTIONS: Final = (TERMINATE_SESSION, LOGOUT_USER, REQUIRE_AUTHENTICATION)
"""The actions for the sessions of an application that logs users in. They need a
``SessionTerminator`` and are not applied where there is none."""

_logger = logging.getLogger("easyssf.receiver.action")


@runtime_checkable
class EventAction(Protocol):
    """Something an application does when an event arrives, under a name the configuration maps
    event types to. An application adds actions of its own, or replaces one of the receiver by
    an action of the same name.

    What :class:`~easyssf.receiver.event.Handler` says about handling at least once holds here as
    well: an action is idempotent, and one that raises has the SET delivered again.
    """

    @property
    def name(self) -> str:
        """The name the configuration refers to the action by, in lower case with hyphens,
        ``require-authentication`` for instance."""
        ...

    def apply(self, event: Event, context: EventContext) -> Awaitable[None] | None:
        """Applies the action to one event of a SET; sync or async. ``event`` has the accessors
        of its type, ``context`` is the SET it came in: its subject, issuer and ``jti``, and the
        issuers its transmitter is responsible for."""
        ...


class UnknownEventTypeError(ValueError):
    """A configuration maps something to an action that is no event type. It names the entry, so
    that an integration can say which of its settings is wrong."""

    def __init__(self, event_type: str, action: str) -> None:
        super().__init__(f"{event_type!r} is no event type: neither the URI of one nor an alias")
        self.event_type = event_type
        """The key of the entry, as the configuration has it."""
        self.action = action
        """The action the entry maps it to, as the configuration has it."""


def resolve_action_names(configured: Mapping[str, str]) -> dict[str, str]:
    """Reads what a configuration maps event types to: the event types by their URI and the names
    of the actions as actions have them, in lower case with hyphens (``LOGOUT_USER`` is
    ``logout-user``). An event type is named by its URI or alias, and an alias is found whatever
    its case is, as a configuration does not always keep it, an environment variable for instance
    (:func:`easyssf.core.event_types.resolve_name`). Where two entries name one event type, the
    one in another case than the alias is written in goes before the one that writes it as it is,
    a default for instance, and otherwise the later one. An entry without an action is left out.

    Returns the name of the action of each event type URI, in the order of the configuration; an
    action that does nothing, ``ignore``, is an entry like any other, for the caller to take out.

    Raises:
        UnknownEventTypeError: a key is no event type, neither a URI nor an alias, so that a
            mapping for nothing is noticed.
    """
    resolved: dict[str, str] = {}
    # what is written in another case came from where the case is not kept, the environment,
    # which is to win over a file and over the defaults. An event type keeps the place of its
    # first entry, whichever entry says what it does
    in_another_case: set[str] = set()
    for event_type, action in configured.items():
        uri = event_types.resolve_name(event_type)
        if uri is None:
            raise UnknownEventTypeError(event_type, action)
        if not isinstance(action, str) or not action.strip():
            continue
        as_written = uri == event_types.resolve(event_type)
        if as_written and uri in in_another_case:
            continue
        if not as_written:
            in_another_case.add(uri)
        resolved[uri] = action.strip().lower().replace("_", "-")
    return resolved


class EventActionHandler:
    """A :class:`~easyssf.receiver.event.Handler` that applies to every event of a SET the
    :class:`EventAction` its type is mapped to; an event of a type without an action is left to
    the other handlers.

    Args:
        actions: the action of each event type (alias or URI).
    """

    __slots__ = ("_actions",)

    def __init__(self, actions: Mapping[str, EventAction]) -> None:
        self._actions = {event_types.resolve(event_type): action for event_type, action in actions.items()}

    @property
    def actions(self) -> dict[str, EventAction]:
        """The action of each event type URI."""
        return dict(self._actions)

    @property
    def name(self) -> str:
        """The handler and its actions, for the log."""
        return f"EventActionHandler({', '.join(sorted({action.name for action in self._actions.values()}))})"

    async def handle(self, context: EventContext) -> None:
        """Applies the actions of the events of the SET, in the order of its events."""
        for event in context.events():
            action = self._actions.get(event.event_type)
            if action is not None:
                outcome = action.apply(event, context)
                if inspect.isawaitable(outcome):
                    await outcome

    def __repr__(self) -> str:
        return self.name


class LoggingEventAction:
    """Logs an event with its subject and does nothing else itself: the action ``log``, to see
    what a transmitter sends before acting on it. It applies in any application, one that has no
    sessions as well, a resource server for instance. Other handlers still see the event: a
    resource server revokes tokens on a session revoked event whatever this action is mapped to. A
    subclass says what is logged of a subject with :meth:`describe`, to leave out an identifier
    that is not to reach a log for instance.

    Args:
        logger: where the event is logged, ``easyssf.receiver.action`` by default.
    """

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self._log = logger if logger is not None else _logger

    @property
    def name(self) -> str:
        """``log``."""
        return LOG

    def apply(self, event: Event, context: EventContext) -> None:
        """Logs the event."""
        alias = event_types.alias_of(event.event_type)
        self._log.info(
            "%s event of SET %s about %s: logged by the action '%s'",
            alias,
            context.event_token.jti,
            self.describe(context.subject_for(event.event_type)),
            LOG,
            extra={"event": alias, "jti": context.event_token.jti, "transmitter": context.event_token.issuer},
        )

    def describe(self, subject: Subject) -> str:
        """What the log says of the subject of an event: its session, else its user, else its
        opaque id; the text that follows "about" in the log message."""
        if subject.is_empty:
            return "no subject"
        from .session import describe_subject  # session builds on this module's names

        return describe_subject(subject)

    def __repr__(self) -> str:
        return "LoggingEventAction()"
