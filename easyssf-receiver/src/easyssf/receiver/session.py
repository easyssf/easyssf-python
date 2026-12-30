"""Session termination: ending the local sessions of the subject of an event, for applications
whose sessions are not access tokens (an OIDC client with a session cookie, say), and matching
the subject of an event with the claims of a logged-in user. The ``SessionTerminator`` protocol,
the ``SessionTerminationHandler`` and ``subject_matches``; the port of ``receiver/session.go`` of
the Go port and of ``org.easyssf.receiver.session``."""

from __future__ import annotations

import inspect
import logging
from collections.abc import Awaitable, Callable, Iterable, Sequence
from typing import Final, Protocol, TypeAlias, runtime_checkable

from easyssf.core import Claims, Format, Subject, SubjectIdentifier, event_types, string_member
from easyssf.core.scim import ScimSubject

from ._threads import run_in_thread
from .config import DEFAULT_SCIM_ATTRIBUTE_CLAIMS
from .event import EventContext
from .revocation import DEFAULT_SESSION_EVENT_TYPES, resolve_event_types

__all__ = [
    "DEFAULT_SCIM_ATTRIBUTE_CLAIMS",
    "DEFAULT_SESSION_TERMINATION_USER_EVENT_TYPES",
    "SessionReauthenticator",
    "SessionTerminationHandler",
    "SessionTerminator",
    "SessionTerminatorCallable",
    "SessionTerminatorFunc",
    "as_session_terminator",
    "describe_subject",
    "subject_matches",
    "subject_matches_with",
    "subject_matches_within",
]

DEFAULT_SESSION_TERMINATION_USER_EVENT_TYPES: Final[tuple[str, ...]] = ("CaepCredentialChange",)
"""The event types that terminate all sessions of their subject's user by default."""

_logger = logging.getLogger("easyssf.receiver.session")


@runtime_checkable
class SessionTerminator(Protocol):
    """Terminates the local sessions of a subject. Implement it over the session store of the
    application; :func:`subject_matches_within` tells which sessions belong to the subject. A
    plain callable, sync or async, is a terminator too: see :func:`as_session_terminator`."""

    async def terminate_sessions(self, subject: Subject, issuers: Sequence[str]) -> int:
        """Terminates the sessions that belong to the given subject among those of users of the
        given issuers: the session with the subject's session identifier if it has one, otherwise
        all sessions of its user. Returns the number of terminated sessions.

        ``issuers`` are the issuers the transmitter of the event is responsible for
        (:attr:`EventContext.subject_issuers <easyssf.receiver.event.EventContext.subject_issuers>`).
        Where sessions of users of several issuers exist, of several identity providers or
        tenants, only sessions of these issuers may be terminated: a subject that names no issuer,
        an email address or a session identifier for instance, otherwise ends the sessions of a
        user of another issuer as well. :func:`subject_matches_within` matches within issuers.
        """
        ...


@runtime_checkable
class SessionReauthenticator(Protocol):
    """Implemented by a :class:`SessionTerminator` that can take the login out of a session
    without ending it, for the action ``require-authentication``. A terminator that does not
    implement it ends the sessions instead, which is the safe answer of one that cannot: nobody
    stays logged in who should not."""

    async def require_authentication(self, subject: Subject, issuers: Sequence[str]) -> int:
        """Makes the user of the sessions that belong to the subject log in again, without ending
        their sessions: the session with the subject's session identifier if it has one, otherwise
        all sessions of its user, among those of users of the given issuers. What a session holds
        besides the login stays, a cart or a form that was begun; the next request finds nobody
        logged in. Returns the number of sessions whose user has to log in again."""
        ...


SessionTerminatorCallable: TypeAlias = Callable[[Subject, Sequence[str]], "int | Awaitable[int]"]
"""A session terminator written as a function: ``async def`` is awaited, a sync ``def`` runs in
a worker thread through ``asyncio.to_thread``."""


class SessionTerminatorFunc:
    """A :class:`SessionTerminator` written as a function, sync or async; the
    ``SessionTerminatorFunc`` of the Go port.

    An ``async def`` is awaited; a sync ``def`` runs in a worker thread through
    ``asyncio.to_thread`` so that it does not block the event loop (and is awaited after all if
    it returned an awaitable).

    Args:
        func: the callable, taking the :class:`~easyssf.core.Subject` and the issuers the
            transmitter of the event is responsible for, and returning the number of terminated
            sessions.

    Raises:
        TypeError: the callable does not take the subject and the issuers, as one written for
            easyssf 0.8 does, which took the subject only.
    """

    __slots__ = ("_func", "_is_async")

    def __init__(self, func: SessionTerminatorCallable) -> None:
        _check_takes_issuers(func)
        self._func = func
        self._is_async = inspect.iscoroutinefunction(func)

    async def terminate_sessions(self, subject: Subject, issuers: Sequence[str]) -> int:
        """Calls the function, in a worker thread if it is sync."""
        result = self._func(subject, issuers) if self._is_async else await run_in_thread(self._func, subject, issuers)
        if inspect.isawaitable(result):
            result = await result
        return int(result)

    def __repr__(self) -> str:
        name = getattr(self._func, "__qualname__", None) or type(self._func).__name__
        return f"SessionTerminatorFunc({name})"


def _check_takes_issuers(func: Callable[..., object]) -> None:
    """Refuses a terminator that takes the subject only, as one written for easyssf 0.8 does: it
    would fail with the first event, or match subjects without issuer across issuers."""
    try:
        inspect.signature(func).bind(None, ())
    except TypeError as error:
        raise TypeError(
            "a session terminator takes the subject and the issuers the transmitter is responsible for, "
            f"terminate_sessions(subject, issuers): {error}"
        ) from error
    except ValueError:
        pass  # a callable without a signature to inspect is taken at its word


def as_session_terminator(terminator: SessionTerminator | SessionTerminatorCallable) -> SessionTerminator:
    """The given terminator as a :class:`SessionTerminator`: an object with an async
    ``terminate_sessions`` method as it is, a sync or async callable wrapped in a
    :class:`SessionTerminatorFunc`.

    Raises:
        TypeError: for something that is neither, and for a terminator that does not take the
            issuers, as one written for easyssf 0.8 does, which took the subject only.
    """
    if isinstance(terminator, SessionTerminator):
        _check_takes_issuers(terminator.terminate_sessions)
        return terminator
    if not callable(terminator):
        raise TypeError(
            "a session terminator is an object with an async terminate_sessions method or a callable, "
            f"not {type(terminator).__name__}"
        )
    return SessionTerminatorFunc(terminator)


class SessionTerminationHandler:
    """A :class:`Handler` that terminates local sessions in reaction to security events.

    Session events (by default CAEP session-revoked) terminate the session named by the event, or
    all sessions of its user if it names no session. User events (by default CAEP
    credential-change) terminate the session the event names, if any, by itself, and then all
    sessions of the user: the session is ended whether or not the terminator finds the user of
    the event in it, and it is all there is to end for an event that names no user. The
    terminator is called twice for such an event. An event type of both lists is a user event.
    Reauthentication events make the user of the session log in again without ending it, where
    the terminator is a :class:`SessionReauthenticator`, and end it otherwise. Logged events are
    logged with their subject and change nothing.

    Only sessions of users of the issuers the transmitter is responsible for are terminated
    (:attr:`EventContext.subject_issuers <easyssf.receiver.event.EventContext.subject_issuers>`):
    an event whose subject names another issuer is ignored, and the :class:`SessionTerminator` is
    given the issuers for the subjects that name none.

    Args:
        terminator: the :class:`SessionTerminator` of the application, or a sync or async callable
            (see :func:`as_session_terminator`).
        session_event_types: the event types (alias or URI) that terminate the session they name;
            :data:`~easyssf.receiver.revocation.DEFAULT_SESSION_EVENT_TYPES` if ``None``, none if
            empty.
        user_event_types: the event types (alias or URI) that terminate all sessions of the user;
            :data:`DEFAULT_SESSION_TERMINATION_USER_EVENT_TYPES` if ``None``, none if empty.
        logger: the logger, ``easyssf.receiver.session`` by default.
        reauthentication_event_types: the event types (alias or URI) that make the user of the
            session their subject names log in again, or of all sessions of its user if it names
            none, without ending the sessions; none by default.
        logged_event_types: the event types (alias or URI) that are logged with their subject and
            change nothing, to see what a transmitter sends before acting on it; none by default.
    """

    def __init__(
        self,
        terminator: SessionTerminator | SessionTerminatorCallable,
        session_event_types: Sequence[str] | None = None,
        user_event_types: Sequence[str] | None = None,
        logger: logging.Logger | None = None,
        *,
        reauthentication_event_types: Sequence[str] = (),
        logged_event_types: Sequence[str] = (),
    ) -> None:
        self._terminator = as_session_terminator(terminator)
        self._session_event_types = resolve_event_types(
            DEFAULT_SESSION_EVENT_TYPES if session_event_types is None else session_event_types
        )
        self._user_event_types = resolve_event_types(
            DEFAULT_SESSION_TERMINATION_USER_EVENT_TYPES if user_event_types is None else user_event_types
        )
        self._reauthentication_event_types = resolve_event_types(reauthentication_event_types)
        self._logged_event_types = resolve_event_types(logged_event_types)
        self._log = logger if logger is not None else _logger

    @property
    def reauthentication_event_types(self) -> tuple[str, ...]:
        """The event type URIs that make the user of a session log in again."""
        return self._reauthentication_event_types

    @property
    def logged_event_types(self) -> tuple[str, ...]:
        """The event type URIs that are only logged."""
        return self._logged_event_types

    @property
    def session_event_types(self) -> tuple[str, ...]:
        """The event type URIs that terminate the session they name."""
        return self._session_event_types

    @property
    def user_event_types(self) -> tuple[str, ...]:
        """The event type URIs that terminate all sessions of the user they name."""
        return self._user_event_types

    async def handle(self, context: EventContext) -> None:
        """Terminates the sessions of the subjects of the session and user events of the SET."""
        for event_type in self._session_event_types:
            # an event type of both lists ends the session it names and the sessions of the
            # user, both below
            if event_type not in self._user_event_types and context.has_event(event_type):
                await self._apply(context, event_type, context.subject_for(event_type), False)
        for event_type in self._user_event_types:
            if context.has_event(event_type):
                subject = context.subject_for(event_type)
                # the session the event names first, by itself: it is ended whether or not the
                # receiver finds the user of the event in it, and it is all there is to end for
                # an event that names no user
                if subject.session is not None:
                    await self._apply(context, event_type, subject, False)
                if subject.has_user or subject.session is None:
                    await self._apply(context, event_type, subject.without_session(), False)
        for event_type in self._reauthentication_event_types:
            if context.has_event(event_type):
                await self._apply(context, event_type, context.subject_for(event_type), True)
        for event_type in self._logged_event_types:
            if context.has_event(event_type):
                self._log.info(
                    "event logged, no session was ended",
                    extra={
                        "event": event_types.alias_of(event_type),
                        "jti": context.event_token.jti,
                        "subject": describe_subject(context.subject_for(event_type)),
                    },
                )

    async def _apply(self, context: EventContext, event_type: str, subject: Subject, reauthenticate: bool) -> None:
        alias = event_types.alias_of(event_type)
        if subject.is_empty:
            self._log.warning(
                "event has no subject that identifies a session or user, no sessions were terminated",
                extra={"event": alias, "jti": context.event_token.jti},
            )
            return
        issuer = _issuer_of(subject)
        if issuer and not context.is_subject_issuer(issuer):
            # the signature of the SET proves who sent it, not that the sender is responsible for
            # the subject
            self._log.warning(
                "event names a subject of an issuer the transmitter is not responsible for, no sessions were "
                "terminated",
                extra={
                    "event": alias,
                    "jti": context.event_token.jti,
                    "issuer": issuer,
                    "transmitter": context.event_token.issuer,
                },
            )
            return
        if reauthenticate and isinstance(self._terminator, SessionReauthenticator):
            sessions = await self._terminator.require_authentication(subject, context.subject_issuers)
            self._log.info(
                "session(s) have to log in again",
                extra={"event": alias, "sessions": sessions, "subject": describe_subject(subject)},
            )
            return
        terminated = await self._terminator.terminate_sessions(subject, context.subject_issuers)
        self._log.info(
            "terminated session(s)",
            extra={"event": alias, "terminated": terminated, "subject": describe_subject(subject)},
        )

    def __repr__(self) -> str:
        return f"SessionTerminationHandler({self._terminator!r})"


def _issuer_of(subject: Subject) -> str:
    """The issuer the subject names: the one of its session or, as a session belongs to its user,
    of the user; ``""`` if it names none."""
    session = subject.session
    if session is not None and session.issuer:
        return session.issuer
    return subject.issuer


def describe_subject(subject: Subject) -> str:
    """The subject for the log: ``session <id>``, ``user <value>`` or ``session or subject <id>``
    for an opaque identifier."""
    session_id = subject.session_id
    if session_id:
        return "session " + session_id
    user = subject.user_identifier
    if user is not None:
        value = user.value
        return "user " + (value if value else user.format)
    return "session or subject " + subject.opaque_id


# -- matching the subject of an event with the claims of a logged-in user ---------------------------


def subject_matches(subject: Subject, claims: Claims, name: str = "") -> bool:
    """Whether the subject of a security event refers to a user or session that is described by
    ``claims``, typically the claims of the ID token the user logged in with: ``sid`` for a
    session, ``iss`` and ``sub``, ``email`` or ``phone_number`` for a user. ``name`` is the name
    of the user, compared with the subject of the event if the claims have no ``sub``; ``""`` for
    none.

    An ``iss_sub`` identifier names the user at an issuer, so both have to match: claims without
    an ``iss`` never match such a subject. A session is matched by its ``sid`` and, if the event
    names the issuer of the session or of its user, by that issuer as well.

    A ``scim`` identifier (RFC 9967) names a resource of a SCIM service provider, whose
    identifiers an OpenID Provider may or may not share; it is matched with the
    :data:`DEFAULT_SCIM_ATTRIBUTE_CLAIMS`, see :func:`subject_matches_with`.

    Most identifiers name no issuer: an email address, a phone number, a session or opaque
    identifier and a SCIM resource match a user of any issuer. Where users of several issuers log
    in, use :func:`subject_matches_within` with the issuers the transmitter of the event is
    responsible for.
    """
    return subject_matches_with(subject, claims, name, DEFAULT_SCIM_ATTRIBUTE_CLAIMS)


def subject_matches_with(
    subject: Subject, claims: Claims, name: str, scim_attribute_claims: Iterable[tuple[str, str]]
) -> bool:
    """:func:`subject_matches` with the attributes of a ``scim`` subject (RFC 9967) and the claim
    each is compared with, for example ``externalId`` with ``sub``; the subject matches if any
    pair does. A SCIM attribute that is multi-valued, such as ``emails``, matches if any of its
    values (the ``value`` of each entry) does. Values compared with the ``email`` claim match
    ignoring case, all others exactly."""
    return subject_matches_within(subject, claims, name, scim_attribute_claims, None)


def subject_matches_within(
    subject: Subject,
    claims: Claims,
    name: str = "",
    scim_attribute_claims: Iterable[tuple[str, str]] | None = None,
    issuers: Sequence[str] | None = None,
) -> bool:
    """:func:`subject_matches_with` within the issuers the transmitter of the event is responsible
    for (:attr:`EventContext.subject_issuers <easyssf.receiver.event.EventContext.subject_issuers>`,
    what a :class:`SessionTerminator` is given): the subject only matches claims whose ``iss`` is
    one of them, so claims without an ``iss`` never match. ``None`` for ``issuers`` matches
    whatever the issuer; an empty sequence matches nothing. ``scim_attribute_claims`` are the
    :data:`DEFAULT_SCIM_ATTRIBUTE_CLAIMS` if ``None``."""
    if scim_attribute_claims is None:
        scim_attribute_claims = DEFAULT_SCIM_ATTRIBUTE_CLAIMS
    if issuers is not None:
        claims_issuer = _claim_string(claims, "iss")
        if not claims_issuer or claims_issuer not in issuers:
            return False
    session_id = _claim_string(claims, "sid")
    user_subject = _claim_string(claims, "sub") or name
    session = subject.session
    if session is not None:
        if not session.value or session.value != session_id:
            return False
        # the session belongs to the issuer the event names, in the session identifier or the
        # user it belongs to; session identifiers are not unique across issuers
        issuer = session.issuer
        user = subject.user
        if not issuer and user is not None:
            issuer = user.issuer
        return not issuer or issuer == _claim_string(claims, "iss")
    user_identifier = subject.user_identifier
    if user_identifier is not None:
        return _matches_user(user_identifier, claims, user_subject, scim_attribute_claims)
    opaque_id = subject.opaque_id
    if opaque_id:
        # an opaque identifier does not tell whether it names a session or a user
        return opaque_id in (session_id, user_subject)
    return False


def _matches_user(
    user: SubjectIdentifier, claims: Claims, user_subject: str, scim_attribute_claims: Iterable[tuple[str, str]]
) -> bool:
    value = user.value
    fmt = user.format
    if fmt == Format.ISS_SUB:
        return (
            bool(value) and value == user_subject and bool(user.issuer) and user.issuer == _claim_string(claims, "iss")
        )
    if fmt == Format.EMAIL:
        return bool(value) and value.casefold() == _claim_string(claims, "email").casefold()
    if fmt == Format.OPAQUE:
        return bool(value) and value == user_subject
    if fmt == Format.ALIASES:
        return any(_matches_user(alias, claims, user_subject, scim_attribute_claims) for alias in user.aliases)
    if fmt == Format.SCIM:
        resource = ScimSubject.from_identifier(user)
        return resource is not None and _matches_scim_resource(resource, claims, user_subject, scim_attribute_claims)
    # phone_number, account, did, uri and unknown formats: a claim of the same name
    return bool(value) and value == _claim_string(claims, fmt)


def _matches_scim_resource(
    resource: ScimSubject, claims: Claims, user_subject: str, scim_attribute_claims: Iterable[tuple[str, str]]
) -> bool:
    for attribute, claim_name in scim_attribute_claims:
        claim_value = user_subject if claim_name == "sub" else _claim_string(claims, claim_name)
        if not claim_value:
            continue
        for value in _scim_attribute_values(resource, attribute):
            if (claim_name == "email" and value.casefold() == claim_value.casefold()) or value == claim_value:
                return True
    return False


def _scim_attribute_values(resource: ScimSubject, attribute: str) -> list[str]:
    """The values of an attribute of a SCIM resource: the string of a single-valued attribute,
    the id resolved from the uri if the resource has no id attribute, or the strings and the
    ``value`` members of a multi-valued attribute such as ``emails``."""
    if attribute == "id":
        resource_id = resource.id
        return [resource_id] if resource_id else []
    value = resource.claims.get(attribute)
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, list):
        values = []
        for element in value:
            if isinstance(element, str):
                if element.strip():
                    values.append(element)
            elif isinstance(element, dict):
                member = string_member(element, "value")
                if member:
                    values.append(member)
        return values
    return []


def _claim_string(claims: Claims, name: str) -> str:
    """A claim as text: a string as it is, ``None`` as ``""``, anything else rendered as JSON
    would, so that a numeric ``sub`` still compares."""
    value = claims.get(name)
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)
