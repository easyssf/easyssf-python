"""What the application says about who gets which event, and in which words: the subject as a
receiver knows it (:class:`SubjectMapper`), the payload a receiver gets (:data:`EventMapper`),
whether a stream gets an event at all (:data:`StreamEventFilter`), and which subjects stand for
the subject of an event (:data:`SubjectMatcher`). The port of ``SsfSubjectMapper``,
``SsfEventMapper``, ``SsfEventMappingContext``, ``SsfStreamEventFilter`` and ``SsfSubjectMatcher``
of the Java proof of concept.

They are sync callables: they compute, they do not wait. What a mapper needs of the receiver is
in the context it is handed.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Protocol
from urllib.parse import urlsplit

from easyssf.core import Claims, subjects

from .registration import ReceiverRegistration
from .store import Stream

__all__ = [
    "EventMapper",
    "IdentitySubjectMapper",
    "MappingContext",
    "StreamEventFilter",
    "SubjectMapper",
    "SubjectMatcher",
    "any_subject_matcher",
    "chain_event_mappers",
    "matching_subjects",
    "subject_mapper",
    "uri_origin_matcher",
]


class SubjectMapper(Protocol):
    """Says how a receiver knows a subject. An application publishes an event about a subject as
    it knows it itself; by default every receiver gets that subject as it is. An application
    whose receivers know its subjects by other identifiers plugs this in: pairwise identifiers,
    an identifier in another format, or nothing at all for a receiver that has no business with
    the subject.

    The two directions have to fit: :meth:`to_receiver` gives the subject identifier of a SET
    for a stream, and :meth:`from_receiver` takes a subject a receiver names when it adds or
    removes one (SSF 1.0, section 8.1.3) back to the one the application publishes.
    """

    def to_receiver(self, context: MappingContext, subject: Claims) -> Claims | None:
        """The subject identifier a receiver gets for a subject of the application: the
        ``sub_id`` of a SET (SSF 1.0, section 4.1.2). ``None`` or empty if the receiver is not
        to hear about this subject; for the subject of an event the stream gets no SET then."""
        ...

    def from_receiver(self, context: MappingContext, subject: Claims) -> Claims | None:
        """The subject as the application publishes it, for a subject a receiver names when it
        adds one to its stream or removes one from it. ``None`` or empty if the receiver names
        a subject that is none of its own, which is answered with 404. The context is about no
        event: its ``event_type`` is ``""`` and its ``subject`` ``None``."""
        ...


class IdentitySubjectMapper:
    """Every receiver knows a subject as the application does. Subclass it for a mapper that
    leaves one direction as it is."""

    def to_receiver(self, context: MappingContext, subject: Claims) -> Claims | None:
        """The subject as it is."""
        return subject

    def from_receiver(self, context: MappingContext, subject: Claims) -> Claims | None:
        """The subject as it is."""
        return subject


class _FunctionSubjectMapper(IdentitySubjectMapper):
    def __init__(
        self,
        to_receiver: Callable[[MappingContext, Claims], Claims | None],
        from_receiver: Callable[[MappingContext, Claims], Claims | None] | None,
    ) -> None:
        self._to_receiver = to_receiver
        self._from_receiver = from_receiver

    def to_receiver(self, context: MappingContext, subject: Claims) -> Claims | None:
        return self._to_receiver(context, subject)

    def from_receiver(self, context: MappingContext, subject: Claims) -> Claims | None:
        return subject if self._from_receiver is None else self._from_receiver(context, subject)


def subject_mapper(
    to_receiver: Callable[[MappingContext, Claims], Claims | None],
    from_receiver: Callable[[MappingContext, Claims], Claims | None] | None = None,
) -> SubjectMapper:
    """A :class:`SubjectMapper` of two functions; a subject a receiver names is taken as it is
    without ``from_receiver``."""
    return _FunctionSubjectMapper(to_receiver, from_receiver)


class MappingContext:
    """For whom something is mapped: the stream and its receiver, and the event it is about. A
    :class:`SubjectMapper` and an :data:`EventMapper` are handed one for every SET and read from
    it what their answer depends on: the receiver, the OAuth 2.0 client it is, the event type.

    It also carries the subject mapper itself, as :meth:`to_receiver`: whatever else in an event
    names a subject is mapped with it, and so comes out as the identifier the receiver finds in
    ``sub_id``.
    """

    __slots__ = ("_mapper", "event_type", "registration", "stream", "subject")

    def __init__(
        self,
        stream: Stream,
        event_type: str,
        subject: Claims | None,
        registration: ReceiverRegistration | None,
        mapper: SubjectMapper,
    ) -> None:
        self.stream = stream
        """The stream something is mapped for."""
        self.event_type = event_type
        """The type of the event that is mapped, as a URI; ``""`` when a receiver names a
        subject to add to or remove from its stream, which is about no event."""
        self.subject = subject
        """The subject of the event as the application published it; ``None`` outside of an
        event."""
        self.registration = registration
        """What the transmitter knows of the receiver, with the attributes the application
        keeps with it; ``None`` for a receiver that is not registered."""
        self._mapper = mapper

    @property
    def receiver(self) -> str:
        """The name of the receiver of the stream."""
        return self.stream.receiver

    @property
    def client_id(self) -> str:
        """The OAuth 2.0 client the receiver is, ``""`` for a receiver that is not registered
        or has no client. An identity provider that gives its clients pairwise subject
        identifiers (OpenID Connect Core 1.0, section 8.1) computes the identifier of a SET for
        this client, so that the receiver finds in its SETs the ``sub`` of its ID tokens."""
        return self.registration.client_id if self.registration is not None else ""

    def to_receiver(self, other: Claims) -> Claims | None:
        """Maps another subject than the one of the event for the receiver, with the subject
        mapper of the transmitter: a subject inside the payload of an event. ``None`` or empty
        if the receiver is not to hear about that subject."""
        return self._mapper.to_receiver(self, other)

    def __repr__(self) -> str:
        return (
            f"MappingContext(stream={self.stream.stream_id!r}, receiver={self.receiver!r}, "
            f"event_type={self.event_type!r})"
        )


EventMapper = Callable[[MappingContext, Claims], "Claims | None"]
"""Says what the payload of an event is for a receiver: a member that names a subject and has to
name it as the receiver knows it (:meth:`MappingContext.to_receiver`), or a member one receiver
gets and another does not. It is given the payload as the application published it, which it
must not change, and returns the payload for that receiver, which may be empty; ``None`` if the
receiver is not to get the event, and the stream gets no SET then. It is not asked for the events
about a stream itself, the verification and the stream updated event (SSF 1.0, sections 8.1.4.1
and 8.1.5)."""

StreamEventFilter = Callable[[Stream, str, Claims], bool]
"""Decides whether an event about a subject is one for a stream at all, given the stream, the
event type as URI and the subject of the event. SSF 1.0 leaves to the transmitter which subjects
are "appropriate for the stream" (section 7.1), and only the application knows. It is asked for
every stream that would otherwise get the event; a stream it refuses does not get it, whatever
its receiver registered. Not asked for the events about a stream itself."""

SubjectMatcher = Callable[[Claims], Sequence[Claims]]
"""Says which subjects a receiver may have added to or removed from its stream that stand for the
subject of an event, besides that subject itself: a group for its members, a tenant for its
users, a trust domain for its workloads. SSF 1.0 matches a subject with itself and a complex
subject with its members (section 8.1.3.1), which the transmitter does without being told. A
matcher does not compare: it names the subjects, and the transmitter asks its subject store for
them as it does for the subject of the event."""


def chain_event_mappers(*mappers: EventMapper) -> EventMapper:
    """An :data:`EventMapper` that asks each of the given ones with what the one before made of
    the payload; a receiver that one of them keeps an event from does not get it, and the next
    is not asked then."""

    def mapped(context: MappingContext, payload: Claims) -> Claims | None:
        current: Claims | None = payload
        for mapper in mappers:
            if current is None:
                return None
            current = mapper(context, current)
        return current

    return mapped


def uri_origin_matcher(subject: Claims) -> Sequence[Claims]:
    """A :data:`SubjectMatcher`: a ``uri`` subject without a path stands for every ``uri``
    subject under it, the origin (a scheme and an authority) as the subject of a trust domain is
    written (``wimse://trust.example.com`` for ``wimse://trust.example.com/workload/payment``),
    with and without a slash at its end. Nothing stands for a subject of another format, a URI
    without an authority, or one that is an origin itself; a path prefix stands for nothing, and
    a ``uri`` member of a complex subject is not looked at."""
    value = subject.get("uri")
    if subject.get("format") != "uri" or not isinstance(value, str):
        return ()
    try:
        parts = urlsplit(value)
    except ValueError:
        return ()
    if not parts.scheme or not parts.netloc or parts.path in ("", "/"):
        return ()
    # as written, not normalized: a receiver registered the text
    origin = value[: value.index("://") + 3 + len(parts.netloc)]
    return (subjects.uri(origin), subjects.uri(origin + "/"))


def any_subject_matcher(*matchers: SubjectMatcher) -> SubjectMatcher:
    """A :data:`SubjectMatcher` for which a subject stands for another if it does for one of
    the given ones."""

    def standing_for(subject: Claims) -> Sequence[Claims]:
        return [named for matcher in matchers for named in matcher(subject) or ()]

    return standing_for


_MAX_COMPLEX_MEMBERS = 8
"""A complex subject has seven members at most (SSF 1.0, section 3.2); a made up one with more
is matched as a whole and by each member, and not by every combination of them."""


def matching_subjects(subject: Claims) -> list[Claims]:
    """What a receiver may have registered that is the subject of an event (SSF 1.0, section
    8.1.3.1): the subject itself, and for a complex subject each of its members by itself and
    every complex subject of some of its members, as "all members named in the registration
    match" is found from the side of the event."""
    matching: list[Claims] = [subject]
    if subject.get("format") != "complex":
        return matching
    members = [(name, member) for name, member in subject.items() if name and isinstance(member, dict)]
    if len(members) > _MAX_COMPLEX_MEMBERS:
        return matching + [member for _, member in members]
    for combination in range(1, 1 << len(members)):
        chosen = {name: member for index, (name, member) in enumerate(members) if combination & (1 << index)}
        if len(chosen) == 1:
            matching.append(next(iter(chosen.values())))
        if len(chosen) < len(members):
            matching.append(subjects.complex_members(chosen))
    return matching
