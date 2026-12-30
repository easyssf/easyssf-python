"""The streams of a transmitter and their subjects, in memory.

Every operation names the issuer, and a stream identifier is unique for its issuer only: several
transmitters may share one store. The port of ``SsfStreamStore`` and ``SsfStreamSubjectStore`` of
the Java proof of concept; a database store is a later step.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from datetime import datetime

from easyssf.core import Claims, StreamRequest, StreamState

__all__ = ["InMemoryStreamStore", "InMemorySubjectStore", "Stream", "subject_key"]


@dataclass(frozen=True)
class Stream:
    """A stream as the transmitter keeps it: what its receiver asked for and what became of it."""

    issuer: str
    """The transmitter it is a stream of."""
    stream_id: str
    """Its identifier, unique for the issuer."""
    receiver: str
    """The name of the receiver it belongs to."""
    request: StreamRequest
    """What the receiver asked for, with the ``Authorization`` header of its pushes."""
    events_delivered: tuple[str, ...]
    """The event type URIs the stream delivers."""
    created_at: datetime
    """When it was created."""
    status: str = StreamState.ENABLED.value
    """``enabled``, ``paused`` or ``disabled`` (SSF 1.0, section 8.1.2)."""
    reason: str = ""
    """Why it has that status."""
    generation: int = 0
    """How often the stream was disabled. A SET is queued with the generation of the stream its
    publisher read, and one of an earlier generation is dropped instead of delivered: a disabled
    stream keeps nothing for later."""
    last_verification_at: datetime | None = None
    """When its receiver last asked for a verification."""
    last_activity_at: datetime | None = None
    """When its receiver was last seen, noted where the transmitter has an inactivity timeout."""
    attributes: dict[str, str] = field(default_factory=dict)
    """Attributes of the application."""

    @property
    def state(self) -> StreamState | None:
        """The status as one of the three values."""
        return StreamState.of(self.status)

    @property
    def is_push(self) -> bool:
        """Whether the transmitter pushes its SETs."""
        return self.request.delivery is not None and self.request.delivery.is_push

    def with_changes(self, **changes: object) -> Stream:
        """The stream with other values."""
        return replace(self, **changes)  # type: ignore[arg-type]


class InMemoryStreamStore:
    """Streams by issuer and identifier, in the order they were created."""

    def __init__(self) -> None:
        self._streams: dict[tuple[str, str], Stream] = {}

    def save(self, stream: Stream) -> None:
        """Keeps the stream, in place of the one with its identifier."""
        self._streams[(stream.issuer, stream.stream_id)] = stream

    def find(self, issuer: str, stream_id: str) -> Stream | None:
        """The stream with that identifier, ``None`` if the issuer has none."""
        return self._streams.get((issuer, stream_id))

    def of_receiver(self, issuer: str, receiver: str) -> list[Stream]:
        """The streams of a receiver."""
        return [s for (owner, _), s in self._streams.items() if owner == issuer and s.receiver == receiver]

    def all(self, issuer: str) -> list[Stream]:
        """The streams of a transmitter."""
        return [stream for (owner, _), stream in self._streams.items() if owner == issuer]

    def delete(self, issuer: str, stream_id: str) -> bool:
        """Removes the stream; whether there was one."""
        return self._streams.pop((issuer, stream_id), None) is not None


def subject_key(subject: Claims) -> str:
    """What a subject is compared by: its JSON with the members in order, so that two subjects
    with the same members are the same subject whatever order they were written in."""
    return json.dumps(subject, sort_keys=True, separators=(",", ":"))


class InMemorySubjectStore:
    """Which stream follows or leaves out which subject."""

    def __init__(self) -> None:
        self._added: dict[tuple[str, str], dict[str, Claims]] = {}
        self._removed: dict[tuple[str, str], dict[str, Claims]] = {}

    def add(self, issuer: str, stream_id: str, subject: Claims) -> None:
        """The receiver wants the events of the subject (SSF 1.0, section 8.1.3.2)."""
        key = subject_key(subject)
        self._added.setdefault((issuer, stream_id), {})[key] = subject
        self._removed.get((issuer, stream_id), {}).pop(key, None)

    def remove(self, issuer: str, stream_id: str, subject: Claims) -> None:
        """The receiver wants no events of the subject (section 8.1.3.3)."""
        key = subject_key(subject)
        self._removed.setdefault((issuer, stream_id), {})[key] = subject
        self._added.get((issuer, stream_id), {}).pop(key, None)

    def added(self, issuer: str, stream_id: str) -> list[Claims]:
        """The subjects the receiver added."""
        return list(self._added.get((issuer, stream_id), {}).values())

    def removed(self, issuer: str, stream_id: str) -> list[Claims]:
        """The subjects the receiver removed."""
        return list(self._removed.get((issuer, stream_id), {}).values())

    def has_added(self, issuer: str, stream_id: str, keys: set[str]) -> bool:
        """Whether one of the subjects with these keys was added."""
        return not keys.isdisjoint(self._added.get((issuer, stream_id), {}))

    def has_removed(self, issuer: str, stream_id: str, keys: set[str]) -> bool:
        """Whether one of the subjects with these keys was removed."""
        return not keys.isdisjoint(self._removed.get((issuer, stream_id), {}))

    def delete(self, issuer: str, stream_id: str) -> None:
        """Forgets the subjects of a stream."""
        self._added.pop((issuer, stream_id), None)
        self._removed.pop((issuer, stream_id), None)
