"""The outbox: the signed SETs that wait for delivery, and what became of them.

A signed SET is written into the outbox as an entry owned by its stream. A pushed entry is
delivered by the drainer of the transmitter, a polled one is fetched by its receiver. The port of
``SsfOutboxStore`` and ``SsfOutboxSettings`` of the Java proof of concept, in memory.
"""

from __future__ import annotations

import itertools
from collections.abc import Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import Enum

__all__ = ["DeadLetterCause", "EntryStatus", "InMemoryOutbox", "OutboxEntry", "OutboxSettings"]


class EntryStatus(Enum):
    """What state an entry of the outbox is in."""

    PENDING = "pending"
    """Waits to be pushed, or to be fetched with the next poll."""
    HELD = "held"
    """Its stream is paused; it becomes pending when the stream is enabled again."""
    DELIVERED = "delivered"
    """The receiver accepted the push or acknowledged the SET in a poll request; kept for a while
    so that the same SET is not queued twice."""
    DEAD_LETTER = "dead_letter"
    """Given up; kept for whoever operates the transmitter."""


class DeadLetterCause(Enum):
    """Why an entry was given up."""

    ATTEMPTS_EXHAUSTED = "attempts_exhausted"
    """Every attempt to push it failed."""
    HANDLER = "handler"
    """The receiver refused the push (RFC 8935, section 2.3), or the push endpoint is not allowed."""
    ORPHANED = "orphaned"
    """Its stream is gone or no longer delivered that way."""
    PENDING_MAX_AGE = "pending_max_age"
    """Nobody fetched it for too long."""
    RECEIVER_ERROR = "receiver_error"
    """The receiver reported an error when it fetched the SET (``setErrs``, RFC 8936, section 2.2)."""


@dataclass(frozen=True)
class OutboxSettings:
    """The numbers of the outbox."""

    backoff: Sequence[timedelta] = (
        timedelta(seconds=1),
        timedelta(seconds=5),
        timedelta(seconds=30),
        timedelta(minutes=2),
        timedelta(minutes=10),
        timedelta(hours=1),
        timedelta(hours=6),
        timedelta(hours=24),
    )
    """How long a failed push waits for its next attempt, attempt by attempt. A push is given up
    after one attempt more than there are waits, so that the last one is waited as well: nine
    attempts within about 31 hours by default. An outage of a receiver over a night and a working
    day is waited out, a receiver that is gone is given up after that."""
    interval: timedelta = timedelta(seconds=5)
    """How often the drainer looks for entries that are due, besides when a SET is queued: what
    picks up a SET whose push after the commit of a transaction did not happen."""
    delivered_retention: timedelta = timedelta(hours=1)
    """How long a delivered entry is kept, during which a SET with its ``jti`` is not queued again."""
    dead_letter_retention: timedelta = timedelta(days=7)
    """How long an entry that was given up is kept."""
    pending_max_age: timedelta = timedelta(days=7)
    """How long a SET waits to be fetched before it is given up."""
    push_timeout: timedelta = timedelta(seconds=10)
    """The most one push takes, body included."""

    @property
    def max_attempts(self) -> int:
        """After how many failed attempts a push is given up."""
        return len(self.backoff) + 1


@dataclass(frozen=True)
class OutboxEntry:
    """A signed SET for a stream."""

    issuer: str
    stream_id: str
    jti: str
    encoded_set: str
    push: bool
    """Whether the SET is pushed; polled otherwise. As its stream was when it was queued."""
    queued_at: datetime
    generation: int = 0
    """The generation of the stream its publisher read, see :attr:`Stream.generation
    <easyssf.transmitter.store.Stream.generation>`."""
    about_stream: bool = False
    """Whether the SET is about the stream itself, the stream updated event: it goes out
    whatever the status of the stream is, and is not held to the generation."""
    status: EntryStatus = EntryStatus.PENDING
    attempts: int = 0
    next_attempt_at: datetime | None = None
    """When it is pushed next, at once if ``None``."""
    last_error: str = ""
    settled_at: datetime | None = None
    """When it was delivered or given up."""
    cause: DeadLetterCause | None = None
    sequence: int = field(default=0, compare=False)
    """The order it was queued in."""

    def with_changes(self, **changes: object) -> OutboxEntry:
        """The entry with other values."""
        return replace(self, **changes)  # type: ignore[arg-type]


class InMemoryOutbox:
    """The entries of the outbox by issuer, stream and ``jti``, in the order they were queued."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str, str], OutboxEntry] = {}
        self._sequence = itertools.count(1)

    def add(self, entry: OutboxEntry) -> bool:
        """Queues the entry unless the outbox has one for its stream and ``jti``, whatever became
        of that one: a SET is taken once for as long as its entry is kept. Whether it was taken."""
        key = (entry.issuer, entry.stream_id, entry.jti)
        if key in self._entries:
            return False
        self._entries[key] = entry.with_changes(sequence=next(self._sequence))
        return True

    def has(self, issuer: str, stream_id: str, jti: str) -> bool:
        """Whether the outbox has an entry for that SET."""
        return (issuer, stream_id, jti) in self._entries

    def find(self, issuer: str, stream_id: str, jti: str) -> OutboxEntry | None:
        """The entry of that SET, ``None`` if there is none."""
        return self._entries.get((issuer, stream_id, jti))

    def save(self, entry: OutboxEntry) -> None:
        """Keeps what became of an entry; nothing if the entry is gone."""
        key = (entry.issuer, entry.stream_id, entry.jti)
        if key in self._entries:
            self._entries[key] = entry

    def remove(self, entry: OutboxEntry) -> None:
        """Drops an entry."""
        self._entries.pop((entry.issuer, entry.stream_id, entry.jti), None)

    def of_stream(self, issuer: str, stream_id: str, *statuses: EntryStatus) -> list[OutboxEntry]:
        """The entries of a stream in the order they were queued, of the given statuses or all."""
        return [
            entry
            for entry in self._entries.values()
            if entry.issuer == issuer and entry.stream_id == stream_id and (not statuses or entry.status in statuses)
        ]

    def all(self, issuer: str, *statuses: EntryStatus) -> list[OutboxEntry]:
        """The entries of a transmitter in the order they were queued, of the given statuses or all."""
        return [
            entry
            for entry in self._entries.values()
            if entry.issuer == issuer and (not statuses or entry.status in statuses)
        ]

    def due(self, issuer: str, now: datetime) -> list[OutboxEntry]:
        """The pushed entries that are pending and due, in the order they were queued."""
        return [
            entry
            for entry in self._entries.values()
            if entry.issuer == issuer
            and entry.push
            and entry.status is EntryStatus.PENDING
            and (entry.next_attempt_at is None or entry.next_attempt_at <= now)
        ]

    def delete_stream(self, issuer: str, stream_id: str) -> int:
        """Drops the entries of a stream; how many there were."""
        keys = [key for key in self._entries if key[0] == issuer and key[1] == stream_id]
        for key in keys:
            del self._entries[key]
        return len(keys)
