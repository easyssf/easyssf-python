"""The outbox: the signed SETs that wait for delivery, and what became of them.

A signed SET is written into the outbox as an entry owned by its stream. A pushed entry is
delivered by the drainer of the transmitter, a polled one is fetched by its receiver. The port of
``SsfOutboxStore`` and ``SsfOutboxSettings`` of the Java proof of concept, in memory.
"""

from __future__ import annotations

import itertools
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timedelta
from enum import Enum
from typing import Protocol

__all__ = ["DeadLetterCause", "EntryStatus", "InMemoryOutbox", "OutboxEntry", "OutboxSettings", "OutboxStore"]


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
    """Its stream is gone."""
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
    claim_lease: timedelta = timedelta(minutes=5)
    """How long a node holds a SET it is pushing. With several nodes on one outbox the one that
    claims a SET pushes it and the others pass it over; a claim a node left behind when it died
    ends after this time, and another node pushes the SET."""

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
    receiver: str = ""
    """The name of the receiver its stream belonged to when it was queued."""
    event_type: str = ""
    """The event type of the SET, as URI."""
    trace: Mapping[str, str] = field(default_factory=dict)
    """What a tracer wanted kept with the SET when it was queued, to link its push to its
    publication (``TransmitterObservations.queued``); the transmitter does not look into it."""
    sequence: int = field(default=0, compare=False)
    """The order it was queued in."""

    def with_changes(self, **changes: object) -> OutboxEntry:
        """The entry with other values."""
        return replace(self, **changes)  # type: ignore[arg-type]


class OutboxStore(Protocol):
    """Keeps the entries of the outbox, by issuer, stream and ``jti``. Every operation names the
    issuer: several transmitters may share one store, and several nodes of an application one
    database. :class:`InMemoryOutbox` keeps them for one process;
    ``easyssf.transmitter.sql.SqlOutboxStore`` in a database."""

    async def add(self, entry: OutboxEntry) -> bool:
        """Queues the entry unless the outbox has one for its stream and ``jti``, whatever became
        of that one: a SET is taken once for as long as its entry is kept. Whether it was taken."""
        ...

    async def has(self, issuer: str, stream_id: str, jti: str) -> bool:
        """Whether the outbox has an entry for that SET."""
        ...

    async def find(self, issuer: str, stream_id: str, jti: str) -> OutboxEntry | None:
        """The entry of that SET, ``None`` if there is none."""
        ...

    async def save(self, entry: OutboxEntry) -> None:
        """Keeps what became of an entry, and ends the claim on it; nothing if the entry is gone."""
        ...

    async def remove(self, entry: OutboxEntry) -> None:
        """Drops an entry."""
        ...

    async def of_stream(self, issuer: str, stream_id: str, *statuses: EntryStatus) -> list[OutboxEntry]:
        """The entries of a stream in the order they were queued, of the given statuses or all."""
        ...

    async def all(self, issuer: str, *statuses: EntryStatus) -> list[OutboxEntry]:
        """The entries of a transmitter in the order they were queued, of the given statuses or all."""
        ...

    async def due(self, issuer: str, now: datetime) -> list[OutboxEntry]:
        """The pushed entries that are pending, due and claimed by nobody, in the order they were
        queued."""
        ...

    async def claim(self, entry: OutboxEntry, token: str, until: datetime, now: datetime) -> bool:
        """Claims a pending entry for the node with that token until the given time, unless
        another node holds it or the entry is not delivered the way it was read any more
        (``entry.push``): it may have gone the way of its stream since, and a node that pushes
        would hold an entry that is to be fetched, which nothing moves while it is held.
        Whether this node has it now, and pushes it. :meth:`save` ends the claim."""
        ...

    async def change_delivery(
        self, issuer: str, stream_id: str, push: bool, now: datetime, *, held: bool = False
    ) -> int:
        """Makes what waits for a stream, pending or held, entries that are pushed (``push``) or
        polled: its stream is delivered in another way now. What is moved is due at once. An
        entry a node holds (:meth:`claim`) stays as it is and that node's: a push that is under
        way is noted when it is over, and the SET is not delivered a second time the other way.
        With ``held`` the entries a node holds are moved as well and are no node's afterwards:
        for the node that holds an entry and finds that it is not its to deliver. Returns how
        many entries were moved."""
        ...

    async def delete_stream(self, issuer: str, stream_id: str) -> int:
        """Drops the entries of a stream; how many there were."""
        ...


class InMemoryOutbox:
    """The entries of the outbox by issuer, stream and ``jti``, in the order they were queued."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str, str], OutboxEntry] = {}
        self._claims: dict[tuple[str, str, str], tuple[str, datetime]] = {}
        self._sequence = itertools.count(1)

    async def add(self, entry: OutboxEntry) -> bool:
        """Queues the entry unless the outbox has one for its stream and ``jti``, whatever became
        of that one: a SET is taken once for as long as its entry is kept. Whether it was taken."""
        key = (entry.issuer, entry.stream_id, entry.jti)
        if key in self._entries:
            return False
        self._entries[key] = entry.with_changes(sequence=next(self._sequence))
        return True

    async def has(self, issuer: str, stream_id: str, jti: str) -> bool:
        """Whether the outbox has an entry for that SET."""
        return (issuer, stream_id, jti) in self._entries

    async def find(self, issuer: str, stream_id: str, jti: str) -> OutboxEntry | None:
        """The entry of that SET, ``None`` if there is none."""
        return self._entries.get((issuer, stream_id, jti))

    async def save(self, entry: OutboxEntry) -> None:
        """Keeps what became of an entry; nothing if the entry is gone."""
        key = (entry.issuer, entry.stream_id, entry.jti)
        self._claims.pop(key, None)
        if key in self._entries:
            self._entries[key] = entry

    async def remove(self, entry: OutboxEntry) -> None:
        """Drops an entry."""
        self._entries.pop((entry.issuer, entry.stream_id, entry.jti), None)
        self._claims.pop((entry.issuer, entry.stream_id, entry.jti), None)

    async def of_stream(self, issuer: str, stream_id: str, *statuses: EntryStatus) -> list[OutboxEntry]:
        """The entries of a stream in the order they were queued, of the given statuses or all."""
        return [
            entry
            for entry in self._entries.values()
            if entry.issuer == issuer and entry.stream_id == stream_id and (not statuses or entry.status in statuses)
        ]

    async def all(self, issuer: str, *statuses: EntryStatus) -> list[OutboxEntry]:
        """The entries of a transmitter in the order they were queued, of the given statuses or all."""
        return [
            entry
            for entry in self._entries.values()
            if entry.issuer == issuer and (not statuses or entry.status in statuses)
        ]

    async def due(self, issuer: str, now: datetime) -> list[OutboxEntry]:
        """The pushed entries that are pending, due and claimed by nobody, in the order they
        were queued."""
        return [
            entry
            for key, entry in self._entries.items()
            if entry.issuer == issuer
            and entry.push
            and entry.status is EntryStatus.PENDING
            and (entry.next_attempt_at is None or entry.next_attempt_at <= now)
            and (key not in self._claims or self._claims[key][1] <= now)
        ]

    async def claim(self, entry: OutboxEntry, token: str, until: datetime, now: datetime) -> bool:
        """Claims a pending entry unless another node holds it or it is not delivered the way it
        was read any more."""
        key = (entry.issuer, entry.stream_id, entry.jti)
        current = self._entries.get(key)
        if current is None or current.status is not EntryStatus.PENDING or current.push != entry.push:
            return False
        held = self._claims.get(key)
        if held is not None and held[0] != token and held[1] > now:
            return False
        self._claims[key] = (token, until)
        return True

    async def change_delivery(
        self, issuer: str, stream_id: str, push: bool, now: datetime, *, held: bool = False
    ) -> int:
        """Makes what waits for a stream entries that are pushed or polled; what a node holds
        stays as it is unless ``held``."""
        moved = 0
        for key, entry in list(self._entries.items()):
            if key[:2] != (issuer, stream_id) or entry.push == push:
                continue
            if entry.status not in (EntryStatus.PENDING, EntryStatus.HELD):
                continue
            claim = self._claims.get(key)
            if not held and claim is not None and claim[1] > now:
                continue
            self._claims.pop(key, None)
            self._entries[key] = entry.with_changes(push=push, next_attempt_at=None)
            moved += 1
        return moved

    async def delete_stream(self, issuer: str, stream_id: str) -> int:
        """Drops the entries of a stream; how many there were."""
        keys = [key for key in self._entries if key[0] == issuer and key[1] == stream_id]
        for key in keys:
            del self._entries[key]
        return len(keys)
