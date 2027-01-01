"""Lets a tracer follow an event through a transmitter: from where the application publishes it,
over the SET that is queued for each stream, to the push that delivers that SET, which may
happen later and on another node. The port of ``SsfTransmitterObservations`` of the Java proof of
concept, with context managers where Java wraps an action.

The protocol knows no tracing library: an integration that traces with OpenTelemetry implements
:meth:`~TransmitterObservations.publish`, :meth:`~TransmitterObservations.queued` and
:meth:`~TransmitterObservations.push` with spans of kind internal, producer and consumer.

What links a push to its publication is a small map a tracer writes when a SET is queued and
reads when it is pushed: the headers of W3C Trace Context, ``traceparent`` and ``tracestate``,
for most tracers. The transmitter keeps the map with the SET in its outbox and does not look
into it.

A receiver is told nothing of a trace, unless its registration says that its pushes carry the
trace context (``ReceiverRegistration.trace_propagation``): then the request of a push gets the
headers :meth:`~TransmitterObservations.send` hands out.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterator, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Protocol

__all__ = ["NoopTransmitterObservations", "PushObservation", "QueuedSet", "TransmitterObservations"]


@dataclass(frozen=True, slots=True)
class QueuedSet:
    """A SET of a stream."""

    issuer: str
    """The issuer of the transmitter."""
    receiver: str
    """The name of the receiver of the stream."""
    stream_id: str
    """The identifier of the stream."""
    jti: str
    """The ``jti`` of the SET."""
    event_type: str
    """The event type of the SET, as a URI."""


@dataclass(slots=True)
class PushObservation:
    """What a tracer learns of one push while it is observed."""

    outcome: str = ""
    """What became of the push, in a word such as ``delivered`` or ``retry``: set by the
    transmitter before the observation ends, ``""`` if the push did not come to an end."""


class TransmitterObservations(Protocol):
    """Is handed what a transmitter does, as context managers the work happens in. What the work
    raises passes through them."""

    def publish(self, issuer: str, event_type: str) -> AbstractContextManager[None]:
        """Observes the publication of an event, by the issuer of the transmitter and the event
        type as a URI: finding its streams, and signing and queueing a SET for each. Not a push,
        which follows by itself."""
        ...

    def queued(self, queued_set: QueuedSet) -> AbstractContextManager[Mapping[str, str]]:
        """A SET is queued, inside :meth:`publish` if the event was published by the
        application: a SET about a stream itself, such as a verification event, is queued
        without. It hands out what a push of the SET is linked to this moment by, which is kept
        with the SET: empty if nothing is traced, names and values short strings, as HTTP
        headers are."""
        ...

    def push(self, queued_set: QueuedSet, carried: Mapping[str, str]) -> AbstractContextManager[PushObservation]:
        """Observes one push of a SET, with what :meth:`queued` handed out for the SET, empty if
        nothing. The transmitter names what became of the push in the
        :class:`PushObservation` it is handed."""
        ...

    def send(self, queued_set: QueuedSet) -> AbstractContextManager[Mapping[str, str]]:
        """Observes the request of a push to a receiver that continues the trace of the
        transmitter: entered inside :meth:`push`, and only where the registration of the
        receiver says that its pushes carry the trace context. It hands out the headers of the
        request: the trace context as the receiver reads it, ``traceparent`` and ``tracestate``
        for most tracers; empty if nothing is traced."""
        ...


class NoopTransmitterObservations:
    """Observes nothing. Subclass it for the methods a tracer does not need."""

    @contextlib.contextmanager
    def publish(self, issuer: str, event_type: str) -> Iterator[None]:
        """Observes nothing."""
        yield

    @contextlib.contextmanager
    def queued(self, queued_set: QueuedSet) -> Iterator[Mapping[str, str]]:
        """Observes nothing and hands out nothing to keep."""
        yield {}

    @contextlib.contextmanager
    def push(self, queued_set: QueuedSet, carried: Mapping[str, str]) -> Iterator[PushObservation]:
        """Observes nothing."""
        yield PushObservation()

    @contextlib.contextmanager
    def send(self, queued_set: QueuedSet) -> Iterator[Mapping[str, str]]:
        """Observes nothing and hands out no headers."""
        yield {}
