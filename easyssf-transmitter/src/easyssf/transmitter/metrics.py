"""What a transmitter records about its work: the ``TransmitterMetrics`` protocol under the
names of ``SsfTransmitterMetrics`` of the Java proof of concept, and ``NoopTransmitterMetrics``
that records nothing.

A transmitter is named by its issuer and a receiver by its name, which become labels: the number
of series grows with the number of receivers.
"""

from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Final, Protocol

if TYPE_CHECKING:
    from .outbox import OutboxStore

__all__ = ["NoopTransmitterMetrics", "PushMetricOutcome", "SuppressReason", "TransmitterMetrics"]


class SuppressReason:
    """Why a stream did not get an event that was published."""

    STREAM_DISABLED: Final = "stream_disabled"
    """The stream is disabled (SSF 1.0, section 8.1.2)."""
    EVENT_NOT_REQUESTED: Final = "event_not_requested"
    """The stream does not deliver the event type."""
    SUBJECT: Final = "subject"
    """What the receiver registered about the subject rules the event out (SSF 1.0, section
    8.1.3), or the subject mapper has no subject for the receiver."""
    FILTER: Final = "filter"
    """The filter or the event mapper of the application kept the event from the stream."""
    DUPLICATE: Final = "duplicate"
    """The event was published before under the same idempotency key, and the stream has its
    SET from then."""
    TOO_LARGE: Final = "too_large"
    """The SET of the event is larger than the transmitter allows (``max_set_size``);
    publishing the event failed."""


class PushMetricOutcome:
    """What became of one push request."""

    DELIVERED: Final = "delivered"
    """The receiver took the SET."""
    REFUSED: Final = "refused"
    """The receiver refused the SET (RFC 8935, section 2.3); it is not sent again."""
    DEFERRED: Final = "deferred"
    """The receiver asked for patience (``Retry-After``)."""
    RETRY: Final = "retry"
    """The push failed and is tried again, unless it was the last attempt."""
    ORPHANED: Final = "orphaned"
    """Nothing was sent: the stream of the SET is gone or no longer pushed to."""
    NOT_ALLOWED: Final = "not_allowed"
    """Nothing was sent: the transmitter does not push to the endpoint of the stream (any more),
    as its push endpoint policy says."""


class TransmitterMetrics(Protocol):
    """Is told what a transmitter does, to count and time it. Implement it over OpenTelemetry or
    Prometheus, subclassing :class:`NoopTransmitterMetrics` for the methods you do not record.
    The methods are sync: they only record, they never wait."""

    def transmitter_started(self, issuer: str, outbox: OutboxStore) -> None:
        """A transmitter started: its outbox can be looked at from now on, for a gauge."""
        ...

    def transmitter_stopped(self, issuer: str) -> None:
        """A transmitter was stopped."""
        ...

    def event_queued(self, issuer: str, receiver: str, delivery_method: str, event_type: str) -> None:
        """A SET was made for a stream and queued; ``delivery_method`` is ``push`` or ``poll``,
        ``event_type`` the URI."""
        ...

    def event_suppressed(self, issuer: str, receiver: str, reason: str) -> None:
        """A stream did not get an event that was published, for a :class:`SuppressReason`."""
        ...

    def pushed(self, issuer: str, receiver: str, outcome: str, duration: timedelta) -> None:
        """A SET was pushed, or found to have nowhere to go: a :class:`PushMetricOutcome` and
        how long the receiver took to answer."""
        ...

    def dead_lettered(self, issuer: str, receiver: str, delivery_method: str, cause: str) -> None:
        """A SET was given up; ``cause`` is the value of a
        :class:`~easyssf.transmitter.outbox.DeadLetterCause`."""
        ...

    def polled(self, issuer: str, receiver: str, served: int, acknowledged: int, rejected: int) -> None:
        """A poll request was answered (RFC 8936): how many SETs the response carried, how many
        the request acknowledged and how many it reported an error for."""
        ...

    def verification_requested(self, issuer: str, receiver: str) -> None:
        """A verification event was queued for a stream (SSF 1.0, section 8.1.4)."""
        ...

    def verification_refused(self, issuer: str, receiver: str) -> None:
        """A verification request of a receiver was refused with 429: it came sooner after the
        one before than ``min_verification_interval`` allows (SSF 1.0, section 8.1.4.2). Many
        of them tell of a receiver that asks in a loop."""
        ...


class NoopTransmitterMetrics:
    """Metrics that record nothing."""

    def transmitter_started(self, issuer: str, outbox: OutboxStore) -> None:
        """Records nothing."""

    def transmitter_stopped(self, issuer: str) -> None:
        """Records nothing."""

    def event_queued(self, issuer: str, receiver: str, delivery_method: str, event_type: str) -> None:
        """Records nothing."""

    def event_suppressed(self, issuer: str, receiver: str, reason: str) -> None:
        """Records nothing."""

    def pushed(self, issuer: str, receiver: str, outcome: str, duration: timedelta) -> None:
        """Records nothing."""

    def dead_lettered(self, issuer: str, receiver: str, delivery_method: str, cause: str) -> None:
        """Records nothing."""

    def polled(self, issuer: str, receiver: str, served: int, acknowledged: int, rejected: int) -> None:
        """Records nothing."""

    def verification_requested(self, issuer: str, receiver: str) -> None:
        """Records nothing."""

    def verification_refused(self, issuer: str, receiver: str) -> None:
        """Records nothing."""
