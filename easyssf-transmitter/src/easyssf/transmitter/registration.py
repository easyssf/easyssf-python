"""What a transmitter knows of a receiver.

A receiver need not be registered: one that is not gets what the transmitter offers to everybody.
A :class:`ReceiverRegistration` limits and describes one receiver of one transmitter. The port of
``SsfReceiverRegistration`` and its store of the Java proof of concept, in memory.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Protocol

from easyssf.core import DeliveryMethod, Profile, StreamState, event_types

from .auth import ReceiverAccess
from .settings import matches_push_endpoint_pattern, validate_push_endpoint_patterns

__all__ = ["InMemoryReceiverRegistrationStore", "ReceiverRegistration", "ReceiverRegistrationStore"]


@dataclass(frozen=True)
class ReceiverRegistration:
    """One receiver of one transmitter. What is ``None`` is as the transmitter has it for all.

    Raises:
        ValueError: the name is empty.
    """

    name: str
    """The name of the receiver, unique for one transmitter: what its streams belong to."""
    client_id: str = ""
    """The OAuth 2.0 client the receiver is. What authenticates a request finds the registration
    from the client of an access token."""
    description: str = ""
    """What the receiver is, for whoever operates the transmitter."""
    audience: Sequence[str] | None = None
    """The ``aud`` of its SETs."""
    events: Sequence[str] | None = None
    """The event types (alias or URI) it may get, out of the ones the transmitter supports: the
    ``events_supported`` of its streams."""
    delivery_methods: Sequence[DeliveryMethod] | None = None
    """The delivery methods it may ask for."""
    access: ReceiverAccess | None = None
    """The most it may do, whatever its credentials allow."""
    push_endpoint_patterns: Sequence[str] = ()
    """Where the transmitter may push its SETs: exact URLs, or URLs with ``*``. Without them the
    transmitter pushes wherever the receiver says and its policy allows."""
    min_verification_interval: timedelta | None = None
    """How long it has to wait between two verification requests; zero for no limit."""
    inactivity_timeout: timedelta | None = None
    """How long it may stay away before the transmitter acts on its stream; zero for never."""
    default_stream_status: StreamState | None = None
    """The status a stream of it has when it was created, enabled if ``None``: ``PAUSED`` where a
    new stream is looked at before it is delivered to and what is published meanwhile is to be
    kept, ``DISABLED`` where it is not (SSF 1.0, section 8.1.2)."""
    verify_stream_after_creation: bool | None = None
    """Whether a stream of it gets a verification event when it was created, which nobody asked
    for and which has no ``state`` (section 8.1.4). Some receivers wait for that event before
    they take a stream as working, Apple Business Manager among them."""
    verification_regardless_of_status: bool = False
    """Whether a verification event is sent to its paused and its disabled stream too, as
    Keycloak does, going by section 8.1.4, which lets a transmitter send one at any time. By
    default a verification event follows the status of the stream like any other event, as
    section 8.1.2 says and the conformance suite tests."""
    attributes: Mapping[str, str] = field(default_factory=dict)
    """What the application keeps with it; the transmitter does not look at it."""
    trace_propagation: bool = False
    """Whether its pushes carry the trace context of the transmitter (``traceparent``), which is
    agreed with a receiver: by default a receiver is told nothing of a trace."""
    profile: Profile = Profile.SSF_1_0
    """The version of the protocol the receiver speaks. A receiver of the drafts
    (:attr:`~easyssf.core.Profile.SSE_CAEP`) names the delivery methods as the drafts did and
    gets its SETs in their shape, from a transmitter that speaks the drafts
    (:attr:`TransmitterSettings.profiles
    <easyssf.transmitter.settings.TransmitterSettings.profiles>`); from any other it gets what
    every receiver gets."""

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("a receiver needs a name")
        if self.events is not None:
            # an alias, a URI, or the name of an event family for all its event types
            object.__setattr__(self, "events", tuple(event_types.resolve_all(self.events)))
        object.__setattr__(self, "push_endpoint_patterns", tuple(self.push_endpoint_patterns))
        validate_push_endpoint_patterns(self.push_endpoint_patterns)

    def may_be_pushed_to(self, endpoint_url: str) -> bool:
        """Whether the URL fits the patterns of the registration; any URL if it has none. A URL
        whose path names another place than it looks like fits no pattern: ``/ssf/../admin``
        would fit ``/ssf/*``."""
        patterns = self.push_endpoint_patterns
        if not patterns:
            return True
        return matches_push_endpoint_pattern(patterns, endpoint_url)


class ReceiverRegistrationStore(Protocol):
    """Keeps what transmitters know of their receivers, by issuer and name. Every operation
    names the issuer: a receiver and a client are known for their transmitter only.
    :class:`InMemoryReceiverRegistrationStore` keeps them for one process,
    ``easyssf.transmitter.sql.SqlReceiverRegistrationStore`` in a database."""

    async def save(self, issuer: str, registration: ReceiverRegistration) -> None:
        """Keeps the registration, in place of the one with its name.

        Raises:
            ValueError: another receiver of the transmitter is that client already.
        """
        ...

    async def find(self, issuer: str, name: str) -> ReceiverRegistration | None:
        """The registration of the receiver of that name, ``None`` if it is not registered."""
        ...

    async def find_by_client_id(self, issuer: str, client_id: str) -> ReceiverRegistration | None:
        """The registration of the receiver that is the client, ``None`` if there is none."""
        ...

    async def all(self, issuer: str) -> list[ReceiverRegistration]:
        """The registrations of a transmitter."""
        ...

    async def delete(self, issuer: str, name: str) -> bool:
        """Removes a registration; whether there was one."""
        ...


class InMemoryReceiverRegistrationStore:
    """Registrations by issuer and name. Every operation names the issuer: a receiver and a
    client are known for their transmitter only."""

    def __init__(self) -> None:
        self._registrations: dict[tuple[str, str], ReceiverRegistration] = {}

    async def save(self, issuer: str, registration: ReceiverRegistration) -> None:
        """Keeps the registration, in place of the one with its name.

        Raises:
            ValueError: another receiver of the transmitter is that client already.
        """
        issuer = issuer.rstrip("/")
        if registration.client_id:
            other = await self.find_by_client_id(issuer, registration.client_id)
            if other is not None and other.name != registration.name:
                raise ValueError(f"the client {registration.client_id} is the receiver {other.name} already")
        self._registrations[(issuer, registration.name)] = registration

    async def find(self, issuer: str, name: str) -> ReceiverRegistration | None:
        """The registration of the receiver of that name, ``None`` if it is not registered."""
        return self._registrations.get((issuer.rstrip("/"), name))

    async def find_by_client_id(self, issuer: str, client_id: str) -> ReceiverRegistration | None:
        """The registration of the receiver that is the client, ``None`` if there is none."""
        issuer = issuer.rstrip("/")
        for (owner, _), registration in self._registrations.items():
            if owner == issuer and client_id and registration.client_id == client_id:
                return registration
        return None

    async def all(self, issuer: str) -> list[ReceiverRegistration]:
        """The registrations of a transmitter."""
        issuer = issuer.rstrip("/")
        return [registration for (owner, _), registration in self._registrations.items() if owner == issuer]

    async def delete(self, issuer: str, name: str) -> bool:
        """Removes a registration; whether there was one."""
        return self._registrations.pop((issuer.rstrip("/"), name), None) is not None
