"""The event types of the OpenID WISE profile (draft), each with what it is about and the members
its payload has to have. easyssf has no such list, as the profile is a draft: its names and its
namespace may still change. This one is the application's, and it is what changes when the draft
does.

Every event has an ``event_timestamp`` as well (WISE, "Common Mandatory Claims"), which the
application adds when it publishes.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Final

from easyssf.core import EventFamily

__all__ = ["EVENT_TYPES", "FAMILY", "NAMESPACE", "Scope", "WiseEventType", "named", "register"]

FAMILY: Final = "wise"
"""The name of the family, which stands for all its event types where event types are listed."""
NAMESPACE: Final = "https://schemas.openid.net/secevent/wise/event-type/"
"""What the URIs of the event types begin with."""


class Scope(Enum):
    """What an event is about, which is the subject of its SET."""

    WORKLOAD = "workload"
    """A workload, by its Workload Identifier (WISE, "URI Format")."""
    TRUST_DOMAIN = "trust_domain"
    """The trust domain as a whole, by its origin (WISE, "Trust Domain Subject")."""


@dataclass(frozen=True, slots=True)
class WiseEventType:
    """An event type of the profile."""

    name: str
    """Its name in the profile, ``workload-disabled``, which is the end of its URI."""
    scope: Scope
    """What it is about."""
    required: tuple[str, ...] = ()
    """The members the payload has to have, besides ``event_timestamp``."""

    @property
    def uri(self) -> str:
        """The URI of the event type."""
        return NAMESPACE + self.name

    @property
    def alias(self) -> str:
        """The alias the event type has as one of the family: ``WiseWorkloadDisabled``."""
        return register().alias_of(self.name)


def _workload(name: str, *required: str) -> WiseEventType:
    return WiseEventType(name, Scope.WORKLOAD, required)


def _trust_domain(name: str, *required: str) -> WiseEventType:
    return WiseEventType(name, Scope.TRUST_DOMAIN, required)


EVENT_TYPES: Final[tuple[WiseEventType, ...]] = (
    # Workload credential lifecycle
    _workload("credential-issued", "credential_type"),
    _workload("credential-rotated", "credential_type"),
    _workload("credential-revoked", "credential_type"),
    _workload("credential-compromised", "credential_type"),
    _workload("credential-renewal-failure", "credential_type"),
    # Workload lifecycle
    _workload("workload-disabled"),
    _workload("workload-enabled"),
    _workload("workload-degraded", "trust_level"),
    _workload("workload-restored"),
    _workload("workload-purged"),
    # Trust and federation, about the trust domain as a whole
    _trust_domain("trust-anchor-added", "anchor_type", "trust_domain"),
    _trust_domain("trust-anchor-rotated", "anchor_type", "trust_domain"),
    _trust_domain("trust-anchor-revoked", "anchor_type", "trust_domain"),
    _trust_domain("trust-domain-federation-established", "trust_domain"),
    _trust_domain("trust-domain-federation-updated", "trust_domain"),
    _trust_domain("trust-domain-federation-revoked", "trust_domain"),
    # Policy and posture evaluation; the policies are about the trust domain
    _trust_domain("issuance-policy-changed"),
    _trust_domain("posture-evaluation-policy-changed"),
    _trust_domain("validation-policy-changed"),
    _workload("posture-evaluation-failed"),
    _workload("posture-evaluation-succeeded"),
    # Runtime posture
    _workload("workload-baseline-changed"),
    _workload("workload-compromised"),
    _workload("anomalous-behavior-detected"),
    # Supply chain
    _workload("workload-provenance-changed", "change_type"),
    _workload("workload-vulnerability-status-changed", "vulnerability_id", "status"),
)
"""All event types of the draft."""


def named(name: str) -> WiseEventType | None:
    """The event type of that name in the profile, ``None`` if the profile has none."""
    return next((event_type for event_type in EVENT_TYPES if event_type.name == name), None)


def register() -> EventFamily:
    """Registers the family and its event types with easyssf, so that each has an alias and the
    name of the family stands for all of them (``events_supported=["wise"]``). Registering them
    again changes nothing."""
    family = EventFamily.register(FAMILY, NAMESPACE)
    return family.register_event_types(*(event_type.name for event_type in EVENT_TYPES))
