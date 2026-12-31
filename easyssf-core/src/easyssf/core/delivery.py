"""How SETs get from the transmitter to the receiver."""

from __future__ import annotations

from enum import Enum
from typing import Final

__all__ = [
    "LEGACY_POLL_URI",
    "LEGACY_PUSH_URI",
    "POLL_URI",
    "PUSH_URI",
    "DeliveryMethod",
    "ErrorCode",
    "Profile",
    "known_error_code",
]

PUSH_URI: Final = "urn:ietf:rfc:8935"
"""Identifies push delivery in a stream configuration."""
POLL_URI: Final = "urn:ietf:rfc:8936"
"""Identifies poll delivery in a stream configuration."""
LEGACY_PUSH_URI: Final = "https://schemas.openid.net/secevent/risc/delivery-method/push"
"""The name of push delivery in the drafts before SSF 1.0 (the SSE framework), which took it from
RISC."""
LEGACY_POLL_URI: Final = "https://schemas.openid.net/secevent/risc/delivery-method/poll"
"""The name of poll delivery in the drafts before SSF 1.0."""


class Profile(Enum):
    """The version of the protocol a receiver and a transmitter speak with each other: what the
    transmitter metadata, a stream configuration and a SET look like."""

    SSF_1_0 = "ssf-1.0"
    """OpenID Shared Signals Framework 1.0."""
    SSE_CAEP = "sse-caep"
    """The legacy profile of the drafts that were published as the Shared Signals and Events
    Framework (SSE), with CAEP events. Receivers that were built against it and never moved on
    need it: Apple Business Manager and Apple School Manager do.

    What differs from SSF 1.0: the transmitter metadata is at ``/.well-known/sse-configuration``
    and has neither ``spec_version``, ``status_endpoint``, ``authorization_schemes`` nor
    ``default_subjects``; the delivery methods are named by :attr:`DeliveryMethod.legacy_uri`; and
    a SET has no ``sub_id`` and no ``txn``, but a ``subject`` in each of its events."""


class ErrorCode:
    """The error codes of RFC 8935, section 2.4, which RFC 8936, section 2.6 uses as well, and
    ``invalid_state`` of SSF 1.0, section 8.1.4.1: what a receiver tells the transmitter about a SET
    it rejects. Decided by the receiver, not by the JWT library.

    An open set: a specification may add codes, so an error carries any string and nothing
    switches over these exhaustively.
    """

    INVALID_REQUEST: Final = "invalid_request"
    """The SET is malformed or lacks a claim."""
    INVALID_KEY: Final = "invalid_key"
    """The SET is signed with a key the receiver does not accept."""
    INVALID_ISSUER: Final = "invalid_issuer"
    """The SET was issued by another transmitter."""
    INVALID_AUDIENCE: Final = "invalid_audience"
    """The SET is not addressed to this receiver."""
    AUTHENTICATION_FAILED: Final = "authentication_failed"
    """The transmitter could not be authenticated."""
    ACCESS_DENIED: Final = "access_denied"
    """The transmitter is not authorized to deliver the SET."""
    INVALID_STATE: Final = "invalid_state"
    """The state of a verification event is not the expected one (SSF 1.0, section 8.1.4.1)."""


class DeliveryMethod(Enum):
    """How SETs get from the transmitter to the receiver."""

    PUSH = "push"
    """The transmitter sends SETs to an endpoint of the receiver (RFC 8935)."""
    POLL = "poll"
    """The receiver fetches SETs from an endpoint of the transmitter (RFC 8936)."""

    @property
    def uri(self) -> str:
        """The identifier of the delivery method in a stream configuration."""
        return PUSH_URI if self is DeliveryMethod.PUSH else POLL_URI

    @property
    def legacy_uri(self) -> str:
        """The name of the delivery method in the drafts before SSF 1.0 (the SSE framework,
        :attr:`Profile.SSE_CAEP`), which took it from RISC."""
        return LEGACY_PUSH_URI if self is DeliveryMethod.PUSH else LEGACY_POLL_URI

    @classmethod
    def from_uri(cls, uri: str) -> DeliveryMethod | None:
        """The delivery method with the given identifier, of SSF 1.0 or of the drafts before it;
        ``None`` for any other string."""
        if uri in (PUSH_URI, LEGACY_PUSH_URI):
            return cls.PUSH
        if uri in (POLL_URI, LEGACY_POLL_URI):
            return cls.POLL
        return None

    @classmethod
    def from_name(cls, name: str) -> DeliveryMethod | None:
        """The delivery method by its lowercase name as used in configuration, ``None`` otherwise."""
        try:
            return cls(name.strip().lower())
        except ValueError:
            return None

    def __str__(self) -> str:
        """The lowercase name, for logs and metric tags: ``push`` or ``poll``."""
        return self.value


_KNOWN_ERROR_CODES: Final = frozenset(
    {
        # RFC 8935, section 2.4: what a receiver answers a SET with, and reports in setErrs (RFC
        # 8936, section 2.4)
        ErrorCode.INVALID_REQUEST,
        ErrorCode.INVALID_KEY,
        ErrorCode.INVALID_ISSUER,
        ErrorCode.INVALID_AUDIENCE,
        ErrorCode.AUTHENTICATION_FAILED,
        ErrorCode.ACCESS_DENIED,
        # OAuth 2.0: a protected resource (RFC 6750, section 3.1)
        "invalid_token",
        "insufficient_scope",
        # OAuth 2.0: a token endpoint (RFC 6749, section 5.2)
        "invalid_client",
        "invalid_grant",
        "unauthorized_client",
        "unsupported_grant_type",
        "invalid_scope",
        # OAuth 2.0: an authorization server that cannot answer (RFC 6749, section 4.1.2.1)
        "server_error",
        "temporarily_unavailable",
        # easyssf: what its receiver refuses a verification event with whose state is not the
        # one it asked with (SSF 1.0, section 8.1.4.2 has no code for it)
        ErrorCode.INVALID_STATE,
        # easyssf: what its transmitter answers a stream management request with, for which SSF
        # 1.0 names no codes
        "not_found",
        "conflict",
        "too_many_requests",
    }
)


def known_error_code(code: object) -> str | None:
    """The error code of an error response of the other side, for a message that is stored or
    shown: the code if it is one easyssf knows, ``None`` otherwise. What the other side puts
    where a code belongs is text of the other side, and may be anything it was sent, a
    credential it echoes for instance. A code that is known is a word of a specification."""
    return code if isinstance(code, str) and code in _KNOWN_ERROR_CODES else None
