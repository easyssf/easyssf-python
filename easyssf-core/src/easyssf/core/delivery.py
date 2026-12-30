"""How SETs get from the transmitter to the receiver."""

from __future__ import annotations

from enum import Enum
from typing import Final

__all__ = ["POLL_URI", "PUSH_URI", "DeliveryMethod", "ErrorCode"]

PUSH_URI: Final = "urn:ietf:rfc:8935"
"""Identifies push delivery in a stream configuration."""
POLL_URI: Final = "urn:ietf:rfc:8936"
"""Identifies poll delivery in a stream configuration."""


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

    @classmethod
    def from_uri(cls, uri: str) -> DeliveryMethod | None:
        """The delivery method with the given identifier, ``None`` for any other string."""
        if uri == PUSH_URI:
            return cls.PUSH
        if uri == POLL_URI:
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
