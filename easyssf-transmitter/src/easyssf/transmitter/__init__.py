"""A minimal SSF transmitter, in memory. A proof of concept: built and tested with easyssf, and
not published. See the README of the package for what it does and what it leaves out."""

from .auth import (
    SCOPE_MANAGE,
    SCOPE_READ,
    AuthenticatedReceiver,
    AuthorizationServerKeys,
    EndpointRequest,
    FixedTokenAuthenticator,
    InvalidTokenError,
    JwtAccessTokenAuthenticator,
    ReceiverAccess,
    ReceiverAuthenticator,
    any_of,
)
from .endpoints import MAX_REQUEST_SIZE, EndpointResponse, TransmitterEndpoints, transmitter_app
from .outbox import DeadLetterCause, EntryStatus, InMemoryOutbox, OutboxEntry, OutboxSettings
from .push import HttpSetPusher, PushOutcome, PushResult, SetPusher
from .registration import InMemoryReceiverRegistrationStore, ReceiverRegistration
from .settings import (
    DEFAULT_SUBJECTS_ALL,
    DEFAULT_SUBJECTS_NONE,
    INACTIVITY_DELETE,
    INACTIVITY_DISABLE,
    INACTIVITY_PAUSE,
    PushEndpointPolicy,
    TransmitterSettings,
    check_issuer,
    matches_push_endpoint_pattern,
    names_another_place,
    standard_push_endpoint_policy,
    validate_push_endpoint_patterns,
)
from .store import InMemoryStreamStore, InMemorySubjectStore, Stream
from .transmitter import Publication, StreamManagementError, Transmitter

__all__ = [
    "DEFAULT_SUBJECTS_ALL",
    "DEFAULT_SUBJECTS_NONE",
    "INACTIVITY_DELETE",
    "INACTIVITY_DISABLE",
    "INACTIVITY_PAUSE",
    "MAX_REQUEST_SIZE",
    "SCOPE_MANAGE",
    "SCOPE_READ",
    "AuthenticatedReceiver",
    "AuthorizationServerKeys",
    "DeadLetterCause",
    "EndpointRequest",
    "EndpointResponse",
    "EntryStatus",
    "FixedTokenAuthenticator",
    "HttpSetPusher",
    "InMemoryOutbox",
    "InMemoryReceiverRegistrationStore",
    "InMemoryStreamStore",
    "InMemorySubjectStore",
    "InvalidTokenError",
    "JwtAccessTokenAuthenticator",
    "OutboxEntry",
    "OutboxSettings",
    "Publication",
    "PushEndpointPolicy",
    "PushOutcome",
    "PushResult",
    "ReceiverAccess",
    "ReceiverAuthenticator",
    "ReceiverRegistration",
    "SetPusher",
    "Stream",
    "StreamManagementError",
    "Transmitter",
    "TransmitterEndpoints",
    "TransmitterSettings",
    "any_of",
    "check_issuer",
    "matches_push_endpoint_pattern",
    "names_another_place",
    "standard_push_endpoint_policy",
    "transmitter_app",
    "validate_push_endpoint_patterns",
]
