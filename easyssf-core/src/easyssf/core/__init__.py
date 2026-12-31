"""The vocabulary of the OpenID Shared Signals Framework: SETs, subjects, delivery methods, stream
configuration, transmitter metadata, event types with aliases, and the typed CAEP, RISC and SCIM
events. The port of ``easyssf-core`` of the Java library."""

from . import caep, event_types, risc, scim, subjects, unicode, uris
from .claims import (
    Claims,
    as_int,
    audiences,
    event_timestamp,
    object_member,
    parse_claims,
    string_member,
    strings,
)
from .delivery import (
    LEGACY_POLL_URI,
    LEGACY_PUSH_URI,
    POLL_URI,
    PUSH_URI,
    DeliveryMethod,
    ErrorCode,
    Profile,
    known_error_code,
)
from .event import Event, GenericEvent, GenericEventBuilder, InitiatingEntity, StreamEvent, events_of
from .event_types import EventFamily, EventTypes
from .metadata import SPEC_VERSION_1_0, SpecVersion, TransmitterMetadata
from .settings import EventFamilySettings, Setting, Settings, SettingsError
from .stream import (
    StreamConfiguration,
    StreamDelivery,
    StreamRequest,
    StreamRequestError,
    StreamState,
    StreamStatus,
    StreamStatusValue,
)
from .subject import ALL_SESSIONS, MEMBERS, Format, Member, Subject, SubjectIdentifier
from .token import EventToken, SetBuilder, SubjectCompatibilityMode, new_jti, new_set

__all__ = [
    "ALL_SESSIONS",
    "LEGACY_POLL_URI",
    "LEGACY_PUSH_URI",
    "MEMBERS",
    "POLL_URI",
    "PUSH_URI",
    "SPEC_VERSION_1_0",
    "Claims",
    "DeliveryMethod",
    "ErrorCode",
    "Event",
    "EventFamily",
    "EventFamilySettings",
    "EventToken",
    "EventTypes",
    "Format",
    "GenericEvent",
    "GenericEventBuilder",
    "InitiatingEntity",
    "Member",
    "Profile",
    "SetBuilder",
    "Setting",
    "Settings",
    "SettingsError",
    "SpecVersion",
    "StreamConfiguration",
    "StreamDelivery",
    "StreamEvent",
    "StreamRequest",
    "StreamRequestError",
    "StreamState",
    "StreamStatus",
    "StreamStatusValue",
    "Subject",
    "SubjectCompatibilityMode",
    "SubjectIdentifier",
    "TransmitterMetadata",
    "as_int",
    "audiences",
    "caep",
    "event_timestamp",
    "event_types",
    "events_of",
    "known_error_code",
    "new_jti",
    "new_set",
    "object_member",
    "parse_claims",
    "risc",
    "scim",
    "string_member",
    "strings",
    "subjects",
    "unicode",
    "uris",
]
