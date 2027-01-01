"""The configuration of the receiver: the keys of the Spring Boot starter and the .NET options in
kebab-case under ``easyssf.receiver``, as in the Go and Rust ports. A dataclass tree with the
defaults of the Java starter; :meth:`ReceiverConfig.from_mapping` binds it from any mapping (a
parsed YAML, TOML or JSON file) and :meth:`ReceiverConfig.validate` reports every failure at once
without changing anything. Durations are ``timedelta`` values bound from ``"30s"``, ``"24h"``,
``"1h30m"`` or a bare number of seconds; data sizes are :data:`DataSize` values bound from
``"4MB"``, ``"512KB"`` or a bare number of bytes.
"""

from __future__ import annotations

import difflib
import re
import typing
from collections.abc import Mapping
from dataclasses import dataclass, field, fields, is_dataclass
from datetime import timedelta
from typing import Any, Final, NewType, TypeVar
from urllib.parse import urlsplit

from easyssf.core import (
    DeliveryMethod,
    EventFamily,
    EventFamilySettings,
    Settings,
    SubjectCompatibilityMode,
    event_types,
)

from .errors import ConfigurationError
from .policy import starts_event_types

__all__ = [
    "CLIENT_ASSERTION",
    "CLIENT_SECRET_BASIC",
    "CLIENT_SECRET_POST",
    "CONFIGURATION_SECTION",
    "DEFAULT_EVENT_ACTIONS",
    "DEFAULT_SCIM_ATTRIBUTE_CLAIMS",
    "DEFAULT_TRANSMITTER_NAME",
    "PRIVATE_KEY_JWT",
    "PUSH_ENDPOINTS_BOTH",
    "PUSH_ENDPOINTS_PER_TRANSMITTER",
    "PUSH_ENDPOINTS_SHARED",
    "SCHEMA_ALWAYS",
    "SCHEMA_EMBEDDED",
    "SCHEMA_NEVER",
    "STREAM_MANAGEMENT_NONE",
    "STREAM_MANAGEMENT_RECEIVER",
    "TLS_CLIENT_AUTH",
    "ClientAssertionConfig",
    "DataConfig",
    "DataSize",
    "DedupConfig",
    "HttpConfig",
    "OAuth2Config",
    "PollConfig",
    "PrivateKeyJwtConfig",
    "PushConfig",
    "RateLimitConfig",
    "ReceiverConfig",
    "RetryConfig",
    "RevocationConfig",
    "SessionTerminationConfig",
    "SetValidationConfig",
    "StreamConfig",
    "TransmitterConfig",
    "default_receiver_config",
    "default_transmitter_config",
    "format_data_size",
    "format_duration",
    "parse_data_size",
    "parse_duration",
    "valid_table_prefix",
]

CONFIGURATION_SECTION: Final = "easyssf.receiver"
"""The key the settings are bound from."""
DEFAULT_TRANSMITTER_NAME: Final = "default"
"""The name of the transmitter configured at ``easyssf.receiver``."""

STREAM_MANAGEMENT_NONE: Final = "none"
"""The receiver does not touch the stream; the transmitter is configured out of band."""
STREAM_MANAGEMENT_RECEIVER: Final = "receiver"
"""The receiver reuses, updates or creates the stream it wants."""

CLIENT_SECRET_BASIC: Final = "client_secret_basic"  # noqa: S105 - the name of the method
"""Client authentication with the secret, with HTTP basic authentication (RFC 6749, section 2.3.1)."""
CLIENT_SECRET_POST: Final = "client_secret_post"  # noqa: S105 - the name of the method
"""Client authentication with the secret, in the request body."""
PRIVATE_KEY_JWT: Final = "private_key_jwt"
"""Client authentication with a JWT signed with the private key of the client (OpenID Connect
Core 1.0, section 9; RFC 7523)."""
CLIENT_ASSERTION: Final = "client_assertion"
"""Client authentication with a JWT the client is given instead of one it signs (RFC 7523, section
2.2), such as the service account token of a Kubernetes pod."""
TLS_CLIENT_AUTH: Final = "tls_client_auth"
"""Client authentication with the client certificate the HTTP client presents in the TLS
handshake, and ``client_id`` in the request body (``tls_client_auth`` or
``self_signed_tls_client_auth``, RFC 8705, section 2)."""

PUSH_ENDPOINTS_SHARED: Final = "shared"
"""One push endpoint for all transmitters. The default."""
PUSH_ENDPOINTS_PER_TRANSMITTER: Final = "per-transmitter"
"""A push endpoint for each transmitter, at a path with its name."""
PUSH_ENDPOINTS_BOTH: Final = "both"
"""The shared push endpoint and the ones per transmitter."""

SCHEMA_EMBEDDED: Final = "embedded"
"""Creates the tables only in an embedded database (SQLite), which has no migration tool of its
own. The default."""
SCHEMA_ALWAYS: Final = "always"
"""Creates a missing table and adds the columns of this release to a table of an older one."""
SCHEMA_NEVER: Final = "never"
"""Never touches the tables: the application creates them with the SQL that ships with the
stores. A missing or outdated table fails the start with the statements to run."""

DEFAULT_SCIM_ATTRIBUTE_CLAIMS: Final[tuple[tuple[str, str], ...]] = (
    ("externalId", "sub"),
    ("id", "sub"),
    ("userName", "preferred_username"),
)
"""The attributes of a ``scim`` subject and the claims of the logged-in user they are matched by
when none are configured (``session-termination.scim-attribute-claims``)."""

DataSize = NewType("DataSize", int)
"""A number of bytes, bound from ``"4MB"`` or ``"512KB"`` as Spring's ``DataSize`` and the Go
port's ``ByteSize`` read it, see :func:`parse_data_size`."""

_DEFAULT_HTTP_TIMEOUT: Final = timedelta(seconds=5)
_DEFAULT_MAX_RESPONSE_SIZE: Final = DataSize(4 << 20)  # transmitter.MAX_RESPONSE_SIZE
_DATA_SIZE_UNITS: Final = (("TB", 40), ("GB", 30), ("MB", 20), ("KB", 10), ("B", 0))
_MAX_DATA_SIZE: Final = (1 << 63) - 1
_DEFAULT_DEDUP_LEASE: Final = timedelta(seconds=60)
DEFAULT_EVENT_ACTIONS: Final[dict[str, str]] = {
    "CaepSessionRevoked": "terminate-session",
    "CaepCredentialChange": "logout-user",
}
"""What the events do that ``event-actions`` says nothing of."""

_SUPPORTED_ALGORITHMS: Final = (
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES256",
    "ES384",
    "ES512",
    "EdDSA",
)
_DEFAULT_ACCEPTED_ALGORITHMS: Final = (  # verifier.DEFAULT_ACCEPTED_ALGORITHMS
    "RS256",
    "RS384",
    "RS512",
    "PS256",
    "PS384",
    "PS512",
    "ES384",
    "ES512",
)
_CLIENT_ASSERTION_ALGORITHMS: Final = _SUPPORTED_ALGORITHMS[:9]  # RSA and ECDSA
_DURATION_UNITS: Final[dict[str, float]] = {
    "ns": 1e-9,
    "us": 1e-6,
    "µs": 1e-6,
    "μs": 1e-6,
    "ms": 1e-3,
    "s": 1.0,
    "m": 60.0,
    "h": 3600.0,
}
_DURATION_PART: Final = re.compile(r"(\d+(?:\.\d*)?|\.\d+)(ns|us|µs|μs|ms|s|m|h)")


def parse_duration(value: str | int | float | timedelta) -> timedelta:
    """A duration as Go's ``time.ParseDuration`` reads it (``"30s"``, ``"1h30m"``, ``"250ms"``,
    ``"-1.5h"``; the units ``ns``, ``us``, ``ms``, ``s``, ``m`` and ``h``), a bare number of
    seconds, or a ``timedelta`` as is.

    Raises:
        ValueError: for anything else, a ``bool`` included.
    """
    if isinstance(value, timedelta):
        return value
    if isinstance(value, bool):
        raise ValueError(f"not a duration: {value!r}")
    if isinstance(value, int | float):
        return timedelta(seconds=value)
    if not isinstance(value, str):
        raise ValueError(f"not a duration: {value!r}")
    text = value.strip()
    sign = 1
    if text[:1] in ("-", "+"):
        sign = -1 if text[0] == "-" else 1
        text = text[1:]
    if not text:
        raise ValueError(f"not a duration: {value!r}")
    if re.fullmatch(r"\d+(?:\.\d*)?|\.\d+", text):
        return timedelta(seconds=sign * float(text))
    seconds = 0.0
    position = 0
    while position < len(text):
        part = _DURATION_PART.match(text, position)
        if part is None:
            raise ValueError(f"not a duration: {value!r}")
        seconds += float(part.group(1)) * _DURATION_UNITS[part.group(2)]
        position = part.end()
    return timedelta(seconds=sign * seconds)


def parse_data_size(value: str | int) -> DataSize:
    """A data size as Spring's ``DataSize`` reads it: ``"4MB"``, ``"512KB"``, ``"1048576B"`` or a
    bare number of bytes, as text or as an integer. The units ``B``, ``KB``, ``MB``, ``GB`` and
    ``TB`` are binary multiples and case-insensitive.

    Raises:
        ValueError: for anything else, a negative size, a fraction and a ``bool`` included.
    """
    if isinstance(value, bool) or not isinstance(value, int | str):
        raise ValueError(f'not a data size such as "4MB": {value!r}')
    if isinstance(value, int):
        if not 0 <= value <= _MAX_DATA_SIZE:
            raise ValueError(f'not a data size such as "4MB": {value!r}')
        return DataSize(value)
    text = value.strip().upper()
    number, shift = text, 0
    for unit, unit_shift in _DATA_SIZE_UNITS:
        if text.endswith(unit):
            number, shift = text[: -len(unit)].strip(), unit_shift
            break
    if not number.isascii() or not number.isdigit() or int(number) > _MAX_DATA_SIZE >> shift:
        raise ValueError(f'not a data size such as "4MB": {value!r}')
    return DataSize(int(number) << shift)


def format_data_size(size: int) -> str:
    """A data size in the largest unit it is a whole multiple of: ``"4MB"``, ``"1536B"``, what
    :func:`parse_data_size` reads back."""
    for unit, shift in _DATA_SIZE_UNITS[:-1]:
        if size != 0 and size % (1 << shift) == 0:
            return f"{size >> shift}{unit}"
    return f"{size}B"


def format_duration(duration: timedelta) -> str:
    """A duration as Go's ``time.Duration`` prints it: ``"0s"``, ``"1m30s"``, ``"1h0m0s"``,
    ``"250ms"``; what :func:`parse_duration` reads back."""
    total = duration.total_seconds()
    if total == 0:
        return "0s"
    sign = "-" if total < 0 else ""
    total = abs(total)
    if total < 1:
        micros = round(total * 1_000_000)
        if micros % 1000 == 0 and micros > 0:
            return f"{sign}{micros // 1000}ms"
        return f"{sign}{micros}us" if micros > 0 else f"{sign}{round(total * 1e9)}ns"
    hours, rest = divmod(total, 3600)
    minutes, seconds = divmod(rest, 60)
    seconds_text = f"{seconds:.6f}".rstrip("0").rstrip(".") if seconds != int(seconds) else str(int(seconds))
    if hours:
        return f"{sign}{int(hours)}h{int(minutes)}m{seconds_text}s"
    if minutes:
        return f"{sign}{int(minutes)}m{seconds_text}s"
    return f"{sign}{seconds_text}s"


def valid_table_prefix(prefix: str) -> bool:
    """Whether a table prefix consists of letters, digits, ``_`` and ``.`` only."""
    return all(c.isascii() and (c.isalnum() or c in "_.") for c in prefix)


@dataclass
class PrivateKeyJwtConfig:
    """The JWT the client authenticates with at the token endpoint, with the client authentication
    method ``private-key-jwt``."""

    private_key: str = field(default="", repr=False)
    """The private key of this receiver to sign the JWT with, an RSA or EC key in PEM format: its
    location (``file:/etc/ssf/receiver.key`` or a plain path) or the PEM content itself."""
    private_key_password: str = field(default="", repr=False)
    """The password of the private key, if it is encrypted."""
    key_id: str = ""
    """The key id (``kid``) of the JWT, by which the authorization server picks the key from the
    JWK Set of the client. None is sent when not set."""
    certificate: str = ""
    """The certificate of the private key in PEM format, its location or the PEM content itself,
    for an authorization server that finds the key of the client by its certificate, Microsoft
    Entra ID for instance: the JWT names it in its ``x5t#S256`` header. A certificate that is not
    the one of the private key is refused."""
    algorithm: str = ""
    """The JWS algorithm of the JWT. When not set: ``RS256`` for an RSA key, ``ES256``, ``ES384``
    or ``ES512`` by the curve of an EC key."""
    audience: str = ""
    """The audience (``aud``) of the JWT, for an authorization server that expects its issuer
    there. The token endpoint when not set."""


@dataclass
class ClientAssertionConfig:
    """The JWT of the platform the client authenticates with at the token endpoint, with the
    client authentication method ``client-assertion``."""

    file: str = ""
    """The file that holds the JWT, such as the projected service account token of a Kubernetes
    pod. It is read for every token request. When not set, the ``client_assertion_provider`` given
    to the receiver provides the JWT."""


@dataclass
class OAuth2Config:
    """The client credentials grant for the transmitter's endpoints."""

    token_uri: str = ""
    """The token endpoint to obtain access tokens from with the client credentials grant."""
    client_id: str = ""
    """The client id of this receiver. Optional with ``client-assertion``, for an authorization
    server that tells the client by the assertion."""
    client_secret: str = field(default="", repr=False)
    """The client secret of this receiver. Not needed when it authenticates with its TLS client
    certificate (``tls-client-auth``) or a JWT (``private-key-jwt``, ``client-assertion``)."""
    scopes: list[str] = field(default_factory=list)
    """The scopes to request."""
    client_authentication_method: str = "client_secret_basic"
    """How the client authenticates at the token endpoint: ``client_secret_basic`` (also
    ``basic``, the default) or ``client_secret_post`` (also ``post``) with its secret (RFC 6749,
    section 2.3.1); ``private-key-jwt`` with a JWT signed with the key of
    ``private-key-jwt.private-key`` (``private_key_jwt``); ``client-assertion`` with a JWT of the
    platform, read from ``client-assertion.file`` or provided by the ``client_assertion_provider``
    of the receiver; or ``tls-client-auth`` with the client certificate of the
    ``httpx.AsyncClient`` given as ``http_client`` (``tls_client_auth`` and
    ``self_signed_tls_client_auth`` of RFC 8705). The names are accepted with ``-`` or ``_``."""
    private_key_jwt: PrivateKeyJwtConfig = field(default_factory=PrivateKeyJwtConfig)
    """The JWT the client authenticates with, with the method ``private-key-jwt``."""
    client_assertion: ClientAssertionConfig = field(default_factory=ClientAssertionConfig)
    """The JWT of the platform the client authenticates with, with the method ``client-assertion``."""
    expiry_safety_window: timedelta = timedelta(seconds=30)
    """How long before its expiry an access token is renewed; never more than a quarter of the
    token's lifetime."""
    additional_parameters: dict[str, str] = field(default_factory=dict)
    """Form parameters to send with the token request in addition to the grant."""

    @property
    def authenticates_with_request_body(self) -> bool | None:
        """Whether the client credentials are sent in the request body (``client_secret_post``)
        rather than with HTTP basic authentication; ``None`` for an unknown method."""
        method = self.authentication_method
        return None if method is None else method == CLIENT_SECRET_POST

    @property
    def authentication_method(self) -> str | None:
        """The configured client authentication method, one of :data:`CLIENT_SECRET_BASIC`,
        :data:`CLIENT_SECRET_POST`, :data:`PRIVATE_KEY_JWT`, :data:`CLIENT_ASSERTION` and
        :data:`TLS_CLIENT_AUTH`; ``None`` for an unknown name."""
        method = self.client_authentication_method.strip().lower().replace("-", "_")
        if method in ("", "basic", CLIENT_SECRET_BASIC):
            return CLIENT_SECRET_BASIC
        if method in ("post", CLIENT_SECRET_POST):
            return CLIENT_SECRET_POST
        if method in (PRIVATE_KEY_JWT, CLIENT_ASSERTION, TLS_CLIENT_AUTH):
            return method
        if method == "self_signed_tls_client_auth":
            return TLS_CLIENT_AUTH
        return None


@dataclass
class StreamConfig:
    """The stream at the transmitter."""

    management: str = STREAM_MANAGEMENT_NONE
    """``none`` (the default) or ``receiver``."""
    id: str = ""
    """The stream to look up, if the transmitter assigned one out of band."""
    events_requested: list[str] = field(default_factory=list)
    """The event types to request: by alias or URI, and the name of a family for all its event
    types (``caep``, ``risc``, ``scim``, or one of ``event-families`` that names event types)."""
    description: str = ""
    """The description of the stream."""
    delete_on_shutdown: bool = False
    """Deletes a stream the receiver created when it shuts down."""


@dataclass
class RateLimitConfig:
    """How the poller backs off on 429 and ``Retry-After``."""

    fallback_backoff: timedelta = timedelta(0)
    """How long to pause after a 429 without a ``Retry-After`` header; zero polls again at the
    regular interval."""
    max_backoff: timedelta = timedelta(minutes=5)
    """The longest pause a ``Retry-After`` header or the fallback can cause, 5 minutes by default."""


@dataclass
class PollConfig:
    """Poll delivery (RFC 8936)."""

    endpoint_url: str = ""
    """The poll endpoint of the stream, if the stream is not looked up or registered by the receiver."""
    auto_startup: bool = True
    """Whether polling starts with the receiver; ``True`` by default."""
    interval: timedelta = timedelta(seconds=10)
    """The time between two polls, 10 seconds by default."""
    initial_delay: timedelta = timedelta(0)
    """How long the first poll waits after the start."""
    max_events: int = 100
    """The maximum number of SETs fetched with one request, 100 by default."""
    long_polling: bool = False
    """Asks the transmitter to hold a request until SETs are available (RFC 8936, section 2.5)."""
    long_polling_hold: timedelta = timedelta(seconds=30)
    """How long the transmitter holds a request, 30 seconds by default."""
    allow_empty_response: bool = False
    """Takes an empty body and a JSON object without ``sets`` for a poll response without SETs,
    for a transmitter that answers that way against RFC 8936, section 2.3; ``False`` by default."""
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    """How the poller backs off on 429 and ``Retry-After``."""


@dataclass
class SetValidationConfig:
    """How SETs are verified."""

    accepted_algorithms: list[str] = field(default_factory=list)
    """The JWS algorithms accepted; ``RS256``, ``RS384``, ``RS512``, ``PS256``, ``PS384``,
    ``PS512``, ``ES384`` and ``ES512`` while empty
    (:data:`~easyssf.receiver.verifier.DEFAULT_ACCEPTED_ALGORITHMS`). The algorithms on 256-bit
    elliptic curves (``ES256``, ``EdDSA``) are being deprecated and accepted only when listed
    here, with a warning."""
    min_rsa_key_size: int = 2048
    """The minimum RSA key size in bits, 0 for any; 3072 where the transmitter signs with such a key."""
    require_type_header: bool = True
    """Requires the ``typ`` header of ``secevent+jwt``."""
    subject_compatibility: str = "strict"
    """``strict`` (the default) or ``legacy``."""
    clock_skew: timedelta = timedelta(minutes=1)
    """How far in the future a SET may be issued."""
    allow_any_audience: bool = False
    """Accepts SETs the transmitter issued for other receivers as well."""
    max_age: timedelta = timedelta(0)
    """How long ago a SET may have been issued (``iat``) whose events :attr:`event_max_age` says
    nothing of; 0, the default, for any age. RFC 8417 does not limit the age of a SET, and a
    transmitter delivers one again with the ``iat`` it had: a limit has to be longer than the
    transmitter keeps trying. No clock skew is added."""
    event_max_age: dict[str, timedelta] = field(default_factory=dict)
    """How old a SET with an event may be, by event type (alias or URI), by what the URIs of some
    event types start with (a name that ends with ``/`` or ``:``) or by event family (``caep``,
    ``risc``, ``scim``, ``wise``, ``ssf``). An event type comes before a namespace, the longest
    first, that before its family, and that before :attr:`max_age`; of several events in a SET
    the shortest age holds. A name that is none of these fails the start."""


@dataclass
class PushConfig:
    """Push delivery (RFC 8935)."""

    expected_auth_header: str = field(default="", repr=False)
    """The ``Authorization`` header the transmitter has to send, for example ``Bearer <secret>``.
    Recommended."""
    delivery_endpoint_url: str = ""
    """The URL under which the transmitter reaches the push endpoint of this application, for a
    stream the receiver registers."""
    endpoint_path: str = "/ssf/push"
    """Where the push endpoint is mounted, ``/ssf/push`` by default. Read at
    ``easyssf.receiver.push`` only, as it is one for the receiver."""
    endpoints: str = PUSH_ENDPOINTS_SHARED
    """Which push endpoints the receiver serves (``Receiver.push_endpoints``): ``shared`` (the
    default), one for all transmitters at the endpoint path, which the issuer of a SET tells
    apart; ``per-transmitter``, one for each transmitter at the endpoint path followed by its
    name, that only accepts the SETs and the ``Authorization`` header of that transmitter; or
    ``both``. Read at ``easyssf.receiver.push`` only."""

    @property
    def push_endpoints(self) -> str | None:
        """The configured mode, :data:`PUSH_ENDPOINTS_SHARED` if none; ``None`` for an unknown name."""
        mode = self.endpoints.strip().lower().replace("_", "-")
        if mode in ("", PUSH_ENDPOINTS_SHARED):
            return PUSH_ENDPOINTS_SHARED
        if mode in (PUSH_ENDPOINTS_PER_TRANSMITTER, PUSH_ENDPOINTS_BOTH):
            return mode
        return None


@dataclass
class TransmitterConfig:
    """The settings of one transmitter."""

    transmitter_issuer: str = ""
    """The issuer of the transmitter, the ``iss`` claim of its SETs. Required."""
    transmitter_metadata_url: str = ""
    """Where the transmitter publishes its metadata, if not at the locations derived from the issuer."""
    transmitter_jwks_url: str = ""
    """Where the transmitter publishes its keys, if not in its metadata."""
    allow_insecure_http: bool = False
    """Accepts ``http`` for the issuer and the endpoints on hosts other than loopback. For
    development only."""
    subject_issuers: list[str] = field(default_factory=list)
    """Issuers the transmitter is responsible for besides its own: its events only take effect on
    the sessions and access tokens of users of these issuers. To set when the transmitter is not
    the identity provider that issues the tokens."""
    expected_audience: str = ""
    """The audience the SETs must be addressed to, this receiver. Learned from the stream when the
    receiver registers or looks it up."""
    delivery_method: str = "push"
    """``push`` (the default) or ``poll``."""
    transmitter_access_token: str = field(default="", repr=False)
    """A fixed bearer token for the management and poll endpoints, instead of the client
    credentials grant of OAuth2."""
    oauth2: OAuth2Config = field(default_factory=OAuth2Config)
    """Obtains access tokens for the management and poll endpoints."""
    headers: dict[str, str] = field(default_factory=dict, repr=False)
    """Headers sent with every call to the transmitter besides the bearer token: an API key, a
    tenant, whatever the transmitter wants."""
    stream: StreamConfig = field(default_factory=StreamConfig)
    """The stream at the transmitter."""
    poll: PollConfig = field(default_factory=PollConfig)
    """Poll delivery."""
    set_validation: SetValidationConfig = field(default_factory=SetValidationConfig)
    """How SETs are verified."""
    push: PushConfig = field(default_factory=PushConfig)
    """Push delivery."""

    @property
    def delivery(self) -> DeliveryMethod | None:
        """The configured delivery method; ``None`` for an unknown name."""
        name = self.delivery_method.strip().lower()
        return DeliveryMethod.PUSH if name == "" else DeliveryMethod.from_name(name)

    @property
    def registers_stream(self) -> bool:
        """Whether the receiver looks the stream up or registers it, and learns the audience from it."""
        return self.stream.management == STREAM_MANAGEMENT_RECEIVER or bool(self.stream.id.strip())

    @property
    def subject_compatibility(self) -> SubjectCompatibilityMode | None:
        """The configured mode; ``None`` for an unknown name."""
        name = self.set_validation.subject_compatibility.strip().lower()
        if name in ("", "strict"):
            return SubjectCompatibilityMode.STRICT
        if name == "legacy":
            return SubjectCompatibilityMode.LEGACY
        return None

    @property
    def effective_accepted_algorithms(self) -> list[str]:
        """The accepted algorithms, the
        :data:`~easyssf.receiver.verifier.DEFAULT_ACCEPTED_ALGORITHMS` while none are configured."""
        return list(self.set_validation.accepted_algorithms) or list(_DEFAULT_ACCEPTED_ALGORITHMS)

    def validate(
        self,
        name: str = DEFAULT_TRANSMITTER_NAME,
        event_aliases: Mapping[str, str] | None = None,
        event_families: Mapping[str, str | EventFamilySettings] | None = None,
    ) -> list[str]:
        """Checks the settings of the transmitter named ``name``. Returns what is wrong, empty if
        the settings are usable. ``event_aliases`` and ``event_families`` are the ones the
        receiver is configured with, which are not registered yet when the configuration is
        validated."""
        prefix = _prefix(name)
        failures: list[str] = []
        if not self.transmitter_issuer.strip():
            return [prefix + "transmitter-issuer: The issuer of the SSF transmitter must be configured"]
        issuer_failure = _check_issuer(self.transmitter_issuer, self.allow_insecure_http)
        if issuer_failure:
            failures.append(prefix + "transmitter-issuer: " + issuer_failure)
        for key, value, description in (
            ("transmitter-metadata-url", self.transmitter_metadata_url, "transmitter metadata URL"),
            ("transmitter-jwks-url", self.transmitter_jwks_url, "the JWK Set URL"),
            ("oauth2.token-uri", self.oauth2.token_uri, "the token endpoint"),
            ("poll.endpoint-url", self.poll.endpoint_url, "the poll endpoint"),
        ):
            if not value:
                continue
            endpoint_failure = _check_endpoint(value, description, self.allow_insecure_http)
            if endpoint_failure:
                failures.append(prefix + key + ": " + endpoint_failure)
        for algorithm in self.effective_accepted_algorithms:
            if algorithm.strip() not in _SUPPORTED_ALGORITHMS:
                failures.append(
                    prefix + "set-validation.accepted-algorithms: Not an asymmetric signature algorithm: " + algorithm
                )
        delivery = self.delivery
        if delivery is None:
            failures.append(prefix + "delivery-method: must be push or poll")
        if self.subject_compatibility is None:
            failures.append(prefix + "set-validation.subject-compatibility: must be strict or legacy")
        if self.set_validation.max_age < timedelta(0):
            failures.append(prefix + "set-validation.max-age: must not be negative, 0 for any age")
        for max_age_name, max_age in self.set_validation.event_max_age.items():
            key = f"{prefix}set-validation.event-max-age.{max_age_name}: "
            if max_age <= timedelta(0):
                failures.append(key + "must be positive")
            if not _names_events(max_age_name, event_aliases or {}, event_families or {}):
                # a limit for nothing, without anybody noticing
                failures.append(
                    key + "is no event type: not the URI of one, no alias, no family (caep, risc, scim, ssf or a "
                    "registered one) and not what URIs start with, which begins with a scheme and ends in / or :"
                )
        for requested in self.stream.events_requested:
            if not _names_events_requested(requested, event_aliases or {}, event_families or {}):
                # a misspelled alias would be asked of the transmitter as an event type that is
                # no URI (RFC 8417, section 2.2)
                failures.append(
                    f"{prefix}stream.events-requested: {requested!r} is no event type: neither the URI of one, "
                    "nor an alias, nor a family"
                )
            elif not _has_event_types(requested, event_aliases or {}, event_families or {}):
                failures.append(
                    f"{prefix}stream.events-requested: the event family {requested} has no event types that are "
                    "known by name, name them with the family (event-families.<name>.event-types)"
                )
        if (
            not self.expected_audience.strip()
            and not self.registers_stream
            and not self.set_validation.allow_any_audience
        ):
            failures.append(
                f"{prefix}expected-audience: The audience of the SETs must be known: set {prefix}expected-audience, "
                f'or let the receiver look the stream up ({prefix}stream.management = "receiver" or '
                f"{prefix}stream.id), "
                f"or set {prefix}set-validation.allow-any-audience = true to accept SETs the transmitter issued for "
                "other receivers as well"
            )
        method = self.oauth2.authentication_method
        if method is None:
            failures.append(
                prefix + "oauth2.client-authentication-method: must be client_secret_basic, client_secret_post, "
                "private-key-jwt, client-assertion or tls-client-auth"
            )
        for key, value in (
            ("oauth2.token-uri", self.oauth2.token_uri),
            ("poll.endpoint-url", self.poll.endpoint_url),
            ("push.delivery-endpoint-url", self.push.delivery_endpoint_url),
        ):
            if value and not _is_absolute(value):
                failures.append(f"{prefix}{key}: must be an absolute URI with a host: {value}")
        if not self.transmitter_access_token.strip() and self.oauth2.token_uri and method is not None:
            # RFC 8705, section 2: the certificate of the HTTP client authenticates; RFC 7523,
            # section 2.2: a JWT does, which may tell the client as well. No secret in either case.
            needs_id = method != CLIENT_ASSERTION
            needs_secret = method in (CLIENT_SECRET_BASIC, CLIENT_SECRET_POST)
            if (needs_id and not self.oauth2.client_id.strip()) or (
                needs_secret and not self.oauth2.client_secret.strip()
            ):
                failures.append(
                    f"{prefix}oauth2.client-id: {prefix}oauth2.client-id and {prefix}oauth2.client-secret are "
                    f"required to obtain access tokens from {prefix}oauth2.token-uri (no secret with "
                    f"{prefix}oauth2.client-authentication-method = tls-client-auth, private-key-jwt or "
                    "client-assertion)"
                )
            if method == PRIVATE_KEY_JWT:
                if not self.oauth2.private_key_jwt.private_key.strip():
                    failures.append(
                        f"{prefix}oauth2.private-key-jwt.private-key: The private key to sign the client assertion "
                        f"with is required for {prefix}oauth2.client-authentication-method = private-key-jwt"
                    )
                algorithm = self.oauth2.private_key_jwt.algorithm.strip()
                if algorithm and algorithm not in _CLIENT_ASSERTION_ALGORITHMS:
                    failures.append(
                        prefix
                        + "oauth2.private-key-jwt.algorithm: Not an RSA or ECDSA signature algorithm: "
                        + algorithm
                    )
        if (
            self.stream.management == STREAM_MANAGEMENT_RECEIVER
            and delivery is DeliveryMethod.PUSH
            and not self.push.delivery_endpoint_url
        ):
            failures.append(
                prefix + "push.delivery-endpoint-url: A stream managed by the receiver needs the URL under which the "
                "transmitter reaches the push endpoint of this application"
            )
        if delivery is DeliveryMethod.POLL:
            if not self.poll.endpoint_url and not self.registers_stream:
                failures.append(
                    f"{prefix}poll.endpoint-url: POLL delivery needs the poll endpoint of the stream: set "
                    f'{prefix}poll.endpoint-url, {prefix}stream.id or {prefix}stream.management = "receiver"'
                )
            if (
                self.poll.interval <= timedelta(0)
                or self.poll.max_events < 1
                or self.poll.rate_limit.max_backoff <= timedelta(0)
                or (self.poll.long_polling and self.poll.long_polling_hold <= timedelta(0))
            ):
                failures.append(
                    prefix + "poll: interval, long-polling-hold and rate-limit.max-backoff must be positive, "
                    "max-events at least 1"
                )
        return failures


@dataclass
class RetryConfig:
    """The retries of calls to the transmitter, see ``RetryOptions``."""

    max_retries: int = 2
    """How many times a failed call is tried again, 2 by default; 0 never."""
    initial_backoff: timedelta = timedelta(milliseconds=250)
    """The delay before the first retry, a quarter of a second by default; it doubles with every retry."""
    max_backoff: timedelta = timedelta(seconds=5)
    """The longest delay between two tries, also for a ``Retry-After`` header, 5 seconds by default."""


@dataclass
class HttpConfig:
    """The calls to the transmitter."""

    timeout: timedelta = _DEFAULT_HTTP_TIMEOUT
    """How long a call to the transmitter waits for its response, 5 seconds by default. A long poll
    waits for its hold time plus a margin regardless."""
    user_agent: str = ""
    """The ``User-Agent`` header to send with calls to the transmitter; the one of httpx when empty."""
    max_response_size: DataSize = _DEFAULT_MAX_RESPONSE_SIZE
    """The largest response body accepted from the transmitter, 4MB by default; a larger response
    fails the call as if the transmitter were unavailable instead of being buffered. Metadata, JWK
    Sets, stream configurations and poll responses stay far below it."""
    retry: RetryConfig = field(default_factory=RetryConfig)
    """How a management, metadata or JWK Set call that fails with a connection error or 408, 429,
    500, 502, 503 or 504 is tried again. Poll requests are not retried, the poller has its interval."""


@dataclass
class DedupConfig:
    """The de-duplication of SETs by ``jti``."""

    enabled: bool = True
    """Whether SETs that were already processed are skipped."""
    capacity: int = 10_000
    """The number of SET identifiers the in-memory store remembers."""
    retention: timedelta = timedelta(days=7)
    """How long a durable store remembers a processed SET, 7 days by default. Has to cover the time
    the transmitter keeps trying to deliver a SET."""
    lease: timedelta = _DEFAULT_DEDUP_LEASE
    """How long a SET counts as being handled by the instance that claimed it without renewing the
    claim, which it does every third of this time while its handlers run."""


@dataclass
class RevocationConfig:
    """The revocation of tokens and sessions by security events."""

    enabled: bool = True
    """Whether revocations are recorded."""
    session_event_types: list[str] = field(default_factory=list)
    """The event types (alias or URI) that revoke the session they name, or all tokens of the user
    issued up to the event if they name none; ``CaepSessionRevoked`` when empty."""
    user_event_types: list[str] = field(default_factory=list)
    """The event types (alias or URI) that revoke all tokens of the user they name; none by default."""
    ttl: timedelta = timedelta(hours=24)
    """How long a revocation is remembered, at least the maximum lifetime of the access tokens and
    sessions it guards; 24 hours by default."""


@dataclass
class SessionTerminationConfig:
    """The termination of server-side sessions by security events, through the
    ``SessionTerminator`` given to the receiver. Without one, nothing is terminated."""

    enabled: bool = True
    """Whether local sessions are terminated when a matching event is received and a session
    terminator is given."""
    session_event_types: list[str] = field(default_factory=list)
    """Deprecated, removed in 0.11.0: use ``event-actions``. The event types (alias or URI) that
    terminate the sessions identified by the event's subject (session id and / or user); if set,
    it replaces the events mapped to ``terminate-session``. An event that logs the user out, by
    ``user-event-types`` or by its default, keeps doing that."""
    user_event_types: list[str] = field(default_factory=list)
    """Deprecated, removed in 0.11.0: use ``event-actions``. The event types (alias or URI) that
    terminate all sessions of the user identified by the event's subject; if set, it replaces the
    events mapped to ``logout-user``."""
    scim_attribute_claims: dict[str, str] = field(default_factory=dict)
    """The attributes of the ``scim`` subject of a SCIM Event (RFC 9967) and the claim of the
    logged-in user each is compared with, e.g. ``externalId: sub``;
    :data:`DEFAULT_SCIM_ATTRIBUTE_CLAIMS` when empty."""

    @property
    def effective_scim_attribute_claims(self) -> list[tuple[str, str]]:
        """The attribute-claim pairs a ``scim`` subject is matched by: the configured ones, sorted
        by attribute, or :data:`DEFAULT_SCIM_ATTRIBUTE_CLAIMS` if none are configured."""
        if not self.scim_attribute_claims:
            return list(DEFAULT_SCIM_ATTRIBUTE_CLAIMS)
        return sorted(self.scim_attribute_claims.items())


@dataclass
class DataConfig:
    """The database stores of ``easyssf-receiver-sqlalchemy``, which keep processed SETs,
    revocations and the acknowledgements a poller owes in the database of the application, shared
    by all its instances."""

    enabled: bool = True
    """Whether the database stores are used. ``False`` keeps the state of the receiver in memory
    although the stores were added, for example in a test environment."""
    initialize_schema: str = SCHEMA_EMBEDDED
    """When to create the tables if they do not exist: ``embedded`` (the default), ``always`` or
    ``never``."""
    table_prefix: str = "EASYSSF_"
    """The prefix of the names of the tables, ``EASYSSF_`` by default. Letters, digits, ``_`` and
    ``.`` (for a schema) only."""
    cleanup_interval: timedelta = timedelta(minutes=15)
    """How often expired rows are purged. The stores also purge when they are written to; zero
    turns the periodic cleanup off. 15 minutes by default."""
    ack_retention: timedelta = timedelta(days=7)
    """How long the store keeps an acknowledgement a polling receiver owes its transmitter if no
    poll request manages to deliver it. 7 days by default."""
    ack_delete_batch_size: int = 100
    """How many acknowledgements one ``DELETE`` of the store removes at once; databases limit the
    parameters of a statement. 100 by default."""

    @property
    def schema_initialization(self) -> str | None:
        """The configured mode; ``None`` for an unknown name."""
        mode = self.initialize_schema.strip().lower()
        if mode in ("", SCHEMA_EMBEDDED):
            return SCHEMA_EMBEDDED
        if mode in (SCHEMA_ALWAYS, SCHEMA_NEVER):
            return mode
        return None


@dataclass
class ReceiverConfig(TransmitterConfig):
    """The configuration of the receiver, bound from ``easyssf.receiver``. The settings of the
    default transmitter sit directly under it (the inherited fields), further transmitters under
    ``transmitters``."""

    enabled: bool = True
    """Whether the SSF receiver is enabled."""
    event_families: dict[str, str | EventFamilySettings] = field(default_factory=dict)
    """Families of event types of the application, or of a profile that is still a draft, by
    their name: ``namespace`` is what the URIs of their event types begin with, ``event-types``
    are its event types, each by what follows the namespace (``workload-disabled``), which get an
    alias, the name of the family and their own in Pascal case (``WiseWorkloadDisabled``). The
    namespace alone may be the value of the family:
    ``wise = https://schemas.openid.net/secevent/wise/event-type/``. A family is named where a
    setting names one, ``set-validation.event-max-age.wise``, and for all its event types in
    ``stream.events-requested``. A name or a namespace that another family has is refused, and a
    name is a family or an alias of an event type, never both."""
    event_aliases: dict[str, str] = field(default_factory=dict)
    """Aliases for event type URIs, e.g. ``AcmeLogin = https://events.acme.example/login``, usable
    wherever an event type is named. They add to the built-in aliases and cannot redefine one."""
    event_actions: dict[str, str] = field(default_factory=dict)
    """What an event does, by event type (alias or URI; an alias is found whatever its case is):
    to the local sessions of an application that gave the receiver a ``SessionTerminator``,
    ``terminate-session`` (the session it names, or all sessions of the user if it names none),
    ``logout-user`` (the session it names, if any, and all sessions of the user) or
    ``require-authentication`` (the login is taken out of the session, which stays); in any
    application ``log``, ``ignore``, or the name of an
    :class:`~easyssf.receiver.action.EventAction` given to the receiver. Entries add to the
    defaults, :data:`DEFAULT_EVENT_ACTIONS`. A key that is no event type fails the start."""
    understood_subject_members: list[str] = field(default_factory=list)
    """The members of a complex subject the application interprets. A SET with a member a
    transmitter declared critical (``critical_subject_members``) that is not listed here is
    rejected. Empty, the default, means the members ``Subject`` gives access to."""
    transmitters: dict[str, TransmitterConfig] = field(default_factory=dict)
    """Further transmitters by name, each with the settings of a transmitter. The settings at
    ``easyssf.receiver`` configure the transmitter named ``default``."""
    http: HttpConfig = field(default_factory=HttpConfig)
    """Outbound HTTP calls to the transmitter."""
    dedup: DedupConfig = field(default_factory=DedupConfig)
    """The de-duplication of SETs by ``jti``."""
    revocation: RevocationConfig = field(default_factory=RevocationConfig)
    """The revocation of access tokens and sessions by security events."""
    session_termination: SessionTerminationConfig = field(default_factory=SessionTerminationConfig)
    """The termination of server-side sessions by security events."""
    data: DataConfig = field(default_factory=DataConfig)
    """The database stores, when the application uses them."""
    binding_failures: list[str] = field(default_factory=list, repr=False, compare=False, metadata={"internal": True})
    """What :meth:`from_mapping` could not bind, a value of the wrong type or a key it does not
    know, reported by :meth:`validate`; empty for a configuration built in code."""

    @property
    def settings(self) -> Settings:
        """What the application settles once for all of easyssf in it, the families and aliases
        of event types: registered for the process when the receiver is built, so they are there
        for a transmitter in the same application as well."""
        return Settings(dict(self.event_families), dict(self.event_aliases))

    def configured_aliases(self) -> dict[str, str]:
        """The aliases the configuration makes, which are not registered yet when it is
        validated: ``event-aliases``, and the ones the event types of ``event-families`` get.
        An event type that would be refused is left out; :meth:`validate` reports it."""
        aliases = dict(self.event_aliases)
        for name, family in self.settings.event_families.items():
            for event_type in family.event_types:
                try:
                    alias, uri = event_types.check_family_event_type(name, family.namespace, event_type)
                except ValueError:
                    continue
                aliases.setdefault(alias, uri)
        return aliases

    def resolved_event_actions(self) -> dict[str, str]:
        """What each event type does: the name of the action by event type URI, the
        :data:`DEFAULT_EVENT_ACTIONS` with what ``event-actions`` says for itself, and with the
        deprecated lists of ``session-termination``, each of which replaces the events mapped to
        its action when it is set. No entry for ``ignore``. Reads the aliases as they are
        registered, so the receiver calls it once the ``event-aliases`` are.

        Raises:
            UnknownEventTypeError: a key of ``event-actions`` is no event type.
        """
        from .action import IGNORE, LOGOUT_USER, TERMINATE_SESSION, resolve_action_names

        resolved = resolve_action_names({**DEFAULT_EVENT_ACTIONS, **self.event_actions})
        user_event_types = self.session_termination.user_event_types
        if user_event_types:
            resolved = {uri: action for uri, action in resolved.items() if action != LOGOUT_USER}
            for event_type in user_event_types:
                resolved[event_types.resolve(event_type)] = LOGOUT_USER
        session_event_types = self.session_termination.session_event_types
        if session_event_types:
            resolved = {uri: action for uri, action in resolved.items() if action != TERMINATE_SESSION}
            # an event type of both lists did both until 0.9.0, which ended all sessions of the
            # user: the list of sessions does not take that away from an event that logs the
            # user out, by a list or by its default
            for event_type in session_event_types:
                uri = event_types.resolve(event_type)
                if resolved.get(uri) != LOGOUT_USER:
                    resolved[uri] = TERMINATE_SESSION
        return {uri: action for uri, action in resolved.items() if action != IGNORE}

    @classmethod
    def from_mapping(cls, mapping: Mapping[str, Any], *, strict: bool = True) -> ReceiverConfig:
        """Binds the configuration from the mapping under ``easyssf.receiver`` of a parsed YAML,
        TOML or JSON file: kebab-case keys (snake_case is accepted too), nested mappings for the
        sections, durations as ``"30s"``, ``"24h"`` or seconds. Nothing is raised here: a value
        of the wrong type keeps the default, and it is reported by :meth:`validate` with its key.

        Args:
            mapping: the settings under ``easyssf.receiver``.
            strict: whether a key the configuration does not know is a failure too, as a typo in
                ``push.expected-auth-header`` would otherwise leave the push endpoint without the
                header it expects; :meth:`validate` reports it with the key it resembles. ``False``
                ignores unknown keys, as the Spring Boot, .NET and Go bindings do, for a mapping
                that carries settings of other software.
        """
        failures: list[str] = []
        config = _bind(cls, mapping, CONFIGURATION_SECTION, failures, strict)
        config.binding_failures = failures
        return config

    def to_mapping(self) -> dict[str, Any]:
        """The configuration as a mapping with kebab-case keys and durations as strings, what
        :meth:`from_mapping` reads back."""
        return _unbind(self)

    def all_transmitters(self) -> dict[str, TransmitterConfig]:
        """The transmitters by name: ``default`` for the settings at ``easyssf.receiver``, if it
        names an issuer, and the ones under ``transmitters``; ``default`` first."""
        all_transmitters: dict[str, TransmitterConfig] = {}
        if self.transmitter_issuer.strip():
            all_transmitters[DEFAULT_TRANSMITTER_NAME] = self.default_transmitter()
        all_transmitters.update(self.transmitters)
        return all_transmitters

    def default_transmitter(self) -> TransmitterConfig:
        """The settings at ``easyssf.receiver`` as a :class:`TransmitterConfig`, the transmitter
        named ``default``; a shallow copy, the sections are shared."""
        return TransmitterConfig(**{f.name: getattr(self, f.name) for f in fields(TransmitterConfig)})

    def transmitter_names(self) -> list[str]:
        """The names of the configured transmitters, sorted, ``default`` first."""
        all_transmitters = self.all_transmitters()
        names = sorted(name for name in all_transmitters if name != DEFAULT_TRANSMITTER_NAME)
        if DEFAULT_TRANSMITTER_NAME in all_transmitters:
            names.insert(0, DEFAULT_TRANSMITTER_NAME)
        return names

    def validate(
        self,
        name: str = DEFAULT_TRANSMITTER_NAME,
        event_aliases: Mapping[str, str] | None = None,
        event_families: Mapping[str, str | EventFamilySettings] | None = None,
    ) -> list[str]:
        """Checks the configuration the way the receiver does when it builds its parts and raises
        everything that is wrong at once. Pure: registers no alias, changes nothing.

        Args:
            name: unused, the signature of :meth:`TransmitterConfig.validate`; the default
                transmitter is checked under its own name.
            event_aliases: unused as well, the aliases are the ``event_aliases`` of this
                configuration.
            event_families: unused as well, the families are the ``event_families`` of this
                configuration.

        Raises:
            ConfigurationError: with every failure, each prefixed with the key of the setting.
        """
        failures = list(self.binding_failures)
        if not self.enabled:
            if failures:
                raise ConfigurationError(failures)
            return []
        transmitters = self.all_transmitters()
        if not transmitters:
            failures.append(
                f"{CONFIGURATION_SECTION}.transmitter-issuer: The issuer of the SSF transmitter must be configured, "
                f"or transmitters under {CONFIGURATION_SECTION}.transmitters. Set {CONFIGURATION_SECTION}.enabled = "
                "false to switch the receiver off"
            )
        if DEFAULT_TRANSMITTER_NAME in self.transmitters and self.transmitter_issuer.strip():
            failures.append(
                f"{CONFIGURATION_SECTION}.transmitters.{DEFAULT_TRANSMITTER_NAME}: The transmitter named "
                f"'{DEFAULT_TRANSMITTER_NAME}' is the one configured at {CONFIGURATION_SECTION}, it cannot be "
                f"configured under {CONFIGURATION_SECTION}.transmitters as well"
            )
        by_issuer: dict[str, str] = {}
        configured_aliases = self.configured_aliases()
        for transmitter_name in self.transmitter_names():
            transmitter = transmitters[transmitter_name]
            if not transmitter_name.strip():
                failures.append(
                    f"{CONFIGURATION_SECTION}.transmitters: A transmitter under {CONFIGURATION_SECTION}.transmitters "
                    "needs a name"
                )
            failures.extend(transmitter.validate(transmitter_name, configured_aliases, self.event_families))
            issuer = transmitter.transmitter_issuer.strip()
            if issuer:
                if issuer in by_issuer:
                    failures.append(
                        f"{CONFIGURATION_SECTION}.transmitters: The transmitters '{transmitter_name}' and "
                        f"'{by_issuer[issuer]}' have the same issuer {issuer}"
                    )
                by_issuer[issuer] = transmitter_name
        path = self.push.endpoint_path
        if not path.strip() or not path.startswith("/"):
            failures.append(
                f"{CONFIGURATION_SECTION}.push.endpoint-path: The path of the push endpoint must start with '/' "
                f"(value: '{path}')"
            )
        if self.push.push_endpoints is None:
            failures.append(
                f"{CONFIGURATION_SECTION}.push.endpoints: must be shared, per-transmitter or both "
                f"(value: '{self.push.endpoints}')"
            )
        for refused in self.settings.check():
            failures.append(f"{CONFIGURATION_SECTION}.{refused.setting.value}.{refused.name}: {refused}")
        for event_type in self.event_actions:
            if not _names_event_type(event_type, configured_aliases):
                # a mapping for nothing, without anybody noticing
                failures.append(
                    f"{CONFIGURATION_SECTION}.event-actions.{event_type}: is no event type: neither the URI of one "
                    "nor an alias"
                )
        if self.http.timeout <= timedelta(0):
            failures.append(f"{CONFIGURATION_SECTION}.http.timeout: must be positive")
        if self.http.max_response_size <= 0:
            failures.append(f"{CONFIGURATION_SECTION}.http.max-response-size: must be positive")
        retry = self.http.retry
        if retry.max_retries < 0 or retry.initial_backoff < timedelta(0) or retry.max_backoff < timedelta(0):
            failures.append(
                f"{CONFIGURATION_SECTION}.http.retry: max-retries, initial-backoff and max-backoff must not be negative"
            )
        if self.dedup.enabled and (
            self.dedup.capacity < 1 or self.dedup.lease <= timedelta(0) or self.dedup.retention <= timedelta(0)
        ):
            failures.append(f"{CONFIGURATION_SECTION}.dedup: capacity must be at least 1, lease and retention positive")
        if self.revocation.enabled and self.revocation.ttl <= timedelta(0):
            failures.append(f"{CONFIGURATION_SECTION}.revocation.ttl: must be positive")
        if not valid_table_prefix(self.data.table_prefix):
            failures.append(
                f"{CONFIGURATION_SECTION}.data.table-prefix: may only consist of letters, digits, '_' and '.' "
                f"(value: '{self.data.table_prefix}')"
            )
        if self.data.schema_initialization is None:
            failures.append(f"{CONFIGURATION_SECTION}.data.initialize-schema: must be embedded, always or never")
        if self.data.ack_retention <= timedelta(0) or self.data.ack_delete_batch_size < 1:
            failures.append(f"{CONFIGURATION_SECTION}.data: ack-retention and ack-delete-batch-size must be positive")
        if failures:
            raise ConfigurationError(failures)
        return []


def default_transmitter_config() -> TransmitterConfig:
    """The defaults of a transmitter, the ones of the Java starter."""
    return TransmitterConfig()


def default_receiver_config() -> ReceiverConfig:
    """The defaults of the receiver."""
    return ReceiverConfig()


def _prefix(name: str) -> str:
    if name == DEFAULT_TRANSMITTER_NAME:
        return CONFIGURATION_SECTION + "."
    return f"{CONFIGURATION_SECTION}.transmitters.{name}."


def _is_absolute(value: str) -> bool:
    try:
        parts = urlsplit(value)
    except ValueError:
        return False
    return bool(parts.scheme) and bool(parts.netloc)


def _check_issuer(issuer: str, allow_insecure_http: bool) -> str:
    """What is wrong with the issuer of a transmitter, ``""`` if nothing: the
    :class:`~easyssf.receiver.transmitter.UriPolicy` requires https and an issuer without query or
    fragment; loopback hosts may use http."""
    from .transmitter import UriPolicy, UriPolicyError  # the transmitter module builds on this one

    try:
        UriPolicy(allow_insecure_http=allow_insecure_http).check_issuer(issuer)
    except UriPolicyError as error:
        return str(error)
    return ""


def _check_endpoint(value: str, description: str, allow_insecure_http: bool) -> str:
    """What is wrong with an endpoint of the transmitter, ``""`` if nothing, per the
    :class:`~easyssf.receiver.transmitter.UriPolicy`."""
    from .transmitter import UriPolicy, UriPolicyError  # the transmitter module builds on this one

    try:
        UriPolicy(allow_insecure_http=allow_insecure_http).check_endpoint(value, description)
    except UriPolicyError as error:
        return str(error)
    return ""


def _names_events_requested(
    name: str, event_aliases: Mapping[str, str], event_families: Mapping[str, str | EventFamilySettings]
) -> bool:
    """Whether what ``events-requested`` names is an event type by URI or by alias in any case,
    or a family, those of the configuration included."""
    if EventFamily.named(name) is not None or any(family.casefold() == name.casefold() for family in event_families):
        return True
    return _names_event_type(name, event_aliases)


def _has_event_types(
    name: str, event_aliases: Mapping[str, str], event_families: Mapping[str, str | EventFamilySettings]
) -> bool:
    """Whether what ``events-requested`` names is something to ask for: anything but a family
    without event types known by name, of the configuration, which is not registered yet when
    the configuration is validated, or registered."""
    folded = name.casefold()
    for family_name, family in event_families.items():
        if family_name.casefold() == folded:
            namespace = family.namespace if isinstance(family, EventFamilySettings) else family
            if any(uri.startswith(namespace) for uri in event_aliases.values()):
                return True
    registered = EventFamily.named(name)
    if registered is not None:
        return bool(event_types.of_family(registered))
    return not any(family_name.casefold() == folded for family_name in event_families)


def _names_events(
    name: str, event_aliases: Mapping[str, str], event_families: Mapping[str, str | EventFamilySettings]
) -> bool:
    """Whether a key of ``event-max-age`` names something: a family, what URIs start with, or an
    event type by URI or by alias in any case, an alias of the configuration included, which is
    not registered yet when the configuration is validated."""
    if EventFamily.named(name) is not None:
        return True
    if name.endswith(("/", ":")):
        return starts_event_types(name)
    if any(family.casefold() == name.casefold() for family in event_families):
        return True
    return _names_event_type(name, event_aliases)


def _names_event_type(name: str, event_aliases: Mapping[str, str]) -> bool:
    """Whether a name is an event type by URI or by alias in any case, an alias of the
    configuration included."""
    if event_types.resolve_name(name) is not None:
        return True
    return sum(1 for alias in event_aliases if alias.lower() == name.lower()) == 1


# -- binding ------------------------------------------------------------------------------------------

_T = TypeVar("_T")


def _bind(cls: type[_T], mapping: Mapping[str, Any], prefix: str, failures: list[str], strict: bool) -> _T:
    """A dataclass bound from the mapping: every field from the kebab-case (or snake_case) key of
    its name, the defaults where the mapping has no value, a failure where it has one of the wrong
    type and, when strict, where it has a key that is no field."""
    values = {str(key).replace("_", "-"): value for key, value in mapping.items()}
    hints = typing.get_type_hints(cls)
    known = [f.name.replace("_", "-") for f in fields(cls) if not f.metadata.get("internal")]  # type: ignore[arg-type]
    if strict:
        for key in values:
            if key not in known:
                failures.append(f"{prefix}.{key}: unknown setting{_did_you_mean(key, known)}")
    arguments: dict[str, Any] = {}
    for f in fields(cls):  # type: ignore[arg-type]
        if f.metadata.get("internal"):
            continue
        key = f.name.replace("_", "-")
        if key not in values or values[key] is None:
            continue
        bound = _bind_value(hints[f.name], values[key], f"{prefix}.{key}", failures, strict)
        if bound is not _UNBOUND:
            arguments[f.name] = bound
    return cls(**arguments)


def _did_you_mean(key: str, known: list[str]) -> str:
    """``", did you mean 'expected-auth-header'?"`` for the known key the given one resembles,
    ``""`` when none does."""
    matches = difflib.get_close_matches(key, known, n=1, cutoff=0.6)
    return f", did you mean '{matches[0]}'?" if matches else ""


_UNBOUND: Final = object()


def _bind_value(hint: Any, value: Any, key: str, failures: list[str], strict: bool) -> Any:
    origin = typing.get_origin(hint)
    if hint is bool:
        if isinstance(value, bool):
            return value
        failures.append(f"{key}: must be true or false (value: {value!r})")
    elif hint is int:
        if isinstance(value, int) and not isinstance(value, bool):
            return value
        failures.append(f"{key}: must be an integer (value: {value!r})")
    elif hint is str:
        if isinstance(value, str):
            return value
        failures.append(f"{key}: must be a string (value: {value!r})")
    elif hint is DataSize:
        try:
            return parse_data_size(value)
        except ValueError:
            failures.append(
                f'{key}: must be a data size such as "4MB", "512KB" or a number of bytes (value: {value!r})'
            )
    elif hint is timedelta:
        try:
            return parse_duration(value)
        except (ValueError, TypeError):
            failures.append(f'{key}: must be a duration such as "30s", "24h" or a number of seconds (value: {value!r})')
    elif origin is list:
        if isinstance(value, list | tuple) and all(isinstance(element, str) for element in value):
            return list(value)
        failures.append(f"{key}: must be a list of strings (value: {value!r})")
    elif origin is dict:
        value_type = typing.get_args(hint)[1]
        if not isinstance(value, Mapping):
            failures.append(f"{key}: must be a mapping (value: {value!r})")
        elif value_type == str | EventFamilySettings:
            return _bind_families(value, key, failures, strict)
        elif value_type is str:
            if all(isinstance(element, str) for element in value.values()):
                return {str(name): element for name, element in value.items()}
            failures.append(f"{key}: must be a mapping of strings (value: {value!r})")
        elif value_type is timedelta:
            durations: dict[str, timedelta] = {}
            for name, element in value.items():
                try:
                    durations[str(name)] = parse_duration(element)
                except (ValueError, TypeError):
                    failures.append(
                        f'{key}.{name}: must be a duration such as "30s", "24h" or a number of seconds '
                        f"(value: {element!r})"
                    )
            return durations
        else:
            bound: dict[str, Any] = {}
            for name, element in value.items():
                if isinstance(element, Mapping):
                    bound[str(name)] = _bind(value_type, element, f"{key}.{name}", failures, strict)
                else:
                    failures.append(f"{key}.{name}: must be a mapping (value: {element!r})")
            return bound
    elif isinstance(hint, type) and is_dataclass(hint):
        if isinstance(value, Mapping):
            return _bind(hint, value, key, failures, strict)
        failures.append(f"{key}: must be a mapping (value: {value!r})")
    else:  # pragma: no cover - every field type is handled above
        raise TypeError(f"unsupported field type {hint!r}")
    return _UNBOUND


def _bind_families(
    value: Mapping[Any, Any], key: str, failures: list[str], strict: bool
) -> dict[str, str | EventFamilySettings]:
    """The families of ``event-families``: each its namespace as text, or a mapping with
    ``namespace`` and ``event-types``."""
    families: dict[str, str | EventFamilySettings] = {}
    for name, element in value.items():
        if isinstance(element, str):
            families[str(name)] = element
            continue
        if not isinstance(element, Mapping):
            failures.append(f"{key}.{name}: must be a namespace or a mapping with one (value: {element!r})")
            continue
        members = {str(member).replace("_", "-"): member_value for member, member_value in element.items()}
        if strict:
            known = ["namespace", "event-types"]
            for member in members:
                if member not in known:
                    failures.append(f"{key}.{name}.{member}: unknown setting{_did_you_mean(member, known)}")
        namespace = members.get("namespace")
        named = members.get("event-types")
        if not isinstance(namespace, str):
            failures.append(f"{key}.{name}.namespace: must be a string (value: {namespace!r})")
        elif named is None:
            families[str(name)] = EventFamilySettings(namespace)
        elif isinstance(named, list | tuple) and all(isinstance(event_type, str) for event_type in named):
            families[str(name)] = EventFamilySettings(namespace, tuple(named))
        else:
            failures.append(f"{key}.{name}.event-types: must be a list of strings (value: {named!r})")
    return families


def _unbind(config: Any) -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for f in fields(config):
        if f.metadata.get("internal"):
            continue
        mapping[f.name.replace("_", "-")] = _unbind_value(getattr(config, f.name))
    return mapping


def _unbind_value(value: Any) -> Any:
    if isinstance(value, timedelta):
        return format_duration(value)
    if isinstance(value, EventFamilySettings):
        return {"namespace": value.namespace, "event-types": list(value.event_types)}
    if is_dataclass(value) and not isinstance(value, type):
        return _unbind(value)
    if isinstance(value, dict):
        return {name: _unbind_value(element) for name, element in value.items()}
    if isinstance(value, list):
        return list(value)
    return value
