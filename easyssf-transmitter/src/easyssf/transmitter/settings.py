"""What makes one transmitter differ from another, and where it may call out.

A transmitter is one issuer. :class:`TransmitterSettings` are its issuer, the events it supports,
the delivery methods it offers, which subjects a stream gets by default and the audience of its
SETs; both the metadata it publishes and how it behaves follow from them. The port of
``SsfTransmitterSettings`` and ``SsfPushEndpointPolicy`` of the Java proof of concept.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Final
from urllib.parse import urlsplit

from easyssf.core import DeliveryMethod, SpecVersion, TransmitterMetadata, event_types
from easyssf.core.uris import is_loopback

__all__ = [
    "DEFAULT_SUBJECTS_ALL",
    "DEFAULT_SUBJECTS_NONE",
    "INACTIVITY_DELETE",
    "INACTIVITY_DISABLE",
    "INACTIVITY_PAUSE",
    "PushEndpointPolicy",
    "TransmitterSettings",
    "check_issuer",
    "names_another_place",
    "standard_push_endpoint_policy",
]

DEFAULT_SUBJECTS_ALL: Final = "ALL"
"""A stream gets the events of all subjects but the ones its receiver removed (SSF 1.0, section 7.1)."""
DEFAULT_SUBJECTS_NONE: Final = "NONE"
"""A stream gets the events of the subjects its receiver added."""
INACTIVITY_PAUSE: Final = "pause"
"""The stream of a receiver that went quiet is paused."""
INACTIVITY_DISABLE: Final = "disable"
"""The stream of a receiver that went quiet is disabled."""
INACTIVITY_DELETE: Final = "delete"
"""The stream of a receiver that went quiet is deleted."""

PushEndpointPolicy = Callable[[str, str], str]
"""Says whether the transmitter pushes to the URL a receiver names for its stream: called with
the URL and the name of the receiver when a stream is created or its delivery changed, and again
right before every push; ``""`` if it does, why not otherwise. The receiver is told that with
``invalid_request``."""


def check_issuer(issuer: str, what: str = "the issuer") -> None:
    """Refuses an issuer that URLs must not be built from: one that is no absolute ``https`` URL
    (``http`` on a loopback address, for a transmitter on the machine of a developer), has no
    host, or has a query or a fragment (RFC 8414, section 2; SSF 1.0, section 7.2).

    Raises:
        ValueError: with what is wrong.
    """
    try:
        parts = urlsplit(issuer)
    except ValueError as error:
        raise ValueError(f"{what} is not a URL: {error}") from None
    if any(character.isspace() for character in issuer):
        raise ValueError(f"{what} must not contain whitespace")
    if not parts.hostname:
        raise ValueError(f"{what} must be an absolute URL with a host")
    if parts.query or parts.fragment or "?" in issuer or "#" in issuer:
        raise ValueError(f"{what} must not have a query or a fragment")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{what} must not have credentials")
    if parts.scheme != "https" and not (parts.scheme == "http" and is_loopback(issuer)):
        raise ValueError(f"{what} must be an https URL")


def names_another_place(path: str) -> bool:
    """Whether a path has a segment that a server or a client may read as another place than the
    path looks like (RFC 3986, section 5.2.4): ``.`` and ``..``, wherever they are and also at the
    end, a dot that is percent-encoded, and a backslash, which some take for a slash, as it is or
    percent-encoded."""
    lower = path.lower()
    return (
        "/../" in path
        or path.endswith("/..")
        or "/./" in path
        or path.endswith("/.")
        or "%2e" in lower
        or "\\" in path
        or "%5c" in lower
    )


def standard_push_endpoint_policy(insecure_urls: Sequence[str] = ()) -> PushEndpointPolicy:
    """The default policy: an absolute ``https`` URL with a host and without credentials, a
    fragment or a path that names another place than it looks like
    (:func:`names_another_place`), or such an ``http`` URL that fits one of the given patterns
    (``http://localhost:9001/*``, ``http://*`` for any), for development. It does not keep the
    transmitter from addresses inside its own network: an application that has to, wraps it."""

    def policy(endpoint_url: str, receiver: str) -> str:
        try:
            parts = urlsplit(endpoint_url)
        except ValueError:
            return "delivery.endpoint_url is not a URL"
        if not parts.hostname or any(character.isspace() for character in endpoint_url):
            return "delivery.endpoint_url must be an absolute URL"
        if parts.username is not None or parts.password is not None or parts.fragment:
            return "delivery.endpoint_url must have neither credentials nor a fragment"
        if names_another_place(parts.path):
            return "delivery.endpoint_url must not have a path with dot segments or a backslash"
        if parts.scheme == "https":
            return ""
        if parts.scheme == "http" and any(fnmatch.fnmatchcase(endpoint_url, pattern) for pattern in insecure_urls):
            return ""
        return "delivery.endpoint_url must be an https URL"

    return policy


@dataclass(frozen=True)
class TransmitterSettings:
    """One transmitter: its issuer and what follows from it.

    Raises:
        ValueError: the issuer is refused by :func:`check_issuer`, a delivery method is missing,
            or ``default_subjects`` is neither ``ALL`` nor ``NONE``.
    """

    issuer: str
    """The issuer, an ``https`` URL (``http`` on a loopback address). The endpoints are below it,
    the metadata at ``/.well-known/ssf-configuration`` before its path (SSF 1.0, section 7.2)."""
    events_supported: Sequence[str] = field(default_factory=event_types.deliverable)
    """The event types (alias or URI) a stream can deliver; those of CAEP, RISC and SCIM Events
    easyssf has a constant for by default."""
    delivery_methods: Sequence[DeliveryMethod] = (DeliveryMethod.PUSH, DeliveryMethod.POLL)
    """The delivery methods offered."""
    default_subjects: str = DEFAULT_SUBJECTS_ALL
    """Which subjects a stream gets the events of: ``ALL`` but the ones its receiver removed, or
    ``NONE`` but the ones it added."""
    subject_management_enabled: bool = True
    """Whether receivers add and remove subjects. If not, the metadata names neither endpoint
    and a request to them is answered with 404."""
    authorization_schemes: Sequence[str] = ("urn:ietf:rfc:6750",)
    """The ``spec_urn`` of the authorization schemes of the management endpoints."""
    audience: Callable[[str], Sequence[str]] | None = None
    """Gives the audiences of the SETs for a receiver, by its name: the ``aud`` of its stream.
    The name of the receiver if ``None``."""
    max_poll_events: int = 100
    """The most SETs one poll response carries."""
    min_verification_interval: timedelta = timedelta(seconds=60)
    """How often a receiver may ask for a verification of a stream; a request that comes sooner
    is answered with 429 and ``Retry-After``. Zero takes the limit away."""
    insecure_push_endpoint_urls: Sequence[str] = ()
    """The ``http`` URLs the transmitter pushes to, as patterns (``http://localhost:9001/*``),
    for development; none by default."""
    stream_per_delivery_method: bool = False
    """Gives a receiver a stream that is pushed to and one it polls, with different event types,
    in place of one stream."""
    verify_stream_after_creation: bool = False
    """Whether a stream gets a verification event when it was created, which nobody asked for
    and which has no ``state`` (SSF 1.0, section 8.1.4)."""
    verify_stream_after_creation_delay: timedelta = timedelta(milliseconds=1500)
    """How long a pushed stream waits for that event, so that it does not arrive before the
    answer that tells the receiver its stream; a polled stream has it from the start."""
    inactivity_timeout: timedelta | None = None
    """How long a receiver may stay away, which a stream tells it as ``inactivity_timeout``
    (section 8.1.1); the transmitter acts when it does, see :attr:`inactivity_action`. Activity
    is a request of the receiver for the stream: a poll, or a call to the stream management
    API. ``None``, the default, for no timeout."""
    inactivity_action: str = INACTIVITY_PAUSE
    """What becomes of the stream of a receiver that went quiet: ``pause``, the default,
    ``disable`` or ``delete``. A receiver whose stream was paused or disabled is told with a
    stream updated event."""

    def __post_init__(self) -> None:
        check_issuer(self.issuer)
        if not self.delivery_methods:
            raise ValueError("a transmitter offers at least one delivery method")
        if self.default_subjects not in (DEFAULT_SUBJECTS_ALL, DEFAULT_SUBJECTS_NONE):
            raise ValueError("default_subjects must be ALL or NONE")
        if self.inactivity_action not in (INACTIVITY_PAUSE, INACTIVITY_DISABLE, INACTIVITY_DELETE):
            raise ValueError("inactivity_action must be pause, disable or delete")
        object.__setattr__(self, "issuer", self.issuer.rstrip("/"))
        resolved = tuple(dict.fromkeys(event_types.resolve(event) for event in self.events_supported))
        object.__setattr__(self, "events_supported", resolved)

    def audience_of(self, receiver: str) -> list[str]:
        """The audiences of the SETs for the receiver of that name."""
        return [receiver] if self.audience is None else list(self.audience(receiver))

    # -- where the endpoints are ----------------------------------------------------------------------

    @property
    def metadata_url(self) -> str:
        """Where the metadata is published: ``/.well-known/ssf-configuration`` between the host
        and the path of the issuer (SSF 1.0, section 7.2)."""
        parts = urlsplit(self.issuer)
        return f"{parts.scheme}://{parts.netloc}/.well-known/ssf-configuration{parts.path}"

    def endpoint(self, path: str) -> str:
        """The URL of an endpoint below the issuer."""
        return self.issuer + path

    @property
    def jwks_url(self) -> str:
        """The JWK Set."""
        return self.endpoint("/jwks")

    @property
    def configuration_url(self) -> str:
        """The stream configuration endpoint."""
        return self.endpoint("/streams")

    @property
    def status_url(self) -> str:
        """The stream status endpoint."""
        return self.endpoint("/status")

    @property
    def add_subject_url(self) -> str:
        """The endpoint to add a subject: without the colon of the examples of the specification,
        which some HTTP clients and proxies send percent-encoded."""
        return self.endpoint("/subjects/add")

    @property
    def remove_subject_url(self) -> str:
        """The endpoint to remove a subject."""
        return self.endpoint("/subjects/remove")

    @property
    def verification_url(self) -> str:
        """The verification endpoint."""
        return self.endpoint("/verify")

    def poll_url(self, stream_id: str) -> str:
        """The poll endpoint of a stream."""
        return self.endpoint("/poll/" + stream_id)

    @property
    def metadata(self) -> TransmitterMetadata:
        """The transmitter metadata (SSF 1.0, section 7.1), made of the settings."""
        subjects = self.subject_management_enabled
        return TransmitterMetadata.of(
            self.issuer,
            spec_version=SpecVersion.SSF_1_0,
            jwks_uri=self.jwks_url,
            delivery_methods_supported=list(self.delivery_methods),
            configuration_endpoint=self.configuration_url,
            status_endpoint=self.status_url,
            add_subject_endpoint=self.add_subject_url if subjects else "",
            remove_subject_endpoint=self.remove_subject_url if subjects else "",
            verification_endpoint=self.verification_url,
            authorization_schemes=list(self.authorization_schemes),
            default_subjects=self.default_subjects,
        )
