"""The transmitter configuration metadata published at ``.well-known/ssf-configuration`` (SSF 1.0,
section 7.1)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import Enum
from typing import Any, Final

from .claims import Claims, string_member, strings
from .delivery import DeliveryMethod

__all__ = ["SPEC_VERSION_1_0", "SpecVersion", "TransmitterMetadata"]

SPEC_VERSION_1_0: Final = "1_0"
"""The ``spec_version`` of the final SSF 1.0 specification; :attr:`SpecVersion.SSF_1_0` as text."""


class SpecVersion(Enum):
    """A version of the Shared Signals Framework specification, as a transmitter names the one it
    implements in the ``spec_version`` of its metadata (SSF 1.0, section 7.1): the numerical
    portion of the name of the specification, ``1_0`` for the final one and ``1_0-ID1`` for an
    implementer's draft.

    These are the versions easyssf knows, in the order they were published. A transmitter may
    name another one, so what is read from metadata stays a string
    (:attr:`TransmitterMetadata.spec_version`), and :meth:`of` tells whether it is one of these.
    The version says what a transmitter claims; how a receiver and a transmitter talk to each
    other is the :class:`~easyssf.core.Profile`.
    """

    SSF_1_0_ID1 = "1_0-ID1"
    """The first implementer's draft, published as the Shared Signals and Events Framework (SSE).
    A transmitter that names no version is taken to implement this one (SSF 1.0, section 7.1)."""
    SSF_1_0_ID2 = "1_0-ID2"
    """The second implementer's draft."""
    SSF_1_0_ID3 = "1_0-ID3"
    """The third implementer's draft."""
    SSF_1_0 = SPEC_VERSION_1_0
    """The final OpenID Shared Signals Framework 1.0."""

    @property
    def is_draft(self) -> bool:
        """Whether this is an implementer's draft and no final specification."""
        return "-ID" in self.value

    @classmethod
    def of(cls, spec_version: str) -> SpecVersion | None:
        """The version of that name; :attr:`SSF_1_0_ID1` for ``""``, a transmitter that names
        none, which is what it is taken to implement then (SSF 1.0, section 7.1); ``None`` for a
        version easyssf does not know."""
        if not spec_version:
            return cls.SSF_1_0_ID1
        for version in cls:
            if version.value == spec_version:
                return version
        return None

    def __str__(self) -> str:
        return self.value


class TransmitterMetadata:
    """The metadata of a transmitter: its issuer, the location of its JWK Set if any, and all
    members of the metadata document."""

    __slots__ = ("_claims", "_issuer", "_jwks_uri")

    def __init__(self, issuer: str, jwks_uri: str | None, claims: Claims | None = None) -> None:
        self._issuer = issuer
        self._jwks_uri = jwks_uri or None
        self._claims: Claims = {} if claims is None else claims

    @classmethod
    def of(
        cls,
        issuer: str,
        *,
        spec_version: SpecVersion | None = SpecVersion.SSF_1_0,
        jwks_uri: str = "",
        delivery_methods_supported: Sequence[DeliveryMethod] | None = None,
        configuration_endpoint: str = "",
        status_endpoint: str = "",
        add_subject_endpoint: str = "",
        remove_subject_endpoint: str = "",
        verification_endpoint: str = "",
        critical_subject_members: Sequence[str] | None = None,
        authorization_schemes: Sequence[str] | None = None,
        default_subjects: str = "",
        claims: Mapping[str, Any] | None = None,
    ) -> TransmitterMetadata:
        """Writes the metadata of a transmitter: an argument for each member of SSF 1.0, section
        7.1, in the order of the specification, and ``claims`` for any other. A member that is
        ``""`` or ``None`` is left out; ``authorization_schemes`` are the ``spec_urn`` of each
        scheme.

        Raises:
            ValueError: the issuer is empty.
        """
        if not issuer.strip():
            raise ValueError("the issuer must not be empty")
        members: Claims = {}
        if spec_version is not None:
            members["spec_version"] = spec_version.value
        members["issuer"] = issuer
        if delivery_methods_supported is not None:
            delivery_methods = [method.uri for method in delivery_methods_supported]
        else:
            delivery_methods = None
        for name, value in (
            ("jwks_uri", jwks_uri),
            ("delivery_methods_supported", delivery_methods),
            ("configuration_endpoint", configuration_endpoint),
            ("status_endpoint", status_endpoint),
            ("add_subject_endpoint", add_subject_endpoint),
            ("remove_subject_endpoint", remove_subject_endpoint),
            ("verification_endpoint", verification_endpoint),
            ("critical_subject_members", None if critical_subject_members is None else list(critical_subject_members)),
            (
                "authorization_schemes",
                None if authorization_schemes is None else [{"spec_urn": urn} for urn in authorization_schemes],
            ),
            ("default_subjects", default_subjects),
        ):
            if value is not None and value != "":
                members[name] = value
        for name, value in (claims or {}).items():
            if not name.strip():
                raise ValueError("the name of a claim must not be empty")
            if value is not None:
                members[name] = value
        return cls(issuer, jwks_uri or None, members)

    @classmethod
    def parse(cls, claims: Mapping[str, Any]) -> TransmitterMetadata:
        """Reads the metadata a transmitter published (SSF 1.0, section 7.1).

        Raises:
            ValueError: the ``issuer`` is no string, without which the document is not the
                metadata of anybody.
        """
        members = dict(claims)
        issuer = members.get("issuer")
        if not isinstance(issuer, str) or not issuer.strip():
            raise ValueError("issuer must be a string")
        return cls(issuer, string_member(members, "jwks_uri") or None, members)

    @classmethod
    def from_claims(cls, claims: Mapping[str, Any] | None) -> TransmitterMetadata | None:
        """Reads the metadata a transmitter published, leniently: ``None`` where :meth:`parse`
        refuses, and for no claims."""
        if claims is None:
            return None
        try:
            return cls.parse(claims)
        except ValueError:
            return None

    @property
    def issuer(self) -> str:
        """The transmitter issuer."""
        return self._issuer

    @property
    def jwks_uri(self) -> str | None:
        """The location of the transmitter's JWK Set, ``None`` if the metadata has none."""
        return self._jwks_uri

    @property
    def claims(self) -> Claims:
        """All members of the metadata document."""
        return self._claims

    @property
    def spec_version(self) -> str:
        """The version of the specification the transmitter implements (``spec_version``), ``""``
        if the transmitter does not say."""
        return string_member(self._claims, "spec_version")

    @property
    def version(self) -> SpecVersion | None:
        """The ``spec_version`` as one of the versions easyssf knows: the first implementer's
        draft if the transmitter names none (SSF 1.0, section 7.1), ``None`` for a version
        easyssf does not know."""
        return SpecVersion.of(self.spec_version)

    @property
    def delivery_methods_supported(self) -> list[str]:
        """The delivery method URIs the transmitter supports (``delivery_methods_supported``),
        empty if the transmitter does not say."""
        return strings(self._claims.get("delivery_methods_supported"))

    def supports_delivery_method(self, method: DeliveryMethod) -> bool:
        """Whether the transmitter supports the delivery method; ``True`` as well if it does not
        say which methods it supports."""
        supported = self.delivery_methods_supported
        return not supported or method.uri in supported

    @property
    def critical_subject_members(self) -> list[str]:
        """The members of a complex subject the transmitter requires to be understood
        (``critical_subject_members``), empty if none."""
        return strings(self._claims.get("critical_subject_members"))

    @property
    def authorization_schemes(self) -> list[Claims]:
        """The authorization schemes of the management endpoints (``authorization_schemes``), each
        with a ``spec_urn``, empty if the transmitter does not say."""
        array = self._claims.get("authorization_schemes")
        if not isinstance(array, list):
            return []
        return [element for element in array if isinstance(element, dict)]

    @property
    def default_subjects(self) -> str:
        """Which subjects a stream receives events for by default (``default_subjects``): ``ALL``
        or ``NONE``, ``""`` if the transmitter does not say."""
        return string_member(self._claims, "default_subjects")

    @property
    def configuration_endpoint(self) -> str:
        """The endpoint to create, read, update and delete streams, ``""`` if absent."""
        return string_member(self._claims, "configuration_endpoint")

    @property
    def status_endpoint(self) -> str:
        """The endpoint to read and update the status of a stream, ``""`` if absent."""
        return string_member(self._claims, "status_endpoint")

    @property
    def add_subject_endpoint(self) -> str:
        """The endpoint to add subjects to a stream, ``""`` if absent."""
        return string_member(self._claims, "add_subject_endpoint")

    @property
    def remove_subject_endpoint(self) -> str:
        """The endpoint to remove subjects from a stream, ``""`` if absent."""
        return string_member(self._claims, "remove_subject_endpoint")

    @property
    def verification_endpoint(self) -> str:
        """The endpoint to request a verification event, ``""`` if absent."""
        return string_member(self._claims, "verification_endpoint")

    def __repr__(self) -> str:
        return f"TransmitterMetadata(issuer={self._issuer!r}, jwks_uri={self._jwks_uri!r})"
