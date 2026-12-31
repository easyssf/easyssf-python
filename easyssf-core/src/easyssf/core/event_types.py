"""The event type URIs defined by OpenID SSF, CAEP and RISC, and by SCIM Events (RFC 9967),
together with short aliases (for example ``CaepSessionRevoked``) that can be used wherever an
event type is expected.

Event types are identified by their URIs; the aliases are a convenience of easyssf, the family and
the event name in PascalCase. Both forms are accepted wherever an event type is named;
:func:`resolve` goes from one to the other. Vendor specific event types get aliases of their own
with :func:`register_alias`.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable
from typing import ClassVar, Final

__all__ = [
    "CAEP_NAMESPACE",
    "RISC_NAMESPACE",
    "SCIM_NAMESPACE",
    "SSF_NAMESPACE",
    "EventFamily",
    "EventTypes",
    "alias_of",
    "aliases",
    "check_alias",
    "check_family",
    "check_family_event_type",
    "deliverable",
    "family_of",
    "is_alias",
    "is_caep_event",
    "is_risc_event",
    "is_scim_event",
    "is_ssf_event",
    "of_family",
    "register_alias",
    "resolve",
    "resolve_all",
    "resolve_name",
]

SSF_NAMESPACE: Final = "https://schemas.openid.net/secevent/ssf/event-type/"
CAEP_NAMESPACE: Final = "https://schemas.openid.net/secevent/caep/event-type/"
RISC_NAMESPACE: Final = "https://schemas.openid.net/secevent/risc/event-type/"
SCIM_NAMESPACE: Final = "urn:ietf:params:scim:event:"
_ABSOLUTE_URI: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*:[^\s]*")
_NO_URI_CHARACTER: Final = re.compile(r'[\x00-\x20\x7f"<>\\^`{|}]|%(?![0-9A-Fa-f]{2})')
"""What a URI does not hold as it is (RFC 3986, section 2): a control character, a space, one of
the delimiters that are not allowed unencoded, and a ``%`` that begins no percent-encoded octet."""
_NO_WORD: Final = re.compile(r"[^A-Za-z0-9]+")

_lock = threading.RLock()
"""Families and aliases are registered under one lock, so that a name cannot become both at once."""


def _fold(name: str) -> str:
    """A name as it is compared whatever its case is, of a family and of an alias alike: the two
    must not differ for any letter, or a name could be registered as both."""
    return name.casefold()


class EventFamily:
    """The event types of a specification, or of an application, by what their URIs begin with. A
    family is known by the namespace of its event types, so a later event type of a specification
    is of its family before easyssf has a constant for it.

    :attr:`SSF`, :attr:`CAEP`, :attr:`RISC` and :attr:`SCIM` are the families of the
    specifications that are final. :meth:`register` adds one: of an application, or of a profile
    that is still a draft, the Workload Identity Shared Events profile (OpenID WISE) for
    instance, whose namespace may still change and which easyssf therefore has no constant for.
    A registered family is found and named like the others. Not an enumeration: use
    :meth:`values` for all of them.
    """

    __slots__ = ("_built_in", "_name", "_namespace")

    SSF: ClassVar[EventFamily]
    """The events about a stream itself (SSF 1.0, section 8.1.4 and 8.1.5): verification and stream
    updated. A receiver does not ask for them and a transmitter does not list them as supported."""
    CAEP: ClassVar[EventFamily]
    """The events of the Continuous Access Evaluation Profile (CAEP 1.0)."""
    RISC: ClassVar[EventFamily]
    """The events of the Risk Incident Sharing and Coordination Profile (RISC 1.0)."""
    SCIM: ClassVar[EventFamily]
    """SCIM Events (RFC 9967)."""

    def __init__(self, name: str, namespace: str, built_in: bool) -> None:
        self._name = name
        self._namespace = namespace
        self._built_in = built_in

    @classmethod
    def register(cls, name: str, namespace: str) -> EventFamily:
        """Registers a family of event types under a name a configuration can refer to it by,
        ``set-validation.event-max-age.<name>`` for instance, with what the URIs of its event
        types begin with. Registering a family that exists with that namespace returns it.

        Raises:
            ValueError: the name holds whitespace, a ``:`` or a ``/`` (it could be taken for a
                URI), the namespace is no absolute URI that ends with ``/`` or ``:``, the name or
                the namespace is the one of another family, or the name is an alias of an event
                type in any case: a name is a family or an alias, never both.
        """
        with _lock:
            existing = check_family(name, namespace)
            if existing is not None:
                return existing
            family = cls(name, namespace, False)
            _families[_fold(name)] = family
            return family

    @classmethod
    def values(cls) -> list[EventFamily]:
        """All families, those of the specifications first, then the registered ones in the
        order they were registered."""
        with _lock:
            return list(_families.values())

    @classmethod
    def named(cls, name: str) -> EventFamily | None:
        """The family of that name, whatever its case is; ``None`` if there is none."""
        with _lock:
            return _families.get(_fold(name))

    @classmethod
    def names(cls) -> list[str]:
        """The names of the families as a configuration writes them, for a message that says
        which there are: in lower case where that is a name the family is found by, and as it
        was registered otherwise, as lower case is not the same name for every letter."""
        names: list[str] = []
        for family in cls.values():
            lower = family.name.lower()
            names.append(lower if cls.named(lower) is family else family.name)
        return names

    @classmethod
    def of(cls, event_type_uri: str) -> EventFamily | None:
        """The family whose namespace the URI is in, ``None`` if it is in none. Of two namespaces
        of which one begins with the other, the longer one is the family of an event type."""
        found: EventFamily | None = None
        for family in cls.values():
            if event_type_uri.startswith(family._namespace) and (
                found is None or len(family._namespace) > len(found._namespace)
            ):
                found = family
        return found

    def register_event_types(self, *event_names: str) -> EventFamily:
        """Names event types of this family, each by what follows the namespace in its URI:
        ``workload-disabled`` for
        ``https://schemas.openid.net/secevent/wise/event-type/workload-disabled``. Each gets the
        alias the event types of the specifications have, the name of the family and the name of
        the event type in Pascal case (:meth:`alias_of`, ``WiseWorkloadDisabled``), by which it
        is named wherever an event type is, and all of them together by the name of the family,
        see :func:`resolve_all`. Returns this family.

        Raises:
            ValueError: a name is no name of an event type of this family (:meth:`event_type`),
                or its alias is taken by another event type or is the name of a family. What was
                named before it stays registered.
        """
        for event_name in event_names:
            register_alias(self.alias_of(event_name), self.event_type(event_name))
        return self

    def event_type(self, event_name: str) -> str:
        """The URI of an event type of this family by its name, which is what follows the
        namespace: ``credential-issued`` is
        ``https://schemas.openid.net/secevent/wise/event-type/credential-issued``. The name may
        begin with the separator the namespace ends with, ``/credential-issued``, and may be the
        whole URI, if it is one of this family.

        Raises:
            ValueError: for a URI of another namespace, a name that is empty or holds whitespace,
                and a name that makes no absolute URI (RFC 8417, section 2.2 has event types as
                URIs), ``broken%zz`` for instance.
        """
        return self._namespace + _event_name(self._name, self._namespace, event_name)

    def alias_of(self, event_name: str) -> str:
        """The alias of an event type of this family, as the event types of the specifications
        have theirs: the name of the family and the name of the event type, each word with a
        capital, without what is between the words. ``session-revoked`` of ``CAEP`` is
        ``CaepSessionRevoked``, ``prov:create:full`` of ``SCIM`` is ``ScimProvCreateFull``. An
        event type of a specification that has an alias has that one, which is not always the
        one this convention makes: ``SsfStreamVerification``, ``ScimMiscAsyncResponse``.

        Args:
            event_name: the name of the event type, as it ends its URI, or what
                :meth:`event_type` takes for it.

        Raises:
            ValueError: as :meth:`event_type`.
        """
        return _family_alias(self._name, self._namespace, self._built_in, event_name)

    @property
    def name(self) -> str:
        """The name a configuration refers to the family by."""
        return self._name

    @property
    def namespace(self) -> str:
        """What the event type URIs of the family begin with."""
        return self._namespace

    @property
    def is_built_in(self) -> bool:
        """Whether the family is one of a specification that is final, and no registered one."""
        return self._built_in

    def __repr__(self) -> str:
        return f"EventFamily({self._name})"

    def __str__(self) -> str:
        return self._name


_families: dict[str, EventFamily] = {}
for _name, _namespace in (
    ("SSF", SSF_NAMESPACE),
    ("CAEP", CAEP_NAMESPACE),
    ("RISC", RISC_NAMESPACE),
    ("SCIM", SCIM_NAMESPACE),
):
    _families[_fold(_name)] = EventFamily(_name, _namespace, True)
    setattr(EventFamily, _name, _families[_fold(_name)])


def _is_absolute_uri(uri: str) -> bool:
    return bool(_ABSOLUTE_URI.fullmatch(uri)) and not _NO_URI_CHARACTER.search(uri)


def _event_name(family: str, namespace: str, event_name: str) -> str:
    """The name of an event type as it follows the namespace, from what a configuration may
    write for it."""
    name = event_name.strip()
    if not name:
        raise ValueError("the name of an event type must not be empty")
    if name.startswith(namespace):
        name = name[len(namespace) :]
    else:
        # a URL or a URN of another namespace; a name may hold a colon itself, as
        # prov:create:full of SCIM does
        if "://" in name or name[:4].lower() == "urn:":
            raise ValueError(
                f"the event type {name} is not one of the family {family}, whose event types begin with {namespace}"
            )
        # "/credential-issued" below a namespace that ends with "/"
        name = name.removeprefix(namespace[-1])
    if not name or any(character.isspace() for character in name):
        raise ValueError(f"the name of an event type must not be empty and not hold whitespace: {event_name!r}")
    if not _is_absolute_uri(namespace + name):
        raise ValueError(f"the event type of the family {family} must be an absolute URI: {namespace + name}")
    return name


def _family_alias(family: str, namespace: str, built_in: bool, event_name: str) -> str:
    name = _event_name(family, namespace, event_name)
    if built_in:
        # some aliases spell out more than the URI, as ScimMiscAsyncResponse does
        uri = namespace + name
        alias = alias_of(uri)
        if alias != uri:
            return alias
    return _pascal_case(family) + _pascal_case(name)


def _pascal_case(name: str) -> str:
    words: list[str] = []
    for word in _NO_WORD.split(name):
        if word:
            # a word in capitals is a word: CAEP is Caep
            rest = word[1:]
            words.append(word[0].upper() + (rest.lower() if word == word.upper() else rest))
    return "".join(words)


def check_family_event_type(name: str, namespace: str, event_name: str) -> tuple[str, str]:
    """Checks whether a family of that name and namespace, registered or not, would take the
    event type with :meth:`EventFamily.register_event_types`, without registering anything, for
    validating a configuration before anything of it takes effect. Returns the alias and the
    URI it would register. Raises ``ValueError`` if it would be refused."""
    family = EventFamily.named(name)
    built_in = family is not None and family.is_built_in
    alias = _family_alias(name, namespace, built_in, event_name)
    uri = namespace + _event_name(name, namespace, event_name)
    check_alias(alias, uri)
    return alias, uri


def check_family(name: str, namespace: str) -> EventFamily | None:
    """Checks whether :meth:`EventFamily.register` would accept the family, without registering
    it, for validating a configuration before anything of it takes effect. Returns the family if
    it exists with that namespace already. Raises ``ValueError`` if it would be refused."""
    if not name.strip() or any(character.isspace() for character in name):
        raise ValueError(f"the name of an event family must not be empty or hold whitespace: {name!r}")
    if ":" in name or "/" in name:
        raise ValueError(f"the name of an event family must be a name without ':' or '/' and no URI: {name!r}")
    if not _ABSOLUTE_URI.fullmatch(namespace) or not namespace.endswith(("/", ":")):
        raise ValueError(
            f"the namespace of an event family must be an absolute URI that ends with / or :, not {namespace!r}"
        )
    with _lock:
        named = _families.get(_fold(name))
        if named is not None:
            if named.namespace != namespace:
                raise ValueError(
                    f"the event family {named.name} has the namespace {named.namespace} and cannot have "
                    f"{namespace} as well"
                )
            return named
        if _is_alias_in_any_case(name):
            raise ValueError(
                f"the name {name!r} is an alias of an event type and cannot be the name of an event family as well"
            )
        for family in _families.values():
            if family.namespace == namespace:
                raise ValueError(
                    f"the namespace {namespace} is the one of the event family {family.name} and cannot be the "
                    f"one of {name}"
                )
    return None


class EventTypes:
    """The event types of SSF 1.0 (section 8.1.4), CAEP 1.0 (section 3), RISC 1.0 (section 2) and
    SCIM Events (RFC 9967), by URI."""

    SSF_STREAM_VERIFICATION: Final = SSF_NAMESPACE + "verification"
    """SSF 1.0, section 8.1.4.1, the stream verification event."""
    SSF_STREAM_UPDATED: Final = SSF_NAMESPACE + "stream-updated"
    """SSF 1.0, section 8.1.4.2, the stream was updated."""

    CAEP_SESSION_REVOKED: Final = CAEP_NAMESPACE + "session-revoked"  # CAEP 1.0, 3.1
    CAEP_TOKEN_CLAIMS_CHANGE: Final = CAEP_NAMESPACE + "token-claims-change"  # CAEP 1.0, 3.2
    CAEP_CREDENTIAL_CHANGE: Final = CAEP_NAMESPACE + "credential-change"  # CAEP 1.0, 3.3
    CAEP_ASSURANCE_LEVEL_CHANGE: Final = CAEP_NAMESPACE + "assurance-level-change"  # CAEP 1.0, 3.4
    CAEP_DEVICE_COMPLIANCE_CHANGE: Final = CAEP_NAMESPACE + "device-compliance-change"  # CAEP 1.0, 3.5
    CAEP_SESSION_ESTABLISHED: Final = CAEP_NAMESPACE + "session-established"  # CAEP 1.0, 3.6
    CAEP_SESSION_PRESENTED: Final = CAEP_NAMESPACE + "session-presented"  # CAEP 1.0, 3.7
    CAEP_RISK_LEVEL_CHANGE: Final = CAEP_NAMESPACE + "risk-level-change"  # CAEP 1.0, 3.8

    RISC_ACCOUNT_CREDENTIAL_CHANGE_REQUIRED: Final = (
        RISC_NAMESPACE + "account-credential-change-required"
    )  # RISC 1.0, 2.1
    RISC_ACCOUNT_PURGED: Final = RISC_NAMESPACE + "account-purged"  # RISC 1.0, 2.2
    RISC_ACCOUNT_DISABLED: Final = RISC_NAMESPACE + "account-disabled"  # RISC 1.0, 2.3
    RISC_ACCOUNT_ENABLED: Final = RISC_NAMESPACE + "account-enabled"  # RISC 1.0, 2.4
    RISC_IDENTIFIER_CHANGED: Final = RISC_NAMESPACE + "identifier-changed"  # RISC 1.0, 2.5
    RISC_IDENTIFIER_RECYCLED: Final = RISC_NAMESPACE + "identifier-recycled"  # RISC 1.0, 2.6
    RISC_CREDENTIAL_COMPROMISE: Final = RISC_NAMESPACE + "credential-compromise"  # RISC 1.0, 2.7
    RISC_OPT_IN: Final = RISC_NAMESPACE + "opt-in"  # RISC 1.0, 2.8.1
    RISC_OPT_OUT_INITIATED: Final = RISC_NAMESPACE + "opt-out-initiated"  # RISC 1.0, 2.8.2
    RISC_OPT_OUT_CANCELLED: Final = RISC_NAMESPACE + "opt-out-cancelled"  # RISC 1.0, 2.8.3
    RISC_OPT_OUT_EFFECTIVE: Final = RISC_NAMESPACE + "opt-out-effective"  # RISC 1.0, 2.8.4
    RISC_RECOVERY_ACTIVATED: Final = RISC_NAMESPACE + "recovery-activated"  # RISC 1.0, 2.9
    RISC_RECOVERY_INFORMATION_CHANGED: Final = RISC_NAMESPACE + "recovery-information-changed"  # RISC 1.0, 2.10
    RISC_SESSIONS_REVOKED: Final = RISC_NAMESPACE + "sessions-revoked"
    """All sessions of the account were revoked (RISC 1.0, section 2.11). Deprecated by RISC in
    favour of :attr:`CAEP_SESSION_REVOKED`, but still emitted by some transmitters."""

    SCIM_FEED_ADD: Final = SCIM_NAMESPACE + "feed:add"  # RFC 9967, 2.3.1
    SCIM_FEED_REMOVE: Final = SCIM_NAMESPACE + "feed:remove"  # RFC 9967, 2.3.2
    SCIM_PROV_CREATE_NOTICE: Final = SCIM_NAMESPACE + "prov:create:notice"  # RFC 9967, 2.4.1
    SCIM_PROV_CREATE_FULL: Final = SCIM_NAMESPACE + "prov:create:full"  # RFC 9967, 2.4.1
    SCIM_PROV_PATCH_NOTICE: Final = SCIM_NAMESPACE + "prov:patch:notice"  # RFC 9967, 2.4.2
    SCIM_PROV_PATCH_FULL: Final = SCIM_NAMESPACE + "prov:patch:full"  # RFC 9967, 2.4.2
    SCIM_PROV_PUT_NOTICE: Final = SCIM_NAMESPACE + "prov:put:notice"  # RFC 9967, 2.4.3
    SCIM_PROV_PUT_FULL: Final = SCIM_NAMESPACE + "prov:put:full"  # RFC 9967, 2.4.3
    SCIM_PROV_DELETE: Final = SCIM_NAMESPACE + "prov:delete"  # RFC 9967, 2.4.4
    SCIM_PROV_ACTIVATE: Final = SCIM_NAMESPACE + "prov:activate"  # RFC 9967, 2.4.5
    SCIM_PROV_DEACTIVATE: Final = SCIM_NAMESPACE + "prov:deactivate"  # RFC 9967, 2.4.6
    SCIM_MISC_ASYNC_RESPONSE: Final = SCIM_NAMESPACE + "misc:asyncresp"  # RFC 9967, 2.5.1.3


_BUILT_IN: Final[tuple[tuple[str, str], ...]] = (
    ("SsfStreamVerification", EventTypes.SSF_STREAM_VERIFICATION),
    ("SsfStreamUpdated", EventTypes.SSF_STREAM_UPDATED),
    ("CaepSessionRevoked", EventTypes.CAEP_SESSION_REVOKED),
    ("CaepTokenClaimsChange", EventTypes.CAEP_TOKEN_CLAIMS_CHANGE),
    ("CaepCredentialChange", EventTypes.CAEP_CREDENTIAL_CHANGE),
    ("CaepAssuranceLevelChange", EventTypes.CAEP_ASSURANCE_LEVEL_CHANGE),
    ("CaepDeviceComplianceChange", EventTypes.CAEP_DEVICE_COMPLIANCE_CHANGE),
    ("CaepSessionEstablished", EventTypes.CAEP_SESSION_ESTABLISHED),
    ("CaepSessionPresented", EventTypes.CAEP_SESSION_PRESENTED),
    ("CaepRiskLevelChange", EventTypes.CAEP_RISK_LEVEL_CHANGE),
    ("RiscAccountCredentialChangeRequired", EventTypes.RISC_ACCOUNT_CREDENTIAL_CHANGE_REQUIRED),
    ("RiscAccountPurged", EventTypes.RISC_ACCOUNT_PURGED),
    ("RiscAccountDisabled", EventTypes.RISC_ACCOUNT_DISABLED),
    ("RiscAccountEnabled", EventTypes.RISC_ACCOUNT_ENABLED),
    ("RiscIdentifierChanged", EventTypes.RISC_IDENTIFIER_CHANGED),
    ("RiscIdentifierRecycled", EventTypes.RISC_IDENTIFIER_RECYCLED),
    ("RiscCredentialCompromise", EventTypes.RISC_CREDENTIAL_COMPROMISE),
    ("RiscOptIn", EventTypes.RISC_OPT_IN),
    ("RiscOptOutInitiated", EventTypes.RISC_OPT_OUT_INITIATED),
    ("RiscOptOutCancelled", EventTypes.RISC_OPT_OUT_CANCELLED),
    ("RiscOptOutEffective", EventTypes.RISC_OPT_OUT_EFFECTIVE),
    ("RiscRecoveryActivated", EventTypes.RISC_RECOVERY_ACTIVATED),
    ("RiscRecoveryInformationChanged", EventTypes.RISC_RECOVERY_INFORMATION_CHANGED),
    ("RiscSessionsRevoked", EventTypes.RISC_SESSIONS_REVOKED),
    ("ScimFeedAdd", EventTypes.SCIM_FEED_ADD),
    ("ScimFeedRemove", EventTypes.SCIM_FEED_REMOVE),
    ("ScimProvCreateNotice", EventTypes.SCIM_PROV_CREATE_NOTICE),
    ("ScimProvCreateFull", EventTypes.SCIM_PROV_CREATE_FULL),
    ("ScimProvPatchNotice", EventTypes.SCIM_PROV_PATCH_NOTICE),
    ("ScimProvPatchFull", EventTypes.SCIM_PROV_PATCH_FULL),
    ("ScimProvPutNotice", EventTypes.SCIM_PROV_PUT_NOTICE),
    ("ScimProvPutFull", EventTypes.SCIM_PROV_PUT_FULL),
    ("ScimProvDelete", EventTypes.SCIM_PROV_DELETE),
    ("ScimProvActivate", EventTypes.SCIM_PROV_ACTIVATE),
    ("ScimProvDeactivate", EventTypes.SCIM_PROV_DEACTIVATE),
    ("ScimMiscAsyncResponse", EventTypes.SCIM_MISC_ASYNC_RESPONSE),
)

_uri_by_alias: dict[str, str] = {alias: uri for alias, uri in _BUILT_IN}
_alias_by_uri: dict[str, str] = {uri: alias for alias, uri in _BUILT_IN}


def register_alias(alias: str, uri: str) -> None:
    """Registers an alias for an event type URI, for example of a vendor specific event type, so
    that it can be used wherever an event type is named: in handlers, in the events requested of a
    stream, in configuration. Aliases are a convenience of easyssf, the URIs stay the canonical names.

    Aliases do not conflict: an alias cannot be redefined to another URI, neither a built-in one
    nor one registered before. A URI may have several aliases; the first one registered is the one
    :func:`alias_of` returns. Registering a mapping that exists already does nothing.

    Raises:
        ValueError: if the alias is not a name without ``:`` or ``/``, the URI is not an absolute
            URI, or the alias is already mapped to another URI.
    """
    with _lock:
        _check_alias(alias, uri)
        _uri_by_alias[alias] = uri
        _alias_by_uri.setdefault(uri, alias)


def check_alias(alias: str, uri: str) -> None:
    """Checks whether :func:`register_alias` would accept the alias, without registering it, for
    validating a configuration before anything of it takes effect. Raises ``ValueError`` if not."""
    with _lock:
        _check_alias(alias, uri)


def _check_alias(alias: str, uri: str) -> None:
    if not alias.strip() or ":" in alias or "/" in alias or alias != alias.strip():
        raise ValueError(f"an event type alias must be a name without ':' or '/' and surrounding whitespace: {alias!r}")
    # RFC 8417, section 2.2: an event type is a URI. A text with a colon and a blank is none, and
    # the alias would stand for it where event types are listed
    if not _is_absolute_uri(uri):
        raise ValueError(f"an event type must be an absolute URI: {uri!r}")
    if _fold(alias) in _families:
        raise ValueError(
            f"the name {alias!r} is the one of an event family and cannot be an alias of an event type as well"
        )
    existing = _uri_by_alias.get(alias)
    if existing is not None and existing != uri:
        raise ValueError(f"the event type alias {alias!r} is already mapped to {existing}, not to {uri}")


def _is_alias_in_any_case(name: str) -> bool:
    folded = _fold(name)
    return any(_fold(alias) == folded for alias in _uri_by_alias)


def aliases() -> list[tuple[str, str]]:
    """The known aliases and their event type URIs, built-in and registered, sorted by alias."""
    with _lock:
        return sorted(_uri_by_alias.items())


def is_alias(name: str) -> bool:
    """Whether the name is a known alias."""
    with _lock:
        return name in _uri_by_alias


def resolve(alias_or_uri: str) -> str:
    """Resolves an alias to its event type URI. Anything that is not a known alias is returned
    unchanged, so full URIs (including vendor specific ones) pass through."""
    with _lock:
        return _uri_by_alias.get(alias_or_uri, alias_or_uri)


def resolve_all(names: Iterable[str]) -> list[str]:
    """Resolves what names event types where several are listed, the event types a stream asks
    for or a transmitter supports: an alias or a URI is the event type it is, as with
    :func:`resolve`, and the name of an :class:`EventFamily`, in any case, is all event types of
    that family that are known by name, see :func:`of_family`. So ``caep`` is every CAEP event
    type easyssf has a constant for, and the name of a family an application registered is the
    event types it registered for it. For what an application says: what a peer sent is event
    types and is not read that way.

    Returns:
        The event type URIs, each once, in the order they were named.

    Raises:
        ValueError: a name is no event type, neither a URI nor an alias (in any case) nor a
            family, or a family is named that has no event types known by name, which would be
            a list of nothing.
    """
    resolved: dict[str, None] = {}
    for name in names:
        family = EventFamily.named(name)
        if family is None:
            # a misspelled alias would be asked of a transmitter, or published in the metadata
            # of one, as an event type that is no URI (RFC 8417, section 2.2)
            event_type = resolve_name(name)
            if event_type is None or not _is_absolute_uri(event_type):
                raise ValueError(f"{name!r} is no event type: neither the URI of one, nor an alias, nor a family")
            resolved[event_type] = None
            continue
        of_the_family = of_family(family)
        if not of_the_family:
            raise ValueError(
                f"the event family {family.name} has no event types that are known by name: register them "
                "with the family"
            )
        resolved.update(dict.fromkeys(of_the_family))
    return list(resolved)


def alias_of(event_type_uri: str) -> str:
    """The alias of the given event type URI, or the URI itself if it has none."""
    with _lock:
        return _alias_by_uri.get(event_type_uri, event_type_uri)


def resolve_name(name: str) -> str | None:
    """The event type a configuration names: its URI, its alias, or its alias in another case than
    it is written in, if only one alias is written that way. A configuration does not always keep
    the case of a name: the environment variable ``..._CAEPSESSIONREVOKED`` is the key
    ``caepsessionrevoked``. Unlike :func:`resolve` this tells when a name is no event type, so that
    a setting for nothing is noticed: ``None`` for a name that is neither an absolute URI (RFC
    8417, section 2.2 has event types as URIs) nor an alias."""
    with _lock:
        resolved = _uri_by_alias.get(name, name)
        if _ABSOLUTE_URI.fullmatch(resolved):
            return resolved
        found: str | None = None
        folded = _fold(name)
        for alias, uri in _uri_by_alias.items():
            if _fold(alias) == folded:
                if found is not None and found != uri:
                    return None
                found = uri
        return found


def family_of(alias_or_uri: str) -> EventFamily | None:
    """The family of the event type, ``None`` if its URI is in the namespace of none."""
    return EventFamily.of(resolve(alias_or_uri))


def of_family(family: EventFamily) -> list[str]:
    """The event types of a family: of a specification the ones easyssf has a constant for, as
    URIs in the order of the specification; of a registered family the ones an alias was
    registered for, sorted."""
    if family.is_built_in:
        return [uri for _, uri in _BUILT_IN if EventFamily.of(uri) is family]
    with _lock:
        return sorted({uri for uri in _uri_by_alias.values() if EventFamily.of(uri) is family})


def deliverable() -> list[str]:
    """The event types a stream can deliver: those of CAEP, RISC and SCIM Events that easyssf has a
    constant for, family by family in the order of their specifications. The events about a stream
    itself (:attr:`EventFamily.SSF`) are not among them, as nobody asks for them, and neither is
    what :func:`register_alias` added: an application that offers event types of its own names
    them."""
    return [uri for _, uri in _BUILT_IN if not uri.startswith(SSF_NAMESPACE)]


def is_caep_event(alias_or_uri: str) -> bool:
    """Whether the event type is in the CAEP namespace, one of the events of CAEP 1.0 or a later one."""
    return resolve(alias_or_uri).startswith(CAEP_NAMESPACE)


def is_risc_event(alias_or_uri: str) -> bool:
    """Whether the event type is in the RISC namespace, one of the events of RISC 1.0 or a later one."""
    return resolve(alias_or_uri).startswith(RISC_NAMESPACE)


def is_ssf_event(alias_or_uri: str) -> bool:
    """Whether the event type is in the SSF namespace, a stream management event."""
    return resolve(alias_or_uri).startswith(SSF_NAMESPACE)


def is_scim_event(alias_or_uri: str) -> bool:
    """Whether the event type is one of SCIM Events (RFC 9967)."""
    return resolve(alias_or_uri).startswith(SCIM_NAMESPACE)
