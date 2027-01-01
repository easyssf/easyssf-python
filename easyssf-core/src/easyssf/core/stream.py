"""Event stream configuration and status (SSF 1.0, section 8.1), for both sides of the stream
management API: a receiver builds a :class:`StreamRequest`, a transmitter reads one strictly with
:meth:`StreamRequest.parse`, which names the member it refuses, and completes it to a
:class:`StreamConfiguration` with :meth:`StreamConfiguration.of`.
"""

from __future__ import annotations

import hmac
import math
import warnings
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import timedelta
from decimal import Decimal, InvalidOperation
from enum import Enum
from typing import Any, Final
from urllib.parse import urlsplit

from . import event_types
from .claims import Claims, audiences, object_member, string_member, strings
from .delivery import DeliveryMethod
from .uris import has_user_information

__all__ = [
    "StreamConfiguration",
    "StreamDelivery",
    "StreamRequest",
    "StreamRequestError",
    "StreamState",
    "StreamStatus",
    "StreamStatusValue",
]

_DELIVERY_MEMBERS: Final = frozenset({"method", "endpoint_url", "authorization_header"})
_STREAM_MEMBERS: Final = frozenset(
    {
        "stream_id",
        "iss",
        "aud",
        "events_supported",
        "events_requested",
        "events_delivered",
        "delivery",
        "min_verification_interval",
        "inactivity_timeout",
        "description",
    }
)


class StreamRequestError(ValueError):
    """A stream request a transmitter cannot take, with the member that is wrong, so that the
    receiver can be told which (SSF 1.0, section 8.1.1.1: 400 for an invalid request)."""

    def __init__(self, member: str, message: str) -> None:
        super().__init__(f"{member} {message}")
        self.member = member
        """The member that was refused, ``delivery.endpoint_url`` for instance."""


def _without_none(members: Mapping[str, Any] | None, known: frozenset[str], what: str) -> dict[str, Any]:
    """The additional members without the ones that are ``None``: SSF gives JSON ``null`` no
    meaning, so a member that is ``null`` is one that is not there."""
    result: dict[str, Any] = {}
    for name, value in (members or {}).items():
        if not isinstance(name, str) or not name.strip() or name in known:
            raise ValueError(f"{name!r} is no additional property of {what}")
        if value is not None:
            result[name] = value
    return result


class StreamDelivery:
    """How the SETs of a stream are delivered, the ``delivery`` member of a stream configuration
    (SSF 1.0, section 8.1.1). Immutable; the ``with_...`` methods return another one.

    Args:
        method: the identifier of the delivery method, see :attr:`DeliveryMethod.uri`.
        endpoint_url: the push endpoint of the receiver or the poll endpoint of the transmitter,
            ``""`` for none.
        authorization_header: the ``Authorization`` header the transmitter sends with a push,
            ``""`` for none.
        properties: members a transmitter defines for itself; one that is ``None`` is left out.

    Raises:
        ValueError: the method is empty, or a property has the name of a member of SSF.
    """

    __slots__ = ("_authorization_header", "_endpoint_url", "_method", "_properties")

    def __init__(
        self,
        method: str,
        endpoint_url: str = "",
        authorization_header: str = "",
        properties: Mapping[str, Any] | None = None,
    ) -> None:
        if not method.strip():
            raise ValueError("the method of a delivery must not be empty")
        self._method = method
        self._endpoint_url = endpoint_url
        self._authorization_header = authorization_header
        self._properties = _without_none(properties, _DELIVERY_MEMBERS, "a delivery")

    @classmethod
    def poll(cls) -> StreamDelivery:
        """Poll delivery (RFC 8936): the transmitter says where to poll."""
        return cls(DeliveryMethod.POLL.uri)

    @classmethod
    def push(cls, endpoint_url: str, authorization_header: str = "") -> StreamDelivery:
        """Push delivery (RFC 8935) to the endpoint of the receiver as the transmitter reaches it."""
        if not endpoint_url.strip():
            raise ValueError("the endpoint URL of a push delivery must not be empty")
        if has_user_information(endpoint_url):
            # a push is authorized with the authorization_header of the stream (SSF 1.0, section
            # 6.1.1), not with a password in its URL
            raise ValueError("the endpoint URL of a push delivery must not have user information")
        return cls(DeliveryMethod.PUSH.uri, endpoint_url, authorization_header)

    @classmethod
    def from_claims(cls, delivery: object) -> StreamDelivery | None:
        """Reads what a peer sent. Lenient: ``None`` unless it is an object with a non-blank
        ``method``; an ``endpoint_url`` or ``authorization_header`` that is no string is left
        out. The members a transmitter defines for itself are not read."""
        if not isinstance(delivery, dict):
            return None
        method = string_member(delivery, "method")
        if not method:
            return None
        header = delivery.get("authorization_header")
        return cls(method, string_member(delivery, "endpoint_url"), header if isinstance(header, str) else "")

    @classmethod
    def parse(cls, delivery: object) -> StreamDelivery:
        """Reads the ``delivery`` of a stream request strictly, for a transmitter.

        Raises:
            StreamRequestError: it is no object, has no ``method``, an ``endpoint_url`` that is no
                absolute URL or none for push delivery, or an ``authorization_header`` that is no
                string.
        """
        if not isinstance(delivery, dict):
            raise StreamRequestError("delivery", "must be an object")
        method = delivery.get("method")
        if not isinstance(method, str) or not method.strip():
            raise StreamRequestError("delivery.method", "is required")
        endpoint_url = ""
        url = delivery.get("endpoint_url")
        if url is not None:
            if not isinstance(url, str) or not _is_absolute_url(url):
                raise StreamRequestError("delivery.endpoint_url", "must be an absolute URL")
            if has_user_information(url):
                raise StreamRequestError("delivery.endpoint_url", "must not have user information")
            endpoint_url = url
        elif DeliveryMethod.from_uri(method) is DeliveryMethod.PUSH:
            # also under the name the drafts before SSF 1.0 had for push delivery
            raise StreamRequestError("delivery.endpoint_url", "is required for push delivery")
        header = delivery.get("authorization_header")
        if header is not None and not isinstance(header, str):
            raise StreamRequestError("delivery.authorization_header", "must be a string")
        return cls(method, endpoint_url, header or "")

    @property
    def method(self) -> str:
        """The identifier of the delivery method as it stands in the configuration."""
        return self._method

    @property
    def endpoint_url(self) -> str:
        """The push endpoint of the receiver or the poll endpoint of the transmitter, ``""`` if
        absent."""
        return self._endpoint_url

    @property
    def authorization_header(self) -> str:
        """The ``Authorization`` header of a push, ``""`` if absent. A secret."""
        return self._authorization_header

    @property
    def additional_properties(self) -> dict[str, Any]:
        """The members a transmitter defines for itself, as they are sent."""
        return dict(self._properties)

    def with_endpoint_url(self, endpoint_url: str) -> StreamDelivery:
        """The delivery with another endpoint.

        Raises:
            ValueError: the endpoint has user information.
        """
        if has_user_information(endpoint_url):
            raise ValueError("the endpoint URL of a delivery must not have user information")
        return StreamDelivery(self._method, endpoint_url, self._authorization_header, self._properties)

    def with_authorization_header(self, authorization_header: str) -> StreamDelivery:
        """The delivery with another ``Authorization`` header, ``""`` for none."""
        return StreamDelivery(self._method, self._endpoint_url, authorization_header, self._properties)

    def without_authorization_header(self) -> StreamDelivery:
        """The delivery without its ``Authorization`` header, as a transmitter returns it."""
        return self.with_authorization_header("")

    def with_property(self, name: str, value: Any) -> StreamDelivery:
        """The delivery with a member a transmitter defines for itself; ``None`` takes it out."""
        if not name.strip():
            raise ValueError("the name of a property must not be empty")
        return StreamDelivery(
            self._method, self._endpoint_url, self._authorization_header, {**self._properties, name: value}
        )

    @property
    def delivery_method(self) -> DeliveryMethod | None:
        """The delivery method, of SSF 1.0 or under the name the drafts before it had; ``None``
        if the method is neither push nor poll."""
        return DeliveryMethod.from_uri(self._method)

    @property
    def is_push(self) -> bool:
        """Whether the transmitter pushes the SETs."""
        return self.delivery_method is DeliveryMethod.PUSH

    @property
    def is_poll(self) -> bool:
        """Whether the receiver polls the SETs."""
        return self.delivery_method is DeliveryMethod.POLL

    @property
    def has_legacy_method(self) -> bool:
        """Whether the method is named as the drafts before SSF 1.0 named it."""
        method = self.delivery_method
        return method is not None and method.legacy_uri == self._method

    def has_same_target_as(self, other: StreamDelivery | None) -> bool:
        """Whether the other delivery goes the same way: the same method and, unless polled, the
        same endpoint."""
        if other is None or other._method != self._method:
            return False
        return self.is_poll or other._endpoint_url == self._endpoint_url

    @property
    def claims(self) -> Claims:
        """The delivery as the member of a stream configuration."""
        claims: Claims = {"method": self._method}
        if self._endpoint_url:
            claims["endpoint_url"] = self._endpoint_url
        if self._authorization_header:
            claims["authorization_header"] = self._authorization_header
        claims.update(self._properties)
        return claims

    def __eq__(self, other: object) -> bool:
        return isinstance(other, StreamDelivery) and other.claims == self.claims

    def __hash__(self) -> int:
        return hash((self._method, self._endpoint_url))

    def __repr__(self) -> str:
        header = "(set)" if self._authorization_header else "(none)"
        return (
            f"StreamDelivery(method={self._method!r}, endpoint_url={self._endpoint_url!r}, "
            f"authorization_header={header}, additional_properties={sorted(self._properties)})"
        )


def _is_absolute_url(url: str) -> bool:
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    return bool(parts.scheme) and bool(parts.hostname) and not any(character.isspace() for character in url)


class StreamRequest:
    """What a receiver asks of a stream (SSF 1.0, section 8.1.1): the members it may set, when it
    creates, updates or replaces one. A member that is ``None`` is one the request does not say,
    which an update leaves as it is. Immutable.

    Args:
        delivery: how the SETs are delivered.
        events_requested: the event types asked for, resolved and without duplicates: an alias,
            a URI, or the name of an event family for all its event types
            (:func:`easyssf.core.event_types.resolve_all`).
        description: a description of the stream.
        properties: members a transmitter defines for itself, sent as they are; one that is
            ``None`` is left out.

    Raises:
        ValueError: a property has the name of a member of a stream configuration, a name
            among the event types is none, a family is asked for that has no event types known
            by name, or the endpoint of the delivery has user information.
    """

    __slots__ = ("_delivery", "_description", "_events_requested", "_properties")

    def __init__(
        self,
        *,
        delivery: StreamDelivery | None = None,
        events_requested: Iterable[str] | None = None,
        description: str | None = None,
        properties: Mapping[str, Any] | None = None,
    ) -> None:
        if delivery is not None and has_user_information(delivery.endpoint_url):
            # also for a delivery that was made with the constructor of StreamDelivery
            raise ValueError("the endpoint URL of a delivery must not have user information")
        self._delivery = delivery
        self._events_requested: tuple[str, ...] | None = (
            None if events_requested is None else tuple(event_types.resolve_all(events_requested))
        )
        self._description = description
        self._properties = _without_none(properties, _STREAM_MEMBERS, "a stream request")

    @classmethod
    def as_sent(
        cls,
        *,
        delivery: StreamDelivery | None = None,
        events_requested: Iterable[str] | None = None,
        description: str | None = None,
        properties: Mapping[str, Any] | None = None,
    ) -> StreamRequest:
        """A request with the event types a peer named, or that were resolved before: an alias is
        the event type it stands for, and the name of an event family is no event type. Families
        are for what an application says, see the constructor."""
        request = cls(delivery=delivery, description=description, properties=properties)
        if events_requested is not None:
            request._events_requested = tuple(dict.fromkeys(event_types.resolve(event) for event in events_requested))
        return request

    @classmethod
    def push(
        cls,
        endpoint_url: str,
        authorization_header: str = "",
        events_requested: Sequence[str] = (),
        description: str = "",
    ) -> StreamRequest:
        """A stream the transmitter pushes events to.

        ``endpoint_url`` is the push endpoint of the receiver as the transmitter reaches it,
        ``authorization_header`` the ``Authorization`` header the transmitter has to send (``""``
        for none), ``events_requested`` the requested event types (alias or URI).
        """
        return cls(
            delivery=StreamDelivery.push(endpoint_url, authorization_header),
            events_requested=events_requested,
            description=description or None,
        )

    @classmethod
    def poll(cls, events_requested: Sequence[str] = (), description: str = "") -> StreamRequest:
        """A stream the receiver polls events from."""
        return cls(delivery=StreamDelivery.poll(), events_requested=events_requested, description=description or None)

    @classmethod
    def parse(cls, claims: Mapping[str, Any]) -> StreamRequest:
        """Reads the body of a stream request strictly, for a transmitter: ``delivery``,
        ``events_requested`` and ``description``, each only if present. The members a transmitter
        supplies (``iss``, ``aud``, ...) and those it defines for itself are not read.

        Raises:
            StreamRequestError: a member has not the form SSF 1.0, section 8.1.1 gives it, with
                the member that was refused.
        """
        delivery = StreamDelivery.parse(claims["delivery"]) if claims.get("delivery") is not None else None
        events = claims.get("events_requested")
        if events is not None and (
            not isinstance(events, list | tuple) or not all(isinstance(event, str) for event in events)
        ):
            raise StreamRequestError("events_requested", "must be an array of strings")
        description = claims.get("description")
        if description is not None and not isinstance(description, str):
            raise StreamRequestError("description", "must be a string")
        return cls.as_sent(delivery=delivery, events_requested=events, description=description)

    @classmethod
    def from_claims(cls, claims: Mapping[str, Any] | None) -> StreamRequest:
        """Reads what a peer sent, leniently: a member that has not its form is one the request
        does not say."""
        if not claims:
            return cls()
        events = claims.get("events_requested")
        description = claims.get("description")
        delivery = StreamDelivery.from_claims(claims.get("delivery"))
        if delivery is not None and has_user_information(delivery.endpoint_url):
            # as every member that cannot be read: an endpoint with user information is one that
            # is not named. A transmitter reads the streams it keeps this way, and one stream
            # that was taken before such an endpoint was refused must not keep the others from
            # being read
            delivery = StreamDelivery(
                delivery.method, "", delivery.authorization_header, delivery.additional_properties
            )
        return cls.as_sent(
            delivery=delivery,
            events_requested=[event for event in events if isinstance(event, str)]
            if isinstance(events, list | tuple)
            else None,
            description=description if isinstance(description, str) else None,
        )

    @property
    def delivery(self) -> StreamDelivery | None:
        """How the SETs are delivered, ``None`` if the request does not say."""
        return self._delivery

    @property
    def events_requested(self) -> tuple[str, ...] | None:
        """The event type URIs asked for, ``None`` if the request does not say."""
        return self._events_requested

    @property
    def description(self) -> str | None:
        """The description, ``None`` if the request does not say."""
        return self._description

    @property
    def additional_properties(self) -> dict[str, Any]:
        """The members a transmitter defines for itself, as they are sent."""
        return dict(self._properties)

    def with_property(self, name: str, value: Any) -> StreamRequest:
        """The request with a member a transmitter defines for itself; ``None`` takes it out."""
        if not name.strip():
            raise ValueError("the name of a property must not be empty")
        return self._copy(properties={**self._properties, name: value})

    def merge(self, changes: StreamRequest) -> StreamRequest:
        """This request with what the other one says in place of what this one says: how an
        update (``PATCH``) changes a stream."""
        return StreamRequest.as_sent(
            delivery=changes._delivery if changes._delivery is not None else self._delivery,
            events_requested=changes._events_requested
            if changes._events_requested is not None
            else self._events_requested,
            description=changes._description if changes._description is not None else self._description,
            properties={**self._properties, **changes._properties},
        )

    def _copy(self, properties: Mapping[str, Any]) -> StreamRequest:
        return StreamRequest.as_sent(
            delivery=self._delivery,
            events_requested=self._events_requested,
            description=self._description,
            properties=properties,
        )

    @property
    def claims(self) -> Claims:
        """The request as the body of a create, update or replace."""
        claims: Claims = {}
        if self._delivery is not None:
            claims["delivery"] = self._delivery.claims
        if self._events_requested is not None:
            claims["events_requested"] = list(self._events_requested)
        if self._description is not None:
            claims["description"] = self._description
        claims.update(self._properties)
        return claims

    def __eq__(self, other: object) -> bool:
        return isinstance(other, StreamRequest) and other.claims == self.claims

    def __hash__(self) -> int:
        return hash((self._delivery, self._events_requested, self._description))

    def __repr__(self) -> str:
        return (
            f"StreamRequest(delivery={self._delivery!r}, events_requested={self._events_requested!r}, "
            f"description={self._description!r}, additional_properties={sorted(self._properties)})"
        )


class StreamConfiguration:
    """The configuration of an event stream (SSF 1.0, section 8.1.1), as a transmitter returns
    it: what the receiver asked for, completed by what the transmitter supplies."""

    __slots__ = ("_claims",)

    def __init__(self, claims: Claims | None = None) -> None:
        self._claims: Claims = {} if claims is None else claims

    @classmethod
    def push(
        cls,
        endpoint_url: str,
        authorization_header: str = "",
        events_requested: Sequence[str] = (),
        description: str = "",
    ) -> StreamConfiguration:
        """Deprecated since 0.10.0, removed in 0.11.0: what a receiver asks of a stream is a
        :class:`StreamRequest`, use :meth:`StreamRequest.push`."""
        warnings.warn(
            "StreamConfiguration.push is deprecated and removed in 0.11.0, use StreamRequest.push",
            DeprecationWarning,
            stacklevel=2,
        )
        return cls(StreamRequest.push(endpoint_url, authorization_header, events_requested, description).claims)

    @classmethod
    def poll(cls, events_requested: Sequence[str] = (), description: str = "") -> StreamConfiguration:
        """Deprecated since 0.10.0, removed in 0.11.0: what a receiver asks of a stream is a
        :class:`StreamRequest`, use :meth:`StreamRequest.poll`."""
        warnings.warn(
            "StreamConfiguration.poll is deprecated and removed in 0.11.0, use StreamRequest.poll",
            DeprecationWarning,
            stacklevel=2,
        )
        return cls(StreamRequest.poll(events_requested, description).claims)

    @classmethod
    def of(
        cls,
        request: StreamRequest,
        *,
        stream_id: str,
        issuer: str,
        audience: Sequence[str] = (),
        events_supported: Sequence[str] = (),
        events_delivered: Sequence[str] | None = None,
        delivery: StreamDelivery | None = None,
        min_verification_interval: timedelta | None = None,
        inactivity_timeout: timedelta | None = None,
    ) -> StreamConfiguration:
        """Completes a request to the configuration a transmitter answers with (SSF 1.0, section
        8.1.1): the members the transmitter supplies next to what the receiver asked for. The
        ``Authorization`` header of a push delivery is left out, as it is a secret of the
        receiver.

        Args:
            request: what the receiver asked for.
            stream_id: the identifier the transmitter gave the stream.
            issuer: the ``iss`` of the SETs of the stream.
            audience: the ``aud`` of the SETs of the stream.
            events_supported: the event types (alias or URI) the transmitter can deliver on it.
            events_delivered: the event types delivered; those asked for that are supported if
                ``None``, all supported ones if the request asked for none.
            delivery: the delivery as the transmitter has it, with the poll endpoint for
                instance; the one of the request, or poll delivery, if ``None``.
            min_verification_interval: how often the receiver may ask for a verification.
            inactivity_timeout: after how long without a sign of the receiver the transmitter
                may pause, disable or delete the stream.

        Raises:
            ValueError: the stream identifier or the issuer is empty.
        """
        if not stream_id.strip():
            raise ValueError("the stream_id must not be empty")
        if not issuer.strip():
            raise ValueError("the issuer must not be empty")
        supported = list(dict.fromkeys(event_types.resolve(event) for event in events_supported))
        requested = request.events_requested
        if events_delivered is not None:
            delivered = list(dict.fromkeys(event_types.resolve(event) for event in events_delivered))
        elif requested is not None:
            delivered = [event for event in requested if event in supported]
        else:
            delivered = list(supported)
        if delivery is None:
            delivery = request.delivery if request.delivery is not None else StreamDelivery.poll()
        claims: Claims = {
            "stream_id": stream_id,
            "iss": issuer,
            "aud": list(audience),
            "delivery": delivery.without_authorization_header().claims,
            "events_supported": supported,
        }
        if requested is not None:
            claims["events_requested"] = list(requested)
        claims["events_delivered"] = delivered
        if request.description is not None:
            claims["description"] = request.description
        if min_verification_interval is not None:
            claims["min_verification_interval"] = int(min_verification_interval.total_seconds())
        if inactivity_timeout is not None:
            claims["inactivity_timeout"] = int(inactivity_timeout.total_seconds())
        return cls(claims)

    @property
    def claims(self) -> Claims:
        """The members of the stream configuration."""
        return self._claims

    @property
    def stream_id(self) -> str:
        """The ``stream_id``, ``""`` if the transmitter has not assigned one."""
        return string_member(self._claims, "stream_id")

    @property
    def issuer(self) -> str:
        """The ``iss``, the issuer of the SETs of this stream."""
        return string_member(self._claims, "iss")

    @property
    def audience(self) -> list[str]:
        """The audiences of the SETs of this stream, empty if unknown."""
        return audiences(self._claims.get("aud"))

    @property
    def events_supported(self) -> list[str]:
        """The ``events_supported`` of the transmitter."""
        return strings(self._claims.get("events_supported"))

    @property
    def events_requested(self) -> list[str]:
        """The ``events_requested`` by the receiver."""
        return strings(self._claims.get("events_requested"))

    @property
    def events_delivered(self) -> list[str]:
        """The ``events_delivered`` on this stream."""
        return strings(self._claims.get("events_delivered"))

    @property
    def description(self) -> str:
        """The ``description``."""
        return string_member(self._claims, "description")

    @property
    def delivery(self) -> StreamDelivery | None:
        """How the SETs are delivered, ``None`` if the configuration has no ``delivery`` with a
        method."""
        return StreamDelivery.from_claims(self._claims.get("delivery"))

    @property
    def delivery_method_uri(self) -> str:
        """The identifier of the delivery method, see :attr:`DeliveryMethod.uri`."""
        return string_member(object_member(self._claims, "delivery"), "method")

    @property
    def delivery_endpoint_url(self) -> str:
        """The push endpoint of the receiver or the poll endpoint of the transmitter, ``""`` if absent."""
        return string_member(object_member(self._claims, "delivery"), "endpoint_url")

    @property
    def min_verification_interval(self) -> timedelta | None:
        """How often the receiver may ask for a verification (``min_verification_interval``, in
        seconds), ``None`` if the transmitter does not say."""
        return self._seconds("min_verification_interval")

    @property
    def inactivity_timeout(self) -> timedelta | None:
        """After how long without a sign of the receiver the transmitter may pause, disable or
        delete the stream (``inactivity_timeout``, in seconds), ``None`` if it does not say."""
        return self._seconds("inactivity_timeout")

    def _seconds(self, name: str) -> timedelta | None:
        value = self._claims.get(name)
        if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value) or value < 0:
            return None
        return timedelta(seconds=int(value))

    @property
    def request(self) -> StreamRequest:
        """What a receiver asked for, read from this configuration: its delivery, requested
        events and description."""
        return StreamRequest.from_claims(self._claims)

    def satisfies(self, request: StreamRequest) -> bool:
        """Whether this stream is what the request asks for, so that a receiver can use it as it
        is: the same delivery (method and, for push, endpoint), the ``Authorization`` header the
        request names, the same requested events, aliases resolved, and for every member a
        transmitter defines for itself the value the request has, of the stream and of the
        delivery. A transmitter that does not return the header, as it is a secret, or returns
        none or another value for a property, does not satisfy the request: the receiver sends
        it again then."""
        delivery = self.delivery
        requested = request.delivery
        if requested is not None:
            if delivery is None or not requested.has_same_target_as(delivery):
                return False
            # a secret: compared without saying how much of it is the same by the time it takes
            if requested.authorization_header and not _same_secret(
                requested.authorization_header, delivery.authorization_header
            ):
                return False
            if not _holds(object_member(self._claims, "delivery") or {}, requested.additional_properties):
                return False
        if not _holds(self._claims, request.additional_properties):
            return False
        if request.events_requested is None:
            return True
        return set(request.events_requested) == {event_types.resolve(event) for event in self.events_requested}

    def mismatch_of_transmitter_supplied(self, claims: Mapping[str, Any]) -> str:
        """The first member a transmitter supplies (``iss``, ``aud``, ``events_supported``,
        ``events_delivered``) that the given claims have with another value than this stream, for
        a transmitter that refuses a replace that changes one (SSF 1.0, section 8.1.1.4);
        ``""`` if there is none."""
        other = StreamConfiguration(dict(claims))
        if "iss" in claims and other.issuer != self.issuer:
            return "iss"
        if "aud" in claims and other.audience != self.audience:
            return "aud"
        if "events_supported" in claims and other.events_supported != self.events_supported:
            return "events_supported"
        if "events_delivered" in claims and other.events_delivered != self.events_delivered:
            return "events_delivered"
        return ""

    def __eq__(self, other: object) -> bool:
        return isinstance(other, StreamConfiguration) and other._claims == self._claims

    def __hash__(self) -> int:
        return id(self)

    def __repr__(self) -> str:
        return (
            f"StreamConfiguration(stream_id={self.stream_id!r}, issuer={self.issuer!r}, audience={self.audience!r}, "
            f"delivery={self.delivery!r}, events_delivered={self.events_delivered!r})"
        )


def _same_secret(expected: str, actual: str) -> bool:
    """Whether two secrets are the same, in a time that does not depend on where they differ. A
    ``str`` out of JSON can hold a surrogate without its pair, which is encoded as it is."""
    return hmac.compare_digest(expected.encode("utf-8", "surrogatepass"), actual.encode("utf-8", "surrogatepass"))


def _holds(members: Mapping[str, Any], expected: Mapping[str, Any]) -> bool:
    # what is asked for is never None, so a member the transmitter leaves out or returns as null
    # is another value
    return all(_same_json(value, members.get(name)) for name, value in expected.items())


def _same_json(expected: object, actual: object) -> bool:
    """Whether two parsed JSON values are the same value: numbers by their value (``1`` is
    ``1.0``), ``true`` and ``false`` only themselves, objects whatever the order of their
    members, arrays in their order."""
    if isinstance(expected, bool) or isinstance(actual, bool):
        return isinstance(expected, bool) and isinstance(actual, bool) and expected == actual
    if isinstance(expected, int | float) and isinstance(actual, int | float):
        try:
            return Decimal(str(expected)) == Decimal(str(actual))
        except InvalidOperation:  # not a finite number
            return expected == actual
    if isinstance(expected, dict) and isinstance(actual, dict):
        return expected.keys() == actual.keys() and all(
            _same_json(value, actual[name]) for name, value in expected.items()
        )
    if isinstance(expected, list | tuple) and isinstance(actual, list | tuple):
        return len(expected) == len(actual) and all(
            _same_json(one, other) for one, other in zip(expected, actual, strict=True)
        )
    return expected == actual


class StreamStatusValue:
    """Stream statuses (SSF 1.0, section 8.1.2); an open set."""

    ENABLED: Final = "enabled"
    """The stream delivers events."""
    PAUSED: Final = "paused"
    """The stream holds events back and delivers them when enabled again."""
    DISABLED: Final = "disabled"
    """The stream delivers no events and drops them."""


class StreamState(Enum):
    """The three values of a stream status in SSF 1.0, section 8.1.2."""

    ENABLED = StreamStatusValue.ENABLED
    """The transmitter delivers events over the stream."""
    PAUSED = StreamStatusValue.PAUSED
    """The transmitter holds events back and delivers them when the stream is enabled again."""
    DISABLED = StreamStatusValue.DISABLED
    """The transmitter delivers no events and does not hold them back."""

    @classmethod
    def of(cls, status: str) -> StreamState | None:
        """The state of that name, ``None`` if it is none of the three."""
        for state in cls:
            if state.value == status:
                return state
        return None

    @classmethod
    def names(cls) -> list[str]:
        """``enabled``, ``paused`` and ``disabled``."""
        return [state.value for state in cls]

    def __str__(self) -> str:
        return self.value


@dataclass(frozen=True, slots=True)
class StreamStatus:
    """The status of an event stream (SSF 1.0, section 8.1.2)."""

    stream_id: str
    """The identifier of the stream."""
    status: str
    """``enabled``, ``paused`` or ``disabled``; text, so that a receiver can tell what its
    transmitter said also when it is none of the three, see :attr:`state`."""
    reason: str = ""
    """Why the stream has that status, ``""`` if the transmitter gave none."""

    @classmethod
    def from_claims(cls, claims: Mapping[str, Any] | None) -> StreamStatus | None:
        """The status a response of the status endpoint says (SSF 1.0, section 8.1.2.1). Each
        member is read if it is a string and is ``""`` otherwise; nothing is checked, a status
        that is none of the specification included. ``None`` for no members."""
        if claims is None:
            return None
        members = dict(claims)
        return cls(
            string_member(members, "stream_id"), string_member(members, "status"), string_member(members, "reason")
        )

    @property
    def claims(self) -> Claims:
        """The status as the members of a response of the status endpoint: ``stream_id`` and
        ``status``, and ``reason`` if there is one."""
        claims: Claims = {"stream_id": self.stream_id, "status": self.status}
        if self.reason:
            claims["reason"] = self.reason
        return claims

    @property
    def state(self) -> StreamState | None:
        """The status as one of the values of SSF 1.0, ``None`` if it is none of them."""
        return StreamState.of(self.status)

    @property
    def is_enabled(self) -> bool:
        """Whether the stream delivers events."""
        return self.state is StreamState.ENABLED

    @property
    def is_paused(self) -> bool:
        """Whether the stream holds events back."""
        return self.state is StreamState.PAUSED

    @property
    def is_disabled(self) -> bool:
        """Whether the stream delivers no events and drops them."""
        return self.state is StreamState.DISABLED
