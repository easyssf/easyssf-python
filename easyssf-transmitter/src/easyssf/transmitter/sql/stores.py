"""The streams of a transmitter, their subjects and its receiver registrations in a database."""

from __future__ import annotations

import contextlib
import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from easyssf.core import Claims, DeliveryMethod, Profile, StreamRequest, StreamState
from easyssf.core.sql import (
    DEFAULT_TABLE_PREFIX,
    DuplicateKeyError,
    Operations,
    Row,
    SqlError,
    in_clause,
    key,
    key_of_text,
)

from ..auth import ReceiverAccess
from ..registration import ReceiverRegistration
from ..store import Stream, subject_key
from .schema import Tables

__all__ = ["SqlReceiverRegistrationStore", "SqlStreamStore", "SqlSubjectStore"]

Clock = Callable[[], datetime]


def system_clock() -> datetime:
    """The time of the system, in UTC."""
    return datetime.now(tz=UTC)


_STREAM_COLUMNS: Final = (
    "STREAM_ID, RECEIVER, STATUS, STATUS_REASON, CONFIGURATION, REQUEST, ATTRIBUTES, CREATED_AT, UPDATED_AT, "
    "LAST_ACTIVITY_AT, GENERATION"
)
_LAST_VERIFICATION: Final = "easyssf.last_verification_at"
"""The attribute a stream keeps the time of its last verification request under, in seconds: the
table has no column for it."""
_FOLLOWED: Final = "FOLLOWED"
_EXCLUDED: Final = "EXCLUDED"
_SUBJECT_CHUNK: Final = 100


def _seconds(at: datetime | None) -> int | None:
    return int(at.timestamp()) if at is not None else None


def _from_seconds(value: Any) -> datetime | None:
    return datetime.fromtimestamp(int(value), tz=UTC) if value is not None else None


def _json(text: Any, what: str) -> dict[str, Any]:
    try:
        parsed = json.loads(text) if text else {}
    except ValueError as error:
        raise SqlError(f"{what} is not stored as JSON") from error
    if not isinstance(parsed, dict):
        raise SqlError(f"{what} is not stored as a JSON object")
    return parsed


def _dump(value: Mapping[str, Any]) -> str:
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False)


class SqlStreamStore:
    """A :class:`~easyssf.transmitter.StreamStore` on the table ``EASYSSF_STREAM``
    (``JdbcSsfStreamStore`` in Java): the streams survive a restart and are the same for every
    node of an application.

    A stream is kept as what its receiver asked for (``REQUEST``, with the ``Authorization``
    header of its pushes, which is a secret: protect the table like one) and what the stream
    delivers (``CONFIGURATION``), both as JSON. Times are seconds since the epoch, so a stream
    read back has its times without their fractions.

    Args:
        operations: what runs the statements.
        table_prefix: the prefix of the table names.
        clock: tells when a stream was changed; the system clock by default.
    """

    def __init__(
        self, operations: Operations, table_prefix: str = DEFAULT_TABLE_PREFIX, *, clock: Clock | None = None
    ) -> None:
        self._operations = operations
        self._table = Tables(table_prefix).stream
        self._clock: Clock = clock if clock is not None else system_clock

    def _stream(self, issuer: str, row: Row) -> Stream:
        stream_id = str(row[0])
        what = f"The stream {stream_id}"
        configuration = _json(row[4], what)
        attributes = {name: str(value) for name, value in _json(row[6], what).items()}
        verified = attributes.pop(_LAST_VERIFICATION, None)
        created = _from_seconds(row[7])
        delivered = configuration.get("events_delivered")
        return Stream(
            issuer=issuer,
            stream_id=stream_id,
            receiver=str(row[1]),
            request=StreamRequest.from_claims(_json(row[5], what)),
            events_delivered=tuple(event for event in delivered if isinstance(event, str))
            if isinstance(delivered, list)
            else (),
            created_at=created if created is not None else datetime.fromtimestamp(0, tz=UTC),
            status=str(row[2]) if row[2] else StreamState.ENABLED.value,
            reason=str(row[3] or ""),
            generation=int(row[10] or 0),
            last_verification_at=_from_seconds(verified) if verified and verified.isdigit() else None,
            last_activity_at=_from_seconds(row[9]),
            attributes=attributes,
        )

    async def _query(self, issuer: str, where: str, *arguments: Any) -> list[Stream]:
        rows = await self._operations.query(
            f"SELECT {_STREAM_COLUMNS} FROM {self._table} WHERE ISSUER_KEY = ?{where} ORDER BY CREATED_AT, STREAM_ID",
            -1,
            key(issuer),
            *arguments,
        )
        return [self._stream(issuer, row) for row in rows]

    async def save(self, stream: Stream) -> None:
        """Keeps the stream, in place of the one with its identifier."""
        if not stream.issuer or not stream.stream_id:
            raise ValueError("the stream must have an issuer and a stream_id")
        delivery = stream.request.delivery
        configuration: dict[str, Any] = {"stream_id": stream.stream_id, "iss": stream.issuer}
        if delivery is not None:
            # what a receiver is told: without the header of its pushes
            shown = dict(delivery.claims)
            shown.pop("authorization_header", None)
            configuration["delivery"] = shown
        if stream.request.events_requested is not None:
            configuration["events_requested"] = list(stream.request.events_requested)
        configuration["events_delivered"] = list(stream.events_delivered)
        if stream.request.description is not None:
            configuration["description"] = stream.request.description
        attributes: dict[str, str] = dict(stream.attributes)
        if stream.last_verification_at is not None:
            attributes[_LAST_VERIFICATION] = str(_seconds(stream.last_verification_at))
        values = (
            key(stream.receiver),
            stream.receiver,
            stream.status or None,
            stream.reason or None,
            _dump(configuration),
            _dump(stream.request.claims),
            _dump(attributes) if attributes else None,
            _seconds(stream.created_at),
            _seconds(self._clock()),
            _seconds(stream.last_activity_at),
            stream.generation,
        )
        update = (
            f"UPDATE {self._table} SET RECEIVER_KEY = ?, RECEIVER = ?, STATUS = ?, STATUS_REASON = ?, "
            "CONFIGURATION = ?, REQUEST = ?, ATTRIBUTES = ?, CREATED_AT = ?, UPDATED_AT = ?, LAST_ACTIVITY_AT = ?, "
            "GENERATION = ? WHERE ISSUER_KEY = ? AND STREAM_ID = ?"
        )
        issuer_key = key(stream.issuer)
        if await self._operations.update(update, *values, issuer_key, stream.stream_id) == 1:
            return
        try:
            await self._operations.update(
                f"INSERT INTO {self._table} (ISSUER_KEY, STREAM_ID, ISSUER, RECEIVER_KEY, RECEIVER, STATUS, "
                "STATUS_REASON, CONFIGURATION, REQUEST, ATTRIBUTES, CREATED_AT, UPDATED_AT, LAST_ACTIVITY_AT, "
                "GENERATION) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                issuer_key,
                stream.stream_id,
                stream.issuer,
                *values,
            )
        except DuplicateKeyError:
            # another node created it at the same moment
            await self._operations.update(update, *values, issuer_key, stream.stream_id)

    async def find(self, issuer: str, stream_id: str) -> Stream | None:
        """The stream with that identifier, ``None`` if the issuer has none."""
        for stream in await self._query(issuer, " AND STREAM_ID = ?", stream_id):
            # a collation that takes A for a finds the stream of another identifier
            if stream.stream_id == stream_id:
                return stream
        return None

    async def of_receiver(self, issuer: str, receiver: str) -> list[Stream]:
        """The streams of a receiver, in the order they were created."""
        return await self._query(issuer, " AND RECEIVER_KEY = ?", key(receiver))

    async def all(self, issuer: str) -> list[Stream]:
        """The streams of a transmitter, in the order they were created."""
        return await self._query(issuer, "")

    async def delete(self, issuer: str, stream_id: str) -> bool:
        """Removes the stream; whether there was one."""
        if await self.find(issuer, stream_id) is None:
            return False
        deleted = await self._operations.update(
            f"DELETE FROM {self._table} WHERE ISSUER_KEY = ? AND STREAM_ID = ?", key(issuer), stream_id
        )
        return deleted > 0


class SqlSubjectStore:
    """A :class:`~easyssf.transmitter.SubjectStore` on the table ``EASYSSF_STREAM_SUBJECT``
    (``JdbcSsfStreamSubjectStore`` in Java): which stream follows or leaves out which subject.
    A subject is looked up by the SHA-256 of its JSON with the members in order."""

    def __init__(self, operations: Operations, table_prefix: str = DEFAULT_TABLE_PREFIX) -> None:
        self._operations = operations
        self._table = Tables(table_prefix).stream_subject

    async def _put(self, issuer: str, stream_id: str, subject: Claims, kind: str) -> None:
        canonical = subject_key(subject)
        arguments = (key(issuer), key_of_text(canonical), stream_id)
        where = "WHERE ISSUER_KEY = ? AND SUBJECT_KEY = ? AND STREAM_ID = ?"
        if await self._operations.update(f"UPDATE {self._table} SET KIND = ? {where}", kind, *arguments) > 0:
            return
        try:
            await self._operations.update(
                f"INSERT INTO {self._table} (ISSUER_KEY, SUBJECT_KEY, STREAM_ID, KIND, SUBJECT) VALUES (?, ?, ?, ?, ?)",
                *arguments,
                kind,
                canonical,
            )
        except DuplicateKeyError:
            await self._operations.update(f"UPDATE {self._table} SET KIND = ? {where}", kind, *arguments)

    async def add(self, issuer: str, stream_id: str, subject: Claims) -> None:
        """The receiver wants the events of the subject (SSF 1.0, section 8.1.3.2)."""
        await self._put(issuer, stream_id, subject, _FOLLOWED)

    async def remove(self, issuer: str, stream_id: str, subject: Claims) -> None:
        """The receiver wants no events of the subject (section 8.1.3.3)."""
        await self._put(issuer, stream_id, subject, _EXCLUDED)

    async def _subjects(self, issuer: str, stream_id: str, kind: str) -> list[Claims]:
        rows = await self._operations.query(
            f"SELECT SUBJECT FROM {self._table} WHERE ISSUER_KEY = ? AND STREAM_ID = ? AND KIND = ? "
            "ORDER BY SUBJECT_KEY",
            -1,
            key(issuer),
            stream_id,
            kind,
        )
        return [_json(row[0], f"A subject of the stream {stream_id}") for row in rows]

    async def added(self, issuer: str, stream_id: str) -> list[Claims]:
        """The subjects the receiver added."""
        return await self._subjects(issuer, stream_id, _FOLLOWED)

    async def removed(self, issuer: str, stream_id: str) -> list[Claims]:
        """The subjects the receiver removed."""
        return await self._subjects(issuer, stream_id, _EXCLUDED)

    async def _has(self, issuer: str, stream_id: str, keys: set[str], kind: str) -> bool:
        hashed = sorted(key_of_text(canonical) for canonical in keys)
        for start in range(0, len(hashed), _SUBJECT_CHUNK):
            chunk = hashed[start : start + _SUBJECT_CHUNK]
            rows = await self._operations.query(
                f"SELECT STREAM_ID FROM {self._table} WHERE ISSUER_KEY = ? AND KIND = ? AND STREAM_ID = ? "
                f"AND SUBJECT_KEY IN ({in_clause(len(chunk))})",
                -1,
                key(issuer),
                kind,
                stream_id,
                *chunk,
            )
            if any(str(row[0]) == stream_id for row in rows):
                return True
        return False

    async def has_added(self, issuer: str, stream_id: str, keys: set[str]) -> bool:
        """Whether one of the subjects with these keys was added."""
        return await self._has(issuer, stream_id, keys, _FOLLOWED)

    async def has_removed(self, issuer: str, stream_id: str, keys: set[str]) -> bool:
        """Whether one of the subjects with these keys was removed."""
        return await self._has(issuer, stream_id, keys, _EXCLUDED)

    async def delete(self, issuer: str, stream_id: str) -> None:
        """Forgets the subjects of a stream."""
        await self._operations.update(
            f"DELETE FROM {self._table} WHERE ISSUER_KEY = ? AND STREAM_ID = ?", key(issuer), stream_id
        )


def _registration_claims(registration: ReceiverRegistration) -> dict[str, Any]:
    def seconds(duration: timedelta | None) -> float | None:
        return duration.total_seconds() if duration is not None else None

    claims: dict[str, Any] = {
        "name": registration.name,
        "client_id": registration.client_id or None,
        "description": registration.description or None,
        "audience": list(registration.audience) if registration.audience is not None else None,
        "events": list(registration.events) if registration.events is not None else None,
        "delivery_methods": [method.uri for method in registration.delivery_methods]
        if registration.delivery_methods is not None
        else None,
        "access": registration.access.value if registration.access is not None else None,
        "push_endpoint_patterns": list(registration.push_endpoint_patterns) or None,
        "min_verification_interval": seconds(registration.min_verification_interval),
        "inactivity_timeout": seconds(registration.inactivity_timeout),
        "default_stream_status": registration.default_stream_status.value
        if registration.default_stream_status is not None
        else None,
        "verify_stream_after_creation": registration.verify_stream_after_creation,
        "verification_regardless_of_status": registration.verification_regardless_of_status or None,
        "attributes": dict(registration.attributes) or None,
        # by the name of the Java constant, which the Java store reads and cannot do without
        "profile": registration.profile.name,
        "trace_propagation": registration.trace_propagation or None,
    }
    return {name: value for name, value in claims.items() if value is not None}


def _registration(claims: Mapping[str, Any]) -> ReceiverRegistration:
    def duration(name: str) -> timedelta | None:
        value = claims.get(name)
        return timedelta(seconds=value) if isinstance(value, int | float) and not isinstance(value, bool) else None

    def texts(name: str) -> list[str] | None:
        value = claims.get(name)
        return [text for text in value if isinstance(text, str)] if isinstance(value, list) else None

    methods = texts("delivery_methods")
    access = claims.get("access")
    status = claims.get("default_stream_status")
    attributes = claims.get("attributes")
    verify = claims.get("verify_stream_after_creation")
    return ReceiverRegistration(
        name=str(claims.get("name", "")),
        client_id=str(claims.get("client_id") or ""),
        description=str(claims.get("description") or ""),
        audience=texts("audience"),
        events=texts("events"),
        delivery_methods=[method for method in map(DeliveryMethod.from_uri, methods) if method is not None]
        if methods is not None
        else None,
        access=next((known for known in ReceiverAccess if known.value == access), None),
        push_endpoint_patterns=texts("push_endpoint_patterns") or (),
        min_verification_interval=duration("min_verification_interval"),
        inactivity_timeout=duration("inactivity_timeout"),
        default_stream_status=StreamState.of(status) if isinstance(status, str) else None,
        verify_stream_after_creation=verify if isinstance(verify, bool) else None,
        verification_regardless_of_status=claims.get("verification_regardless_of_status") is True,
        trace_propagation=claims.get("trace_propagation") is True,
        profile=Profile.SSE_CAEP if claims.get("profile") == Profile.SSE_CAEP.name else Profile.SSF_1_0,
        attributes={str(name): str(value) for name, value in attributes.items()}
        if isinstance(attributes, dict)
        else {},
    )


class SqlReceiverRegistrationStore:
    """A :class:`~easyssf.transmitter.ReceiverRegistrationStore` on the table ``EASYSSF_RECEIVER``
    (``JdbcSsfReceiverRegistrationStore`` in Java): what a transmitter knows of its receivers, as
    JSON. A client is one receiver of a transmitter, which the table holds to as well."""

    def __init__(self, operations: Operations, table_prefix: str = DEFAULT_TABLE_PREFIX) -> None:
        self._operations = operations
        self._table = Tables(table_prefix).receiver

    async def save(self, issuer: str, registration: ReceiverRegistration) -> None:
        """Keeps the registration, in place of the one with its name.

        Raises:
            ValueError: another receiver of the transmitter is that client already.
        """
        issuer = issuer.rstrip("/")
        taken = f"the client {registration.client_id} is another receiver already"
        if registration.client_id:
            other = await self.find_by_client_id(issuer, registration.client_id)
            if other is not None and other.name != registration.name:
                raise ValueError(f"the client {registration.client_id} is the receiver {other.name} already")
        client_key = key(registration.client_id) if registration.client_id else None
        stored = _dump(_registration_claims(registration))
        keys = (key(issuer), key(registration.name))
        update = f"UPDATE {self._table} SET CLIENT_KEY = ?, REGISTRATION = ? WHERE ISSUER_KEY = ? AND NAME_KEY = ?"
        try:
            if await self._operations.update(update, client_key, stored, *keys) > 0:
                return
            with contextlib.suppress(DuplicateKeyError):
                await self._operations.update(
                    f"INSERT INTO {self._table} (ISSUER_KEY, NAME_KEY, ISSUER, NAME, CLIENT_KEY, REGISTRATION) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    *keys,
                    issuer,
                    registration.name,
                    client_key,
                    stored,
                )
                return
            # another node saved it at the same moment, or another receiver is that client
            if await self.find(issuer, registration.name) is None:
                raise ValueError(taken)
            await self._operations.update(update, client_key, stored, *keys)
        except DuplicateKeyError as error:
            # the table holds a client to one receiver of a transmitter
            raise ValueError(taken) from error

    async def _first(self, where: str, *arguments: Any) -> ReceiverRegistration | None:
        rows = await self._operations.query(f"SELECT REGISTRATION FROM {self._table} WHERE {where}", 1, *arguments)
        return _registration(_json(rows[0][0], "A receiver registration")) if rows else None

    async def find(self, issuer: str, name: str) -> ReceiverRegistration | None:
        """The registration of the receiver of that name, ``None`` if it is not registered."""
        return await self._first("ISSUER_KEY = ? AND NAME_KEY = ?", key(issuer.rstrip("/")), key(name))

    async def find_by_client_id(self, issuer: str, client_id: str) -> ReceiverRegistration | None:
        """The registration of the receiver that is the client, ``None`` if there is none."""
        if not client_id:
            return None
        return await self._first("ISSUER_KEY = ? AND CLIENT_KEY = ?", key(issuer.rstrip("/")), key(client_id))

    async def all(self, issuer: str) -> list[ReceiverRegistration]:
        """The registrations of a transmitter, by name."""
        rows = await self._operations.query(
            f"SELECT REGISTRATION FROM {self._table} WHERE ISSUER_KEY = ? ORDER BY NAME", -1, key(issuer.rstrip("/"))
        )
        return [_registration(_json(row[0], "A receiver registration")) for row in rows]

    async def delete(self, issuer: str, name: str) -> bool:
        """Removes a registration; whether there was one."""
        deleted = await self._operations.update(
            f"DELETE FROM {self._table} WHERE ISSUER_KEY = ? AND NAME_KEY = ?", key(issuer.rstrip("/")), key(name)
        )
        return deleted > 0
