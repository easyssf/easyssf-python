"""The outbox of a transmitter in a database."""

from __future__ import annotations

import itertools
import json
import secrets
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Final

from easyssf.core.sql import (
    DEFAULT_TABLE_PREFIX,
    Database,
    DuplicateKeyError,
    Operations,
    Row,
    cut,
    first_int,
    in_clause,
    key,
)
from easyssf.core.unicode import REPLACEMENT_CHARACTER, storable

from ..outbox import DeadLetterCause, EntryStatus, OutboxEntry
from .schema import Tables

__all__ = ["KIND_POLL", "KIND_PUSH", "SqlOutboxStore"]

KIND_PUSH: Final = "ssf-push"
"""The kind of an entry the transmitter pushes."""
KIND_POLL: Final = "ssf-poll"
"""The kind of an entry its receiver fetches."""

_MAX_ERROR_LENGTH: Final = 500
_COLUMNS: Final = (
    "ID, KIND, ISSUER, OWNER_NAME, CONTAINER, CORRELATION_ID, ENTRY_TYPE, STATUS, PAYLOAD, METADATA, ATTEMPTS, "
    "NEXT_ATTEMPT_AT, LAST_ERROR, DEAD_LETTER_CAUSE, CREATED_AT, SETTLED_AT"
)
_UNCLAIMED: Final = "CLAIM_TOKEN = NULL, CLAIMED_UNTIL = NULL"
_sequence = itertools.count(1)


def _millis(at: datetime) -> int:
    return int(at.timestamp() * 1000)


def _from_millis(value: Any) -> datetime | None:
    return datetime.fromtimestamp(int(value) / 1000, tz=UTC) if value is not None else None


def _status(status: EntryStatus) -> str:
    return status.name


def _new_id(now: int) -> str:
    """An identifier that sorts by the time it was made, as the Java library makes them: entries
    of the same millisecond keep the order they were queued in."""
    return f"{now:012x}-{next(_sequence) & 0xFFFFFFFF:08x}-{secrets.randbits(56):014x}"


def _error(text: str) -> str | None:
    if not text:
        return None
    text = storable(text)
    if len(text.encode("utf-16-le")) // 2 <= _MAX_ERROR_LENGTH:
        return text
    return cut(text, _MAX_ERROR_LENGTH).removesuffix(REPLACEMENT_CHARACTER) + "..."


def _metadata(entry: OutboxEntry) -> str | None:
    metadata: dict[str, Any] = {}
    if entry.generation > 0:
        metadata["generation"] = entry.generation
    if entry.about_stream:
        # goes out whatever the status of its stream is
        metadata["regardless"] = True
    if entry.trace:
        # what the tracer wants kept, under the member the Java library reads it from
        metadata["trace"] = dict(entry.trace)
    return json.dumps(metadata, separators=(",", ":")) if metadata else None


def _trace(kept: object) -> dict[str, str]:
    if not isinstance(kept, dict):
        return {}
    return {name: value for name, value in kept.items() if isinstance(name, str) and isinstance(value, str)}


def _entry(row: Row) -> OutboxEntry:
    try:
        metadata = json.loads(row[9]) if row[9] else {}
    except ValueError:
        metadata = {}
    if not isinstance(metadata, dict):
        metadata = {}
    generation = metadata.get("generation")
    queued = _from_millis(row[14])
    assert queued is not None
    cause = str(row[13]) if row[13] else ""
    return OutboxEntry(
        issuer=str(row[2]),
        stream_id=str(row[3]),
        jti=str(row[5]),
        encoded_set=str(row[8]),
        push=str(row[1]) == KIND_PUSH,
        queued_at=queued,
        generation=generation if isinstance(generation, int) and not isinstance(generation, bool) else 0,
        trace=_trace(metadata.get("trace")),
        about_stream=metadata.get("regardless") is True,
        status=EntryStatus[str(row[7])],
        attempts=int(row[10] or 0),
        # the column has a time always: the one it was queued at is at once
        next_attempt_at=_from_millis(row[11]) if row[11] != row[14] else None,
        last_error=str(row[12] or ""),
        settled_at=_from_millis(row[15]),
        cause=next((known for known in DeadLetterCause if known.name == cause), None),
        receiver=str(row[4] or ""),
        event_type=str(row[6]),
        # the identifier of a row sorts as the rows were queued
        sequence=0,
    )


class SqlOutboxStore:
    """An :class:`~easyssf.transmitter.OutboxStore` on the table ``EASYSSF_OUTBOX``
    (``JdbcSsfOutboxStore`` in Java): the SETs that wait survive a restart, and several nodes of
    an application deliver from one outbox.

    An entry is found by the SHA-256 of its issuer, stream and ``jti`` (``DEDUP_KEY``), which the
    table holds to be unique: the same SET is taken once, whichever node queues it. A node
    claims an entry before it pushes it (``CLAIM_TOKEN``, ``CLAIMED_UNTIL``), with one
    ``UPDATE`` that only one node wins, and a claim a node left behind when it died ends with
    its lease. Times are milliseconds since the epoch.

    The rows are written as the Java library writes them: the kind ``ssf-push`` or ``ssf-poll``,
    the stream as the owner, the receiver as the container, the ``jti`` as the correlation
    identifier, the event type, the SET as the payload and the generation of the stream in the
    metadata.

    Args:
        operations: what runs the statements, on an engine: queuing a SET is an insert that may
            fail, which a transaction of the caller would not survive on PostgreSQL.
        table_prefix: the prefix of the table names.
        clock: tells the time a row is written at; the system clock by default.
    """

    def __init__(
        self,
        operations: Operations,
        table_prefix: str = DEFAULT_TABLE_PREFIX,
        *,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        self._operations = operations
        self._table = Tables(table_prefix).outbox
        self._clock = clock if clock is not None else lambda: datetime.now(tz=UTC)

    async def _query(self, where: str, *arguments: Any, limit: int = -1) -> list[OutboxEntry]:
        # A SET an application queues in a transaction of its own is a row that is written and
        # not committed until the transaction ends. With its default isolation SQL Server has a
        # query wait for such a row, so one open transaction would stop the drainer and the
        # polls of all streams: the queries that look through the outbox pass over locked rows
        # there. READCOMMITTEDLOCK, as READPAST alone is refused where the database reads a
        # snapshot (READ_COMMITTED_SNAPSHOT).
        product = Database.of(await self._operations.database_product_name())
        hint = " WITH (READCOMMITTEDLOCK, READPAST)" if product is Database.SQLSERVER else ""
        rows = await self._operations.query(
            f"SELECT {_COLUMNS} FROM {self._table}{hint} WHERE {where} ORDER BY CREATED_AT, ID", limit, *arguments
        )
        return [_entry(row) for row in rows]

    async def add(self, entry: OutboxEntry) -> bool:
        """Queues the entry unless the outbox has one for its stream and ``jti``."""
        if entry.status not in (EntryStatus.PENDING, EntryStatus.HELD):
            raise ValueError("an entry is queued as pending or held")
        if not entry.issuer or not entry.stream_id or not entry.jti:
            raise ValueError("an entry needs an issuer, a stream and a jti")
        dedup = key(entry.issuer, entry.stream_id, entry.jti)
        if await self._query("DEDUP_KEY = ?", dedup, limit=1):
            return False
        created = _millis(entry.queued_at)
        due = max(_millis(entry.next_attempt_at), created) if entry.next_attempt_at is not None else created
        try:
            await self._operations.update(
                f"INSERT INTO {self._table} (ID, KIND, ISSUER_KEY, ISSUER, OWNER_KEY, OWNER_NAME, CONTAINER, "
                "DEDUP_KEY, CORRELATION_ID, ENTRY_TYPE, STATUS, PAYLOAD, METADATA, ATTEMPTS, NEXT_ATTEMPT_AT, "
                "CREATED_AT) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                _new_id(_millis(self._clock())),
                KIND_PUSH if entry.push else KIND_POLL,
                key(entry.issuer),
                entry.issuer,
                key(entry.issuer, entry.stream_id),
                entry.stream_id,
                entry.receiver or None,
                dedup,
                entry.jti,
                # the table wants one: an entry queued without says so
                entry.event_type or "unknown",
                _status(entry.status),
                entry.encoded_set,
                _metadata(entry),
                entry.attempts,
                due,
                created,
            )
        except DuplicateKeyError:
            # another node queued the same SET at the same moment
            return False
        return True

    async def has(self, issuer: str, stream_id: str, jti: str) -> bool:
        """Whether the outbox has an entry for that SET."""
        rows = await self._operations.query(
            f"SELECT COUNT(*) FROM {self._table} WHERE DEDUP_KEY = ?", 1, key(issuer, stream_id, jti)
        )
        return (first_int(rows) or 0) > 0

    async def find(self, issuer: str, stream_id: str, jti: str) -> OutboxEntry | None:
        """The entry of that SET, ``None`` if there is none."""
        found = await self._query("DEDUP_KEY = ?", key(issuer, stream_id, jti), limit=1)
        return found[0] if found else None

    async def save(self, entry: OutboxEntry) -> None:
        """Keeps what became of an entry, and ends the claim on it; nothing if the entry is gone."""
        created = _millis(entry.queued_at)
        await self._operations.update(
            f"UPDATE {self._table} SET KIND = ?, STATUS = ?, ATTEMPTS = ?, NEXT_ATTEMPT_AT = ?, LAST_ERROR = ?, "
            # an entry that is queued anew is one that was just queued
            "CREATED_AT = ?, "
            f"DEAD_LETTER_CAUSE = ?, SETTLED_AT = ?, METADATA = ?, {_UNCLAIMED} WHERE DEDUP_KEY = ?",
            KIND_PUSH if entry.push else KIND_POLL,
            _status(entry.status),
            entry.attempts,
            _millis(entry.next_attempt_at) if entry.next_attempt_at is not None else created,
            _error(entry.last_error),
            created,
            entry.cause.name if entry.cause is not None else None,
            _millis(entry.settled_at) if entry.settled_at is not None else None,
            _metadata(entry),
            key(entry.issuer, entry.stream_id, entry.jti),
        )

    async def remove(self, entry: OutboxEntry) -> None:
        """Drops an entry."""
        await self._operations.update(
            f"DELETE FROM {self._table} WHERE DEDUP_KEY = ?", key(entry.issuer, entry.stream_id, entry.jti)
        )

    @staticmethod
    def _of_statuses(statuses: tuple[EntryStatus, ...]) -> tuple[str, list[str]]:
        if not statuses:
            return "", []
        return f" AND STATUS IN ({in_clause(len(statuses))})", [_status(status) for status in statuses]

    async def of_stream(self, issuer: str, stream_id: str, *statuses: EntryStatus) -> list[OutboxEntry]:
        """The entries of a stream in the order they were queued, of the given statuses or all."""
        among, names = self._of_statuses(statuses)
        return await self._query(f"OWNER_KEY = ?{among}", key(issuer, stream_id), *names)

    async def all(self, issuer: str, *statuses: EntryStatus) -> list[OutboxEntry]:
        """The entries of a transmitter in the order they were queued, of the given statuses or all."""
        among, names = self._of_statuses(statuses)
        return await self._query(f"ISSUER_KEY = ?{among}", key(issuer), *names)

    async def due(self, issuer: str, now: datetime) -> list[OutboxEntry]:
        """The pushed entries that are pending, due and claimed by nobody, in the order they were
        queued."""
        at = _millis(now)
        return await self._query(
            "KIND = ? AND ISSUER_KEY = ? AND STATUS = 'PENDING' AND NEXT_ATTEMPT_AT <= ? "
            "AND (CLAIM_TOKEN IS NULL OR CLAIMED_UNTIL <= ?)",
            KIND_PUSH,
            key(issuer),
            at,
            at,
        )

    async def claim(self, entry: OutboxEntry, token: str, until: datetime, now: datetime) -> bool:
        """Claims a pending entry for the node with that token, unless another node holds it or
        it is not delivered the way it was read any more: one ``UPDATE`` that one node wins."""
        claimed = await self._operations.update(
            f"UPDATE {self._table} SET CLAIM_TOKEN = ?, CLAIMED_UNTIL = ? WHERE DEDUP_KEY = ? AND KIND = ? "
            "AND STATUS = 'PENDING' AND (CLAIM_TOKEN IS NULL OR CLAIM_TOKEN = ? OR CLAIMED_UNTIL <= ?)",
            token,
            _millis(until),
            key(entry.issuer, entry.stream_id, entry.jti),
            KIND_PUSH if entry.push else KIND_POLL,
            token,
            _millis(now),
        )
        return claimed == 1

    async def change_delivery(
        self, issuer: str, stream_id: str, push: bool, now: datetime, *, held: bool = False
    ) -> int:
        """Makes what waits for a stream entries that are pushed or polled, with one ``UPDATE``;
        what a node holds stays as it is unless ``held``. The statements ``outboxChangeKind``
        and ``outboxHandOver`` of the Java library, which leave ``NEXT_ATTEMPT_AT`` as it is:
        here what is moved is due at once."""
        statement = (
            f"UPDATE {self._table} SET KIND = ?, NEXT_ATTEMPT_AT = CREATED_AT, {_UNCLAIMED} "
            "WHERE KIND = ? AND OWNER_KEY = ? AND STATUS IN (?, ?)"
        )
        arguments: list[Any] = [
            KIND_PUSH if push else KIND_POLL,
            KIND_POLL if push else KIND_PUSH,
            key(issuer, stream_id),
            _status(EntryStatus.PENDING),
            _status(EntryStatus.HELD),
        ]
        if not held:
            statement += " AND (CLAIM_TOKEN IS NULL OR CLAIMED_UNTIL <= ?)"
            arguments.append(_millis(now))
        return await self._operations.update(statement, *arguments)

    async def delete_stream(self, issuer: str, stream_id: str) -> int:
        """Drops the entries of a stream; how many there were."""
        return await self._operations.update(f"DELETE FROM {self._table} WHERE OWNER_KEY = ?", key(issuer, stream_id))
