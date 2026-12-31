"""The revocation store on a database table."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime, timedelta
from typing import Final

from easyssf.core.sql import (
    DEFAULT_TABLE_PREFIX,
    DuplicateKeyError,
    Operations,
    SqlError,
    utf16_length,
    utf16_units,
)
from easyssf.core.unicode import is_well_formed
from easyssf.receiver import Clock
from easyssf.receiver.errors import system_clock

from .dedup import millis, millis_of
from .schema import MAX_IDENTIFIER_LENGTH, create_revocation_table, identifiers, prepare_table
from .statements import StoreStatements, revocation_table

__all__ = ["SqlTokenRevocationStore"]

_KIND_SESSION: Final = "SESSION"
_KIND_SUBJECT: Final = "SUBJECT"
# what is appended to the kind of a row whose issuer, id or both are kept as their hash
_ISSUER_HASHED: Final = "/ISS"
_ID_HASHED: Final = "/ID"
_BOTH_HASHED: Final = "/ISS+ID"
_DEFAULT_TTL: Final = timedelta(hours=24)
_MAX_ATTEMPTS: Final = 10
"""How often a revocation is tried when other instances change the same row."""


def _keep(value: str) -> tuple[str, bool]:
    """What a column keeps for an identifier, and whether that is its hash. An identifier the
    column cannot keep, one that is too long, holds U+0000 or is not Unicode, is kept as the
    SHA-256 of its UTF-16 code units, in hex, as the Java library does: a revocation must not be
    lost because of what a transmitter chose as an id, and must not apply to another one."""
    if is_well_formed(value) and "\x00" not in value and utf16_length(value) <= MAX_IDENTIFIER_LENGTH:
        return value, False
    characters = b"".join(unit.to_bytes(2, "big") for unit in utf16_units(value))
    return hashlib.sha256(characters).hexdigest(), True


def _kind_of(kind: str, issuer_hashed: bool, id_hashed: bool) -> str:
    if issuer_hashed and id_hashed:
        return kind + _BOTH_HASHED
    if issuer_hashed:
        return kind + _ISSUER_HASHED
    if id_hashed:
        return kind + _ID_HASHED
    return kind


class SqlTokenRevocationStore:
    """A :class:`~easyssf.receiver.TokenRevocationStore` that keeps revoked sessions and subjects
    in a database table shared by the instances of an application
    (``JdbcSsfTokenRevocationStore`` in Java): a revocation one instance received holds for the
    requests every instance answers.

    A revocation is remembered for the time to live, at least the longest lifetime of the access
    tokens and sessions it guards. An event delivered late does not shorten a more recent
    revocation of the same subject, and of two instances that record one at the same moment
    the most recent is kept, for the longer of their two times. Expired rows are removed with every revocation and by
    :meth:`purge_expired`.

    Args:
        operations: what runs the statements.
        statements: the statements to run, those of the library for the default table prefix if
            ``None``.
        ttl: how long a revocation is remembered, 24 hours if not positive.
        clock: the clock of the store; the system clock by default.
    """

    name: Final = "SqlTokenRevocationStore"

    def __init__(
        self,
        operations: Operations,
        statements: StoreStatements | None = None,
        *,
        ttl: timedelta = _DEFAULT_TTL,
        clock: Clock | None = None,
    ) -> None:
        self._operations = operations
        self._statements = statements if statements is not None else StoreStatements(DEFAULT_TABLE_PREFIX)
        self._table = revocation_table(self._statements.table_prefix)
        self._ttl = ttl if ttl > timedelta(0) else _DEFAULT_TTL
        self.clock: Clock = clock if clock is not None else system_clock
        """The clock of the store."""

    @property
    def table(self) -> str:
        """The name of the table."""
        return self._table

    async def prepare_table(self, *, create: bool, hint: str = "") -> None:
        """Makes sure the table exists and compares identifiers exactly, see
        :func:`easyssf.sqlalchemy.prepare_table`."""
        await prepare_table(
            self._operations,
            self._table,
            create_revocation_table(self._statements.table_prefix),
            create=create,
            hint=hint,
        )

    async def _revoke(self, kind: str, issuer: str, identifier: str, revoked_at: datetime) -> None:
        if not issuer.strip() or not identifier.strip():
            raise ValueError("issuer and id must not be empty")
        (issuer, issuer_hashed), (identifier, id_hashed) = _keep(issuer), _keep(identifier)
        written = await identifiers(self._operations)
        issuer, identifier = written.stored(issuer), written.stored(identifier)
        kind = _kind_of(kind, issuer_hashed, id_hashed)
        now = self.clock()
        await self.purge_expired()
        revoked, expires = millis(revoked_at), millis(now) + millis_of(self._ttl)
        # Another instance may revoke the same session or subject at this moment, or remove an
        # expired row: a row that turns up between two of the statements, or goes away, is seen
        # by the next round, as each statement says what the row has to be like for it to count
        for _ in range(_MAX_ATTEMPTS):
            if await self._update(kind, issuer, identifier, revoked, expires) or await self._is_recorded(
                kind, issuer, identifier, revoked, expires
            ):
                return
            try:
                await self._operations.update(
                    self._statements.revocation_insert, kind, issuer, identifier, revoked, expires
                )
            except DuplicateKeyError:
                # revoked by another instance in between: the next round sees its row
                continue
            return
        # not recorded: the handler fails and the SET is delivered again
        raise SqlError(
            "The revocation could not be recorded, as other instances kept changing it; it is tried again when "
            "the SET is delivered again"
        )

    async def _update(self, kind: str, issuer: str, identifier: str, revoked_at: int, expires_at: int) -> bool:
        """Records the revocation in a row that is there; whether a row was changed. ``False``
        does not say that there is no row: one that has the revocation already, or a more recent
        one that is kept for as long, is not changed, see :meth:`_is_recorded`."""
        # an older revocation, or one of the same time, moves to this one, and is kept for as
        # long as the longer of the two
        if (
            await self._operations.update(
                self._statements.revocation_update,
                revoked_at,
                expires_at,
                expires_at,
                kind,
                issuer,
                identifier,
                revoked_at,
            )
            > 0
        ):
            return True
        # An event delivered late does not shorten a more recent revocation, which is only kept
        # for longer, never for less long. The statement asks for a more recent one: a row
        # another instance wrote since the statement above may be an older one, and this
        # revocation would be lost if that row counted as recorded.
        extended = await self._operations.update(
            self._statements.revocation_extend, expires_at, kind, issuer, identifier, revoked_at, expires_at
        )
        return extended > 0

    async def _is_recorded(self, kind: str, issuer: str, identifier: str, revoked_at: int, expires_at: int) -> bool:
        """Whether the row there is has what was to be recorded: a revocation of this time or a
        more recent one, kept for as long at least. That is the row neither update changes, and
        also a row an update did set to what it has, with a driver that counts the rows whose
        values changed and not the ones that matched."""
        rows = await self._operations.query(self._statements.revocation_select_row, 1, kind, issuer, identifier)
        return bool(rows) and int(rows[0][0]) >= revoked_at and int(rows[0][1]) >= expires_at

    async def revoke_session(self, issuer: str, session_id: str) -> None:
        """Revokes a session of the issuer."""
        await self._revoke(_KIND_SESSION, issuer, session_id, self.clock())

    async def revoke_subject(self, issuer: str, subject: str, revoked_at: datetime) -> None:
        """Revokes the tokens of a subject of the issuer that were issued up to ``revoked_at``."""
        await self._revoke(_KIND_SUBJECT, issuer, subject, revoked_at)

    async def is_session_revoked(self, issuer: str, session_id: str) -> bool:
        """Whether the session of the issuer is revoked."""
        (issuer, issuer_hashed), (identifier, id_hashed) = _keep(issuer), _keep(session_id)
        written = await identifiers(self._operations)
        issuer, identifier = written.stored(issuer), written.stored(identifier)
        rows = await self._operations.query(
            self._statements.revocation_select_session,
            1,
            _kind_of(_KIND_SESSION, issuer_hashed, id_hashed),
            issuer,
            identifier,
            millis(self.clock()),
        )
        return bool(rows)

    async def subject_revoked_at(self, issuer: str, subject: str) -> datetime | None:
        """Up to when the tokens of the subject are revoked, ``None`` if they are not."""
        (issuer, issuer_hashed), (identifier, id_hashed) = _keep(issuer), _keep(subject)
        written = await identifiers(self._operations)
        issuer, identifier = written.stored(issuer), written.stored(identifier)
        rows = await self._operations.query(
            self._statements.revocation_select_revoked_at,
            1,
            _kind_of(_KIND_SUBJECT, issuer_hashed, id_hashed),
            issuer,
            identifier,
            millis(self.clock()),
        )
        if not rows or rows[0][0] is None:
            return None
        return datetime.fromtimestamp(int(rows[0][0]) / 1000, tz=UTC)

    async def purge_expired(self) -> int:
        """Removes the revocations that expired; how many."""
        return await self._operations.update(self._statements.revocation_delete_expired, millis(self.clock()))
