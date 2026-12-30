"""The dedup store on a database table."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Final

from easyssf.core import EventToken
from easyssf.core.sql import DEFAULT_TABLE_PREFIX, DuplicateKeyError, Operations
from easyssf.receiver import Clock, JtiClaim, JtiClaimState
from easyssf.receiver.dedup import DEFAULT_DEDUP_LEASE
from easyssf.receiver.errors import system_clock

from .schema import (
    create_processed_set_table,
    identifiers,
    prepare_table,
    processed_set_upgrades,
    require_storable_issuer,
)
from .statements import STATE_IN_PROGRESS, STATE_PROCESSED, StoreStatements, processed_set_table

__all__ = ["DEFAULT_RETENTION", "SqlJtiDedupStore"]

DEFAULT_RETENTION: Final[timedelta] = timedelta(days=7)
"""How long a processed SET or a pending acknowledgement is remembered by default: 7 days."""
CLEANUP_INTERVAL: Final[timedelta] = timedelta(minutes=1)
"""A store that purges when it is written to does so at most this often."""


def millis(at: datetime) -> int:
    """A time as the tables keep it: milliseconds since the epoch."""
    return int(at.timestamp() * 1000)


class SqlJtiDedupStore:
    """A :class:`~easyssf.receiver.JtiDedupStore` that remembers processed SETs in a database
    table shared by the instances of an application (``JdbcSsfJtiDedupStore`` in Java): a SET
    delivered to several of them or again after a restart is handled by one and skipped by the
    others, and a SET one instance is handling is left alone by the rest. Processing stays at
    least once, see :class:`~easyssf.receiver.JtiDedupStore`.

    A claim inserts the row with the state ``IN_PROGRESS``: the primary key of the table makes
    that atomic, and a second instance that meets the row leaves the SET alone. The handlers'
    success turns the state into ``PROCESSED``. ``STATE_CHANGED_AT`` is the time of the last state
    change, so an ``IN_PROGRESS`` row older than the lease (60 seconds by default) counts as
    abandoned by a crashed instance and the next claim takes it over. That ``STATE_CHANGED_AT`` is
    also the token of the claim: the success or failure of the handlers only changes the row
    while it still carries the token they were granted, so an instance that outlived the lease
    leaves the claim of the taker-over alone. A renewal moves ``STATE_CHANGED_AT`` forward the
    same way a take-over does, fenced by the current token, and the new value is the token of the
    renewed claim.

    SETs are forgotten after the retention: the store deletes them when it is written to, at most
    once a minute, and :meth:`purge_expired` does so on demand. The table is checked or created
    with :meth:`prepare_table`, which also refuses a table that takes two ``jti`` for one, as the
    default collations of MySQL and MariaDB do (RFC 7519, section 4.1.7: a ``jti`` is
    case-sensitive); the constructor does not touch the database.

    Args:
        operations: what runs the statements, on an engine: a claim is an insert that may fail,
            which a transaction of the caller would not survive on PostgreSQL.
        statements: the statements to run, those of the library for the default table prefix if
            ``None``.
        retention: how long a processed SET is remembered, :data:`DEFAULT_RETENTION` if not
            positive. Has to cover the time the transmitter keeps trying to deliver a SET.
        lease: how long a claim holds before the SET counts as abandoned by a crashed instance
            and is handled again; 60 seconds if not positive, longer than the longest handler.
        clock: the clock of the store; the system clock by default.
    """

    name: Final = "SqlJtiDedupStore"

    def __init__(
        self,
        operations: Operations,
        statements: StoreStatements | None = None,
        *,
        retention: timedelta = DEFAULT_RETENTION,
        lease: timedelta = DEFAULT_DEDUP_LEASE,
        clock: Clock | None = None,
    ) -> None:
        self._operations = operations
        self._statements = statements if statements is not None else StoreStatements(DEFAULT_TABLE_PREFIX)
        self._table = processed_set_table(self._statements.table_prefix)
        self._retention = retention if retention > timedelta(0) else DEFAULT_RETENTION
        self._lease = lease if lease > timedelta(0) else DEFAULT_DEDUP_LEASE
        self.clock: Clock = clock if clock is not None else system_clock
        """The clock of the store."""
        self._next_cleanup: datetime | None = None

    @property
    def table(self) -> str:
        """The name of the table."""
        return self._table

    async def prepare_table(self, *, create: bool, hint: str = "") -> None:
        """Makes sure the table exists, has the columns of this release and compares identifiers
        exactly, see :func:`easyssf.sqlalchemy.prepare_table`."""
        prefix = self._statements.table_prefix
        await prepare_table(
            self._operations,
            self._table,
            create_processed_set_table(prefix),
            processed_set_upgrades(prefix),
            create=create,
            hint=hint,
        )

    async def require_storable_issuer(self, issuer: str) -> None:
        """Refuses an issuer of more characters than the table keeps, see
        :func:`easyssf.sqlalchemy.require_storable_issuer`."""
        await require_storable_issuer(self._operations, issuer, self._table)

    async def _keys(self, token: EventToken) -> tuple[str, str]:
        """The issuer and the ``jti`` of a SET as the table keeps them."""
        written = await identifiers(self._operations)
        return written.stored(token.issuer), written.stored(token.jti)

    async def _state(self, token: EventToken) -> tuple[str, int] | None:
        """The state of the row of the SET and since when; ``None`` if there is none."""
        keys = await self._keys(token)
        rows = await self._operations.query(self._statements.processed_set_select, 1, *keys)
        if not rows:
            return None
        return str(rows[0][0]), int(rows[0][1])

    async def claim(self, token: EventToken) -> JtiClaim:
        """Claims the SET, see :class:`~easyssf.receiver.JtiDedupStore`."""
        keys = await self._keys(token)
        # where every SET begins: said here, and not by the database
        await self.require_storable_issuer(token.issuer)
        now = self.clock()
        if self._next_cleanup is None or now > self._next_cleanup:
            await self.purge_expired()
        claim_token = millis(now)
        try:
            await self._operations.update(self._statements.processed_set_insert, *keys, STATE_IN_PROGRESS, claim_token)
            return JtiClaim(JtiClaimState.GRANTED, claim_token)
        except DuplicateKeyError:
            pass
        found = await self._state(token)
        if found is None:
            # deleted in between: the redelivery will be claimed
            return JtiClaim(JtiClaimState.IN_PROGRESS)
        state, since = found
        if state == STATE_PROCESSED:
            return JtiClaim(JtiClaimState.PROCESSED)
        if since + millis_of(self._lease) <= claim_token:
            # abandoned: take it over, unless another instance did just now. The new
            # STATE_CHANGED_AT is the token of the new claim; the old holder's token no longer
            # matches, so it can neither complete nor forget this claim.
            taken = await self._operations.update(self._statements.processed_set_move_claim, claim_token, *keys, since)
            if taken == 1:
                return JtiClaim(JtiClaimState.GRANTED, claim_token)
        return JtiClaim(JtiClaimState.IN_PROGRESS)

    async def processed(self, token: EventToken, claim: JtiClaim) -> bool:
        """Records the success of the handlers; ``False`` if the claim was taken over."""
        keys = await self._keys(token)
        now = millis(self.clock())
        updated = await self._operations.update(self._statements.processed_set_mark_processed, now, *keys, claim.token)
        if updated > 0:
            return True
        if await self._state(token) is not None:
            # the claim was taken over after the lease: the SET belongs to the new holder
            return False
        # the claim was purged in between: record the success anyway
        try:
            await self._operations.update(self._statements.processed_set_insert, *keys, STATE_PROCESSED, now)
        except DuplicateKeyError:
            # another instance claimed the SET since, which then owns it
            return False
        return True

    async def forget(self, token: EventToken, claim: JtiClaim) -> None:
        """Forgets the SET if the claim still holds it."""
        keys = await self._keys(token)
        await self._operations.update(self._statements.processed_set_delete, *keys, claim.token)

    async def renew(self, token: EventToken, claim: JtiClaim) -> JtiClaim | None:
        """Extends the claim; ``None`` if it was taken over."""
        keys = await self._keys(token)
        # the new STATE_CHANGED_AT is the token of the renewed claim: later than the old one even
        # within the same millisecond, so that the row is seen as changed
        renewed_token = max(millis(self.clock()), claim.token + 1)
        renewed = await self._operations.update(
            self._statements.processed_set_move_claim, renewed_token, *keys, claim.token
        )
        return JtiClaim(JtiClaimState.GRANTED, renewed_token) if renewed == 1 else None

    async def purge_expired(self) -> int:
        """Removes the SETs that are older than the retention; how many."""
        now = self.clock()
        self._next_cleanup = now + CLEANUP_INTERVAL
        return await self._operations.update(
            self._statements.processed_set_delete_expired, millis(now) - millis_of(self._retention)
        )


def millis_of(duration: timedelta) -> int:
    """A duration in milliseconds."""
    return int(duration.total_seconds() * 1000)
