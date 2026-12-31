"""AbstractJdbcSsfStoresTests of the Java library, stores_test.go of the Go port."""

from __future__ import annotations

import logging
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from easyssf.sqlalchemy import (
    Cleanup,
    SqlJtiDedupStore,
    SqlPollAckStore,
    SqlTokenRevocationStore,
    Stores,
    StoreStatements,
    migrate,
    processed_set_table,
)
from sql_support import TestDatabase

from easyssf.core import EventToken
from easyssf.core.sql import DuplicateKeyError, Operations, SqlError, placeholders
from easyssf.receiver import JtiClaimState, PendingAck, ReceiverConfig
from easyssf.receiver.revocation import TokenClaims, is_revoked
from easyssf.testing import ManualClock

ISSUER = "https://idp.example"
HOUR = timedelta(hours=1)


def token(jti: str, issuer: str = ISSUER) -> EventToken:
    event_token = EventToken.from_claims({"jti": jti, "iss": issuer, "iat": 1, "events": {"urn:x": {}}})
    assert event_token is not None
    return event_token


async def prepared(database: TestDatabase) -> Operations:
    await migrate(database.operations)
    return database.operations


# -- what must be refused ---------------------------------------------------------------------------


def test_prefix_that_is_no_name_is_refused_before_any_statement_is_made():
    with pytest.raises(ValueError, match="table prefix"):
        StoreStatements("X; DROP TABLE Y")
    with pytest.raises(ValueError, match="table prefix"):
        processed_set_table("a-b")
    assert StoreStatements("ssf.APP_").processed_set_insert.startswith("INSERT INTO ssf.APP_PROCESSED_SET")


def test_statement_needs_as_many_arguments_as_it_has_placeholders():
    with pytest.raises(SqlError, match="2 placeholder"):
        placeholders("SELECT 1 FROM T WHERE A = ? AND B = ?", 1)
    assert (
        placeholders("SELECT ':x' FROM T WHERE A = ? AND B = ?", 2) == r"SELECT '\:x' FROM T WHERE A = :p1 AND B = :p2"
    )


async def test_reports_duplicate_keys_missing_tables_and_other_failures(database: TestDatabase):
    operations = database.operations
    assert not await operations.table_exists("EASYSSF_PROCESSED_SET")
    assert not await operations.column_exists("EASYSSF_PROCESSED_SET", "JTI")
    await prepared(database)
    assert await operations.table_exists("EASYSSF_PROCESSED_SET")
    assert await operations.column_exists("EASYSSF_PROCESSED_SET", "JTI")
    assert not await operations.column_exists("EASYSSF_PROCESSED_SET", "NO_SUCH_COLUMN")
    insert = "INSERT INTO EASYSSF_PROCESSED_SET (ISSUER, JTI, STATE, STATE_CHANGED_AT) VALUES (?, ?, 'PROCESSED', ?)"
    assert await operations.update(insert, ISSUER, "one", 1) == 1
    with pytest.raises(DuplicateKeyError):
        await operations.update(insert, ISSUER, "one", 2)
    with pytest.raises(SqlError) as failed:
        await operations.query("SELECT NOTHING FROM NOWHERE", 1)
    assert not isinstance(failed.value, DuplicateKeyError) and failed.value.sql == "SELECT NOTHING FROM NOWHERE"
    # a limit is applied by reading no further
    await operations.update(insert, ISSUER, "two", 2)
    select = "SELECT JTI FROM EASYSSF_PROCESSED_SET WHERE ISSUER = ? ORDER BY JTI"
    assert await operations.query(select, 1, ISSUER) == [("one",)]
    assert len(await operations.query(select, -1, ISSUER)) == 2


async def test_late_instance_can_neither_complete_nor_forget_a_claim_taken_over_from_it(database: TestDatabase):
    clock = ManualClock()
    store = SqlJtiDedupStore(await prepared(database), lease=timedelta(seconds=60), clock=clock)
    other = SqlJtiDedupStore(database.other_operations(), lease=timedelta(seconds=60), clock=clock)
    late = await store.claim(token("slow"))
    clock.advance(timedelta(seconds=61))
    taken = await other.claim(token("slow"))
    assert taken.is_granted and taken.token != late.token
    # the SET belongs to the instance that took it over
    assert await store.processed(token("slow"), late) is False
    assert await store.renew(token("slow"), late) is None
    await store.forget(token("slow"), late)
    assert (await store.claim(token("slow"))).state is JtiClaimState.IN_PROGRESS
    assert await other.processed(token("slow"), taken) is True
    assert (await store.claim(token("slow"))).state is JtiClaimState.PROCESSED


async def test_issuer_that_the_column_cannot_keep_is_refused_with_a_message_that_says_so(database: TestDatabase):
    operations = await prepared(database)
    long_issuer = "https://idp.example/?secret=" + "x" * 300
    dedup, acks = SqlJtiDedupStore(operations), SqlPollAckStore(operations)
    with pytest.raises(SqlError) as refused:
        await dedup.claim(token("one", long_issuer))
    # the message does not quote the issuer, which may be a poll endpoint with a secret
    assert "secret" not in str(refused.value) and "255" in str(refused.value)
    assert "EASYSSF_PROCESSED_SET" in str(refused.value)
    for call in (
        acks.record(long_issuer, PendingAck.ack("one")),
        acks.pending(long_issuer, 10),
        acks.remove(long_issuer, ["one"]),
        acks.size(long_issuer),
    ):
        with pytest.raises(SqlError, match="EASYSSF_POLL_ACK"):
            await call
    await dedup.require_storable_issuer("i" * 255)


async def test_issuer_of_as_many_characters_as_the_column_keeps_is_not_refused_for_a_character_that_is_two_in_java(
    database: TestDatabase,
):
    operations = await prepared(database)
    store = SqlJtiDedupStore(operations)
    issuer = "i" * 254 + "\U0001f511"  # 255 characters, 256 as Java counts them
    if database.name in ("postgresql", "postgresql-async", "mysql", "mariadb", "oracle"):
        assert (await store.claim(token("one", issuer))).is_granted
        assert (await store.claim(token("one", issuer))).state is JtiClaimState.IN_PROGRESS
    else:
        with pytest.raises(SqlError, match="256 as Java counts them"):
            await store.claim(token("one", issuer))


# -- the dedup store --------------------------------------------------------------------------------


async def test_set_is_seen_before_once_it_was_recorded(database: TestDatabase):
    store = SqlJtiDedupStore(await prepared(database))
    claim = await store.claim(token("one"))
    assert claim.is_granted
    assert await store.processed(token("one"), claim) is True
    assert (await store.claim(token("one"))).state is JtiClaimState.PROCESSED
    # a jti is unique per issuer
    assert (await store.claim(token("one", "https://other.example"))).is_granted
    assert (await store.claim(token("two"))).is_granted


async def test_claim_tells_whether_another_instance_is_on_the_set(database: TestDatabase):
    store = SqlJtiDedupStore(await prepared(database))
    other = SqlJtiDedupStore(database.other_operations())
    claim = await store.claim(token("one"))
    assert (await other.claim(token("one"))).state is JtiClaimState.IN_PROGRESS
    # handling failed: the SET is forgotten and its redelivery claimed
    await store.forget(token("one"), claim)
    assert (await other.claim(token("one"))).is_granted


async def test_abandoned_claim_is_taken_over_after_the_lease_and_a_renewed_one_is_not(database: TestDatabase):
    clock = ManualClock()
    store = SqlJtiDedupStore(await prepared(database), lease=timedelta(seconds=60), clock=clock)
    claim = await store.claim(token("one"))
    clock.advance(timedelta(seconds=59))
    assert (await store.claim(token("one"))).state is JtiClaimState.IN_PROGRESS
    renewed = await store.renew(token("one"), claim)
    assert renewed is not None and renewed.token > claim.token
    clock.advance(timedelta(seconds=59))
    assert (await store.claim(token("one"))).state is JtiClaimState.IN_PROGRESS
    # a renewal within the same millisecond still changes the token
    again = await store.renew(token("one"), renewed)
    assert again is not None and again.token > renewed.token
    clock.advance(timedelta(seconds=61))
    assert (await store.claim(token("one"))).is_granted


async def test_processed_after_the_purge_records_the_set_again(database: TestDatabase):
    clock = ManualClock()
    store = SqlJtiDedupStore(await prepared(database), retention=HOUR, clock=clock)
    claim = await store.claim(token("one"))
    clock.advance(2 * HOUR)
    assert await store.purge_expired() == 1
    assert await store.processed(token("one"), claim) is True
    assert (await store.claim(token("one"))).state is JtiClaimState.PROCESSED


async def test_processed_sets_are_forgotten_after_the_retention_time(database: TestDatabase):
    clock = ManualClock()
    store = SqlJtiDedupStore(await prepared(database), retention=HOUR, clock=clock)
    claim = await store.claim(token("old"))
    await store.processed(token("old"), claim)
    clock.advance(HOUR + timedelta(minutes=2))
    # the store purges when it is written to
    assert (await store.claim(token("new"))).is_granted
    assert (await store.claim(token("old"))).is_granted


async def test_sets_whose_identifiers_differ_only_in_case_accents_or_spaces_are_different_sets(
    database: TestDatabase,
):
    store = SqlJtiDedupStore(await prepared(database))
    for jti in ("order-a", "order-A", "order-\u00e1", "order-a\u0301", "order-a ", "order-\U0001f511"):
        claim = await store.claim(token(jti))
        assert claim.is_granted, jti
        assert await store.processed(token(jti), claim)
    assert (await store.claim(token("order-A"))).state is JtiClaimState.PROCESSED
    assert (await store.claim(token("order-a", ISSUER.upper()))).is_granted


# -- the revocation store ---------------------------------------------------------------------------


async def test_revoked_session_revokes_its_tokens_whenever_they_were_issued(database: TestDatabase):
    clock = ManualClock()
    store = SqlTokenRevocationStore(await prepared(database), clock=clock)
    await store.revoke_session(ISSUER, "session-1")
    await store.revoke_session(ISSUER, "session-1")
    assert await store.is_session_revoked(ISSUER, "session-1")
    assert not await store.is_session_revoked(ISSUER, "session-2")
    assert not await store.is_session_revoked(ISSUER, "SESSION-1")
    assert not await store.is_session_revoked("https://other.example", "session-1")
    later = clock.now + HOUR
    assert await is_revoked(store, TokenClaims(issuer=ISSUER, subject="alice", session_id="session-1", issued_at=later))
    with pytest.raises(ValueError):
        await store.revoke_session(ISSUER, " ")


async def test_revoked_subject_revokes_tokens_issued_up_to_the_revocation(database: TestDatabase):
    clock = ManualClock(datetime(2026, 1, 1, 12, tzinfo=UTC))
    store = SqlTokenRevocationStore(await prepared(database), clock=clock)
    at = clock.now
    await store.revoke_subject(ISSUER, "alice", at)
    assert await store.subject_revoked_at(ISSUER, "alice") == at
    assert await store.subject_revoked_at(ISSUER, "bob") is None
    assert await is_revoked(store, TokenClaims(issuer=ISSUER, subject="alice", issued_at=at - HOUR))
    assert not await is_revoked(store, TokenClaims(issuer=ISSUER, subject="alice", issued_at=at + HOUR))


async def test_event_delivered_late_does_not_shorten_more_recent_revocation(database: TestDatabase):
    clock = ManualClock(datetime(2026, 1, 1, 12, tzinfo=UTC))
    store = SqlTokenRevocationStore(await prepared(database), ttl=24 * HOUR, clock=clock)
    recent = clock.now
    await store.revoke_subject(ISSUER, "alice", recent)
    clock.advance(23 * HOUR)
    await store.revoke_subject(ISSUER, "alice", recent - HOUR)
    assert await store.subject_revoked_at(ISSUER, "alice") == recent
    # and it is remembered as long as the late one would be
    clock.advance(2 * HOUR)
    assert await store.subject_revoked_at(ISSUER, "alice") == recent
    await store.revoke_subject(ISSUER, "alice", recent + HOUR)
    assert await store.subject_revoked_at(ISSUER, "alice") == recent + HOUR


async def test_revocations_expire_and_are_removed(database: TestDatabase):
    clock = ManualClock()
    store = SqlTokenRevocationStore(await prepared(database), ttl=HOUR, clock=clock)
    await store.revoke_session(ISSUER, "session-1")
    await store.revoke_subject(ISSUER, "alice", clock.now)
    clock.advance(HOUR + timedelta(seconds=1))
    assert not await store.is_session_revoked(ISSUER, "session-1")
    assert await store.subject_revoked_at(ISSUER, "alice") is None
    assert await store.purge_expired() == 2


async def test_sessions_and_subjects_whose_id_a_column_cannot_keep_are_revoked_like_any_other(
    database: TestDatabase,
):
    store = SqlTokenRevocationStore(await prepared(database))
    long_id, nul, lone = "s" * 300, "session-\x00-1", "session-\ud800"
    for session_id in (long_id, nul, lone):
        await store.revoke_session(ISSUER, session_id)
        assert await store.is_session_revoked(ISSUER, session_id)
    assert not await store.is_session_revoked(ISSUER, "s" * 301)
    assert not await store.is_session_revoked(ISSUER, "session-\ud801")
    # a session whose id looks like the hash of another is not revoked with it
    hashed = "d7461b444dfad14e0f5c7a27f9dda13c04df7eded2f9e1e29b20233a2df268ba"
    assert not await store.is_session_revoked(ISSUER, hashed)
    await store.revoke_session("https://idp.example/" + "p" * 300, "session-1")
    assert await store.is_session_revoked("https://idp.example/" + "p" * 300, "session-1")
    assert not await store.is_session_revoked("https://idp.example/" + "p" * 301, "session-1")


# -- the poll acknowledgement store -----------------------------------------------------------------


async def test_acknowledgements_wait_until_removed_and_are_shared_between_instances(database: TestDatabase):
    clock = ManualClock()
    store = SqlPollAckStore(await prepared(database), clock=clock)
    other = SqlPollAckStore(database.other_operations(), clock=clock)
    await store.record(ISSUER, PendingAck.ack("one"))
    clock.advance(timedelta(seconds=1))
    await store.record(ISSUER, PendingAck.ack_error("two", "invalid_request", "not a SET"))
    await store.record(ISSUER, PendingAck.ack("one"))  # again does nothing
    await store.record("https://other.example", PendingAck.ack("one"))
    assert await other.pending(ISSUER, -1) == [
        PendingAck.ack("one"),
        PendingAck.ack_error("two", "invalid_request", "not a SET"),
    ]
    assert await other.size(ISSUER) == 2
    await other.remove(ISSUER, ["one", "unknown"])
    await other.remove(ISSUER, [])
    assert [ack.jti for ack in await store.pending(ISSUER, 10)] == ["two"]
    assert await store.size("https://other.example") == 1


async def test_many_acknowledgements_are_listed_with_a_limit_and_removed_in_chunks(database: TestDatabase):
    clock = ManualClock()
    store = SqlPollAckStore(await prepared(database), delete_batch_size=7, clock=clock)
    jtis = [f"jti-{index:03d}" for index in range(40)]
    for jti in jtis:
        await store.record(ISSUER, PendingAck.ack(jti))
        clock.advance(timedelta(milliseconds=1))
    assert [ack.jti for ack in await store.pending(ISSUER, 5)] == jtis[:5]
    assert await store.pending(ISSUER, 0) == []
    await store.remove(ISSUER, jtis[:30])
    assert [ack.jti for ack in await store.pending(ISSUER, -1)] == jtis[30:]


async def test_acknowledgements_whose_identifiers_differ_only_in_case_are_kept_and_removed_apart(
    database: TestDatabase,
):
    store = SqlPollAckStore(await prepared(database))
    await store.record(ISSUER, PendingAck.ack("order-a"))
    await store.record(ISSUER, PendingAck.ack("order-A"))
    assert await store.size(ISSUER) == 2
    await store.remove(ISSUER, ["order-A"])
    assert [ack.jti for ack in await store.pending(ISSUER, -1)] == ["order-a"]


async def test_long_error_descriptions_are_cut_and_what_a_database_does_not_keep_is_replaced(
    database: TestDatabase,
):
    store = SqlPollAckStore(await prepared(database))
    await store.record(ISSUER, PendingAck.ack_error("long", "invalid_request", "d" * 2000))
    await store.record(ISSUER, PendingAck.ack_error("odd", "invalid_request", "a\x00b\ud800c \U0001f511"))
    by_jti = {ack.jti: ack for ack in await store.pending(ISSUER, -1)}
    assert by_jti["long"].description == "d" * 1024
    assert by_jti["odd"].description == "a\ufffdb\ufffdc \U0001f511"
    assert by_jti["odd"].error == "invalid_request"


async def test_acknowledgements_are_forgotten_after_the_retention_time(database: TestDatabase):
    clock = ManualClock()
    store = SqlPollAckStore(await prepared(database), retention=HOUR, clock=clock)
    await store.record(ISSUER, PendingAck.ack("old"))
    clock.advance(HOUR + timedelta(minutes=2))
    await store.record(ISSUER, PendingAck.ack("new"))
    assert [ack.jti for ack in await store.pending(ISSUER, -1)] == ["new"]


# -- cleanup and configuration ----------------------------------------------------------------------


async def test_cleanup_purges_all_stores_and_runs_only_when_enabled(
    database: TestDatabase, caplog: pytest.LogCaptureFixture
):
    clock = ManualClock()
    config = ReceiverConfig.from_mapping({"dedup": {"retention": "1h"}, "revocation": {"ttl": "1h"}})
    config.data.ack_retention = HOUR
    config.data.initialize_schema = "always"
    stores = Stores(database.engine, config, clock=clock)
    await stores.prepare_tables()
    claim = await stores.jti_dedup_store.claim(token("one"))
    await stores.jti_dedup_store.processed(token("one"), claim)
    await stores.token_revocation_store.revoke_session(ISSUER, "session-1")
    await stores.poll_ack_store.record(ISSUER, PendingAck.ack("one"))
    cleanup = stores.cleanup()
    assert cleanup.is_enabled and not cleanup.is_running
    assert await cleanup.purge_expired() == 0
    clock.advance(2 * HOUR)
    assert await cleanup.purge_expired() == 3
    await cleanup.start()
    await cleanup.start()
    assert cleanup.is_running
    await cleanup.stop()
    assert not cleanup.is_running
    # a store that fails is passed over
    await database.operations.execute("DROP TABLE EASYSSF_POLL_ACK")
    with caplog.at_level(logging.WARNING, logger="easyssf.sqlalchemy"):
        assert await cleanup.purge_expired() == 0
    assert "SqlPollAckStore" in caplog.text
    # no interval, or no stores: nothing to run
    off = Cleanup([stores.jti_dedup_store], timedelta(0))
    await off.start()
    assert not off.is_enabled and not off.is_running
    config.data.enabled = False
    disabled = Stores(database.engine, config)
    assert not disabled.cleanup().is_enabled and disabled.receiver_arguments() == {}


async def test_stores_run_the_statements_of_the_installation(database: TestDatabase):
    await migrate(database.operations, "MY_")
    statements = StoreStatements("MY_")
    statements.poll_ack_select = statements.poll_ack_select.replace("ORDER BY RECORDED_AT, JTI", "ORDER BY JTI DESC")
    store = SqlPollAckStore(database.operations, statements)
    assert store.table == "MY_POLL_ACK"
    for jti in ("a", "b", "c"):
        await store.record(ISSUER, PendingAck.ack(jti))
    assert [ack.jti for ack in await store.pending(ISSUER, -1)] == ["c", "b", "a"]
    assert not await database.operations.table_exists("EASYSSF_POLL_ACK")


# -- revocations of two instances at the same moment ------------------------------------------------


class Interleaving(Operations):
    """The operations of a test, with something that happens right after an update ran: what
    another instance does between two statements of a store."""

    def __init__(self, real: Operations, after_update: Callable[[str, int], Awaitable[int | None]]) -> None:
        super().__init__(real.bind)
        self._after_update = after_update

    async def update(self, sql: str, *arguments: Any) -> int:
        updated = await super().update(sql, *arguments)
        answered = await self._after_update(sql, updated)
        return updated if answered is None else answered


async def test_most_recent_of_revocations_that_arrive_at_the_same_moment_is_kept(database: TestDatabase):
    # Two instances get a revocation of the same subject at the same moment, the events of two
    # sessions for instance. The one with the more recent time finds no row yet, and the other
    # one writes its older row before the first goes on.
    clock = ManualClock(datetime(2026, 1, 1, 12, tzinfo=UTC))
    now = clock.now
    other = SqlTokenRevocationStore(await prepared(database), ttl=timedelta(minutes=10), clock=clock)
    update = StoreStatements().revocation_update
    interleaved = []

    async def older_row(sql: str, updated: int) -> None:
        if sql == update and updated == 0 and not interleaved:
            interleaved.append(True)
            await other.revoke_subject(ISSUER, "alice", now - timedelta(seconds=60))

    store = SqlTokenRevocationStore(
        Interleaving(database.operations, older_row), ttl=timedelta(minutes=10), clock=clock
    )
    await store.revoke_subject(ISSUER, "alice", now)
    assert interleaved
    # a token issued between the two revocations is revoked: the older row alone would let it through
    assert await store.subject_revoked_at(ISSUER, "alice") == now
    assert await is_revoked(store, TokenClaims(issuer=ISSUER, subject="alice", issued_at=now - timedelta(seconds=30)))


async def test_revocation_that_loses_the_insert_to_a_more_recent_one_leaves_that_one(database: TestDatabase):
    clock = ManualClock(datetime(2026, 1, 1, 12, tzinfo=UTC))
    now = clock.now
    later = now + timedelta(seconds=60)
    other = SqlTokenRevocationStore(await prepared(database), ttl=timedelta(minutes=10), clock=clock)
    update = StoreStatements().revocation_update
    interleaved = []

    async def more_recent_row(sql: str, updated: int) -> None:
        if sql == update and updated == 0 and not interleaved:
            interleaved.append(True)
            clock.advance(timedelta(minutes=1))
            await other.revoke_subject(ISSUER, "alice", later)

    store = SqlTokenRevocationStore(
        Interleaving(database.operations, more_recent_row), ttl=timedelta(minutes=10), clock=clock
    )
    await store.revoke_subject(ISSUER, "alice", now)
    assert interleaved
    assert await store.subject_revoked_at(ISSUER, "alice") == later
    # the second instance recorded its revocation a minute later and keeps it for ten minutes:
    # the first, which began earlier, does not keep it for less long
    clock.advance(timedelta(minutes=9, seconds=30))
    assert await is_revoked(store, TokenClaims(issuer=ISSUER, subject="alice", issued_at=now + timedelta(seconds=15)))


async def test_revocation_that_changes_nothing_is_recorded_whatever_the_driver_counts(database: TestDatabase):
    # Some drivers count the rows an update changed and not the ones it matched: a revocation
    # that is there already, or a more recent one, then looks like no row. It is recorded all
    # the same, and is not tried until the store gives up.
    clock = ManualClock(datetime(2026, 1, 1, 12, tzinfo=UTC))
    now = clock.now
    await prepared(database)

    async def counts_changed_rows(sql: str, updated: int) -> int | None:
        return 0 if sql.startswith("UPDATE EASYSSF_REVOCATION") else None

    store = SqlTokenRevocationStore(
        Interleaving(database.operations, counts_changed_rows), ttl=timedelta(minutes=10), clock=clock
    )
    await store.revoke_subject(ISSUER, "alice", now)
    # the same again, and one that was delivered late
    await store.revoke_subject(ISSUER, "alice", now)
    await store.revoke_subject(ISSUER, "alice", now - timedelta(seconds=60))
    assert await store.subject_revoked_at(ISSUER, "alice") == now


async def test_revocation_other_instances_keep_changing_fails_and_is_tried_with_the_next_delivery(
    database: TestDatabase,
):
    clock = ManualClock(datetime(2026, 1, 1, 12, tzinfo=UTC))
    await prepared(database)
    statements = StoreStatements()

    async def row_comes_and_goes(sql: str, updated: int) -> None:
        if sql == statements.revocation_extend:
            # another instance writes an older row, which the insert then meets ...
            await database.operations.update(
                statements.revocation_insert, "SUBJECT", ISSUER, "alice", 1, millis_of_far_future
            )

    millis_of_far_future = 4_102_444_800_000

    class Purging(Interleaving):
        async def update(self, sql: str, *arguments: Any) -> int:
            if sql == statements.revocation_update:
                # ... and removes it again before the next round looks
                await database.operations.update("DELETE FROM EASYSSF_REVOCATION WHERE ID = ?", "alice")
            return await super().update(sql, *arguments)

    store = SqlTokenRevocationStore(Purging(database.operations, row_comes_and_goes), clock=clock)
    with pytest.raises(SqlError, match="could not be recorded"):
        await store.revoke_subject(ISSUER, "alice", clock.now)
