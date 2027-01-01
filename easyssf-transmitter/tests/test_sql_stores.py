"""The stores of a transmitter in a database: JdbcSsfStreamStoresTests, JdbcSsfOutboxStoreTests
and JdbcSsfTransmitterTests of the Java library. What a transmitter does with its stores is in
the other test modules, which run on these stores as well."""

from __future__ import annotations

import asyncio
import contextlib
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import transmitter_support
from transmitter_support import ISSUER, PUSH_URL, TOKEN, new_database, new_fixture

from easyssf.core import PUSH_URI, DeliveryMethod, StreamRequest, StreamState, caep
from easyssf.core.sql import COMPONENT_RECEIVER, COMPONENT_TRANSMITTER, Migration, Migrator, Operations, SqlError
from easyssf.core.subjects import iss_sub
from easyssf.transmitter import (
    DeadLetterCause,
    EntryStatus,
    OutboxEntry,
    PushOutcome,
    ReceiverAccess,
    ReceiverRegistration,
    Stream,
    subject_key,
)
from easyssf.transmitter.sql import (
    MIGRATION_SCRIPTS,
    SCHEMA_SQL,
    SqlOutboxStore,
    SqlReceiverRegistrationStore,
    SqlStreamStore,
    SqlSubjectStore,
    Tables,
    migrate,
    migrations,
    mismatch,
    require_tables,
    stores,
)

JAVA_RESOURCES = (
    Path(__file__).parents[3] / "easyssf/easyssf-transmitter-jdbc/src/main/resources/org/easyssf/transmitter/jdbc"
)
ALICE = iss_sub("https://idp.example", "alice")
NOW = datetime(2026, 12, 30, 12, tzinfo=UTC)
SESSION_REVOKED = caep.Event.of("CaepSessionRevoked")
assert SESSION_REVOKED is not None


@pytest.fixture
def operations(backend: str) -> Operations:
    if backend == "memory":
        pytest.skip("the stores of a database")
    return new_database()


async def dropped(operations: Operations) -> Operations:
    """The database without the tables of the transmitter and without a version table."""
    for table in (*Tables().all, Tables().schema_version, "MY_STREAM"):
        with contextlib.suppress(SqlError):
            await operations.execute(f"DROP TABLE {table}")
    return operations


def entry(jti: str, stream_id: str = "s1", **changes: object) -> OutboxEntry:
    return OutboxEntry(
        issuer=ISSUER,
        stream_id=stream_id,
        jti=jti,
        encoded_set="a.b.c",
        push=True,
        queued_at=NOW,
        receiver="receiver",
        event_type="urn:x",
    ).with_changes(**changes)


# -- the tables -------------------------------------------------------------------------------------


def test_prefix_that_is_no_name_is_refused():
    with pytest.raises(ValueError, match="table prefix"):
        Tables("X; DROP TABLE Y")
    assert Tables("ssf.APP_").outbox == "ssf.APP_OUTBOX"


@pytest.mark.skipif(not JAVA_RESOURCES.is_dir(), reason="needs the checkout of easyssf for Java next to this one")
def test_scripts_are_the_ones_of_the_java_library_byte_for_byte():
    package = Path(__file__).parents[1] / "src/easyssf/transmitter/sql"
    scripts = sorted(path.relative_to(package) for path in package.rglob("*.sql"))
    assert len(scripts) == 10 and len(MIGRATION_SCRIPTS) == 7 and SCHEMA_SQL
    for script in scripts:
        assert (package / script).read_bytes() == (JAVA_RESOURCES / script).read_bytes(), script


async def test_tables_that_are_missing_or_behind_are_reported_and_migrations_bring_them_there(operations: Operations):
    await dropped(operations)
    with pytest.raises(SqlError, match="does not exist"):
        await require_tables(operations)
    product = await operations.database_product_name()
    assert [migration.version for migration in migrations("EASYSSF_", product)] == [1, 2, 3, 4]
    # behind: the first migration only
    migrator = Migrator(operations, Tables().schema_version, COMPONENT_TRANSMITTER)
    await migrator.migrate(migrations("EASYSSF_", product)[:1])
    assert "migration 2 of 'transmitter'" in await mismatch(operations)
    with pytest.raises(SqlError, match="not at the schema of this release"):
        await require_tables(operations)
    assert [migration.version for migration in await migrate(operations)] == [2, 3, 4]
    assert await migrate(operations) == [] and await mismatch(operations) == ""
    await require_tables(operations)
    # the tables of the migrations take what the stores write
    store = SqlStreamStore(operations)
    await store.save(Stream(ISSUER, "s1", "receiver", StreamRequest.poll(), (), NOW, generation=2))
    found = await store.find(ISSUER, "s1")
    assert found is not None and found.generation == 2


async def test_transmitter_applies_its_own_migrations_and_leaves_the_ones_of_a_receiver_alone(operations: Operations):
    await dropped(operations)
    receiver = Migrator(operations, Tables().schema_version, COMPONENT_RECEIVER)
    await receiver.baseline([Migration(version, "of the receiver") for version in (1, 2)])
    assert len(await migrate(operations)) == 4
    assert await receiver.version() == 2
    assert await Migrator(operations, Tables().schema_version, COMPONENT_TRANSMITTER).version() == 4


async def test_tables_are_created_with_another_prefix(operations: Operations):
    await dropped(operations)
    try:
        await migrate(operations, "MY_")
        assert await operations.table_exists("MY_STREAM") and not await operations.table_exists("EASYSSF_STREAM")
        await SqlStreamStore(operations, "MY_").save(Stream(ISSUER, "s1", "receiver", StreamRequest.poll(), (), NOW))
    finally:
        for table in (*Tables("MY_").all, Tables("MY_").schema_version):
            with contextlib.suppress(SqlError):
                await operations.execute(f"DROP TABLE {table}")


# -- streams and subjects ---------------------------------------------------------------------------


async def test_stream_is_kept_with_all_it_has_and_found_by_its_exact_identifier(operations: Operations):
    store = SqlStreamStore(operations)
    request = StreamRequest.push(PUSH_URL, "Bearer push-secret", ["CaepSessionRevoked"], "the stream of acme")
    stream = Stream(
        issuer=ISSUER,
        stream_id="Stream-1",
        receiver="acme",
        request=request,
        events_delivered=request.events_requested or (),
        created_at=NOW,
        status=StreamState.PAUSED.value,
        reason="maintenance",
        generation=3,
        last_verification_at=NOW + timedelta(minutes=1),
        last_activity_at=NOW + timedelta(minutes=2),
        attributes={"tenant": "one"},
    )
    await store.save(stream)
    assert await store.find(ISSUER, "Stream-1") == stream
    # an identifier is case-sensitive, also where the collation of a column is not
    assert await store.find(ISSUER, "stream-1") is None
    assert await store.find("https://idp.example/t2", "Stream-1") is None
    assert not await store.delete(ISSUER, "stream-1")
    # saved again in place, and listed in the order they were created
    await store.save(stream.with_changes(status=StreamState.ENABLED.value, reason="", attributes={}))
    await store.save(Stream(ISSUER, "earlier", "other", StreamRequest.poll(), (), NOW - timedelta(hours=1)))
    assert [found.stream_id for found in await store.all(ISSUER)] == ["earlier", "Stream-1"]
    assert [found.stream_id for found in await store.of_receiver(ISSUER, "acme")] == ["Stream-1"]
    assert await store.of_receiver(ISSUER, "ACME") == []
    changed = await store.find(ISSUER, "Stream-1")
    assert changed is not None and changed.state is StreamState.ENABLED and changed.attributes == {}
    assert changed.last_verification_at == NOW + timedelta(minutes=1)
    assert await store.delete(ISSUER, "Stream-1") and await store.find(ISSUER, "Stream-1") is None


async def test_subject_is_followed_or_left_out_whatever_order_its_members_are_written_in(operations: Operations):
    store = SqlSubjectStore(operations)
    alice = {"format": "iss_sub", "iss": "https://idp.example", "sub": "alice"}
    reordered = {"sub": "alice", "iss": "https://idp.example", "format": "iss_sub"}
    bob = {"format": "email", "email": "bob@example.com"}
    await store.add(ISSUER, "s1", alice)
    await store.add(ISSUER, "s1", reordered)
    await store.remove(ISSUER, "s1", bob)
    assert await store.added(ISSUER, "s1") == [alice] and await store.removed(ISSUER, "s1") == [bob]
    assert await store.has_added(ISSUER, "s1", {subject_key(reordered), "no such subject"})
    assert not await store.has_added(ISSUER, "s1", {subject_key(bob)})
    assert not await store.has_added(ISSUER, "s2", {subject_key(alice)})
    assert not await store.has_added(ISSUER, "s1", set())
    assert await store.has_removed(ISSUER, "s1", {subject_key(bob)})
    # removed after it was added: one row, the other kind
    await store.remove(ISSUER, "s1", alice)
    assert await store.added(ISSUER, "s1") == [] and len(await store.removed(ISSUER, "s1")) == 2
    await store.delete(ISSUER, "s1")
    assert await store.removed(ISSUER, "s1") == []


# -- receiver registrations -------------------------------------------------------------------------


async def test_registration_is_kept_with_all_it_has_and_a_client_is_one_receiver(operations: Operations):
    store = SqlReceiverRegistrationStore(operations)
    acme = ReceiverRegistration(
        "acme",
        client_id="acme-client",
        description="Acme",
        audience=["https://acme.example"],
        events=["CaepSessionRevoked"],
        delivery_methods=[DeliveryMethod.PUSH],
        access=ReceiverAccess.READ,
        push_endpoint_patterns=["https://acme.example/ssf/*"],
        min_verification_interval=timedelta(seconds=30),
        inactivity_timeout=timedelta(days=2),
        default_stream_status=StreamState.PAUSED,
        verify_stream_after_creation=False,
        verification_regardless_of_status=True,
        attributes={"tenant": "one"},
    )
    await store.save(ISSUER + "/", acme)
    assert await store.find(ISSUER, "acme") == acme
    assert await store.find_by_client_id(ISSUER, "acme-client") == acme
    assert await store.find(ISSUER, "ACME") is None and await store.find_by_client_id(ISSUER, "ACME-CLIENT") is None
    assert await store.find("https://idp.example/t2", "acme") is None
    assert await store.find_by_client_id(ISSUER, "") is None
    # what says nothing is read back as saying nothing
    plain = ReceiverRegistration("plain")
    await store.save(ISSUER, plain)
    assert await store.find(ISSUER, "plain") == plain
    assert [registration.name for registration in await store.all(ISSUER)] == ["acme", "plain"]
    with pytest.raises(ValueError, match="acme-client"):
        await store.save(ISSUER, ReceiverRegistration("other", client_id="acme-client"))
    with pytest.raises(ValueError, match="acme-client"):
        await store.save(ISSUER, ReceiverRegistration("plain", client_id="acme-client"))
    # the same client is another receiver of another transmitter
    await store.save("https://idp.example/t2", ReceiverRegistration("other", client_id="acme-client"))
    await store.save(ISSUER, ReceiverRegistration("acme", client_id="acme-2"))
    assert await store.find_by_client_id(ISSUER, "acme-client") is None
    assert await store.delete(ISSUER, "acme") and not await store.delete(ISSUER, "acme")


# -- the outbox -------------------------------------------------------------------------------------


async def test_set_is_queued_once_and_kept_with_what_became_of_it(operations: Operations):
    outbox = SqlOutboxStore(operations)
    with pytest.raises(ValueError):
        await outbox.add(entry("j1", status=EntryStatus.DELIVERED))
    with pytest.raises(ValueError):
        await outbox.add(entry(""))
    queued = entry("j1", generation=2, about_stream=True)
    assert await outbox.add(queued) and not await outbox.add(queued)
    assert await outbox.has(ISSUER, "s1", "j1") and not await outbox.has(ISSUER, "s1", "J1")
    assert not await outbox.has(ISSUER, "s2", "j1")
    assert await outbox.find(ISSUER, "s1", "j1") == queued
    given_up = queued.with_changes(
        status=EntryStatus.DEAD_LETTER,
        attempts=9,
        next_attempt_at=NOW + timedelta(hours=1),
        last_error="e" * 600 + "\x00",
        settled_at=NOW + timedelta(hours=2),
        cause=DeadLetterCause.ATTEMPTS_EXHAUSTED,
        push=False,
    )
    await outbox.save(given_up)
    found = await outbox.find(ISSUER, "s1", "j1")
    assert found is not None and found.last_error == "e" * 500 + "..."
    assert found == given_up.with_changes(last_error=found.last_error)
    # what is gone is not brought back
    await outbox.remove(found)
    await outbox.save(found)
    assert await outbox.find(ISSUER, "s1", "j1") is None


async def test_entries_are_listed_in_the_order_they_were_queued_by_stream_status_and_what_is_due(
    operations: Operations,
):
    outbox = SqlOutboxStore(operations)
    for index, jti in enumerate(("a", "b", "c")):
        await outbox.add(entry(jti, queued_at=NOW + timedelta(milliseconds=index)))
    await outbox.add(entry("same-moment-1", "s2"))
    await outbox.add(entry("same-moment-2", "s2"))
    await outbox.add(entry("held", "s2", status=EntryStatus.HELD, queued_at=NOW + timedelta(seconds=1)))
    await outbox.add(entry("polled", "s3", push=False))
    await outbox.add(entry("later", "s3", next_attempt_at=NOW + timedelta(minutes=5)))
    await outbox.add(entry("other", issuer="https://idp.example/t2"))
    assert [found.jti for found in await outbox.of_stream(ISSUER, "s1")] == ["a", "b", "c"]
    assert [found.jti for found in await outbox.of_stream(ISSUER, "s2")] == ["same-moment-1", "same-moment-2", "held"]
    assert [found.jti for found in await outbox.of_stream(ISSUER, "s2", EntryStatus.HELD)] == ["held"]
    assert len(await outbox.all(ISSUER)) == 8
    assert len(await outbox.all(ISSUER, EntryStatus.PENDING, EntryStatus.HELD)) == 8
    assert await outbox.all(ISSUER, EntryStatus.DELIVERED) == []
    due = [found.jti for found in await outbox.due(ISSUER, NOW + timedelta(minutes=1))]
    assert sorted(due) == ["a", "b", "c", "same-moment-1", "same-moment-2"] and due.index("a") < due.index("b")
    assert "later" in [found.jti for found in await outbox.due(ISSUER, NOW + timedelta(minutes=5))]
    assert await outbox.delete_stream(ISSUER, "s2") == 3 and await outbox.of_stream(ISSUER, "s2") == []


async def test_entry_is_claimed_by_one_node_until_it_is_saved_or_the_lease_ends(operations: Operations):
    outbox, other = SqlOutboxStore(operations), SqlOutboxStore(Operations(operations.bind))
    queued = entry("j1")
    await outbox.add(queued)
    lease = NOW + timedelta(minutes=5)
    assert await outbox.claim(queued, "node-1", lease, NOW)
    assert await outbox.claim(queued, "node-1", lease, NOW), "its own claim again"
    assert not await other.claim(queued, "node-2", lease, NOW)
    assert await other.due(ISSUER, NOW) == []
    # the node died: its claim ends with the lease
    assert [found.jti for found in await other.due(ISSUER, lease)] == ["j1"]
    assert await other.claim(queued, "node-2", lease + timedelta(minutes=5), lease)
    assert not await outbox.claim(queued, "node-1", lease + timedelta(minutes=5), lease)
    # saved: the claim is over
    await other.save(queued.with_changes(attempts=1))
    assert await outbox.claim(queued, "node-1", lease + timedelta(minutes=5), lease)
    # an entry a node holds goes with the others when its stream is delivered in another way,
    # and is not that node's any more: the drainer relies on it when it hands a SET over to the poll
    assert await outbox.claim(queued, "node-1", lease + timedelta(minutes=5), lease)
    await other.save(queued.with_changes(push=False))
    assert await outbox.due(ISSUER, lease) == [] and await other.due(ISSUER, lease + timedelta(hours=1)) == []
    (polled,) = await outbox.of_stream(ISSUER, queued.stream_id, EntryStatus.PENDING)
    assert not polled.push
    await outbox.save(queued)
    # what is settled is claimed by nobody
    await outbox.save(queued.with_changes(status=EntryStatus.DELIVERED, settled_at=NOW))
    assert not await outbox.claim(queued, "node-1", lease, NOW) and not await outbox.claim(
        entry("none"), "n", lease, NOW
    )
    # of many nodes that claim at once, one has it
    await outbox.add(entry("contested"))
    won = await asyncio.gather(
        *(SqlOutboxStore(Operations(operations.bind)).claim(entry("contested"), f"n{n}", lease, NOW) for n in range(8))
    )
    assert won.count(True) == 1


# -- a transmitter on a database ----------------------------------------------------------------------


async def test_streams_and_what_waits_for_them_survive_a_restart(operations: Operations):
    first = new_fixture(operations=operations)
    stream_id = await first.push_stream()
    first.pusher.answer(PushOutcome.FAILED)
    jti = (await first.transmitter.publish(SESSION_REVOKED, ALICE)).queued[0][1]
    assert await first.transmitter.drain() == 0
    # the process ends; another one starts on the same database
    second = new_fixture(operations=operations)
    second.clock.set(first.clock.now)
    streams = await second.json("GET", "/streams", token=TOKEN)
    assert [stream["stream_id"] for stream in streams] == [stream_id]
    assert streams[0]["delivery"] == {"method": PUSH_URI, "endpoint_url": PUSH_URL}
    waiting = await second.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert waiting is not None and waiting.status is EntryStatus.PENDING and waiting.attempts == 1
    second.clock.advance(timedelta(seconds=2))
    assert await second.transmitter.drain() == 1
    # with the header the receiver gave for its pushes
    assert second.pusher.pushed[0][:2] == (PUSH_URL, "Bearer push-secret")
    delivered = await first.transmitter.outbox.find(ISSUER, stream_id, jti)
    assert delivered is not None and delivered.status is EntryStatus.DELIVERED


async def test_set_is_pushed_by_one_of_several_nodes_on_one_outbox(operations: Operations):
    nodes = [new_fixture(operations=operations) for _ in range(3)]
    await nodes[0].push_stream()
    for node in nodes[1:]:
        node.clock.set(nodes[0].clock.now)
    for index in range(5):
        await nodes[index % 3].transmitter.publish(SESSION_REVOKED, ALICE)
    delivered = await asyncio.gather(*(node.transmitter.drain() for node in nodes))
    assert sum(delivered) == 5
    assert sum(len(node.pusher.pushed) for node in nodes) == 5, "every SET was pushed once"
    assert await asyncio.gather(*(node.transmitter.drain() for node in nodes)) == [0, 0, 0]


async def test_same_event_published_by_two_nodes_under_one_key_is_one_set(operations: Operations):
    first, second = new_fixture(operations=operations), new_fixture(operations=operations)
    stream_id = await first.push_stream()
    published = await asyncio.gather(
        first.transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key="logout-1"),
        second.transmitter.publish(SESSION_REVOKED, ALICE, idempotency_key="logout-1"),
    )
    assert sorted(len(publication.queued) for publication in published) == [0, 1]
    assert len(await first.transmitter.outbox.of_stream(ISSUER, stream_id)) == 1


def test_stores_are_the_four_of_a_transmitter_and_its_lock(operations: Operations):
    made = stores(operations, "MY_")
    assert set(made) == {"streams", "subjects", "outbox", "registrations", "lock"}
    assert transmitter_support.backend != "memory"
