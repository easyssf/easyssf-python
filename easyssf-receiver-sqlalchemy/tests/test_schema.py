"""JdbcSsfSchemaTests and SsfJdbcMigratorTests of the Java library, schema_test.go of the Go port:
the tables, their versions, and that they compare identifiers exactly."""

from __future__ import annotations

import asyncio
from datetime import timedelta
from pathlib import Path

import pytest
from easyssf.sqlalchemy import (
    MARIADB_SCHEMA_SQL,
    MIGRATION_SCRIPTS,
    MYSQL_SCHEMA_SQL,
    ORACLE_SCHEMA_SQL,
    SCHEMA_SQL,
    SQLSERVER_SCHEMA_SQL,
    IdentifierError,
    Identifiers,
    SqlJtiDedupStore,
    Stores,
    compares_identifiers_exactly,
    create_poll_ack_table,
    create_processed_set_table,
    create_revocation_table,
    exact_identifier_statements,
    for_database,
    migrate,
    migrations,
    mismatch,
    require_exact_identifiers,
)
from sql_support import TestDatabase

from easyssf.core.sql import (
    COMPONENT_RECEIVER,
    COMPONENT_TRANSMITTER,
    Database,
    Migration,
    Migrator,
    Operations,
    SqlError,
    migrations_from_scripts,
    prefix_statement,
    script_variant,
    statements,
)
from easyssf.receiver import ReceiverConfig

JAVA_RESOURCES = (
    Path(__file__).parents[3] / "easyssf/easyssf-receiver-jdbc/src/main/resources/org/easyssf/receiver/jdbc"
)
TABLES = ("EASYSSF_PROCESSED_SET", "EASYSSF_REVOCATION", "EASYSSF_POLL_ACK")


def config(**data: object) -> ReceiverConfig:
    return ReceiverConfig.from_mapping({"data": data})


# -- scripts, without a database --------------------------------------------------------------------


def test_name_that_is_not_one_of_a_migration_is_refused():
    for name in ("baseline", "V1_baseline", "Vx__baseline", "V1__base line"):
        with pytest.raises(ValueError, match="not the name of a migration"):
            migrations_from_scripts([name], "SQLite", lambda _: "CREATE TABLE T (A INTEGER);")


def test_migration_without_a_script_is_refused():
    with pytest.raises(ValueError, match=r"V7__nothing\.sql"):
        migrations_from_scripts(["V7__nothing"], "SQLite", lambda _: None)


def test_patience_that_is_no_duration_is_refused():
    for patience in ("30m", "PT", "P1D", "PT1.5H"):
        with pytest.raises(ValueError, match="patience"):
            migrations_from_scripts(["V1__slow"], "SQLite", lambda _, p=patience: f"-- patience: {p}\nSELECT 1;")


async def test_migrator_refuses_names_that_are_none(database: TestDatabase):
    for table, component in (("T; DROP", "receiver"), ("", "receiver"), ("T", "Receiver"), ("T", "a" * 33), ("T", "")):
        with pytest.raises(ValueError):
            Migrator(database.operations, table, component)
    migrator = Migrator(database.operations, "EASYSSF_SCHEMA_VERSION", COMPONENT_RECEIVER)
    for bad in ([Migration(0, "zero")], [Migration(1, " ")], [Migration(1, "a"), Migration(1, "b")]):
        with pytest.raises(ValueError):
            await migrator.mismatch(bad)


def test_scripts_become_migrations_with_their_number_words_and_statements():
    scripts = {
        "V1__first_tables.sql": "-- a comment\nCREATE TABLE EASYSSF_T (\n    A INTEGER\n);\n\nCREATE INDEX EASYSSF_T_IX1 ON EASYSSF_T (A);\n",
        "V2__more.sql": "ALTER TABLE EASYSSF_T ADD B INTEGER;",
        "V2__more.mysql.sql": "-- patience: PT1H30M\nALTER TABLE EASYSSF_T ADD B INT;",
    }
    found = migrations_from_scripts(
        ["V1__first_tables", "V2__more"],
        "PostgreSQL",
        scripts.get,
        lambda sql: prefix_statement(sql, "EASYSSF_", "x.MY_"),
    )
    assert found == [
        Migration(1, "first tables", ("CREATE TABLE x.MY_T ( A INTEGER )", "CREATE INDEX x_MY_T_IX1 ON x.MY_T (A)")),
        Migration(2, "more", ("ALTER TABLE x.MY_T ADD B INTEGER",)),
    ]
    # the variant of a database takes the place of the script for all, and says how long it takes
    mysql = migrations_from_scripts(["V2__more"], "MySQL", scripts.get)
    assert mysql == [Migration(2, "more", ("ALTER TABLE EASYSSF_T ADD B INT",), timedelta(hours=1, minutes=30))]


def test_schema_of_a_prefix_qualifies_tables_and_not_the_names_of_constraints_and_indexes():
    statement = "CREATE TABLE EASYSSF_T (A INTEGER, CONSTRAINT EASYSSF_T_PK PRIMARY KEY (A))"
    assert prefix_statement(statement, "EASYSSF_", "ssf.APP_") == (
        "CREATE TABLE ssf.APP_T (A INTEGER, CONSTRAINT ssf_APP_T_PK PRIMARY KEY (A))"
    )
    assert prefix_statement("DROP INDEX IF EXISTS EASYSSF_T_IX1", "EASYSSF_", "ssf.APP_") == (
        "DROP INDEX IF EXISTS ssf_APP_T_IX1"
    )
    assert prefix_statement(statement, "", "APP_") == statement


def test_database_is_named_as_the_variants_of_scripts_are():
    assert [script_variant(database.product_name) for database in Database] == [
        "unknown",
        "postgresql",
        "mysql",
        "mariadb",
        "oracle",
        "sqlserver",
    ]
    assert script_variant("H2") == "h2" and script_variant("") == "unknown"
    assert Database.of("postgresql") is Database.POSTGRESQL and Database.of("DB2") is None and Database.of(None) is None


def test_schema_file_matches_the_statements_that_create_the_tables():
    created = [
        " ".join(statement.split())
        for create in (create_processed_set_table, create_revocation_table, create_poll_ack_table)
        for statement in create("EASYSSF_")
    ]
    assert statements(SCHEMA_SQL) == created
    # the baseline is the same tables
    baseline = next(script for script in MIGRATION_SCRIPTS if script.name == "V1__baseline.sql")
    assert statements(baseline.sql) == created


def test_schema_files_for_oracle_and_sql_server_are_the_statements_with_the_types_of_the_database():
    created = [
        " ".join(statement.split())
        for create in (create_processed_set_table, create_revocation_table, create_poll_ack_table)
        for statement in create("EASYSSF_")
    ]
    for product, script in (("Oracle", ORACLE_SCHEMA_SQL), ("Microsoft SQL Server", SQLSERVER_SCHEMA_SQL)):
        assert statements(script) == for_database(created, product), product
        baseline = next(s for s in MIGRATION_SCRIPTS if s.name == f"V1__baseline.{script_variant(product)}.sql")
        assert statements(baseline.sql) == for_database(created, product), product
    assert for_database(created, "PostgreSQL") == created
    # an identifier is written with what makes its trailing spaces count on SQL Server only
    assert Identifiers(True).stored("a ") == "a |" and Identifiers(True).read("a |") == "a "
    assert Identifiers().stored("a ") == "a " and Identifiers().read("a|") == "a|"


def test_schema_files_for_mysql_and_mariadb_match_the_statements_that_make_them_compare_identifiers_exactly():
    for product, script in (("MySQL", MYSQL_SCHEMA_SQL), ("MariaDB", MARIADB_SCHEMA_SQL)):
        exact = [statement for table in TABLES for statement in exact_identifier_statements(table, product)]
        assert statements(script) == exact, product
    assert exact_identifier_statements("EASYSSF_PROCESSED_SET", "PostgreSQL") == []
    assert exact_identifier_statements("EASYSSF_OTHER", "MySQL") == []


def test_migrations_are_read_from_the_numbered_scripts():
    found = migrations("MY_", "MariaDB")
    assert [(migration.version, migration.description) for migration in found] == [
        (1, "baseline"),
        (2, "exact identifiers"),
    ]
    assert found[0].statements[0].startswith("CREATE TABLE MY_PROCESSED_SET")
    assert "utf8mb4_nopad_bin" in found[1].statements[0] and found[1].patience == timedelta(minutes=30)
    assert migrations("EASYSSF_", "SQLite")[1].statements == ()
    with pytest.raises(ValueError):
        migrations("bad prefix", "SQLite")


@pytest.mark.skipif(not JAVA_RESOURCES.is_dir(), reason="needs the checkout of easyssf for Java next to this one")
def test_scripts_are_the_ones_of_the_java_library_byte_for_byte():
    package = Path(__file__).parents[1] / "src/easyssf/sqlalchemy"
    scripts = sorted(path.relative_to(package) for path in package.rglob("*.sql"))
    assert len(scripts) == 14
    for script in scripts:
        assert (package / script).read_bytes() == (JAVA_RESOURCES / script).read_bytes(), script


# -- migrations -------------------------------------------------------------------------------------


async def test_new_database_is_brought_to_the_schema_of_the_release_by_its_migrations(database: TestDatabase):
    operations = database.operations
    applied = await migrate(operations)
    assert [migration.version for migration in applied] == [1, 2]
    for table in TABLES:
        assert await operations.table_exists(table)
        await require_exact_identifiers(operations, table)
    migrator = Migrator(operations, "EASYSSF_SCHEMA_VERSION", COMPONENT_RECEIVER)
    assert await migrator.version() == 2 and await migrator.started()
    assert await mismatch(operations) == ""
    # once more does nothing
    assert await migrate(operations) == []


async def test_migration_that_fails_stays_started_and_is_refused_until_somebody_looked(database: TestDatabase):
    operations = database.operations
    migrator = Migrator(operations, "EASYSSF_SCHEMA_VERSION", COMPONENT_RECEIVER, patience=timedelta(milliseconds=50))
    broken = [Migration(1, "works", ("CREATE TABLE X_PROCESSED_SET (A INTEGER)",)), Migration(2, "breaks", ("NO SQL",))]
    with pytest.raises(SqlError, match="Migration 2 of 'receiver' \\(breaks\\) failed at: NO SQL"):
        await migrator.migrate(broken)
    assert await migrator.version() == 1
    assert "was started and did not finish" in await migrator.mismatch(broken)
    with pytest.raises(SqlError, match="remove the row of version 2"):
        await migrator.migrate(broken)
    # somebody looked, and removed the row
    await operations.update("DELETE FROM EASYSSF_SCHEMA_VERSION WHERE COMPONENT = ? AND VERSION = ?", "receiver", 2)
    fixed = [broken[0], Migration(2, "works now", ("CREATE TABLE MY_PROCESSED_SET (A INTEGER)",))]
    assert [migration.version for migration in await migrator.migrate(fixed)] == [2]


async def test_baseline_notes_migrations_without_running_them(database: TestDatabase):
    migrator = Migrator(database.operations, "EASYSSF_SCHEMA_VERSION", COMPONENT_RECEIVER)
    assert await migrator.version() is None and not await migrator.started()
    assert await migrator.mismatch([Migration(1, "one")]) == "there is no table EASYSSF_SCHEMA_VERSION"
    await migrator.baseline([Migration(1, "one", ("NO SQL",))])
    await migrator.baseline([Migration(1, "one", ("NO SQL",))])
    assert await migrator.version() == 1
    assert "migration 2 of 'receiver' (two) was not applied" in await migrator.mismatch(
        [Migration(1, "one"), Migration(2, "two")]
    )


async def test_node_that_starts_while_another_creates_the_tables_waits_for_it(database: TestDatabase):
    first, second = await asyncio.gather(migrate(database.operations), migrate(database.other_operations()))
    assert sorted(migration.version for migration in first + second) == [1, 2]
    for table in TABLES:
        assert await database.operations.table_exists(table)


async def test_receiver_applies_its_own_migrations_and_leaves_the_ones_of_a_transmitter_alone(
    database: TestDatabase,
):
    operations = database.operations
    transmitter = Migrator(operations, "EASYSSF_SCHEMA_VERSION", COMPONENT_TRANSMITTER)
    await transmitter.baseline([Migration(version, "of the transmitter") for version in (1, 2, 3)])
    assert [migration.version for migration in await migrate(operations)] == [1, 2]
    assert await transmitter.version() == 3
    assert await Migrator(operations, "EASYSSF_SCHEMA_VERSION", COMPONENT_RECEIVER).version() == 2


async def test_tables_of_an_earlier_release_are_brought_to_the_baseline_first(database: TestDatabase):
    if database.name in ("oracle", "sqlserver"):
        pytest.skip("no earlier release had tables for the database")
    operations = database.operations
    # the table of the first release: no state, PROCESSED_AT
    await operations.execute(
        "CREATE TABLE EASYSSF_PROCESSED_SET (ISSUER VARCHAR(255) NOT NULL, JTI VARCHAR(255) NOT NULL, "
        "PROCESSED_AT BIGINT NOT NULL, CONSTRAINT EASYSSF_PROCESSED_SET_PK PRIMARY KEY (ISSUER, JTI))"
    )
    await operations.update(
        "INSERT INTO EASYSSF_PROCESSED_SET (ISSUER, JTI, PROCESSED_AT) VALUES (?, ?, ?)",
        "https://idp.example",
        "old",
        1,
    )
    never = Stores(database.engine, config(initialize_schema="never"))
    with pytest.raises(
        SqlError, match="predates this release and lacks the column\\(s\\) \\[STATE, STATE_CHANGED_AT\\]"
    ):
        await never.prepare_tables()
    applied = await migrate(operations)
    # the baseline was reached by adding what the table lacks, not by its statements
    assert [migration.version for migration in applied] == [2]
    rows = await operations.query("SELECT STATE, STATE_CHANGED_AT FROM EASYSSF_PROCESSED_SET WHERE JTI = ?", 1, "old")
    assert rows == [("PROCESSED", 1)]
    for table in TABLES:
        assert await operations.table_exists(table)


async def test_tables_are_created_with_the_prefix_of_the_configuration(database: TestDatabase):
    stores = Stores(database.engine, config(table_prefix="MY_", initialize_schema="always"))
    await stores.prepare_tables()
    assert stores.jti_dedup_store.table == "MY_PROCESSED_SET"
    for table in ("MY_PROCESSED_SET", "MY_REVOCATION", "MY_POLL_ACK", "MY_SCHEMA_VERSION"):
        assert await database.operations.table_exists(table)
    assert not await database.operations.table_exists("EASYSSF_PROCESSED_SET")


# -- the stores of a configuration ------------------------------------------------------------------


async def test_stores_migrate_the_tables_they_may_change_and_refuse_the_ones_that_are_behind_otherwise(
    database: TestDatabase,
):
    never = Stores(database.engine, config(initialize_schema="never"))
    assert not never.creates_tables
    with pytest.raises(SqlError, match="The table EASYSSF_PROCESSED_SET of the easyssf receiver does not exist") as e:
        await never.prepare_tables()
    assert 'initialize-schema = "always"' in str(e.value)
    # tables the library versioned and that are behind
    migrator = Migrator(database.operations, "EASYSSF_SCHEMA_VERSION", COMPONENT_RECEIVER)
    product = await database.operations.database_product_name()
    await migrator.migrate(migrations("EASYSSF_", product)[:1])
    with pytest.raises(SqlError, match="not at the schema of this release: migration 2"):
        await never.prepare_tables()
    always = Stores(database.engine, config(initialize_schema="always"))
    assert always.creates_tables
    await always.prepare_tables()
    await always.prepare_tables()
    await never.prepare_tables()
    embedded = Stores(database.engine, config())
    assert embedded.creates_tables is (database.name in ("sqlite", "aiosqlite"))
    assert set(always.receiver_arguments()) == {"dedup_store", "revocation_store", "poll_ack_store"}
    # disabled: nothing is touched
    disabled = Stores(database.engine, config(enabled=False, initialize_schema="never", table_prefix="X_"))
    await disabled.prepare_tables()
    assert not disabled.is_enabled and not await database.operations.table_exists("X_PROCESSED_SET")


# -- identifiers ------------------------------------------------------------------------------------


async def test_collation_that_folds_case_is_found_and_reported_with_what_to_run(database: TestDatabase):
    operations = database.operations
    if database.name in ("sqlite", "aiosqlite"):
        column = "VARCHAR(255) COLLATE NOCASE NOT NULL"
    elif database.changeable:
        column = "VARCHAR(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci NOT NULL"
    else:
        pytest.skip("the database compares exactly whatever a table says")
    await operations.execute(
        f"CREATE TABLE EASYSSF_PROCESSED_SET (ISSUER {column}, JTI {column}, STATE VARCHAR(16) NOT NULL, "
        "STATE_CHANGED_AT BIGINT NOT NULL, CONSTRAINT EASYSSF_PROCESSED_SET_PK PRIMARY KEY (ISSUER, JTI))"
    )
    assert not await compares_identifiers_exactly(operations, "EASYSSF_PROCESSED_SET")
    with pytest.raises(IdentifierError) as refused:
        await SqlJtiDedupStore(operations).prepare_table(create=True)
    assert refused.value.table == "EASYSSF_PROCESSED_SET" and "must compare ISSUER and JTI exactly" in str(
        refused.value
    )
    assert bool(refused.value.statements) is database.changeable
    # the probe left nothing behind
    assert await operations.query("SELECT COUNT(*) FROM EASYSSF_PROCESSED_SET", 1) == [(0,)]
    if database.changeable:
        # the migration rebuilds the table
        await migrate(operations)
        await require_exact_identifiers(operations, "EASYSSF_PROCESSED_SET")


async def test_probe_of_a_table_that_is_none_of_the_stores_is_refused(database: TestDatabase):
    with pytest.raises(SqlError, match="Not a table of the easyssf receiver"):
        await compares_identifiers_exactly(database.operations, "EASYSSF_SCHEMA_VERSION")
    with pytest.raises(SqlError, match="Could not check Unicode support in EASYSSF_REVOCATION"):
        await require_exact_identifiers(Operations(database.engine), "EASYSSF_REVOCATION")
