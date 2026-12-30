"""Numbered schema migrations and the table that remembers them."""

from __future__ import annotations

import asyncio
import contextlib
import re
import time
from collections.abc import Awaitable, Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from .operations import DuplicateKeyError, Operations, SqlError

__all__ = [
    "COMPONENT_COMMON",
    "COMPONENT_RECEIVER",
    "COMPONENT_TRANSMITTER",
    "DEFAULT_MIGRATION_PATIENCE",
    "Applier",
    "Migration",
    "Migrator",
]

COMPONENT_COMMON: Final = "common"
"""The component of what a receiver and a transmitter share."""
COMPONENT_RECEIVER: Final = "receiver"
"""The component of the stores of a receiver."""
COMPONENT_TRANSMITTER: Final = "transmitter"
"""The component of the stores of a transmitter."""

DEFAULT_MIGRATION_PATIENCE: Final = timedelta(minutes=2)
"""How long a node waits for a migration another node has started, unless the migrator or the
migration says otherwise."""

_VERSION_TABLE: Final = re.compile(r"[A-Za-z0-9_.]+")
_COMPONENT: Final = re.compile(r"[a-z][a-z0-9_]{0,31}")


@dataclass(frozen=True)
class Migration:
    """A step from one version of a schema to the next: a number, a few words and its
    statements."""

    version: int
    """Its number, 1 for the first; a schema is at the version of the highest migration that
    finished."""
    description: str
    """A few words on what it does, kept in the version table."""
    statements: Sequence[str] = ()
    """What it runs, in this order."""
    patience: timedelta = timedelta(0)
    """How long a node waits for another one that applies this migration, for one that takes
    long: an index on a large table, a table that is rebuilt. Zero for the patience of the
    migrator. The node that applies the migration is not held to it."""


Applier = Callable[[Migration], Awaitable[bool]]
"""Brings a schema to a migration in another way than by its statements, where the state of the
database asks for it: tables that are there from a release before the schema had versions, for
example. It is called by the node that applies the migration and by no other, after it noted the
migration as started: what it finds in the database is not changed by another node meanwhile. It
returns whether the schema is where the migration leaves it now; ``False`` to have the statements
of the migration run."""


def _system_clock() -> datetime:
    return datetime.now(tz=UTC)


class Migrator:
    """Brings the tables of a set of stores to the schema their release needs, one numbered
    migration after the other, and remembers in a version table which ones ran (``SsfJdbcMigrator``
    in Java, with the same table). The table is shared: each row names the component its
    migration belongs to, and a migrator is one component's. A slim stand-in for a migration
    tool, for an application that has none: one that has runs the same scripts with its tool and
    leaves this aside.

    Migrations are applied in the order of their numbers, each once. Of several nodes that start
    at the same time one applies a migration and the others wait for it: the node that writes the
    row of a version first is the one. A node therefore decides nothing by the tables it finds
    before it has that row, see :data:`Applier`.

    Most databases do not undo the statements of a schema change when a later one fails. So a
    migration that fails stays noted as started and not finished, and every later start refuses
    with its number, until somebody has looked at the tables, finished or undone what it did, and
    removed its row from the version table.

    Args:
        operations: what runs the statements.
        version_table: the name of the table that says which migrations ran, created when it is
            missing; several sets of stores in one database share it.
        component: whose migrations these are, in lower case: :data:`COMPONENT_RECEIVER`,
            :data:`COMPONENT_TRANSMITTER` or :data:`COMPONENT_COMMON`.
        clock: the clock of the times noted in the version table; the system clock by default.
        patience: how long to wait for a migration another node has started. After that the
            migration counts as failed. A migration that is known to take longer says so itself.

    Raises:
        ValueError: the table name is not letters, digits, ``_`` and ``.``, or the component not
            up to 32 lower-case letters, digits and underscores, starting with a letter.
    """

    def __init__(
        self,
        operations: Operations,
        version_table: str,
        component: str,
        *,
        clock: Callable[[], datetime] | None = None,
        patience: timedelta = DEFAULT_MIGRATION_PATIENCE,
    ) -> None:
        if not _VERSION_TABLE.fullmatch(version_table):
            raise ValueError("version_table may only consist of letters, digits, '_' and '.'")
        if not _COMPONENT.fullmatch(component):
            raise ValueError(
                "component has to be up to 32 lower-case letters, digits and underscores, starting with a letter"
            )
        self._operations = operations
        self._version_table = version_table
        self._component = component
        self._clock = clock if clock is not None else _system_clock
        self._patience = patience

    def _now(self) -> int:
        return int(self._clock().timestamp() * 1000)

    async def version(self) -> int | None:
        """The version the schema is at: the highest migration that finished. ``None`` if none
        did, or if there is no version table."""
        if not await self._operations.table_exists(self._version_table):
            return None
        finished = [number for number, finished_at in (await self._rows()).items() if finished_at is not None]
        return max(finished, default=None)

    async def started(self) -> bool:
        """Whether the version table has a row of this component, finished or not. Without one
        the tables of the component are new, or older than their versions, or kept by other
        means."""
        return await self._operations.table_exists(self._version_table) and bool(await self._rows())

    async def mismatch(self, migrations: Sequence[Migration]) -> str:
        """Whether the schema is where the given migrations bring it, without changing anything:
        for an application that changes its schema by other means and wants to know at startup
        that it did. What is wrong, in a sentence; ``""`` if nothing is."""
        ordered = _ordered(migrations)
        if not await self._operations.table_exists(self._version_table):
            return f"there is no table {self._version_table}"
        rows = await self._rows()
        for migration in ordered:
            if migration.version not in rows:
                return f"migration {self._name(migration)} was not applied"
            if rows[migration.version] is None:
                return f"migration {self._name(migration)} was started and did not finish"
        return ""

    async def baseline(self, migrations: Sequence[Migration]) -> None:
        """Notes migrations as applied without running them: for tables that were created before
        there was a version table, or by a script that brings a schema to that version at once. A
        version that is noted already is left as it is."""
        ordered = _ordered(migrations)
        await self._create_version_table()
        rows = await self._rows()
        for migration in ordered:
            if migration.version in rows:
                continue
            now = self._now()
            # a duplicate: another node noted it
            with contextlib.suppress(DuplicateKeyError):
                await self._operations.update(
                    f"INSERT INTO {self._version_table} (COMPONENT, VERSION, DESCRIPTION, STARTED_AT, FINISHED_AT) "
                    "VALUES (?, ?, ?, ?, ?)",
                    self._component,
                    migration.version,
                    migration.description[:255],
                    now,
                    now,
                )

    async def migrate(self, migrations: Sequence[Migration], applier: Applier | None = None) -> list[Migration]:
        """Applies the migrations that have not run yet, in the order of their versions, each by
        the applier or, where that declines or is ``None``, by its statements. ``migrations`` are
        all migrations of the release; the ones that ran are passed over.

        What depends on the state of the database belongs into the applier and not before this
        call: several nodes that look at a database at the same time see the tables one of them
        is just creating.

        Returns:
            The migrations whose statements this call ran; not the ones the applier found the
            schema at.

        Raises:
            SqlError: a migration failed, or one that was started earlier or elsewhere has not
                finished: nothing after it is applied.
        """
        ordered = _ordered(migrations)
        await self._create_version_table()
        applied: list[Migration] = []
        for migration in ordered:
            rows = await self._rows()
            if migration.version in rows:
                if rows[migration.version] is None:
                    await self._await_finished(migration)
                continue
            if not await self._claim(migration):
                # another node was faster
                await self._await_finished(migration)
                continue
            there = False
            if applier is not None:
                try:
                    there = await applier(migration)
                except Exception as error:
                    raise SqlError(
                        f"Migration {self._name(migration)} failed: {error}. {self._repair(migration)}"
                    ) from error
            if not there:
                for statement in migration.statements:
                    try:
                        await self._operations.execute(statement)
                    except SqlError as error:
                        raise SqlError(
                            f"Migration {self._name(migration)} failed at: {_first_line(statement)}. "
                            f"{self._repair(migration)}"
                        ) from error
            await self._operations.update(
                f"UPDATE {self._version_table} SET FINISHED_AT = ? WHERE COMPONENT = ? AND VERSION = ?",
                self._now(),
                self._component,
                migration.version,
            )
            if not there:
                applied.append(migration)
        return applied

    async def _claim(self, migration: Migration) -> bool:
        try:
            inserted = await self._operations.update(
                f"INSERT INTO {self._version_table} (COMPONENT, VERSION, DESCRIPTION, STARTED_AT) VALUES (?, ?, ?, ?)",
                self._component,
                migration.version,
                migration.description[:255],
                self._now(),
            )
        except DuplicateKeyError:
            return False
        return inserted == 1

    async def _await_finished(self, migration: Migration) -> None:
        patience = migration.patience if migration.patience > timedelta(0) else self._patience
        if patience <= timedelta(0):
            patience = DEFAULT_MIGRATION_PATIENCE
        # the time that passes, not the clock of the version table, which a test moves by hand
        deadline = time.monotonic() + patience.total_seconds()
        pause = min(0.2, max(patience.total_seconds() / 10, 0.001))
        while True:
            if (await self._rows()).get(migration.version) is not None:
                return
            if time.monotonic() >= deadline:
                raise SqlError(
                    f"Migration {self._name(migration)} was started and did not finish. {self._repair(migration)}"
                )
            await asyncio.sleep(pause)

    def _repair(self, migration: Migration) -> str:
        return (
            f"Look at what it left behind, finish or undo it, and remove the row of version {migration.version} of "
            f"the component '{self._component}' from {self._version_table} to have it applied again, or set its "
            "FINISHED_AT if the schema is as the migration leaves it"
        )

    async def _rows(self) -> dict[int, int | None]:
        """The versions that were started, each with when it finished or ``None``."""
        found = await self._operations.query(
            f"SELECT VERSION, FINISHED_AT FROM {self._version_table} WHERE COMPONENT = ?", -1, self._component
        )
        return {int(row[0]): int(row[1]) if row[1] is not None else None for row in found if row[0] is not None}

    async def _create_version_table(self) -> None:
        if await self._operations.table_exists(self._version_table):
            return
        # the table of the Java library, with the two types the databases do not share a name for
        product = (await self._operations.database_product_name()).lower()
        time_type = "NUMBER(19)" if "oracle" in product else "BIGINT"
        text_type = "VARCHAR(255)"
        if "oracle" in product:
            text_type = "VARCHAR2(255 CHAR)"
        elif "sql server" in product:
            text_type = "NVARCHAR(255)"
        try:
            await self._operations.execute(
                f"CREATE TABLE {self._version_table} (COMPONENT VARCHAR(32) NOT NULL, VERSION INTEGER NOT NULL, "
                f"DESCRIPTION {text_type} NOT NULL, STARTED_AT {time_type} NOT NULL, FINISHED_AT {time_type}, "
                f"CONSTRAINT {self._version_table.replace('.', '_')}_PK PRIMARY KEY (COMPONENT, VERSION))"
            )
        except SqlError:
            # another node created it at the same moment
            if not await self._operations.table_exists(self._version_table):
                raise

    def _name(self, migration: Migration) -> str:
        return f"{migration.version} of '{self._component}' ({migration.description})"


def _ordered(migrations: Sequence[Migration]) -> list[Migration]:
    ordered = sorted(migrations, key=lambda migration: migration.version)
    for index, migration in enumerate(ordered):
        if migration.version <= 0:
            raise ValueError("the version of a migration must be positive")
        if not migration.description.strip():
            raise ValueError(f"the description of migration {migration.version} must not be empty")
        if index > 0 and ordered[index - 1].version == migration.version:
            raise ValueError(f"two migrations have the version {migration.version}")
    return ordered


def _first_line(statement: str) -> str:
    line = statement.strip().split("\n", 1)[0]
    return line[:120] + "..." if len(line) > 120 else line
