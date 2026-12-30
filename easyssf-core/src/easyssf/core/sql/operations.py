"""Running the statements of the stores on a database, with SQLAlchemy.

The statements of the stores are plain SQL: ``?`` placeholders in the order of the arguments,
``VARCHAR`` and ``BIGINT``, timestamps as numbers since the epoch, no vendor syntax unless a store
says so; a result limit is applied by reading no further. :class:`Operations` runs them on an
engine of SQLAlchemy 2, sync or async, which is what knows the driver: how it wants its
parameters, and which of its errors is a duplicate key. A port of ``SsfJdbcOperations`` of the
Java library and of ``sqlcore`` of the Go port.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable, Sequence
from enum import Enum
from typing import TYPE_CHECKING, Any, Final, TypeVar, cast

from sqlalchemy import Connection, Engine, text
from sqlalchemy.exc import DBAPIError, IntegrityError, SQLAlchemyError

if TYPE_CHECKING:
    # the asyncio extension of SQLAlchemy needs greenlet (sqlalchemy[asyncio]), which an
    # application with a sync engine need not have
    from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine

__all__ = [
    "Database",
    "DuplicateKeyError",
    "Operations",
    "Row",
    "SqlError",
    "first_int",
    "in_clause",
    "placeholders",
]

Row = tuple[Any, ...]
"""A row of a query result, its columns in the order of the query."""

_T = TypeVar("_T")


class Database(Enum):
    """The databases the stores have tables and statements for, each with the name its JDBC
    driver reports, by which the libraries tell them apart (``SsfJdbcDatabase`` in Java, which
    has H2 where this port has SQLite). A database that is compatible with one of them and whose
    SQLAlchemy dialect has a name of its own is taken for that one with
    ``Operations(engine, database=...)``."""

    SQLITE = "SQLite"
    """SQLite, the embedded database of the tests and of development."""
    POSTGRESQL = "PostgreSQL"
    """PostgreSQL, and what speaks its SQL."""
    MYSQL = "MySQL"
    """MySQL 8.0 or newer."""
    MARIADB = "MariaDB"
    """MariaDB. It does not know the collation the tables have on MySQL."""
    ORACLE = "Oracle"
    """Oracle Database."""
    SQLSERVER = "Microsoft SQL Server"
    """Microsoft SQL Server, and Azure SQL."""

    @property
    def product_name(self) -> str:
        """The name a JDBC driver of the database reports."""
        return self.value

    @classmethod
    def of(cls, product_name: str | None) -> Database | None:
        """The database of that product name, in any case; ``None`` for a name of none of
        them."""
        for database in cls:
            if product_name is not None and database.value.lower() == product_name.lower():
                return database
        return None


_BY_DIALECT: Final = {
    "sqlite": Database.SQLITE,
    "postgresql": Database.POSTGRESQL,
    "mysql": Database.MYSQL,
    "mariadb": Database.MARIADB,
    "oracle": Database.ORACLE,
    "mssql": Database.SQLSERVER,
}

_BAD_GRAMMAR_CLASSES: Final = ("07", "21", "2A", "37", "42", "65", "S0")
"""The SQLSTATE classes of a statement the database did not understand, among them a missing
table: standard class 42, and the classes some databases use instead."""
_MISSING: Final = (
    "no such table",
    "does not exist",
    "doesn't exist",
    "no such column",
    "unknown column",
    "invalid identifier",  # Oracle Database, a column
    "invalid object name",  # Microsoft SQL Server, a table
    "invalid column name",
)
_MYSQL_MISSING: Final = (1051, 1054, 1109, 1146)
_SQLSTATE: Final = re.compile(r"[0-9A-Z]{5}")
_NAME: Final = re.compile(r"[A-Za-z0-9_.]+")
"""The name of a table or a column as the stores have them: it becomes part of a statement."""


class SqlError(Exception):
    """A statement of a store failed."""

    def __init__(self, message: str, sql: str = "") -> None:
        super().__init__(f"could not run {sql}: {message}" if sql else message)
        self.sql = sql
        """The statement, ``""`` if the failure is of none."""
        self.message = message
        """What went wrong."""


class DuplicateKeyError(SqlError):
    """An insert violated a unique constraint: the row exists already."""

    def __init__(self, sql: str, message: str = "") -> None:
        super().__init__(message or "duplicate key", sql)


def placeholders(sql: str, arguments: int) -> str:
    """A statement with its ``?`` placeholders as the named parameters ``:p1``, ``:p2``, ...
    SQLAlchemy binds, which it writes as the driver wants them.

    Raises:
        SqlError: the number of placeholders is not the number of arguments.
    """
    count = sql.count("?")
    if count != arguments:
        raise SqlError(f"the statement has {count} placeholder(s) but {arguments} argument(s)", sql)
    numbers = iter(range(1, count + 1))
    # a colon of the statement itself is no parameter
    return re.sub(r"\?", lambda _: f":p{next(numbers)}", sql.replace(":", r"\:"))


def _sql_state(error: BaseException) -> str:
    for name in ("sqlstate", "pgcode"):
        state = getattr(error, name, None)
        if isinstance(state, str) and _SQLSTATE.fullmatch(state):
            return state
    return ""


def _is_missing(error: DBAPIError) -> bool:
    """Whether an error of a driver says that a table or a column does not exist, or that the
    statement was not understood otherwise."""
    original = error.orig
    if original is not None:
        if _sql_state(original)[:2] in _BAD_GRAMMAR_CLASSES:
            return True
        arguments = getattr(original, "args", ())
        if arguments and arguments[0] in _MYSQL_MISSING:
            return True
    message = str(original if original is not None else error).lower()
    return any(missing in message for missing in _MISSING)


class Operations:
    """Runs the SQL of the stores on a database.

    Args:
        bind: an ``Engine`` or ``AsyncEngine`` of SQLAlchemy 2, on which every statement runs in
            a transaction of its own, or a ``Connection`` or ``AsyncConnection`` where the
            application wants its own transaction around the calls of a store, which it commits.
            The statements of a sync engine or connection run in a worker thread. An async one
            needs ``sqlalchemy[asyncio]``. Preparing
            tables wants an engine: its checks are statements that fail on purpose, which aborts
            a transaction of PostgreSQL.
        database: the database to take the one of the engine for, where it is compatible with
            another and its dialect has a name of its own; the one the dialect names by default.
    """

    def __init__(
        self, bind: Engine | AsyncEngine | Connection | AsyncConnection, *, database: Database | None = None
    ) -> None:
        self._bind = bind
        self._database = database
        self._product: str | None = database.product_name if database is not None else None
        self._lock = asyncio.Lock()

    @property
    def bind(self) -> Engine | AsyncEngine | Connection | AsyncConnection:
        """What the statements run on."""
        return self._bind

    @property
    def dialect_name(self) -> str:
        """The name of the SQLAlchemy dialect: ``sqlite``, ``postgresql``, ``mysql``, ..."""
        return str(self._bind.dialect.name)

    @property
    def is_embedded_database(self) -> bool:
        """Whether the database is an embedded one (SQLite), which an application creates the
        tables in without a migration tool."""
        if self._database is not None:
            return self._database is Database.SQLITE
        return self.dialect_name == "sqlite"

    async def database_product_name(self) -> str:
        """The name of the database product, as the Java library has it: ``SQLite``,
        ``PostgreSQL``, ``MySQL``, ``MariaDB``, ``Oracle`` or ``Microsoft SQL Server``, and the
        name of the dialect for any other. It chooses the statements where the databases differ:
        the collation that compares identifiers exactly and the variant of a migration script. A
        server behind the dialect of MySQL or MariaDB is asked, once: the drivers connect to both
        alike, and MariaDB does not know the collation of MySQL."""
        async with self._lock:
            if self._product is not None:
                return self._product
            known = _BY_DIALECT.get(self.dialect_name)
            product = known.product_name if known is not None else self.dialect_name
            if known in (Database.MYSQL, Database.MARIADB):
                rows = await self.query("SELECT VERSION()", 1)
                version = str(rows[0][0]).lower() if rows else ""
                product = Database.MARIADB.product_name if "mariadb" in version else Database.MYSQL.product_name
            self._product = product
            return product

    async def update(self, sql: str, *arguments: Any) -> int:
        """Runs an insert, update or delete and returns the number of rows affected.

        Raises:
            DuplicateKeyError: the statement violated a unique constraint.
            SqlError: it failed otherwise.
        """
        statement = text(placeholders(sql, len(arguments)))
        parameters = {f"p{index}": argument for index, argument in enumerate(arguments, 1)}

        def run(connection: Connection) -> int:
            return int(connection.execute(statement, parameters).rowcount)

        return await self._run(sql, run)

    async def query(self, sql: str, max_rows: int, *arguments: Any) -> list[Row]:
        """Runs a query and returns at most ``max_rows`` rows, all if it is negative. The limit
        is applied by reading no further, which every driver supports, rather than with the SQL
        for it, which differs between databases (``FETCH FIRST``, ``LIMIT``, ``TOP``).

        Raises:
            SqlError: the query failed.
        """
        statement = text(placeholders(sql, len(arguments)))
        parameters = {f"p{index}": argument for index, argument in enumerate(arguments, 1)}

        def run(connection: Connection) -> list[Row]:
            if max_rows == 0:
                # fetchmany(0) is the default size of the driver, not none
                return []
            result = connection.execute(statement, parameters)
            try:
                rows = result.fetchall() if max_rows < 0 else result.fetchmany(max_rows)
            finally:
                result.close()
            return [tuple(row) for row in rows]

        return await self._run(sql, run)

    async def execute(self, sql: str) -> None:
        """Runs a statement that returns nothing and has no parameters, DDL for example, as it
        is written.

        Raises:
            SqlError: the statement failed.
        """

        def run(connection: Connection) -> None:
            connection.exec_driver_sql(sql)

        await self._run(sql, run)

    async def table_exists(self, table: str) -> bool:
        """Whether the table exists.

        Raises:
            SqlError: the database could not be asked.
        """
        return await self._answers(f"SELECT COUNT(*) FROM {_name(table)} WHERE 1 = 0")

    async def column_exists(self, table: str, column: str) -> bool:
        """Whether the table has the column; ``False`` as well if the table does not exist."""
        try:
            return await self._answers(f"SELECT {_name(column)} FROM {_name(table)} WHERE 1 = 0")
        except SqlError:
            return False

    async def _answers(self, sql: str) -> bool:
        try:
            await self.query(sql, 1)
        except SqlError as error:
            if isinstance(error.__cause__, DBAPIError) and _is_missing(error.__cause__):
                return False
            raise
        return True

    async def _run(self, sql: str, work: Callable[[Connection], _T]) -> _T:
        bind = self._bind
        try:
            if isinstance(bind, Engine):
                return await asyncio.to_thread(_in_transaction, bind, work)
            if isinstance(bind, Connection):
                return await asyncio.to_thread(work, bind)
            # the async ones, told by what they have: their classes are there only with
            # sqlalchemy[asyncio]
            if hasattr(bind, "sync_connection"):
                return await cast("AsyncConnection", bind).run_sync(work)
            async with bind.begin() as connection:
                return await connection.run_sync(work)
        except IntegrityError as error:
            raise DuplicateKeyError(sql, str(error.orig)) from error
        except SQLAlchemyError as error:
            original = getattr(error, "orig", None)
            raise SqlError(str(original if original is not None else error), sql) from error


def _name(name: str) -> str:
    if not _NAME.fullmatch(name):
        raise SqlError(f"not the name of a table or a column: {name!r}")
    return name


def _in_transaction(engine: Engine, work: Callable[[Connection], _T]) -> _T:
    with engine.begin() as connection:
        return work(connection)


def in_clause(count: int) -> str:
    """``?, ?, ...`` for the given number of values."""
    return ", ".join("?" * count)


def first_int(rows: Sequence[Row]) -> int | None:
    """The integer in the first column of the first row, ``None`` if there is none. A numeric
    text is read as well, as some drivers return a ``BIGINT`` or a count that way."""
    if not rows or rows[0][0] is None:
        return None
    try:
        return int(rows[0][0])
    except (TypeError, ValueError):
        return None
