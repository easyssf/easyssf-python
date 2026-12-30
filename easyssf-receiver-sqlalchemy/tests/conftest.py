"""The databases the stores are tested on: SQLite on a sync and on an async engine, always, and
PostgreSQL, MySQL and MariaDB in containers with ``EASYSSF_DATABASE_TESTS=true`` (needs Docker)."""

from __future__ import annotations

import contextlib
import os
import sys
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import Engine, create_engine
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

sys.path.insert(0, str(Path(__file__).parent))  # the tests import sql_support by its name

from sql_support import TestDatabase

from easyssf.core.sql import Operations, SqlError

CONTAINERS = os.environ.get("EASYSSF_DATABASE_TESTS", "").strip().lower() == "true"

EXTERNAL = {"oracle": "EASYSSF_TEST_ORACLE_URL", "sqlserver": "EASYSSF_TEST_SQLSERVER_URL"}

TABLES = [
    f"{prefix}{table}"
    for prefix in ("EASYSSF_", "MY_", "X_")
    for table in ("PROCESSED_SET", "REVOCATION", "POLL_ACK", "SCHEMA_VERSION")
]


_containers: dict[str, Any] = {}


def _container_url(name: str) -> str:
    """The URL of a database in a container, started once for the test run."""
    if name not in _containers:
        if name == "postgresql":
            from testcontainers.community.postgres import PostgresContainer

            container: Any = PostgresContainer("postgres:17-alpine", driver="psycopg")
        elif name == "mysql":
            from testcontainers.community.mysql import MySqlContainer

            container = MySqlContainer("mysql:8.4", dialect="pymysql")
        else:
            from testcontainers.community.mysql import MySqlContainer

            container = MySqlContainer("mariadb:11.4", dialect="pymysql")
        container.start()
        _containers[name] = container
    return str(_containers[name].get_connection_url())


@pytest.fixture(scope="session", autouse=True)
def _stop_containers() -> Iterator[None]:
    yield
    for container in _containers.values():
        container.stop()
    _containers.clear()


def _names() -> list[str]:
    names = ["sqlite", "aiosqlite"]
    if CONTAINERS:
        names += ["postgresql", "postgresql-async", "mysql", "mariadb"]
    # Oracle Database and Microsoft SQL Server are not started here: running them takes accepting
    # a license, which is for whoever runs them to do. A test is told where one is with the URL
    # of an engine, oracle+oracledb://... and mssql+pymssql://...
    names += [name for name in EXTERNAL if os.environ.get(EXTERNAL[name], "").strip()]
    return names


@pytest.fixture(params=_names())
async def database(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncIterator[TestDatabase]:
    """A database without tables of the stores."""
    name = str(request.param)
    engine: Engine | AsyncEngine
    if name == "sqlite":
        engine = create_engine(f"sqlite:///{tmp_path / 'stores.db'}")
    elif name == "aiosqlite":
        engine = create_async_engine(f"sqlite+aiosqlite:///{tmp_path / 'stores.db'}")
    elif name in EXTERNAL:
        engine = create_engine(os.environ[EXTERNAL[name]])
    elif name == "postgresql-async":
        # psycopg 3 serves both kinds of engine
        engine = create_async_engine(_container_url("postgresql"))
    else:
        engine = create_engine(_container_url(name))
    operations = Operations(engine)
    for table in TABLES:
        with contextlib.suppress(SqlError):
            await operations.execute(f"DROP TABLE {table}")
    yield TestDatabase(name, operations, engine)
    if isinstance(engine, AsyncEngine):
        await engine.dispose()
    else:
        engine.dispose()
