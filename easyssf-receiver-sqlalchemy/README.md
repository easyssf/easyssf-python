# easyssf-receiver-sqlalchemy

The database stores of the [easyssf](https://easyssf.org) SSF receiver on SQLAlchemy 2: processed
SETs, revocations and the acknowledgements a poller owes, kept in the database of the application
and shared by all its instances. Without them the receiver keeps that state in memory, which is
lost with the process and not shared.

The tables are the ones [easyssf for Java](https://github.com/easyssf/easyssf) uses, byte for
byte, as the Go, .NET and Rust ports do: applications of any of the five libraries can share one
database. A port of `easyssf-receiver-jdbc` of the Java library and of `receiver/sqlstore` of the
Go port.

```sh
pip install easyssf-receiver-sqlalchemy   # and the driver of your database
```

## Using it

```python
from sqlalchemy.ext.asyncio import create_async_engine

from easyssf.receiver import Receiver, ReceiverConfig
from easyssf.sqlalchemy import Stores

engine = create_async_engine("postgresql+psycopg://app@db/app")  # or a sync Engine
config = ReceiverConfig.from_mapping(settings["easyssf"]["receiver"])

stores = Stores(engine, config)
await stores.prepare_tables()  # checks or migrates the tables, per data.*
receiver = Receiver(config, **stores.receiver_arguments())
async with stores.cleanup(), receiver:  # purges expired rows every data.cleanup-interval
    ...
```

`Stores` builds the three stores from `data`, `dedup` and `revocation` of the configuration of the
receiver:

| Store | Table | Keeps |
|---|---|---|
| `SqlJtiDedupStore` | `EASYSSF_PROCESSED_SET` | The SETs that were handled or are being handled: a SET delivered to several instances, or again after a restart, is handled by one and skipped by the others. A claim an instance left behind when it died is taken over after `dedup.lease`; rows go after `dedup.retention`. |
| `SqlTokenRevocationStore` | `EASYSSF_REVOCATION` | Revoked sessions and subjects, for `revocation.ttl`: a revocation one instance received holds for the requests every instance answers. |
| `SqlPollAckStore` | `EASYSSF_POLL_ACK` | The acknowledgements and error reports a poller owes its transmitter, until a poll request carried them: they survive a restart and go out with the next poll of whichever instance polls. |

Each store can be built on its own as well: `SqlJtiDedupStore(Operations(engine))`.

An engine may be sync (`Engine`) or async (`AsyncEngine`, which needs `sqlalchemy[asyncio]`). The
statements of a sync engine run in a worker thread. Every statement runs in a transaction of its own: a claim is an insert that may
fail, which a transaction of the caller would not survive on PostgreSQL.

## The tables

| `data.initialize-schema` | |
|---|---|
| `embedded` (the default) | The tables are created and migrated on an embedded database (SQLite) and only checked on any other. |
| `always` | The tables are created and brought to the schema of the release on startup, by numbered migrations that are applied once each and noted in `EASYSSF_SCHEMA_VERSION` (component `receiver`). Of several instances that start together one applies a migration and the others wait for it. |
| `never` | The tables are only checked: the application stops on startup if one is missing, lacks a column or is behind, with the statements to run, rather than failing on the first event. |

An application with a migration tool of its own (Alembic, Flyway) runs the scripts that ship in
`easyssf/sqlalchemy/`: `schema.sql` for a new database (`SCHEMA_SQL`), the numbered scripts of
`migration/` from release to release (`MIGRATION_SCRIPTS`). They are copies of the scripts of the
Java library.

- **A migration that fails** stays noted as started, as most databases do not undo a schema
  change, and every later start refuses and names it. Look at the tables, finish or undo the
  change, and remove its row from `EASYSSF_SCHEMA_VERSION` (`COMPONENT = 'receiver'`), or set its
  `FINISHED_AT`.
- **`data.table-prefix`** replaces `EASYSSF_`; it may carry a schema (`ssf.EASYSSF_`). Letters,
  digits, `_` and `.` only.
- **Statements of your own**: `StoreStatements(prefix)` has a field for every statement the
  stores run; replace one for an optimizer hint or a partitioned table and give it to
  `Stores(engine, config, statements=...)`.

## Identifiers are compared exactly

A `jti` is case-sensitive (RFC 7519, section 4.1.7), and so are an issuer and the id of a session.
The default collations of MySQL and MariaDB compare without regard to case or accents: two SETs
whose `jti` differ only in that would be one row, the second skipped as a duplicate, and a
revocation would apply to another session. The stores therefore probe every table on startup and
refuse one that takes two identifiers for one (`IdentifierError`, with the statements to run).
On MySQL (8.0 or newer) and MariaDB (10.2 or newer) the tables get a binary collation: by the
second migration, which rebuilds the tables of an installation that exists, or by
`schema-mysql.sql` / `schema-mariadb.sql` after `schema.sql`.

An issuer of more than 255 characters cannot be kept; the receiver says so when it starts and
does not quote it, as a poll endpoint may hold a secret. The id of a session or a subject that a
column cannot keep (too long, with U+0000, not Unicode) is kept as its SHA-256, as the Java
library does, so that such a revocation is neither lost nor applies to another one.

## Databases

SQLite, PostgreSQL, MySQL and MariaDB are tested with every run of the database tests, Oracle
Database and Microsoft SQL Server by hand, as running those takes accepting a license. The stores
use plain SQL (timestamps as milliseconds since the epoch, no vendor syntax; a result limit is
applied by reading no further), so another database SQLAlchemy has a dialect for may work; a
database that is compatible with one of the six and whose dialect has a name of its own is taken
for it with `Stores(engine, config, database=Database.POSTGRESQL)`.

**Oracle Database and Microsoft SQL Server** have tables of their own, with their types:
`schema-oracle.sql` (`ORACLE_SCHEMA_SQL`) and `schema-sqlserver.sql` (`SQLSERVER_SCHEMA_SQL`), and
the baseline migration has a variant for each. An application that is a receiver and a
transmitter has the tables of both in one database there. On SQL Server the identifiers
(`ISSUER`, `JTI`, `ID`) are kept with `|` behind them: it compares text without its trailing
spaces in every collation, so `a` and `a ` would be one `jti`, and the character makes them two.
The stores add it and take it off; whoever reads or writes the tables by other means sees it and
has to do the same.

## Tests

```sh
uv run pytest easyssf-receiver-sqlalchemy                                  # SQLite, sync and async engine
EASYSSF_DATABASE_TESTS=true uv run pytest easyssf-receiver-sqlalchemy      # and PostgreSQL, MySQL, MariaDB in containers (needs Docker)
```

Oracle Database and Microsoft SQL Server are not started by the tests. Start them, which takes
accepting their licenses, and tell the tests where they are with the URL of an engine:

```sh
docker run -d --name easyssf-test-oracle -p 15210:1521 -e ORACLE_PASSWORD=secret \
  -e APP_USER=easyssf -e APP_USER_PASSWORD=easyssf gvenzl/oracle-free:23-slim-faststart
docker run -d --name easyssf-test-mssql -p 14330:1433 -e ACCEPT_EULA=Y \
  -e 'MSSQL_SA_PASSWORD=Easyssf-Test-123' mcr.microsoft.com/mssql/server:2022-latest
uv pip install oracledb pymssql
EASYSSF_TEST_ORACLE_URL='oracle+oracledb://easyssf:easyssf@localhost:15210/?service_name=FREEPDB1' \
EASYSSF_TEST_SQLSERVER_URL='mssql+pymssql://sa:Easyssf-Test-123@localhost:14330/master' \
  uv run pytest easyssf-receiver-sqlalchemy easyssf-transmitter -k 'oracle or sqlserver'
docker rm -f easyssf-test-oracle easyssf-test-mssql
```
