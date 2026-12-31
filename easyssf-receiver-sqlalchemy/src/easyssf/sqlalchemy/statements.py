"""The SQL statements of the stores of the receiver."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from easyssf.core.sql import DEFAULT_TABLE_PREFIX, in_clause, prefixed

__all__ = [
    "STATE_IN_PROGRESS",
    "STATE_PROCESSED",
    "StoreStatements",
    "poll_ack_table",
    "processed_set_table",
    "revocation_table",
    "schema_version_table",
]

STATE_IN_PROGRESS: Final = "IN_PROGRESS"
"""The state of a SET whose handlers are running."""
STATE_PROCESSED: Final = "PROCESSED"
"""The state of a SET whose handlers are done."""

PROCESSED_SET: Final = "PROCESSED_SET"
REVOCATION: Final = "REVOCATION"
POLL_ACK: Final = "POLL_ACK"
SCHEMA_VERSION: Final = "SCHEMA_VERSION"


def processed_set_table(prefix: str = DEFAULT_TABLE_PREFIX) -> str:
    """The name of the table of the dedup store. Raises ``ValueError`` for a prefix that is not
    letters, digits, ``_`` and ``.``."""
    return prefixed(prefix, PROCESSED_SET)


def revocation_table(prefix: str = DEFAULT_TABLE_PREFIX) -> str:
    """The name of the table of the revocation store."""
    return prefixed(prefix, REVOCATION)


def poll_ack_table(prefix: str = DEFAULT_TABLE_PREFIX) -> str:
    """The name of the table of the poll acknowledgement store."""
    return prefixed(prefix, POLL_ACK)


def schema_version_table(prefix: str = DEFAULT_TABLE_PREFIX) -> str:
    """The name of the table that says which migrations a database has seen. The rows of the
    receiver in it are the ones of the component ``receiver``: a transmitter in the same
    database, under the same prefix, has its own rows there, and neither applies a migration of
    the other."""
    return prefixed(prefix, SCHEMA_VERSION)


@dataclass
class StoreStatements:
    """The SQL statements of the stores of the receiver, a field for every statement, each with
    the statement the stores run when nobody says otherwise (``SsfReceiverJdbcStatements`` in
    Java). An installation that needs another statement replaces the field: a hint for the
    optimizer, a table that is partitioned or has columns of its own.

    What a statement has to keep: the stores bind the parameters by position, in the order the
    field names them, with ``?`` placeholders, and read the rows of a query by position, in the
    order of the columns the field names. An insert has to be refused for a row that is there, as
    the stores tell a second delivery and a second instance by that. A statement that changes
    rows names the state a row has to be in, in its ``WHERE``: the stores go by the number of
    rows that were changed to tell whether a claim still is theirs. Leave those conditions in.

    The statements are the same for every database the stores are tested with. What creates the
    tables, and what checks them, is not part of this: it goes by the names of the tables.

    Raises:
        ValueError: the prefix is not letters, digits, ``_`` and ``.``: refused here and not with
            the first statement.
    """

    table_prefix: str = DEFAULT_TABLE_PREFIX
    """The prefix of the table names, ``EASYSSF_`` by default."""

    processed_set_insert: str = field(init=False)
    """Claims a SET. Parameters: ISSUER, JTI, STATE, STATE_CHANGED_AT."""
    processed_set_select: str = field(init=False)
    """Reads the row of a SET. Parameters: ISSUER, JTI. Columns: STATE, STATE_CHANGED_AT."""
    processed_set_move_claim: str = field(init=False)
    """Moves the token of a claim forward, for a take-over and a renewal, fenced by the current
    token. Parameters: the new STATE_CHANGED_AT, ISSUER, JTI, the current STATE_CHANGED_AT."""
    processed_set_mark_processed: str = field(init=False)
    """Notes the success of the handlers, fenced by the token of the claim. Parameters: the new
    STATE_CHANGED_AT, ISSUER, JTI, the STATE_CHANGED_AT of the claim."""
    processed_set_delete: str = field(init=False)
    """Forgets a claim, fenced by its token. Parameters: ISSUER, JTI, the STATE_CHANGED_AT of the
    claim."""
    processed_set_delete_expired: str = field(init=False)
    """Removes the SETs that are older than the retention. Parameters: the STATE_CHANGED_AT
    before which a row goes."""

    poll_ack_insert: str = field(init=False)
    """Records an acknowledgement or an error report. Parameters: ISSUER, JTI, ERROR_CODE,
    ERROR_DESCRIPTION, RECORDED_AT."""
    poll_ack_select: str = field(init=False)
    """Lists what is owed to a transmitter, oldest first; the limit is applied by reading no
    further. Parameters: ISSUER. Columns: JTI, ERROR_CODE, ERROR_DESCRIPTION."""
    poll_ack_delete: Callable[[int], str] = field(init=False)
    """The statement that removes the given number of entries. Parameters: ISSUER, then one JTI
    for each."""
    poll_ack_count: str = field(init=False)
    """Counts what is owed to a transmitter. Parameters: ISSUER. Columns: the count."""
    poll_ack_delete_expired: str = field(init=False)
    """Removes the entries that are older than the retention. Parameters: the RECORDED_AT before
    which a row goes."""

    revocation_insert: str = field(init=False)
    """Records a revocation. Parameters: KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT."""
    revocation_update: str = field(init=False)
    """Moves a revocation that is there to a later time; an event that was delivered late changes
    no row and so does not shorten a more recent revocation. The revocation is kept until the
    later of the two times it and the row have for that: an instance that began before another
    one must not shorten what the other one wrote. Parameters: REVOKED_AT, EXPIRES_AT,
    EXPIRES_AT, KIND, ISSUER, ID, REVOKED_AT."""
    revocation_extend: str = field(init=False)
    """Keeps a revocation that is more recent for longer, without changing since when it counts,
    and never for less long than it is kept already. A row that is older, of the same time, or
    kept for as long already is not changed. That no row changed therefore does not say that
    there is none: the store asks with :attr:`revocation_select_row`. Parameters: EXPIRES_AT,
    KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT."""
    revocation_select_row: str = field(init=False)
    """The revocation there is for a session or a subject, whether it still counts or not, for
    the store to tell, when neither update changed a row, whether the row has what was to be
    recorded already: a row that is the same included, which some drivers do not count as
    changed. Parameters: KIND, ISSUER, ID. Columns: REVOKED_AT, EXPIRES_AT."""
    revocation_select_session: str = field(init=False)
    """Finds the revocation of a session. Parameters: KIND, ISSUER, ID, the EXPIRES_AT after
    which a row counts. Columns: any, a row says that it is revoked."""
    revocation_select_revoked_at: str = field(init=False)
    """Reads when a subject was revoked. Parameters: KIND, ISSUER, ID, the EXPIRES_AT after which
    a row counts. Columns: REVOKED_AT."""
    revocation_delete_expired: str = field(init=False)
    """Removes the revocations that expired. Parameters: the EXPIRES_AT up to which a row goes."""

    def __post_init__(self) -> None:
        sets = processed_set_table(self.table_prefix)
        acks = poll_ack_table(self.table_prefix)
        revocations = revocation_table(self.table_prefix)

        self.processed_set_insert = f"INSERT INTO {sets} (ISSUER, JTI, STATE, STATE_CHANGED_AT) VALUES (?, ?, ?, ?)"
        self.processed_set_select = f"SELECT STATE, STATE_CHANGED_AT FROM {sets} WHERE ISSUER = ? AND JTI = ?"
        # a take-over and a renewal both move the claim's token forward, fenced by the current one
        self.processed_set_move_claim = (
            f"UPDATE {sets} SET STATE_CHANGED_AT = ? WHERE ISSUER = ? AND JTI = ? AND STATE = '{STATE_IN_PROGRESS}' "
            "AND STATE_CHANGED_AT = ?"
        )
        # processed and forget are fenced by the claim's token, the STATE_CHANGED_AT of the claim
        self.processed_set_mark_processed = (
            f"UPDATE {sets} SET STATE = '{STATE_PROCESSED}', STATE_CHANGED_AT = ? WHERE ISSUER = ? AND JTI = ? "
            f"AND STATE = '{STATE_IN_PROGRESS}' AND STATE_CHANGED_AT = ?"
        )
        self.processed_set_delete = (
            f"DELETE FROM {sets} WHERE ISSUER = ? AND JTI = ? AND STATE = '{STATE_IN_PROGRESS}' "
            "AND STATE_CHANGED_AT = ?"
        )
        self.processed_set_delete_expired = f"DELETE FROM {sets} WHERE STATE_CHANGED_AT < ?"

        self.poll_ack_insert = (
            f"INSERT INTO {acks} (ISSUER, JTI, ERROR_CODE, ERROR_DESCRIPTION, RECORDED_AT) VALUES (?, ?, ?, ?, ?)"
        )
        # the limit is applied by reading no further, the SQL for it differs between databases
        self.poll_ack_select = (
            f"SELECT JTI, ERROR_CODE, ERROR_DESCRIPTION FROM {acks} WHERE ISSUER = ? ORDER BY RECORDED_AT, JTI"
        )
        self.poll_ack_delete = lambda jtis: f"DELETE FROM {acks} WHERE ISSUER = ? AND JTI IN ({in_clause(jtis)})"
        self.poll_ack_count = f"SELECT COUNT(*) FROM {acks} WHERE ISSUER = ?"
        self.poll_ack_delete_expired = f"DELETE FROM {acks} WHERE RECORDED_AT < ?"

        self.revocation_insert = (
            f"INSERT INTO {revocations} (KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT) VALUES (?, ?, ?, ?, ?)"
        )
        self.revocation_update = (
            f"UPDATE {revocations} SET REVOKED_AT = ?, EXPIRES_AT = CASE WHEN EXPIRES_AT > ? THEN EXPIRES_AT "
            "ELSE ? END WHERE KIND = ? AND ISSUER = ? AND ID = ? AND REVOKED_AT <= ?"
        )
        # an event delivered late must not shorten a more recent revocation
        self.revocation_extend = (
            f"UPDATE {revocations} SET EXPIRES_AT = ? WHERE KIND = ? AND ISSUER = ? AND ID = ? AND REVOKED_AT > ? "
            "AND EXPIRES_AT < ?"
        )
        self.revocation_select_row = (
            f"SELECT REVOKED_AT, EXPIRES_AT FROM {revocations} WHERE KIND = ? AND ISSUER = ? AND ID = ?"
        )
        self.revocation_select_session = (
            f"SELECT KIND FROM {revocations} WHERE KIND = ? AND ISSUER = ? AND ID = ? AND EXPIRES_AT > ?"
        )
        self.revocation_select_revoked_at = (
            f"SELECT REVOKED_AT FROM {revocations} WHERE KIND = ? AND ISSUER = ? AND ID = ? AND EXPIRES_AT > ?"
        )
        self.revocation_delete_expired = f"DELETE FROM {revocations} WHERE EXPIRES_AT <= ?"
