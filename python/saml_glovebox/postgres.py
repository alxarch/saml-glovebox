"""The PostgreSQL replay guard of the Python SDK.

This module needs the optional ``postgres`` dependency of the package::

    pip install "saml-glovebox[postgres]"

`PostgresReplayGuard` is a `ReplayGuard` that reserves the replay entries of a login
with `saml_glovebox.lock_replay_v1` (`sql/replay/0001_replay.sql`), in the transaction of
a connection of the caller or in a transaction of its own.
"""

from __future__ import annotations

import json
import math
import os
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from typing import Any, Optional

try:
    import psycopg
    from psycopg.conninfo import conninfo_to_dict
    from psycopg.pq import TransactionStatus
    from psycopg.rows import tuple_row
except ImportError as error:  # pragma: no cover - the extra is installed by the caller
    raise ImportError(
        'PostgresReplayGuard needs the optional dependency: pip install "saml-glovebox[postgres]"'
    ) from error

from .client import (
    Deadline,
    ReplayRefused,
    ReplayUnavailable,
    UsageError,
)
from .models import ProcessReplay, ReplayContract, ReplayEntry

_NAMESPACE_MAX_LENGTH = 128
_PORT_MIN = 1
_PORT_MAX = 65535

# An entry stays in the table for this time after its expiry. `lock_replay_v1` examines the
# expiry at the start of its statement and inserts the key after that, and it can wait
# between the two. Without the margin, a cleanup in that time could remove the entry of a
# used assertion, and the insert would accept the assertion again.
_PURGE_MARGIN = "1 hour"


class PostgresReplayGuard:
    """Reserve replay entries in PostgreSQL.

    `namespace` separates the replay keys of one gate from those of another gate in the
    same table. It has 1 to 128 characters. The guard gets its connection in one of three
    ways:

    - `connection`: an open `psycopg.Connection` of the caller. The entries are reserved in
      the transaction of that connection, and the caller commits it together with the
      login. Make one guard for each login. The guard never commits and never rolls back.
    - `conninfo`: a libpq connection string or URI, for example with `sslmode=verify-full`
      and `sslrootcert`. The guard opens a connection for each call, and commits.
    - `host`, `port`, `user`, `password` and `dbname`, which override the `PGHOST`,
      `PGPORT`, `PGUSER`, `PGPASSWORD` and `PGDATABASE` environment variables. `host` and
      `port` default to `localhost` and `5432`. The guard opens a connection for each call,
      and commits.

    For a connection that the guard opens, libpq reads its other environment variables, for
    example `PGSSLMODE` and `PGSSLROOTCERT`.

    `lock` sets `statement_timeout` from the `Deadline` of the login check, calls
    `saml_glovebox.lock_replay_v1`, and maps SQLSTATE `P0001` to `ReplayRefused`. Any other
    database error, and a replay contract that is not PostgreSQL schema and function
    version 1, raises `ReplayUnavailable` (it fails closed). Without `connection`, the call
    returns only after its transaction commits.
    """

    def __init__(
        self,
        namespace: str,
        *,
        connection: Optional[psycopg.Connection[Any]] = None,
        conninfo: Optional[str] = None,
        host: Optional[str] = None,
        port: Optional[int] = None,
        user: Optional[str] = None,
        password: Optional[str] = None,
        dbname: Optional[str] = None,
    ) -> None:
        if not isinstance(namespace, str):
            raise UsageError("the replay namespace is not a string")
        if not 1 <= len(namespace) <= _NAMESPACE_MAX_LENGTH:
            raise UsageError("the replay namespace must have 1 to 128 characters")
        if "\x00" in namespace:
            raise UsageError("the replay namespace has a NUL character")
        self._namespace = namespace

        has_fields = any(
            value is not None for value in (host, port, user, password, dbname)
        )
        if (connection is not None) + (conninfo is not None) + has_fields > 1:
            raise UsageError(
                "connection, conninfo and the separate connection settings exclude each other"
            )
        self._connection = connection
        self._conninfo = ""
        self._parameters: dict[str, Any] = {}
        if connection is not None:
            if not isinstance(connection, psycopg.Connection):
                raise UsageError("the connection is not a psycopg.Connection")
        elif conninfo is not None:
            self._conninfo = _checked_conninfo(conninfo)
        else:
            self._parameters = _connection_parameters(
                host, port, user, password, dbname
            )

    @contextmanager
    def _cursor(self, deadline: Deadline) -> Iterator[psycopg.Cursor[Any]]:
        """Gives a cursor in a transaction, with the time left as `statement_timeout`.

        On the connection of the caller there is no savepoint: an error of the database
        aborts the transaction of the caller, so a caller that ignores the exception still
        cannot commit the login.
        """
        if self._connection is not None:
            connection = self._connection
            if (
                connection.autocommit
                and connection.info.transaction_status == TransactionStatus.IDLE
            ):
                raise UsageError(
                    "the connection is in autocommit mode and has no open transaction"
                )
            with psycopg.Cursor(connection, row_factory=tuple_row) as cursor:
                cursor.execute("SELECT current_setting('statement_timeout')")
                previous = cursor.fetchone()[0]
                _set_statement_timeout(cursor, _remaining_ms(deadline))
                yield cursor
                # The other statements of the caller keep their own limit.
                _set_statement_timeout(cursor, previous)
            return
        connection_timeout = max(1, math.ceil(deadline.remaining()))
        with psycopg.connect(
            self._conninfo, **self._parameters, connect_timeout=connection_timeout
        ) as connection:
            with connection.transaction():
                with connection.cursor() as cursor:
                    _set_statement_timeout(cursor, _remaining_ms(deadline))
                    yield cursor

    def lock(
        self,
        contract: ReplayContract,
        entries: Sequence[ReplayEntry],
        deadline: Deadline,
    ) -> None:
        _check_contract(contract)
        if deadline.expired():
            raise ReplayUnavailable("no time left to reserve replay entries")

        payload = json.dumps(
            [
                {
                    "replay_key": entry.replay_key,
                    "expires_at_ms": entry.expires_at_ms,
                }
                for entry in entries
            ],
            separators=(",", ":"),
        )
        try:
            with self._cursor(deadline) as cursor:
                _lock(cursor, self._namespace, payload, len(entries))
        except psycopg.Error as error:
            if error.sqlstate == "P0001":
                raise ReplayRefused("an assertion was already used") from error
            raise ReplayUnavailable("the PostgreSQL replay guard failed") from error

    def check(
        self, contract: ProcessReplay | ReplayContract, *, timeout: float = 5.0
    ) -> None:
        """Examines at start that the database can reserve the entries of a login.

        `contract` is `get_process_info().replay`. The call raises `ReplayUnavailable` if the
        guard does not support the contract, if the database has no migration or one of a
        different version, or if the role cannot reserve an entry. It reserves nothing.
        """
        _check_contract(contract)
        try:
            with self._cursor(Deadline.after(timeout)) as cursor:
                cursor.execute(
                    "SELECT version FROM saml_glovebox.schema_version"
                    " WHERE component = 'replay'"
                )
                row = cursor.fetchone()
                if row is None or row[0] != contract.schema_version:
                    raise ReplayUnavailable(
                        "the version of the replay schema in the database is not"
                        f" {contract.schema_version}"
                    )
                # With no entry the function inserts no row, and PostgreSQL still examines
                # the privileges of the role and that the server accepts writes.
                _lock(cursor, self._namespace, "[]", 0)
        except psycopg.Error as error:
            raise ReplayUnavailable(
                "the PostgreSQL replay guard cannot use the database"
            ) from error

    def purge_expired(self, *, limit: int = 10_000, timeout: float = 5.0) -> int:
        """Deletes entries of the namespace that expired more than one hour ago.

        Returns the number of deleted entries, `limit` at most. Call it at regular times, not
        in a login, and again while it returns `limit`. An entry that expired cannot protect
        a login: `lock` refuses an entry with a time in the past.
        """
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise UsageError("the limit is not a positive integer")
        try:
            with self._cursor(Deadline.after(timeout)) as cursor:
                cursor.execute(
                    """
                    DELETE FROM saml_glovebox.replay
                    WHERE namespace = %(namespace)s
                      AND expires_at < statement_timestamp() - %(margin)s::interval
                      AND replay_key IN (
                          SELECT replay_key
                          FROM saml_glovebox.replay
                          WHERE namespace = %(namespace)s
                            AND expires_at < statement_timestamp() - %(margin)s::interval
                          ORDER BY expires_at
                          LIMIT %(limit)s
                      )
                    """,
                    {
                        "namespace": self._namespace,
                        "margin": _PURGE_MARGIN,
                        "limit": limit,
                    },
                )
                return cursor.rowcount
        except psycopg.Error as error:
            raise ReplayUnavailable(
                "the expired replay entries cannot be deleted"
            ) from error


def _checked_conninfo(conninfo: str) -> str:
    if not isinstance(conninfo, str) or not conninfo:
        raise UsageError("the conninfo is not a text with connection settings")
    try:
        conninfo_to_dict(conninfo)
        return conninfo
    except psycopg.ProgrammingError:
        pass
    # Not in the `except` block: the text of the error can have the password.
    raise UsageError("the conninfo is not a libpq connection string or URI")


def _connection_parameters(
    host: Optional[str],
    port: Optional[int],
    user: Optional[str],
    password: Optional[str],
    dbname: Optional[str],
) -> dict[str, Any]:
    raw_port = port if port is not None else os.environ.get("PGPORT") or "5432"
    if isinstance(raw_port, bool):
        raise UsageError("the PostgreSQL port is not a number")
    try:
        number = int(raw_port)
    except (TypeError, ValueError) as error:
        raise UsageError("the PostgreSQL port is not a number") from error
    if not _PORT_MIN <= number <= _PORT_MAX:
        raise UsageError("the PostgreSQL port is not between 1 and 65535")
    parameters = {
        "host": host if host is not None else os.environ.get("PGHOST") or "localhost",
        "port": number,
        "user": user if user is not None else os.environ.get("PGUSER"),
        "password": password if password is not None else os.environ.get("PGPASSWORD"),
        "dbname": dbname if dbname is not None else os.environ.get("PGDATABASE"),
    }
    return {name: value for name, value in parameters.items() if value is not None}


def _check_contract(contract: ProcessReplay | ReplayContract) -> None:
    if (
        contract.authority != "gate"
        or contract.dialect != "postgres"
        or contract.contract_version != 1
        or contract.schema_version != 1
        or contract.function_version != 1
    ):
        raise ReplayUnavailable(
            "the PostgreSQL replay guard does not support this replay contract"
        )


def _remaining_ms(deadline: Deadline) -> str:
    remaining_ms = int(deadline.remaining() * 1000)
    if remaining_ms <= 0:
        raise ReplayUnavailable("no time left for the replay database")
    return str(remaining_ms)


def _set_statement_timeout(cursor: psycopg.Cursor[Any], value: str) -> None:
    # `true`: only for the present transaction.
    cursor.execute("SELECT set_config('statement_timeout', %s, true)", (value,))


def _lock(
    cursor: psycopg.Cursor[Any], namespace: str, payload: str, count: int
) -> None:
    cursor.execute(
        "SELECT saml_glovebox.lock_replay_v1(%s, %s::jsonb)", (namespace, payload)
    )
    row = cursor.fetchone()
    if row is None or row[0] != count:
        raise ReplayUnavailable(
            "the PostgreSQL replay function did not reserve the entries"
        )


__all__ = ["PostgresReplayGuard"]
