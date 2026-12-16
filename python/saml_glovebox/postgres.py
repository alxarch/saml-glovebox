"""The PostgreSQL replay guard of the Python SDK.

This module needs the optional ``postgres`` dependency of the package::

    pip install "saml-glovebox[postgres]"

`PostgresReplayGuard` is a `ReplayGuard` that reserves the replay entries of a login
with `saml_glovebox.lock_replay_v1` (`sql/replay/0001_replay.sql`) in one PostgreSQL
transaction. It takes its connection settings from the arguments or from the standard
PostgreSQL environment variables: `PGHOST` (default `localhost`), `PGPORT` (default
`5432`), `PGUSER`, `PGPASSWORD` and `PGDATABASE`.
"""

from __future__ import annotations

import json
import math
import os
from collections.abc import Sequence
from typing import Optional

try:
    import psycopg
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
from .models import ReplayContract, ReplayEntry

_NAMESPACE_MAX_LENGTH = 128
_PORT_MIN = 1
_PORT_MAX = 65535


class PostgresReplayGuard:
    """Reserve replay entries in PostgreSQL.

    `namespace` separates the replay keys of one gate from those of another gate in the
    same table. It has 1 to 128 characters. `host`, `port`, `user`, `password` and
    `dbname` override the `PGHOST`, `PGPORT`, `PGUSER`, `PGPASSWORD` and `PGDATABASE`
    environment variables. `host` and `port` default to `localhost` and `5432`.

    `lock` sets `statement_timeout` from the `Deadline` of the login check, calls
    `saml_glovebox.lock_replay_v1` in a transaction, and maps SQLSTATE `P0001` to
    `ReplayRefused`. Any other database error, and a replay contract that is not
    PostgreSQL schema and function version 1, raises `ReplayUnavailable` (it fails
    closed). The call returns only after the transaction commits.
    """

    def __init__(
        self,
        namespace: str,
        *,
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

        self._host = (
            host if host is not None else os.environ.get("PGHOST") or "localhost"
        )
        raw_port = port if port is not None else os.environ.get("PGPORT") or "5432"
        if isinstance(raw_port, bool):
            raise UsageError("the PostgreSQL port is not a number")
        try:
            self._port = int(raw_port)
        except (TypeError, ValueError) as error:
            raise UsageError("the PostgreSQL port is not a number") from error
        if not _PORT_MIN <= self._port <= _PORT_MAX:
            raise UsageError("the PostgreSQL port is not between 1 and 65535")

        self._user = user if user is not None else os.environ.get("PGUSER")
        self._password = (
            password if password is not None else os.environ.get("PGPASSWORD")
        )
        self._dbname = dbname if dbname is not None else os.environ.get("PGDATABASE")

    def lock(
        self,
        contract: ReplayContract,
        entries: Sequence[ReplayEntry],
        deadline: Deadline,
    ) -> None:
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
        connection_parameters: dict[str, object] = {
            "host": self._host,
            "port": self._port,
        }
        if self._user is not None:
            connection_parameters["user"] = self._user
        if self._password is not None:
            connection_parameters["password"] = self._password
        if self._dbname is not None:
            connection_parameters["dbname"] = self._dbname

        try:
            connection_timeout = max(1, math.ceil(deadline.remaining()))
            with psycopg.connect(
                **connection_parameters, connect_timeout=connection_timeout
            ) as connection:
                with connection.transaction():
                    remaining_ms = int(deadline.remaining() * 1000)
                    if remaining_ms <= 0:
                        raise ReplayUnavailable(
                            "no time left to reserve replay entries"
                        )
                    with connection.cursor() as cursor:
                        cursor.execute(
                            "SELECT set_config('statement_timeout', %s, true)",
                            (str(remaining_ms),),
                        )
                        cursor.execute(
                            "SELECT saml_glovebox.lock_replay_v1(%s, %s::jsonb)",
                            (self._namespace, payload),
                        )
                        row = cursor.fetchone()
                        if row is None or row[0] != len(entries):
                            raise ReplayUnavailable(
                                "the PostgreSQL replay function did not reserve the entries"
                            )
        except psycopg.Error as error:
            if error.sqlstate == "P0001":
                raise ReplayRefused("an assertion was already used") from error
            raise ReplayUnavailable("the PostgreSQL replay guard failed") from error


__all__ = ["PostgresReplayGuard"]
