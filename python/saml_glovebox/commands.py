"""The commands of saml-glovebox that are not JSON-RPC.

`CommandLine` runs `check`, `self-test`, `sign-metadata`, `version`, `schema` and `sql`. An operator
or a deployment uses them. They read the files of the operator and no message of a peer, so a
command takes no slot, and its output has no byte limit. `saml_glovebox.client` has the calls
of a host that is in service.
"""

from __future__ import annotations

import json
import logging
import math
import os
import signal
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Optional

from .client import GloveboxUnavailable
from .errors import CommandFailed, GloveboxError, UsageError
from .models import Role
from .transport import log_line, process_environment

Mode = Literal["sp", "idp", "peers", "feed", "publish"]
SelfTestMode = Literal["sp", "idp", "publish"]
SchemaName = Literal[
    "openrpc", "settings", "descriptor", "entity", "feed-methods", "publish-methods"
]


@dataclass(frozen=True)
class SqlMigration:
    """One migration of the replay schema of PostgreSQL. `sha256` is the hash of `sql`."""

    version: int
    name: str
    sha256: str
    sql: str


class CommandLine:
    """Runs one process of saml-glovebox for each method.

    `command` starts saml-glovebox, with no mode: it can have a wrapper in front. `timeout` is the
    time limit of one process in seconds, and `env` is its whole environment, as for
    `ProcessTransport`. The stderr lines of a command go to the log `logger`.

    A status that is not 0 raises `CommandFailed`. A command that does not start, or that is
    too slow, raises `GloveboxUnavailable`.
    """

    def __init__(
        self,
        command: Sequence[str] = ("saml-glovebox",),
        timeout: float = 30.0,
        env: Mapping[str, str] | None = None,
        logger: str = "saml-glovebox",
    ) -> None:
        if isinstance(command, str) or not command:
            raise UsageError("the command is not a sequence of arguments")
        if not math.isfinite(timeout) or timeout <= 0:
            raise UsageError(f"the time limit is not a positive number: {timeout}")
        self.command = list(command)
        self.timeout = timeout
        self.env = dict(env) if env is not None else None
        self.logger = logging.getLogger(logger)

    def check(self, mode: Mode, options: Sequence[str]) -> None:
        """Examines the options, the files and the keys of a mode (`check`).

        `options` are the options that the host gives to `jsonrpc`. A warning of a weak
        setting goes to the log.
        """
        self._run(mode, "check", *_options(options))

    def self_test(self, mode: SelfTestMode, options: Sequence[str]) -> None:
        """Does `check`, and then the signature test with a known answer (`self-test`)."""
        self._run(mode, "self-test", *_options(options))

    def sign_metadata(
        self,
        role: Role,
        *,
        descriptor: str,
        signing_key: str,
        valid_until: str,
        now: Optional[str] = None,
        certificates_dir: Optional[str] = None,
    ) -> str:
        """Returns the signed metadata of a descriptor file as XML (`sign-metadata`).

        `descriptor` and `signing_key` are paths, and the times are UTC, for example
        `2030-01-01T00:00:00Z`. `certificates_dir` is the folder of the certificate files of
        the descriptor; its default is the directory of the descriptor. This is the offline command: `get_self_metadata` of a client
        returns the metadata of a process in service.
        """
        arguments = ["--descriptor", descriptor, "--signing-key", signing_key]
        arguments += ["--valid-until", valid_until]
        if now is not None:
            arguments += ["--now", now]
        if certificates_dir is not None:
            arguments += ["--certificates-dir", certificates_dir]
        return self._run(role, "sign-metadata", *arguments)

    def get_versions(self) -> dict[str, str]:
        """Returns the version of saml-glovebox and of each library, by name (`version`)."""
        versions = {}
        for line in self._run("version").splitlines():
            name, _, version = line.partition(" ")
            if not name or not version:
                raise GloveboxError("version: the output does not have the known form")
            versions[name] = version
        return versions

    def get_schema(self, name: SchemaName) -> dict[str, Any]:
        """Returns a contract of the executable (`schema`)."""
        return _parsed(self._run("schema", name), dict, "schema")

    def get_sql_migrations(self) -> list[SqlMigration]:
        """Returns the migrations of the replay schema, in their order (`sql migrations`)."""
        text = self._run("sql", "migrations", "--format", "json")
        try:
            return [
                SqlMigration(**entry) for entry in _parsed(text, list, "sql migrations")
            ]
        except TypeError:
            raise GloveboxError(
                "sql migrations: the output does not have the known form"
            ) from None

    def get_sql_schema_version(self) -> int:
        """Returns the version of the replay schema (`sql schema-version`)."""
        return _parsed(self._run("sql", "schema-version"), int, "sql schema-version")

    def _run(self, *arguments: str) -> str:
        """Runs saml-glovebox with `arguments` and returns its stdout."""
        # The words before the options. The options have paths, which are only in the log of saml-glovebox.
        words = []
        for argument in arguments:
            if argument.startswith("-"):
                break
            words.append(argument)
        name = " ".join(words)
        try:
            process = subprocess.Popen(
                self.command + list(arguments),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=process_environment(self.env),
                start_new_session=True,
            )
        except (OSError, ValueError) as error:
            raise GloveboxUnavailable(
                f"saml-glovebox {name} does not start: {error}"
            ) from error
        with process:
            try:
                out, err = process.communicate(timeout=self.timeout)
            except BaseException as error:
                # The group has the descendants of a wrapper too: they hold the pipes.
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                if isinstance(error, subprocess.TimeoutExpired):
                    raise GloveboxUnavailable(
                        f"saml-glovebox {name} did not stop in {self.timeout} s"
                    ) from None
                raise
        for line in err.splitlines():
            log_line(self.logger, line, process.pid)
        if process.returncode != 0:
            raise CommandFailed(
                name, process.returncode, err.decode("utf-8", "replace").strip()
            )
        return out.decode("utf-8")


def _options(options: Sequence[str]) -> list[str]:
    if isinstance(options, str):
        raise UsageError("the options are not a sequence of arguments")
    return list(options)


def _parsed(text: str, kind: type, name: str) -> Any:
    try:
        value = json.loads(text)
    except ValueError:
        value = None
    if not isinstance(value, kind):
        raise GloveboxError(f"{name}: the output does not have the known form")
    return value
