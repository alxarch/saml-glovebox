"""JSON-RPC calls to saml-glovebox: one process for each call, one request line in, one reply line out.

`ProcessTransport` starts a saml-glovebox process for each call, writes one JSON-RPC request line
to its stdin, closes stdin, and reads the reply line of its stdout. saml-glovebox then stops by
itself. A process starts in about 10 ms, so a call needs no process that stays: no state
goes from one message to the next, and a hostile message stops only its own process.

At most `slots` processes run at the same time. A slot is a file in `slots_dir` that a call
holds with `flock` while its process runs. The lock belongs to the open file, so threads and
processes (for example the workers of one pod) exclude each other, and the kernel releases
the lock when its holder stops. All configs that give one directory should give the same
number of slots. When each slot stays taken, the call is not started (`NoReply`).

The transport knows the envelope of JSON-RPC 2.0, but not the methods of saml-glovebox, their
parameters or their error codes. Nothing sends a request again: a message that stops a
process must not stop a second one (SPECIFICATION.md, section 4.4). A process that gives no
reply in the time limit is killed. The stderr lines of the process go to the Python log
after it stops, and an exit status that is not 0 is logged with the method. The status 70
(time limit) and 133 (a Fil-C safety stop, or an exception that no code catches) are
errors: a message can cause them on purpose.
"""

from __future__ import annotations

import errno
import fcntl
import itertools
import json
import logging
import math
import os
import random
import subprocess
import time
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any, Protocol

# A stderr line longer than this is cut.
MAX_LOG_LINE_BYTES = 64 * 1024

# Not more stderr lines than this are logged for one process.
MAX_LOG_LINES = 100

# A reply line longer than this is not read. saml-glovebox limits its own responses to 8 MiB.
MAX_REPLY_BYTES = 16 * 1024 * 1024

# The log level of each `level` word of a saml-glovebox log line.
LOG_LEVELS = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "warn": logging.WARNING,
    "error": logging.ERROR,
}

# The prefix of the keys of a stderr line in the `extra` data of a log record.
EXTRA_PREFIX = "saml_glovebox_"

# The exit statuses that a message can cause on purpose (SPECIFICATION.md, section 4.4).
EXIT_ALARMS = {
    70: "time limit",
    133: "Fil-C safety stop or an exception that no code catches",
}


class NoReply(Exception):
    """No valid reply came in time, or the process stopped or did not start."""


class RpcError(Exception):
    """The reply has an `error` member: saml-glovebox refused the request."""

    def __init__(self, code: int, message: str, data: Any = None) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.data = data


class RpcTransport(Protocol):
    """One JSON-RPC call to a saml-glovebox process, with a time limit."""

    def call(
        self, method: str, params: Mapping[str, Any] | None, timeout: float
    ) -> Any:
        """Sends one request and returns the `result` member of its reply.

        The result is the value that `json.loads` gives. An `error` reply raises
        `RpcError`. Each other failure raises `NoReply`.
        """
        ...


def log_line(logger: logging.Logger, line: bytes, pid: int) -> None:
    """Logs one stderr line of the process `pid`.

    A JSON object gives the level (its `level`), the message (its `event`) and the `extra`
    data (its other members, with the prefix `saml_glovebox_`). Other text is logged as it is, with
    the level WARNING.
    """
    extra: dict[str, Any] = {EXTRA_PREFIX + "pid": pid}
    text = line.decode("utf-8", "replace").rstrip("\r\n")
    try:
        fields = json.loads(text)
    except ValueError:
        fields = None
    if not isinstance(fields, dict):
        logger.log(logging.WARNING, "%s", text, extra=extra)
        return
    level = LOG_LEVELS.get(str(fields.get("level")), logging.WARNING)
    event = fields.get("event")
    for key, value in fields.items():
        if key != "event":
            extra[EXTRA_PREFIX + str(key)] = value
    logger.log(level, "%s", event if isinstance(event, str) else text, extra=extra)


def _result(line: bytes, request_id: str) -> Any:
    """The result of a reply line, or `RpcError`. `NoReply` for a line that is not a valid
    JSON-RPC 2.0 reply to the request `request_id`."""
    try:
        reply = json.loads(line)
    except ValueError as error:
        raise NoReply("the reply is not JSON") from error
    if (
        not isinstance(reply, dict)
        or reply.get("jsonrpc") != "2.0"
        or reply.get("id") != request_id
        or ("result" in reply) == ("error" in reply)
    ):
        raise NoReply("the reply is not a JSON-RPC reply to this request")
    if "result" in reply:
        return reply["result"]
    error = reply["error"]
    if (
        not isinstance(error, dict)
        or not isinstance(error.get("code"), int)
        or not isinstance(error.get("message"), str)
    ):
        raise NoReply("the error of the reply is not a JSON-RPC error")
    raise RpcError(error["code"], error["message"], error.get("data"))


class NoSlot(NoReply):
    """Each slot stayed taken: the call was not started."""


@contextmanager
def acquire_slot(
    slots_dir: str, slots: int, retries: int = 5, sleep_seconds: float = 0.1
) -> Iterator[int]:
    """Holds one of the `slots` flock slots of `slots_dir` for the duration of the block.

    It tries each slot in a random order, and waits a random time up to `sleep_seconds`
    between the rounds. After `retries` rounds more it raises `NoSlot`.
    """
    for attempt in range(retries + 1):
        for index in random.sample(range(slots), slots):
            path = os.path.join(slots_dir, str(index))
            fd = os.open(path, os.O_RDONLY | os.O_CREAT | os.O_CLOEXEC, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                os.close(fd)
                if error.errno not in (errno.EWOULDBLOCK, errno.EAGAIN):
                    raise
                continue
            try:
                yield index
            finally:
                # The close releases the lock.
                os.close(fd)
            return
        if attempt < retries:
            time.sleep(sleep_seconds * random.uniform(0.5, 1.0))
    raise NoSlot(f"no free slot of {slots} after {retries} retries")


class ProcessTransport:
    """Starts one saml-glovebox process for each call, with at most `slots` at the same time.

    It implements `RpcTransport`. The constructor makes `slots_dir` and starts no process.
    """

    def __init__(
        self,
        command: Sequence[str],
        slots_dir: str,
        slots: int = 4,
        logger: str = "saml-glovebox",
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.command = list(command)
        self.slots_dir = slots_dir
        self.slots = slots
        self.env = dict(env) if env is not None else None
        self.logger = logging.getLogger(logger)
        self._ids = itertools.count(1)
        os.makedirs(slots_dir, mode=0o700, exist_ok=True)

    def call(
        self, method: str, params: Mapping[str, Any] | None, timeout: float
    ) -> Any:
        """Sends one request to a new process and returns the `result` of its reply.

        Raises `ValueError` for a time limit that is not a positive number, and for params
        that cannot be written as JSON.
        """
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError(f"the time limit is not a positive number: {timeout}")
        request_id = f"{os.getpid():x}-{next(self._ids):x}"
        request: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            request["params"] = params
        line = json.dumps(request, separators=(",", ":")).encode() + b"\n"
        with acquire_slot(self.slots_dir, self.slots):
            reply = self._run(method, line, timeout)
        return _result(reply, request_id)

    def _run(self, method: str, line: bytes, timeout: float) -> bytes:
        """Runs one process with `line` as its stdin, and returns its reply line."""
        self.logger.debug("saml-glovebox request %s", method)
        try:
            process = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=self.env,
            )
        except OSError as error:
            raise NoReply(f"saml-glovebox does not start: {error}") from error
        try:
            out, err = process.communicate(line, timeout=timeout)
        except subprocess.TimeoutExpired:
            process.kill()
            out, err = process.communicate()
            self._log_stderr(err, process.pid)
            self.logger.warning(
                "saml-glovebox stopped by the caller in %s: no reply in %s s",
                method,
                timeout,
                extra={
                    "saml_glovebox_pid": process.pid,
                    "saml_glovebox_method": method,
                },
            )
            raise NoReply("no reply in the time limit") from None
        self._log_stderr(err, process.pid)
        if process.returncode != 0:
            self._log_exit(process.pid, process.returncode, method)
            meaning = EXIT_ALARMS.get(process.returncode)
            suffix = f": {meaning}" if meaning is not None else ""
            raise NoReply(
                f"saml-glovebox stopped in {method} (status {process.returncode})"
                f"{suffix}"
            )
        if len(out) > MAX_REPLY_BYTES:
            raise NoReply("the reply is too large")
        reply, _, rest = out.partition(b"\n")
        if not out.endswith(b"\n") or rest:
            raise NoReply(f"no complete reply (status {process.returncode})")
        return reply

    def _log_stderr(self, err: bytes, pid: int) -> None:
        for line in err.splitlines()[:MAX_LOG_LINES]:
            log_line(self.logger, line[:MAX_LOG_LINE_BYTES], pid)

    def _log_exit(self, pid: int, status: int, method: str) -> None:
        extra = {
            "saml_glovebox_pid": pid,
            "saml_glovebox_method": method,
            "saml_glovebox_status": status,
        }
        if status in EXIT_ALARMS:
            self.logger.error(
                "saml-glovebox stopped in %s: %s (status %s)",
                method,
                EXIT_ALARMS[status],
                status,
                extra=extra,
            )
        else:
            self.logger.warning(
                "saml-glovebox stopped in %s (status %s)", method, status, extra=extra
            )
