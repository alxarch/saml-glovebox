"""JSON-RPC calls to saml-glovebox: one process for each call, one request line in, one reply line out.

`ProcessTransport` starts a saml-glovebox process for each call, writes one JSON-RPC request line
to its stdin, closes stdin, and reads the reply line of its stdout. saml-glovebox then stops by
itself. A process starts in about 10 ms, so a call needs no process that stays: no state
goes from one message to the next, and a hostile message stops only its own process.

At most `slots` processes run at the same time. A slot is a file in `slots_dir` that a call
holds with `flock` while its process runs. The lock belongs to the open file, so threads and
processes (for example the workers of one pod) exclude each other, and the kernel releases
the lock when its holder stops. All configs that give one directory should give the same
number of slots. `slots_dir` must belong to the user of the process, and no other user can
have write permission: who can write there can take each slot or replace its file. A call has one time limit; it waits for a slot for at most `slot_timeout`
seconds, and within that limit gives the rest to the process. When each slot stays taken,
the call is not started (`NoSlot`). The slot is held until the reply is parsed and its
validation callback has returned.

The transport knows the envelope of JSON-RPC 2.0, but not the methods of saml-glovebox, their
parameters or their error codes. Nothing sends a request again: a message that stops a
process must not stop a second one (SPECIFICATION.md, section 4.4). A process that gives no
reply in the time limit is killed. The stderr lines of the process go to the Python log
after it stops, and an exit status that is not 0 is logged with the method. A Fil-C safety
stop (the signal SIGTRAP: the return code is -5, not 133) and the status 133 (an exception
that no code catches) are errors that a message can cause on purpose. The reply and stderr of a process are read with a byte limit; a larger
reply stops the process, and stderr beyond its limit is drained and dropped. The process
runs in its own process group, so a wrapper and its descendants are stopped together.

The process parses hostile input, so by default it gets only the environment variables of
`PASSED_VARIABLES`, and not the secrets of the caller (for example `PGPASSWORD`).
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
import selectors
import signal
import stat
import subprocess
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from typing import Any, Protocol

from .errors import GloveboxError

# A stderr line longer than this is cut.
MAX_LOG_LINE_BYTES = 64 * 1024

# Not more stderr lines than this are logged for one process.
MAX_LOG_LINES = 100

# Not more stderr bytes than this are kept for one process. The rest is drained and dropped.
MAX_STDERR_BYTES = 4 * 1024 * 1024

# A reply line longer than this is not read. saml-glovebox limits its own responses to 8 MiB.
MAX_REPLY_BYTES = 16 * 1024 * 1024

# The size of one read from the pipes of a process.
READ_CHUNK_BYTES = 64 * 1024

# The number of times that a call tries to open the file of one slot.
OPEN_SLOT_TRIES = 5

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

# The return codes that a message can cause on purpose (SPECIFICATION.md, section 4.4). A
# Fil-C safety stop is not an exit status: SIGTRAP stops the process, and Python gives the
# negative signal number. A program in front of saml-glovebox that does not `exec` it, such
# as a shell, gives 133 for both.
EXIT_ALARMS = {
    -signal.SIGTRAP: "Fil-C safety stop",
    133: "an exception that no code catches, or a Fil-C safety stop behind a wrapper",
}

# The environment variables of the caller that a process gets by default. `PATH` finds the
# command, and the programs of a wrapper. The code of saml-glovebox reads no variable.
PASSED_VARIABLES = ("PATH",)


def process_environment(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """The whole environment of a saml-glovebox process.

    `env` as it is, if the caller gives it. If not, the variables of `PASSED_VARIABLES`
    that the caller has.
    """
    if env is not None:
        return dict(env)
    return {name: os.environ[name] for name in PASSED_VARIABLES if name in os.environ}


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
        self,
        method: str,
        params: Mapping[str, Any] | None,
        timeout: float,
        *,
        validate: Callable[[Any], Any] | None = None,
    ) -> Any:
        """Sends one request and returns the `result` member of its reply.

        `timeout` is the whole time available to this call. A transport may split it across
        its own steps (for example a slot wait and a process).
        When `validate` is given, the transport calls it with the parsed result before it
        releases its resources, for example a slot, and returns its value. If it raises,
        the transport releases its resources and propagates the exception.
        The result is the value that `json.loads` gives. An `error` reply raises
        `RpcError`. `NoSlot` means that no process was started for the request. An `OSError`
        is a failure of the operating system. Each other failure raises `NoReply`.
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


def reply_result(line: bytes, request_id: str) -> Any:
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


class NoSlot(NoReply, GloveboxError):
    """Each slot stayed taken: the call was not started.

    The clients raise it as it is, so it is also a `GloveboxError`.
    """


def _check_slots(slots: int) -> None:
    if isinstance(slots, bool) or not isinstance(slots, int) or slots < 1:
        raise ValueError(f"the number of slots is not a positive integer: {slots}")


def _open_slots_dir(slots_dir: str) -> int:
    """Opens the slot directory and examines the directory that it opened.

    Raises `ValueError` for a symbolic link, a directory of a different user and a
    directory where a different user can write. Another failure is an `OSError`.
    """
    try:
        fd = os.open(
            slots_dir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        )
    except OSError as error:
        if error.errno not in (errno.ELOOP, errno.ENOTDIR):
            raise
        raise ValueError(
            f"the slot directory is a symbolic link or not a directory: {slots_dir}"
        ) from error
    try:
        status = os.fstat(fd)
        if status.st_uid != os.geteuid():
            raise ValueError(
                f"the slot directory belongs to a different user: {slots_dir}"
            )
        if status.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise ValueError(
                f"a different user can write in the slot directory: {slots_dir}"
            )
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_slot(slots_dir: str, index: int) -> int:
    """Opens the file of the slot `index`, and makes it if it is missing."""
    flags = os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = _open_slots_dir(slots_dir)
    try:
        for _ in range(OPEN_SLOT_TRIES - 1):
            try:
                return os.open(str(index), flags, 0o600, dir_fd=directory)
            except FileNotFoundError:
                # On macOS, if a different thread or process makes the file at the same time.
                # The file then exists. A directory that was removed gives this error again.
                pass
        return os.open(str(index), flags, 0o600, dir_fd=directory)
    finally:
        os.close(directory)


@contextmanager
def acquire_slot(
    slots_dir: str,
    slots: int,
    retries: int = 5,
    sleep_seconds: float = 0.1,
    timeout: float | None = None,
) -> Iterator[int]:
    """Holds one of the `slots` flock slots of `slots_dir` for the duration of the block.

    It tries each slot in a random order, and waits a random time up to `sleep_seconds`
    between the rounds. After `retries` rounds more it raises `NoSlot`. If `timeout` is
    given, it bounds the whole wait in seconds instead of the number of rounds. It raises
    `ValueError` for a directory that is not safe (`_open_slots_dir`).
    """
    _check_slots(slots)
    if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
        raise ValueError(f"the slot time limit is not a positive number: {timeout}")
    deadline = None if timeout is None else time.monotonic() + timeout
    attempt = 0
    while True:
        for index in random.sample(range(slots), slots):
            fd = _open_slot(slots_dir, index)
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
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            time.sleep(min(sleep_seconds * random.uniform(0.5, 1.0), remaining))
        else:
            if attempt >= retries:
                break
            time.sleep(sleep_seconds * random.uniform(0.5, 1.0))
            attempt += 1
    if timeout is not None:
        raise NoSlot(f"no free slot of {slots} within {timeout} s")
    raise NoSlot(f"no free slot of {slots} after {retries} retries")


class ProcessTransport:
    """Starts one saml-glovebox process for each call, with at most `slots` at the same time.

    It implements `RpcTransport`. The constructor makes `slots_dir` and starts no process. It
    raises `ValueError` if `slots` is not a positive integer, and if `slots_dir` is a symbolic
    link, belongs to a different user, or lets a different user write.
    `slot_timeout` caps the wait for a slot within the `call` time limit. A process starts
    in its own session, so a wrapper and its descendants are stopped with it.

    `env` is the whole environment of each process. The default has only the variables of
    `PASSED_VARIABLES`. `env=os.environ` gives the process all the variables of the caller,
    with its secrets.
    """

    def __init__(
        self,
        command: Sequence[str],
        slots_dir: str,
        slots: int = 4,
        logger: str = "saml-glovebox",
        env: Mapping[str, str] | None = None,
        slot_timeout: float = 0.5,
    ) -> None:
        if not math.isfinite(slot_timeout) or slot_timeout <= 0:
            raise ValueError(
                f"the slot time limit is not a positive number: {slot_timeout}"
            )
        _check_slots(slots)
        self.command = list(command)
        self.slots_dir = slots_dir
        self.slots = slots
        self.env = dict(env) if env is not None else None
        self.logger = logging.getLogger(logger)
        self.slot_timeout = slot_timeout
        self._ids = itertools.count(1)
        os.makedirs(slots_dir, mode=0o700, exist_ok=True)
        os.close(_open_slots_dir(slots_dir))

    def call(
        self,
        method: str,
        params: Mapping[str, Any] | None,
        timeout: float,
        *,
        validate: Callable[[Any], Any] | None = None,
    ) -> Any:
        """Sends one request to a new process and returns the `result` of its reply.

        Raises `ValueError` for a time limit that is not a positive number, and for params
        that cannot be written as JSON. `timeout` limits the whole call: the wait for a slot,
        the process, parsing the reply and validation. `slot_timeout` caps the wait within
        it. The slot is held until `reply_result` has parsed the reply and `validate`, if given,
        has returned.
        """
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError(f"the time limit is not a positive number: {timeout}")
        request_id = f"{os.getpid():x}-{next(self._ids):x}"
        request: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            request["params"] = params
        line = json.dumps(request, separators=(",", ":")).encode() + b"\n"
        deadline = time.monotonic() + timeout
        wait = min(self.slot_timeout, timeout)
        with acquire_slot(self.slots_dir, self.slots, timeout=wait):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise NoReply("the time limit is over after the slot wait")
            reply = self._run(method, line, remaining)
            result = reply_result(reply, request_id)
            if time.monotonic() >= deadline:
                raise NoReply("the time limit is over after the reply")
            if validate is not None:
                result = validate(result)
            if time.monotonic() >= deadline:
                raise NoReply("the time limit is over after validation")
            return result

    def _run(self, method: str, line: bytes, timeout: float) -> bytes:
        """Runs one process with `line` as its stdin, and returns its reply line."""
        self.logger.debug("saml-glovebox request %s", method)
        try:
            process = subprocess.Popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                env=process_environment(self.env),
                start_new_session=True,
            )
        except OSError as error:
            raise NoReply(f"saml-glovebox does not start: {error}") from error
        try:
            out, err, failure = self._communicate(process, line, timeout)
        except BaseException:
            self._stop_process(process)
            raise
        self._log_stderr(err, process.pid)
        if failure == "timeout":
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
        if failure == "too_large":
            raise NoReply("the reply is too large")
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

    def _communicate(
        self, process: subprocess.Popen, line: bytes, timeout: float
    ) -> tuple[bytes, bytes, str | None]:
        """Writes `line`, drains both pipes with a limit, and waits for the process.

        Returns the reply bytes, the stderr bytes, and `None`, `"timeout"` or
        `"too_large"`. The process is stopped before a failure is returned.
        """
        stdin = process.stdin
        stdout = process.stdout
        stderr = process.stderr
        if stdin is None or stdout is None or stderr is None:
            raise NoReply("the process has no pipes")
        deadline = time.monotonic() + timeout
        out = bytearray()
        err = bytearray()
        selector = selectors.DefaultSelector()
        fds = {
            "stdin": stdin.fileno(),
            "stdout": stdout.fileno(),
            "stderr": stderr.fileno(),
        }
        for fd in fds.values():
            os.set_blocking(fd, False)
        selector.register(fds["stdin"], selectors.EVENT_WRITE, "stdin")
        selector.register(fds["stdout"], selectors.EVENT_READ, "stdout")
        selector.register(fds["stderr"], selectors.EVENT_READ, "stderr")
        written = 0
        try:
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    self._stop_process(process)
                    return bytes(out), bytes(err), "timeout"
                events = selector.select(remaining)
                for key, _ in events:
                    if key.data == "stdin":
                        try:
                            count = os.write(
                                fds["stdin"],
                                line[written : written + READ_CHUNK_BYTES],
                            )
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            written = len(line)
                            selector.unregister(fds["stdin"])
                            try:
                                stdin.close()
                            except OSError:
                                pass
                            continue
                        written += count
                        if written >= len(line):
                            selector.unregister(fds["stdin"])
                            try:
                                stdin.close()
                            except OSError:
                                pass
                    elif key.data == "stdout":
                        try:
                            chunk = os.read(fds["stdout"], READ_CHUNK_BYTES)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            selector.unregister(fds["stdout"])
                            stdout.close()
                            continue
                        out.extend(chunk)
                        if len(out) > MAX_REPLY_BYTES:
                            self._stop_process(process)
                            return b"", bytes(err), "too_large"
                    else:
                        try:
                            chunk = os.read(fds["stderr"], READ_CHUNK_BYTES)
                        except BlockingIOError:
                            continue
                        if not chunk:
                            selector.unregister(fds["stderr"])
                            stderr.close()
                            continue
                        room = MAX_STDERR_BYTES - len(err)
                        if room > 0:
                            err.extend(chunk[:room])
        finally:
            selector.close()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            self._stop_process(process)
            return bytes(out), bytes(err), "timeout"
        try:
            process.wait(timeout=remaining)
        except subprocess.TimeoutExpired:
            self._stop_process(process)
            return bytes(out), bytes(err), "timeout"
        return bytes(out), bytes(err), None

    def _stop_process(self, process: subprocess.Popen) -> None:
        """Kills the process group and releases its pipes."""
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=1.0)
        except subprocess.TimeoutExpired:
            pass
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass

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
