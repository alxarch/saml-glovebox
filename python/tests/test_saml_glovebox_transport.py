"""`ProcessTransport` with a small program in the place of saml-glovebox (`saml_glovebox_standin.py`)."""

import concurrent.futures
import logging
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import saml_glovebox.transport as transport_module
from saml_glovebox.client import SpClient
from saml_glovebox.errors import UsageError
from saml_glovebox.transport import (
    MAX_LOG_LINES,
    NoReply,
    NoSlot,
    ProcessTransport,
    RpcError,
    acquire_slot,
)

STANDIN = str(Path(__file__).with_name("saml_glovebox_standin.py"))
PROJECT = str(Path(__file__).parent.parent)


def is_running(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


def wait_not_running(pid, timeout=2.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if not is_running(pid):
            return True
        time.sleep(0.01)
    return False


class Standin:
    """A transport that starts the stand-in, and the file of the pids that started."""

    def __init__(
        self,
        tmp_path,
        slots=2,
        logger="saml-glovebox.test",
        command=None,
        slot_timeout=0.5,
    ):
        self.starts_file = tmp_path / "starts"
        self.slots_dir = str(tmp_path / "slots")
        env = {**os.environ, "STANDIN_STARTS": str(self.starts_file)}
        self.transport = ProcessTransport(
            command or [sys.executable, STANDIN],
            slots_dir=self.slots_dir,
            slots=slots,
            logger=logger,
            env=env,
            slot_timeout=slot_timeout,
        )

    def call(self, method, params=None, timeout=5, *, validate=None):
        return self.transport.call(method, params, timeout, validate=validate)

    def starts(self):
        if not self.starts_file.exists():
            return []
        return [int(line) for line in self.starts_file.read_text().split()]


@pytest.fixture
def standin(tmp_path):
    return Standin(tmp_path)


def test_the_constructor_makes_the_slots_directory_and_starts_nothing(standin):
    assert os.path.isdir(standin.slots_dir)
    assert standin.starts() == []


def test_each_call_has_its_own_process(standin):
    first = standin.call("pid")
    second = standin.call("pid")
    assert first != second
    assert standin.starts() == [first, second]
    # The process stops after its reply: its stdin is closed.
    assert not is_running(first)
    assert standin.call("echo", {"a": [1, "x"]}) == {"a": [1, "x"]}


def test_result_null_is_a_result(standin):
    assert standin.call("null") is None


def test_error_reply(standin):
    with pytest.raises(RpcError) as error:
        standin.call("error", {"code": -32002, "data": {"reason": "malformed"}})
    assert error.value.code == -32002
    assert error.value.message == "refused"
    assert error.value.data == {"reason": "malformed"}


@pytest.mark.parametrize(
    "method",
    [
        "wrong_id",
        "numeric_id",
        "bad_version",
        "not_json",
        "both",
        "neither",
        "error_null",
        "twice",
        "exit",
    ],
)
def test_invalid_reply(standin, method):
    with pytest.raises(NoReply):
        standin.call(method)


def test_timeout_kills_the_process(standin, caplog):
    start = time.monotonic()
    with caplog.at_level(logging.WARNING, logger="saml-glovebox.test"):
        with pytest.raises(NoReply, match="time limit"):
            standin.call("sleep", {"seconds": 30}, 0.5)
    assert time.monotonic() - start < 5
    (pid,) = standin.starts()
    assert not is_running(pid)
    assert any(
        "stopped by the caller in sleep" in r.getMessage() for r in caplog.records
    )


def test_partial_reply(standin):
    with pytest.raises(NoReply):
        standin.call("partial", None, 0.5)


@pytest.mark.parametrize(
    "status, level, text",
    [
        (133, logging.ERROR, "an exception that no code catches"),
        (1, logging.WARNING, "(status 1)"),
    ],
)
def test_exit_status_is_logged(standin, caplog, status, level, text):
    with caplog.at_level(logging.WARNING, logger="saml-glovebox.test"):
        with pytest.raises(NoReply):
            standin.call("crash", {"status": status})
    (record,) = [r for r in caplog.records if "saml-glovebox stopped" in r.getMessage()]
    assert record.levelno == level
    assert text in record.getMessage()
    assert "in crash" in record.getMessage()
    assert record.saml_glovebox_status == status


def test_a_fil_c_safety_stop_is_logged(standin, caplog):
    # A Fil-C safety stop is the signal SIGTRAP, not the exit status 133.
    with caplog.at_level(logging.WARNING, logger="saml-glovebox.test"):
        with pytest.raises(NoReply, match="Fil-C safety stop"):
            standin.call("trap")
    (record,) = [r for r in caplog.records if "saml-glovebox stopped" in r.getMessage()]
    assert record.levelno == logging.ERROR
    assert "Fil-C safety stop" in record.getMessage()
    assert record.saml_glovebox_status == -signal.SIGTRAP
    assert len(standin.starts()) == 1


def test_a_request_that_stops_the_process_is_not_sent_again(standin):
    with pytest.raises(NoReply):
        standin.call("crash", {"status": 133})
    assert len(standin.starts()) == 1


@pytest.mark.parametrize("status", [1, 133])
def test_a_reply_before_a_nonzero_exit_is_refused(standin, caplog, status):
    with caplog.at_level(logging.WARNING, logger="saml-glovebox.test"):
        with pytest.raises(NoReply, match=f"status {status}"):
            standin.call("reply_then_stop", {"status": status, "value": 1})
    assert len(standin.starts()) == 1
    assert any(
        "saml-glovebox stopped" in record.getMessage() for record in caplog.records
    )


def test_a_program_in_front_of_saml_glovebox(tmp_path, caplog):
    # A sandbox or supervisor in front of saml-glovebox: `sh` starts the program in its place,
    # as `bwrap` and `systemd-run` do. The transport sees the reply and the exit status
    # of the program behind it.
    command = ["sh", "-c", 'exec "$@"', "sh", sys.executable, STANDIN]
    standin = Standin(tmp_path, command=command)
    assert isinstance(standin.call("pid"), int)
    with caplog.at_level(logging.WARNING, logger="saml-glovebox.test"):
        with pytest.raises(NoReply):
            standin.call("crash", {"status": 133})
    (record,) = [r for r in caplog.records if "saml-glovebox stopped" in r.getMessage()]
    assert record.saml_glovebox_status == 133


def test_a_wrapper_that_does_not_exec_stops_its_child(tmp_path):
    # A supervisor that keeps its own process: the shell waits for the program, and both
    # are in the process group of the child that the transport started.
    command = ["sh", "-c", '"$1" "$2"', "sh", sys.executable, STANDIN]
    standin = Standin(tmp_path, command=command)
    with pytest.raises(NoReply, match="time limit"):
        standin.call("sleep", {"seconds": 5}, 0.5)
    (pid,) = standin.starts()
    assert wait_not_running(pid)


def test_threads_get_their_own_replies(tmp_path):
    # One thread for each slot: a call never waits for a slot, thus the result does not
    # depend on the speed of the machine. Other tests examine the wait for a slot.
    standin = Standin(tmp_path, slots=4)
    with concurrent.futures.ThreadPoolExecutor(4) as executor:
        results = list(
            executor.map(lambda n: standin.call("echo", {"n": n}), range(40))
        )
    assert results == [{"n": n} for n in range(40)]


def test_executable_that_does_not_start(tmp_path):
    transport = ProcessTransport(
        [str(tmp_path / "missing")], slots_dir=str(tmp_path / "s")
    )
    with pytest.raises(NoReply, match="does not start"):
        transport.call("echo", None, 1)


def environment_of_a_process(tmp_path, env):
    transport = ProcessTransport(
        [sys.executable, STANDIN], slots_dir=str(tmp_path / "slots"), env=env
    )
    return transport.call("environment", None, 5)


def test_the_default_environment_has_no_secret_of_the_caller(tmp_path, monkeypatch):
    monkeypatch.setenv("PGPASSWORD", "secret")
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    environment = environment_of_a_process(tmp_path, None)
    assert "secret" not in environment.values()
    assert environment["PATH"] == os.environ["PATH"]
    # saml-glovebox reads no variable: TMPDIR names no metadata directory.
    assert "TMPDIR" not in environment
    # The interpreter of the stand-in and the system can add variables of their own.
    inherited = {name for name in environment if name in os.environ}
    assert inherited - {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"} == {"PATH"}


def test_a_variable_that_the_caller_does_not_have_is_not_set(tmp_path, monkeypatch):
    monkeypatch.delenv("PATH", raising=False)
    assert "PATH" not in environment_of_a_process(tmp_path, None)


def test_the_caller_can_give_the_whole_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    environment = environment_of_a_process(tmp_path, {"ONLY": "this"})
    assert environment["ONLY"] == "this"
    assert "PATH" not in environment and "TMPDIR" not in environment


def test_the_caller_can_pass_all_its_variables(tmp_path, monkeypatch):
    monkeypatch.setenv("SAML_GLOVEBOX_TEST_VARIABLE", "value")
    environment = environment_of_a_process(tmp_path, os.environ)
    assert environment["SAML_GLOVEBOX_TEST_VARIABLE"] == "value"


def test_stderr_lines_in_the_log(tmp_path, caplog):
    standin = Standin(tmp_path, logger="saml-glovebox.test.log")
    caplog.set_level(logging.DEBUG, logger="saml-glovebox.test.log")
    lines = [
        '{"level": "info", "event": "request", "method": "x", "code": 0}',
        '{"level": "error", "event": "stop"}',
        '{"level": "unknown", "event": "odd"}',
        "plain text",
    ]
    pid = standin.call("pid", {"stderr": lines})
    # The lines are in the log when the call returns.
    records = [r for r in caplog.records if hasattr(r, "saml_glovebox_pid")]
    assert [(r.levelno, r.getMessage()) for r in records] == [
        (logging.INFO, "request"),
        (logging.ERROR, "stop"),
        (logging.WARNING, "odd"),
        (logging.WARNING, "plain text"),
    ]
    assert records[0].saml_glovebox_method == "x"
    assert records[0].saml_glovebox_code == 0
    assert all(r.saml_glovebox_pid == pid for r in records)


def test_a_lot_of_stderr_does_not_block(standin, caplog):
    text = "x" * 1000
    with caplog.at_level(logging.WARNING, logger="saml-glovebox.test"):
        result = standin.call("echo", {"stderr": [text] * 2000}, 10)
    assert result == {"stderr": [text] * 2000}
    logged = [r for r in caplog.records if hasattr(r, "saml_glovebox_pid")]
    assert len(logged) == MAX_LOG_LINES


def test_a_reply_over_the_limit_is_refused_while_the_process_runs(standin, monkeypatch):
    monkeypatch.setattr(transport_module, "MAX_REPLY_BYTES", 64)
    with pytest.raises(NoReply, match="too large"):
        standin.call("echo", {"x": "a" * 1024})
    (pid,) = standin.starts()
    assert not is_running(pid)


def test_stderr_over_the_limit_is_drained(standin, monkeypatch, caplog):
    monkeypatch.setattr(transport_module, "MAX_STDERR_BYTES", 1000)
    text = "x" * 1000
    with caplog.at_level(logging.WARNING, logger="saml-glovebox.test"):
        result = standin.call("echo", {"stderr": [text] * 2000}, 10)
    assert result == {"stderr": [text] * 2000}
    assert any(hasattr(r, "saml_glovebox_pid") for r in caplog.records)


@pytest.mark.parametrize("timeout", [0, -1, float("inf"), float("nan")])
def test_time_limit_that_is_not_a_positive_number(standin, timeout):
    with pytest.raises(ValueError):
        standin.call("echo", None, timeout)
    assert standin.starts() == []


def test_params_that_cannot_be_written_as_json(standin):
    with pytest.raises((TypeError, ValueError)):
        standin.call("echo", {"x": object()})
    assert standin.starts() == []


@pytest.mark.parametrize("slot_timeout", [0, -1, float("inf"), float("nan")])
def test_slot_time_limit_must_be_a_positive_number(tmp_path, slot_timeout):
    with pytest.raises(ValueError):
        ProcessTransport(
            [sys.executable, STANDIN],
            slots_dir=str(tmp_path / "slots"),
            slot_timeout=slot_timeout,
        )


# ---- The slots ----


def test_each_slot_is_held_once(tmp_path):
    with acquire_slot(str(tmp_path), 2) as first:
        with acquire_slot(str(tmp_path), 2) as second:
            assert {first, second} == {0, 1}
            start = time.monotonic()
            with pytest.raises(NoSlot):
                with acquire_slot(str(tmp_path), 2, retries=2, sleep_seconds=0.05):
                    pass
            assert time.monotonic() - start < 1
    # The block released both slots.
    with acquire_slot(str(tmp_path), 2, retries=0):
        with acquire_slot(str(tmp_path), 2, retries=0):
            pass


@pytest.mark.parametrize("slots", [0, -1, True, 1.5, "4"])
def test_the_number_of_slots_must_be_a_positive_integer(tmp_path, slots):
    with pytest.raises(ValueError):
        ProcessTransport(["saml-glovebox"], str(tmp_path / "slots"), slots=slots)
    with pytest.raises(ValueError):
        with acquire_slot(str(tmp_path), slots):
            pass


def refuses_slots_dir(path):
    """Checks that a new transport and the next call of an old one refuse `path`."""
    with pytest.raises(ValueError):
        ProcessTransport(["saml-glovebox"], str(path))
    with pytest.raises(ValueError):
        with acquire_slot(str(path), 1):
            pass
    return True


def test_a_slot_directory_that_is_a_symbolic_link_is_refused(tmp_path):
    (tmp_path / "real").mkdir(mode=0o700)
    (tmp_path / "link").symlink_to(tmp_path / "real")
    assert refuses_slots_dir(tmp_path / "link")
    assert os.listdir(tmp_path / "real") == []


@pytest.mark.parametrize("mode", [0o770, 0o702, 0o1777])
def test_a_slot_directory_where_others_can_write_is_refused(tmp_path, mode):
    (tmp_path / "slots").mkdir()
    (tmp_path / "slots").chmod(mode)
    assert refuses_slots_dir(tmp_path / "slots")


def test_a_slot_directory_of_a_different_user_is_refused(tmp_path, monkeypatch):
    user = os.geteuid()
    monkeypatch.setattr(os, "geteuid", lambda: user + 1)
    assert refuses_slots_dir(tmp_path)


def test_a_slot_file_that_is_a_symbolic_link_is_not_opened(tmp_path):
    (tmp_path / "slots").mkdir(mode=0o700)
    (tmp_path / "slots" / "0").symlink_to(tmp_path / "target")
    with pytest.raises(OSError):
        with acquire_slot(str(tmp_path / "slots"), 1):
            pass
    assert not (tmp_path / "target").exists()


def test_threads_can_make_the_same_slot_file(tmp_path):
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for number in range(200):
            slots_dir = tmp_path / str(number)
            slots_dir.mkdir(mode=0o700)
            barrier = threading.Barrier(8)

            def open_slot():
                barrier.wait()
                os.close(transport_module._open_slot(str(slots_dir), 0))

            for future in [pool.submit(open_slot) for _ in range(8)]:
                future.result()


def test_a_call_refuses_a_slot_directory_that_changed(tmp_path):
    standin = Standin(tmp_path)
    os.chmod(standin.slots_dir, 0o777)
    with pytest.raises(UsageError):
        SpClient(standin.transport).get_process_info()
    assert standin.starts() == []


def test_a_call_with_no_free_slot_is_not_started(tmp_path):
    standin = Standin(tmp_path, slots=1)
    with acquire_slot(standin.slots_dir, 1):
        with pytest.raises(NoSlot):
            standin.call("echo")
    assert standin.starts() == []
    assert standin.call("echo", {"n": 1}) == {"n": 1}


def test_the_slot_wait_has_its_own_time_limit(tmp_path):
    standin = Standin(tmp_path, slots=1, slot_timeout=0.05)
    with acquire_slot(standin.slots_dir, 1):
        start = time.monotonic()
        with pytest.raises(NoSlot):
            standin.call("echo")
        assert time.monotonic() - start < 1
    assert standin.starts() == []


def test_the_slot_is_held_while_the_reply_is_parsed(tmp_path, monkeypatch):
    standin = Standin(tmp_path, slots=1)
    original = transport_module.reply_result

    def checked_result(line, request_id):
        with pytest.raises(NoSlot):
            with acquire_slot(standin.slots_dir, 1, timeout=0.01):
                pass
        return original(line, request_id)

    monkeypatch.setattr(transport_module, "reply_result", checked_result)
    assert standin.call("echo", {"n": 1}) == {"n": 1}


def test_the_slot_is_held_while_the_validator_runs(tmp_path):
    standin = Standin(tmp_path, slots=1)

    def validate(result):
        with pytest.raises(NoSlot):
            with acquire_slot(standin.slots_dir, 1, timeout=0.01):
                pass
        return {"validated": result}

    assert standin.call("echo", {"n": 1}, validate=validate) == {"validated": {"n": 1}}


def test_the_call_time_limit_caps_the_slot_wait(tmp_path):
    standin = Standin(tmp_path, slots=1, slot_timeout=10)
    with acquire_slot(standin.slots_dir, 1):
        start = time.monotonic()
        with pytest.raises(NoSlot):
            standin.call("echo", timeout=0.05)
        assert time.monotonic() - start < 1
    assert standin.starts() == []


def test_the_kernel_releases_the_slot_of_a_process_that_stops(tmp_path):
    # A different process holds the slot, and is killed while it holds it.
    code = (
        "import fcntl, os, sys, time;"
        "fd = os.open(os.path.join(sys.argv[1], '0'), os.O_RDONLY | os.O_CREAT, 0o600);"
        "fcntl.flock(fd, fcntl.LOCK_EX); print('held', flush=True); time.sleep(60)"
    )
    holder = subprocess.Popen(
        [sys.executable, "-c", code, str(tmp_path)], stdout=subprocess.PIPE, text=True
    )
    try:
        assert holder.stdout.readline().strip() == "held"
        with pytest.raises(NoSlot):
            with acquire_slot(str(tmp_path), 1, retries=0):
                pass
    finally:
        holder.kill()
        holder.wait()
        holder.stdout.close()
    with acquire_slot(str(tmp_path), 1, retries=0) as index:
        assert index == 0


def test_import_loads_no_xml_library():
    code = (
        "import sys, saml_glovebox.transport, saml_glovebox.client;"
        "bad = [m for m in sys.modules if m.split('.')[0] in"
        " ('saml2', 'xml', 'lxml', 'defusedxml', 'xmlschema')];"
        "print(bad); sys.exit(1 if bad else 0)"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        env={**os.environ, "PYTHONPATH": PROJECT},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
