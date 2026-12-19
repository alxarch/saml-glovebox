"""Tests of the setting process.sandbox: SPECIFICATION.md, section 4.7."""

import ctypes
import json
import pathlib
import subprocess
import unittest

from harness import EXECUTABLE, SERVE, Process, default_options, write_file


def seccomp_filters(pid):
    """The number of seccomp filters on each thread of a process, from /proc. The first
    entry is the first thread of the process. A container can put a filter of its own on
    each process, so a test compares the number with filters_of_this_process()."""
    counts = []
    tasks = sorted(
        pathlib.Path(f"/proc/{pid}/task").iterdir(), key=lambda p: int(p.name)
    )
    for task in tasks:
        for line in (task / "status").read_text().splitlines():
            if line.startswith("Seccomp_filters:"):
                counts.append(int(line.split()[1]))
    return counts


def filters_of_this_process():
    """The number of seccomp filters that a new process gets from the test process."""
    for line in pathlib.Path("/proc/self/status").read_text().splitlines():
        if line.startswith("Seccomp_filters:"):
            return int(line.split()[1])
    raise unittest.SkipTest("the kernel does not report Seccomp_filters")


# The number of the system call landlock_create_ruleset, on each architecture.
LANDLOCK_CREATE_RULESET = 444


def landlock_is_on():
    """True if the kernel has Landlock: the system call gives the version of it."""
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.syscall(LANDLOCK_CREATE_RULESET, None, 0, 1) >= 1


class SandboxTest(unittest.TestCase):
    def test_filter_is_on_by_default(self):
        with Process() as process:
            info = process.request("process.describe")["result"]
            filters = seccomp_filters(process.process.pid)
        self.assertIs(info["sandbox"]["system_calls"], True)
        # The file restriction is on only where the kernel has Landlock.
        self.assertIs(info["sandbox"]["files"], landlock_is_on())
        # The first thread is the one that the Fil-C runtime keeps. It has no filter and
        # runs no code of a request. Each other thread has two filters: the filter of the
        # start, which goes on before the key files are read, and the filter of the requests.
        before = filters_of_this_process()
        self.assertGreater(len(filters), 1)
        self.assertEqual(filters[0], before)
        self.assertEqual(set(filters[1:]), {before + 2})

    def test_filter_stays_through_requests(self):
        """A thread that the runtime starts after the filter also has it."""
        with Process() as process:
            for request_id in range(20):
                response = process.request("rpc.discover", request_id=request_id)
                self.assertIn("result", response)
            filters = seccomp_filters(process.process.pid)
        self.assertEqual(set(filters[1:]), {filters_of_this_process() + 2})

    def test_setting_false_starts_with_no_filter(self):
        for name, options in [
            ("option", ["--process-sandbox", "false"]),
            (
                "file",
                [
                    "--settings",
                    write_file(
                        "sandbox-settings.json",
                        json.dumps({"mode": "sp", "process": {"sandbox": False}}),
                    ),
                ],
            ),
        ]:
            with self.subTest(name=name):
                with Process(*options) as process:
                    info = process.request("process.describe")["result"]
                    filters = seccomp_filters(process.process.pid)
                self.assertEqual(
                    info["sandbox"], {"system_calls": False, "files": False}
                )
                self.assertEqual(set(filters), {filters_of_this_process()})

    def test_setting_refuses_a_value_that_is_not_a_boolean(self):
        result = subprocess.run(
            [EXECUTABLE, *SERVE, *default_options(), "--process-sandbox", "maybe"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")
        self.assertIn("--process-sandbox", result.stderr)


if __name__ == "__main__":
    unittest.main()
