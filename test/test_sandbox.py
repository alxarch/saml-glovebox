"""Tests of the setting process.sandbox: SPECIFICATION.md, section 4.7."""

import json
import pathlib
import subprocess
import unittest

from harness import EXECUTABLE, SERVE, Process, default_options, write_file


def seccomp_modes(pid):
    """The seccomp mode of each thread of a process, from /proc: 0 is no filter and 2 is
    a filter. The first entry is the first thread of the process."""
    modes = []
    tasks = sorted(
        pathlib.Path(f"/proc/{pid}/task").iterdir(), key=lambda p: int(p.name)
    )
    for task in tasks:
        for line in (task / "status").read_text().splitlines():
            if line.startswith("Seccomp:"):
                modes.append(int(line.split()[1]))
    return modes


class SandboxTest(unittest.TestCase):
    def test_filter_is_on_by_default(self):
        with Process() as process:
            info = process.request("process.describe")["result"]
            modes = seccomp_modes(process.process.pid)
        self.assertEqual(info["sandbox"], {"system_calls": True})
        # The first thread is the one that the Fil-C runtime keeps. It has no filter and
        # runs no code of a request. Each other thread has the filter.
        self.assertGreater(len(modes), 1)
        self.assertEqual(modes[0], 0)
        self.assertEqual(set(modes[1:]), {2})

    def test_filter_stays_through_requests(self):
        """A thread that the runtime starts after the filter also has it."""
        with Process() as process:
            for request_id in range(20):
                response = process.request("rpc.discover", request_id=request_id)
                self.assertIn("result", response)
            modes = seccomp_modes(process.process.pid)
        self.assertEqual(set(modes[1:]), {2})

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
                    modes = seccomp_modes(process.process.pid)
                self.assertEqual(info["sandbox"], {"system_calls": False})
                self.assertEqual(set(modes), {0})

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
