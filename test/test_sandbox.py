"""Tests of the option --sandbox: SPECIFICATION.md, section 4.7."""

import ctypes
import json
import os
import pathlib
import subprocess
import unittest

from harness import (
    DIRECTORY,
    EXECUTABLE,
    SERVE,
    Process,
    default_options,
    write_file,
)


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


def start_with(*options):
    """The end of `sp check` with the default options and `options`."""
    return subprocess.run(
        [EXECUTABLE, "sp", "check", *default_options(), *options],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        check=False,
    )


class SandboxTest(unittest.TestCase):
    def test_full_has_the_filters_and_the_file_restrictions(self):
        """The default. It needs Landlock: on a kernel with none the process does not
        start, and the message names the two options that start it."""
        if not landlock_is_on():
            for options in [["--sandbox", "full"]]:
                result = start_with("--metadata-trust", "source", *options)
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertIn("cannot restrict its files (Landlock)", result.stderr)
                self.assertIn("--sandbox syscalls", result.stderr)
                self.assertIn("--sandbox off", result.stderr)
            return
        for options in [[], ["--sandbox", "full"]]:
            with self.subTest(options=options):
                with Process(*options) as process:
                    info = process.request("process.describe")["result"]
                    filters = seccomp_filters(process.process.pid)
                self.assertEqual(info["sandbox"], {"system_calls": True, "files": True})
                self.assert_two_filters(filters)

    def assert_two_filters(self, filters):
        # The first thread is the one that the Fil-C runtime keeps. It has no filter and
        # runs no code of a request. Each other thread has two filters: the filter of the
        # start, which goes on before the key files are read, and the filter of the requests.
        before = filters_of_this_process()
        self.assertGreater(len(filters), 1)
        self.assertEqual(filters[0], before)
        self.assertEqual(set(filters[1:]), {before + 2})

    def test_syscalls_has_the_filters_only(self):
        """For a kernel with no Landlock. The process makes no Landlock call."""
        with Process("--sandbox", "syscalls") as process:
            info = process.request("process.describe")["result"]
            filters = seccomp_filters(process.process.pid)
        self.assertEqual(info["sandbox"], {"system_calls": True, "files": False})
        self.assert_two_filters(filters)

    def test_filter_stays_through_requests(self):
        """A thread that the runtime starts after the filter also has it."""
        with Process("--sandbox", "syscalls") as process:
            for request_id in range(20):
                response = process.request("rpc.discover", request_id=request_id)
                self.assertIn("result", response)
            filters = seccomp_filters(process.process.pid)
        self.assertEqual(set(filters[1:]), {filters_of_this_process() + 2})

    def test_off_starts_with_no_restriction(self):
        with Process("--sandbox", "off") as process:
            info = process.request("process.describe")["result"]
            filters = seccomp_filters(process.process.pid)
        self.assertEqual(info["sandbox"], {"system_calls": False, "files": False})
        self.assertEqual(set(filters), {filters_of_this_process()})

    def test_the_settings_file_does_not_turn_the_restrictions_off(self):
        """The process restricts itself before it reads the settings file, so the file
        cannot say that it must not. The setting of before is not known."""
        for value, text in [
            (
                {"sandbox": "off"},
                "sandbox of the settings file is only a command line option: --sandbox",
            ),
            ({"process": {"sandbox": False}}, "a field that is not known"),
        ]:
            with self.subTest(value=value):
                path = write_file(
                    "sandbox-settings.json", json.dumps({"mode": "sp", **value})
                )
                result = start_with("--metadata-trust", "source", "--settings", path)
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertIn(text, result.stderr)

    def test_relative_paths_start_with_the_restrictions(self):
        """A path of an option can be relative to the working directory: the process
        finds the absolute path after the filter of the start is on."""
        options = [
            option if option.startswith("--") else os.path.relpath(option, DIRECTORY)
            for option in default_options()
        ]
        settings = write_file("relative-settings.json", json.dumps({"mode": "sp"}))
        result = subprocess.run(
            [
                EXECUTABLE,
                "sp",
                "check",
                *options,
                "--metadata-trust",
                "source",
                "--settings",
                os.path.relpath(settings, DIRECTORY),
            ],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            check=False,
            cwd=DIRECTORY,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_the_option_has_three_values(self):
        """full, syscalls and off. A restriction of the files only is not a value, and
        the option of before is not known."""
        for word in ["true", "false", "files", "landlock", "FULL"]:
            with self.subTest(word=word):
                result = start_with("--metadata-trust", "source", "--sandbox", word)
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertIn("--sandbox", result.stderr)
                self.assertIn("full, syscalls, off", result.stderr)
        result = start_with("--metadata-trust", "source", "--process-sandbox", "false")
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn("the option is not known: --process-sandbox", result.stderr)


if __name__ == "__main__":
    unittest.main()
