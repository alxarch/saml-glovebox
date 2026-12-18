"""Tests of the setting process.max_requests: SPECIFICATION.md, section 4.5."""

import json
import subprocess
import unittest

from harness import (
    CHECK,
    EXECUTABLE,
    MAX_REQUEST_BYTES,
    SERVE,
    Process,
    check_error,
    default_options,
    write_file,
)


def request_line(request_id):
    """One correct request line with the line feed."""
    message = {"jsonrpc": "2.0", "id": request_id, "method": "rpc.discover"}
    return json.dumps(message).encode() + b"\n"


def start(*options, command=SERVE):
    """Runs the sp mode command `command` with the default options and these. Returns
    (status, stderr)."""
    result = subprocess.run(
        [
            EXECUTABLE,
            *command,
            *default_options(),
            "--metadata-trust",
            "source",
            *options,
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    return result.returncode, result.stderr


class MaxRequestsTest(unittest.TestCase):
    def assert_stopped(self, process):
        """The process wrote no more and stopped with the status 0 by itself."""
        self.assertIsNone(process.read_response())
        # stdin is still open: the process stopped by itself.
        self.assertEqual(process.process.wait(timeout=10), 0)
        self.assertEqual(process.close(), 0)

    def test_stops_after_the_last_response(self):
        with Process("--process-max-requests", "3") as process:
            for request_id in [1, 2, 3]:
                response = process.request("rpc.discover", request_id=request_id)
                self.assertEqual(response["id"], request_id)
                self.assertIn("result", response)
            self.assert_stopped(process)

    def test_request_after_the_last_is_not_read(self):
        with Process("--process-max-requests", "3") as process:
            process.send(request_line(1) + request_line(2))
            self.assertEqual(process.read_response()["id"], 1)
            self.assertEqual(process.read_response()["id"], 2)
            # The third and the fourth request come in one write.
            process.send(request_line(3) + request_line(4))
            self.assertEqual(process.read_response()["id"], 3)
            self.assert_stopped(process)

    def test_each_line_with_a_response_counts(self):
        with Process("--process-max-requests", "3") as process:
            check_error(self, process.exchange(b"not json"), -32700, "not_json")
            check_error(self, process.exchange(b""), -32700, "not_json")
            check_error(
                self,
                process.request("no.such.method", request_id=3),
                -32601,
                "method_not_found",
                3,
            )
            self.assert_stopped(process)

    def test_line_that_is_too_long_counts(self):
        with Process("--process-max-requests", "2") as process:
            response = process.exchange(b"x" * (MAX_REQUEST_BYTES + 1))
            check_error(self, response, -32001, "request_too_large")
            self.assertIn("result", process.request("rpc.discover"))
            self.assert_stopped(process)

    def test_no_limit(self):
        for options in [(), ("--process-max-requests", "0")]:
            with self.subTest(options=options):
                with Process(*options) as process:
                    for request_id in range(5):
                        response = process.request(
                            "rpc.discover", request_id=request_id
                        )
                        self.assertEqual(response["id"], request_id)
                    self.assertIsNone(process.process.poll())
                    self.assertEqual(process.close(), 0)

    def test_log_has_the_stop_event(self):
        process = Process("--process-max-requests", "2")
        process.request("rpc.discover")
        process.exchange(b"not json")
        self.assertEqual(process.process.wait(timeout=10), 0)
        lines = process.log_lines()
        self.assertEqual(
            [line["event"] for line in lines],
            ["start", "request", "request", "max_requests"],
        )
        self.assertEqual(lines[3]["level"], "info")
        self.assertEqual(lines[3]["requests"], 2)

    def test_settings_file(self):
        path = write_file(
            "max-requests.json",
            json.dumps({"mode": "sp", "process": {"max_requests": 1}}),
        )
        with Process("--settings", path) as process:
            self.assertIn("result", process.request("rpc.discover"))
            self.assert_stopped(process)

    def test_option_overrides_the_file(self):
        path = write_file(
            "max-requests-file.json",
            json.dumps({"mode": "sp", "process": {"max_requests": 1}}),
        )
        with Process("--settings", path, "--process-max-requests", "2") as process:
            self.assertIn("result", process.request("rpc.discover"))
            self.assertIn("result", process.request("rpc.discover"))
            self.assert_stopped(process)

    def test_values_that_are_refused_at_start(self):
        cases = [
            ("1000001", "--process-max-requests must be from 0 to 1000000"),
            ("-1", "--process-max-requests must be a whole number"),
            ("ten", "--process-max-requests must be a whole number"),
            ("", "--process-max-requests must be a whole number"),
        ]
        for value, message in cases:
            with self.subTest(value=value):
                status, error = start("--process-max-requests", value)
                self.assertEqual(status, 2, error)
                self.assertIn(message, error)

    def test_values_of_the_file_that_are_refused(self):
        for value in ["1", 1000001, -1, 1.5, True]:
            with self.subTest(value=value):
                path = write_file(
                    "max-requests-bad.json",
                    json.dumps({"mode": "sp", "process": {"max_requests": value}}),
                )
                status, error = start("--settings", path)
                self.assertEqual(status, 2, error)
                self.assertIn("process.max_requests", error)

    def test_maximum_is_accepted(self):
        status, error = start("--process-max-requests", "1000000", command=CHECK)
        self.assertEqual(status, 0, error)

    def test_help_has_the_option(self):
        result = subprocess.run(
            [EXECUTABLE, "help"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0)
        self.assertIn("--process-max-requests NUMBER", result.stdout)
        self.assertIn("In the settings file: process.max_requests", result.stdout)


if __name__ == "__main__":
    unittest.main()
