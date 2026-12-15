"""Tests of the time limit of a request: SPECIFICATION.md, section 4.3."""

import json
import subprocess
import time
import unittest

from harness import EXIT_TIME_LIMIT, Process


class TimeLimitTest(unittest.TestCase):
    def test_requests_under_the_limit_get_a_response(self):
        with Process("--limits-request-ms", "500") as process:
            for _ in range(3):
                self.assertIn("result", process.request("rpc.discover"))

    def test_time_of_waiting_for_a_request_does_not_count(self):
        with Process("--limits-request-ms", "100") as process:
            self.assertIn("result", process.request("rpc.discover"))
            time.sleep(0.4)
            self.assertIn("result", process.request("rpc.discover"))

    def test_blocked_stdout_is_stopped_by_the_watchdog(self):
        process = Process("--limits-request-ms", "100")
        try:
            request = {"jsonrpc": "2.0", "id": 1, "method": "rpc.discover"}
            process.send(json.dumps(request).encode() + b"\n")
            try:
                status = process.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.process.kill()
                self.fail("the watchdog did not stop a blocked stdout write")
            self.assertEqual(status, EXIT_TIME_LIMIT)
        finally:
            process.close()

    def test_default_limit_is_500_ms(self):
        process = Process(request_ms=None)
        start = time.monotonic()
        process.send(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "rpc.discover"}).encode()
            + b"\n"
        )
        try:
            status = process.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.process.kill()
            self.fail("the watchdog did not stop a blocked stdout write")
        seconds = time.monotonic() - start
        process.close()
        self.assertEqual(status, EXIT_TIME_LIMIT)
        self.assertGreaterEqual(seconds, 0.5)
        self.assertLess(seconds, 0.75)

    def test_bad_limit_option(self):
        for value in ["49", "5001", "0", "-1", "abc", "", "1e3", "500 ", "99999999999"]:
            process = Process("--limits-request-ms", value)
            self.assertEqual(process.close(), 2, value)
            self.assertIn("--limits-request-ms", process.log_text())

    def test_limit_at_the_ends_of_the_range(self):
        for value in ["50", "5000"]:
            with Process("--limits-request-ms", value) as process:
                self.assertIn("result", process.request("rpc.discover"))


if __name__ == "__main__":
    unittest.main()
