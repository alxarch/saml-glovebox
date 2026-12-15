"""Tests of the time limit of a request: SPECIFICATION.md, section 4.3."""

import json
import subprocess
import time
import unittest

from harness import EMULATED, EXIT_TIME_LIMIT, TEST_EXECUTABLE, Process

# Under emulation (harness.EMULATED) the translated code of the start and of the stop of
# the process is slower: on Rosetta the process stopped 40 to 50 ms after the bound of the
# native runs. The emulated runs get this much more time; the native runs do not.
EMULATION_SLACK_SECONDS = 0.25
# The time after the limit in which the process must have stopped: the start of the
# process, the watchdog and the exit.
STOP_SECONDS = 0.25 + (EMULATION_SLACK_SECONDS if EMULATED else 0.0)


class TimeLimitTest(unittest.TestCase):
    def test_request_under_the_limit_gets_a_response(self):
        with Process(
            "--limits-request-ms", "500", executable=TEST_EXECUTABLE
        ) as process:
            response = process.request("test.spin", {"milliseconds": 100})
            self.assertEqual(response["result"], True)
            # Each request has its own limit: three requests of 300 ms are permitted.
            for _ in range(3):
                self.assertEqual(
                    process.request("test.spin", {"milliseconds": 300})["result"], True
                )

    def test_request_over_the_limit_stops_the_process(self):
        for limit in [100, 500]:
            process = Process(
                "--limits-request-ms", str(limit), executable=TEST_EXECUTABLE
            )
            start = time.monotonic()
            response = process.request("test.spin", {"milliseconds": 30000})
            seconds = time.monotonic() - start
            # No response: stdout ends.
            self.assertIsNone(response)
            self.assertEqual(process.close(), EXIT_TIME_LIMIT)
            self.assertNotIn("time_limit", process.log_text())
            self.assertGreaterEqual(seconds, limit / 1000)
            self.assertLess(seconds, limit / 1000 + STOP_SECONDS)

    def test_time_of_waiting_for_a_request_does_not_count(self):
        with Process(
            "--limits-request-ms", "100", executable=TEST_EXECUTABLE
        ) as process:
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
        process = Process(executable=TEST_EXECUTABLE, request_ms=None)
        start = time.monotonic()
        self.assertIsNone(process.request("test.spin", {"milliseconds": 30000}))
        seconds = time.monotonic() - start
        self.assertEqual(process.close(), EXIT_TIME_LIMIT)
        self.assertGreaterEqual(seconds, 0.5)
        self.assertLess(seconds, 0.5 + STOP_SECONDS)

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
