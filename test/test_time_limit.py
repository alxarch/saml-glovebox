"""Tests of the time limit of a request: SPECIFICATION.md, section 4.3.

The caller enforces the time limit. The process reports the configured limit and does not
stop itself when a request takes longer.
"""

import json
import time
import unittest

from harness import Process


class TimeLimitTest(unittest.TestCase):
    def test_requests_get_a_response(self):
        with Process("--limits-request-ms", "500") as process:
            for _ in range(3):
                self.assertIn("result", process.request("rpc.discover"))

    def test_idle_process_does_not_stop_itself(self):
        with Process("--limits-request-ms", "100") as process:
            time.sleep(0.4)
            self.assertIn("result", process.request("rpc.discover"))

    def test_blocked_stdout_waits_for_the_caller(self):
        process = Process("--limits-request-ms", "100")
        try:
            request = {"jsonrpc": "2.0", "id": 1, "method": "rpc.discover"}
            process.send(json.dumps(request).encode() + b"\n")
            time.sleep(0.4)
            self.assertIsNone(
                process.process.poll(),
                "the process stopped itself at the time limit",
            )
        finally:
            process.process.kill()
            process.process.wait()
            process.close()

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
