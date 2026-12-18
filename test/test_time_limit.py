"""Tests of the time limit of a request: SPECIFICATION.md, section 4.3.

The caller enforces the time limit. The process has no time limit and does not stop
itself when a request takes longer.
"""

import json
import time
import unittest

from harness import Process


class TimeLimitTest(unittest.TestCase):
    def test_requests_get_a_response(self):
        with Process() as process:
            for _ in range(3):
                self.assertIn("result", process.request("rpc.discover"))

    def test_idle_process_does_not_stop_itself(self):
        with Process() as process:
            time.sleep(0.4)
            self.assertIn("result", process.request("rpc.discover"))

    def test_blocked_stdout_waits_for_the_caller(self):
        process = Process()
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


if __name__ == "__main__":
    unittest.main()
