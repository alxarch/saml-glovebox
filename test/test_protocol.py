"""Tests of the transport: SPECIFICATION.md, section 4.2."""

import json
import os
import subprocess
import unittest

import schema
from harness import (
    DIRECTORY,
    EXECUTABLE,
    MAX_REQUEST_BYTES,
    SERVE,
    Process,
    check_error,
    check_response,
    default_options,
    schema_path,
)

DISCOVER = b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover"}'


def padded_request(size):
    """A correct rpc.discover request of exactly `size` bytes: spaces make the size."""
    start = b'{"jsonrpc":"2.0","id":7,"method":"rpc.discover"'
    return start + b" " * (size - len(start) - 1) + b"}"


class RequestTest(unittest.TestCase):
    def test_discover_gives_the_openrpc_document(self):
        with Process() as process:
            response = process.request("rpc.discover")
        check_response(self, response)
        self.assertEqual(response["id"], 1)
        with open(schema_path("openrpc.json")) as file:
            document = json.load(file)
        document["methods"] = [
            method
            for method in document["methods"]
            if method["name"] != "metadata.sign"
            and any(tag["name"] == "sp" for tag in method.get("tags", []))
        ]
        self.assertEqual(response["result"], document)

    def test_empty_params_object_is_accepted(self):
        with Process() as process:
            response = process.request("rpc.discover", {})
        self.assertIn("result", response)

    def test_id_is_returned_as_it_was_sent(self):
        with Process() as process:
            for request_id in [
                "abc",
                "",
                0,
                -5,
                12345678901234,
                1.5,
                'ü\n"x',
                "a\u0000b",
            ]:
                response = process.request("rpc.discover", request_id=request_id)
                self.assertIn("result", response)
                self.assertEqual(response["id"], request_id)
                self.assertEqual(type(response["id"]), type(request_id))

    def test_requests_are_answered_in_order(self):
        with Process() as process:
            lines = b""
            for number in range(50):
                lines += json.dumps(
                    {"jsonrpc": "2.0", "id": number, "method": "rpc.discover"}
                ).encode()
                lines += b"\n"
            process.send(lines)
            for number in range(50):
                self.assertEqual(process.read_response()["id"], number)

    def test_end_of_stdin_stops_the_process_with_status_0(self):
        process = Process()
        self.assertEqual(process.close(), 0)

    def test_a_cut_last_line_is_not_done(self):
        process = Process()
        process.send(DISCOVER + b"\n" + DISCOVER)
        self.assertIsNotNone(process.read_response())
        process.process.stdin.close()
        self.assertIsNone(process.read_response())
        # The status is not the one of a clean end: the caller sees that a request was cut.
        self.assertEqual(process.close(), 1)
        stop = process.log_lines()[-1]
        self.assertEqual(stop["event"], "stop")
        self.assertEqual(stop["cause"], "incomplete request")
        self.assertEqual(stop["level"], "warning")

    def test_bytes_with_no_line_feed_are_never_a_request(self):
        # Each of these ends stdin in a line. None gets a response.
        for data in [DISCOVER, b"{", b" ", b"\r", DISCOVER + b"\n\n" + b"x"]:
            with self.subTest(data=data[-12:]):
                process = Process()
                process.send(data)
                process.process.stdin.close()
                responses = 0
                while process.read_response() is not None:
                    responses = responses + 1
                self.assertEqual(responses, data.count(b"\n"))
                self.assertEqual(process.close(), 1)
                self.assertEqual(process.log_lines()[-1]["cause"], "incomplete request")

    def test_end_after_a_line_feed_is_a_clean_end(self):
        for data in [b"", DISCOVER + b"\n", b"\n"]:
            with self.subTest(data=data[-12:]):
                process = Process()
                process.send(data)
                process.process.stdin.close()
                while process.read_response() is not None:
                    pass
                self.assertEqual(process.close(), 0)
                self.assertEqual(process.log_lines()[-1]["cause"], "end of stdin")


class BadRequestTest(unittest.TestCase):
    def check(self, line, code, detail, request_id=None):
        with Process() as process:
            check_error(self, process.exchange(line), code, detail, request_id)
            # The process continues after an error.
            self.assertIn("result", process.exchange(DISCOVER))

    def test_not_json(self):
        for line in [
            b"",
            b" ",
            b"{",
            b"nope",
            b'{"jsonrpc":"2.0",}',
            b"\x00",
            b"{}{}",
            b"NaN",
        ]:
            self.check(line, -32700, "not_json")

    def test_not_utf8(self):
        self.check(b'{"jsonrpc":"2.0","id":1,"method":"\xff\xfe"}', -32700, "not_json")
        self.check(b'{"jsonrpc":"2.0","id":1,"method":"\xc3"}', -32700, "not_json")

    def test_batch(self):
        self.check(b"[" + DISCOVER + b"]", -32600, "batch")
        self.check(b"[]", -32600, "batch")

    def test_not_an_object(self):
        for line in [b"1", b'"text"', b"null", b"true"]:
            self.check(line, -32600, "not_an_object")

    def test_version(self):
        self.check(b'{"id":1,"method":"rpc.discover"}', -32600, "version", 1)
        self.check(
            b'{"jsonrpc":"1.0","id":1,"method":"rpc.discover"}', -32600, "version", 1
        )
        self.check(
            b'{"jsonrpc":2.0,"id":1,"method":"rpc.discover"}', -32600, "version", 1
        )

    def test_no_id_gets_an_answer_with_the_id_null(self):
        self.check(b'{"jsonrpc":"2.0","method":"rpc.discover"}', -32600, "id")

    def test_id_of_a_wrong_type(self):
        for value in [b"null", b"true", b"[]", b"{}"]:
            line = b'{"jsonrpc":"2.0","id":' + value + b',"method":"rpc.discover"}'
            self.check(line, -32600, "id")

    def test_method_of_a_wrong_type(self):
        self.check(b'{"jsonrpc":"2.0","id":1}', -32600, "method", 1)
        self.check(b'{"jsonrpc":"2.0","id":1,"method":5}', -32600, "method", 1)

    def test_unknown_member(self):
        line = b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover","extra":1}'
        self.check(line, -32600, "unknown_member", 1)

    def test_duplicate_member(self):
        for line in [
            b'{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"rpc.discover"}',
            b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover","method":"rpc.discover"}',
            b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover","params":{},"params":{}}',
        ]:
            self.check(line, -32600, "duplicate_member", 1)

    def test_method_not_found(self):
        for method in ["", "rpc.discoverx", "RPC.DISCOVER"]:
            line = json.dumps({"jsonrpc": "2.0", "id": "a", "method": method}).encode()
            self.check(line, -32601, "method_not_found", "a")

    def test_params_by_position(self):
        line = b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover","params":[]}'
        self.check(line, -32602, "not_an_object", 1)
        line = b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover","params":null}'
        self.check(line, -32602, "not_an_object", 1)

    def test_unknown_parameter(self):
        line = b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover","params":{"x":1}}'
        self.check(line, -32602, "unknown_parameter", 1)

    def test_error_text_has_no_text_of_the_request(self):
        with Process() as process:
            response = process.exchange(
                b'{"jsonrpc":"2.0","id":1,"method":"SECRET-TEXT","params":{"SECRET":1}}'
            )
        self.assertNotIn("SECRET", json.dumps(response["error"]))


class LimitTest(unittest.TestCase):
    def test_request_line_at_the_limit_is_accepted(self):
        with Process() as process:
            response = process.exchange(padded_request(MAX_REQUEST_BYTES))
            self.assertIn("result", response)
            self.assertEqual(response["id"], 7)

    def test_request_line_over_the_limit_is_refused(self):
        with Process() as process:
            for extra in [1, 2, 65535, 65536, 65537, MAX_REQUEST_BYTES]:
                response = process.exchange(padded_request(MAX_REQUEST_BYTES + extra))
                check_error(self, response, -32001, "request_too_large")
                # The line after the long line is a new request.
                self.assertIn("result", process.exchange(DISCOVER))

    def test_long_line_with_no_line_feed_at_the_end_of_stdin(self):
        process = Process()
        process.send(b"x" * (MAX_REQUEST_BYTES + 100000))
        process.process.stdin.close()
        self.assertIsNone(process.read_response())
        self.assertEqual(process.close(), 1)
        self.assertEqual(process.log_lines()[-1]["cause"], "incomplete request")

    def test_line_sizes_at_the_boundaries_of_the_read_buffer(self):
        # The process reads 65536 bytes at a time. A line can end before, at and after the
        # end of a read, and two lines can be in one read.
        with Process() as process:
            for size in [65534, 65535, 65536, 65537, 131071, 131072, 131073]:
                process.send(padded_request(size) + b"\n" + DISCOVER + b"\n")
                self.assertEqual(process.read_response()["id"], 7, size)
                self.assertEqual(process.read_response()["id"], 1, size)

    def test_line_that_comes_in_small_parts(self):
        with Process() as process:
            for byte in DISCOVER + b"\n":
                process.send(bytes([byte]))
            self.assertIn("result", process.read_response())

    def test_json_depth(self):
        def nested(depth):
            return (
                b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover","params":'
                + b'{"a":' * (depth - 1)
                + b"1"
                + b"}" * (depth - 1)
                + b"}"
            )

        with Process() as process:
            # 64 levels are permitted. The request is then refused for its parameter.
            check_error(
                self, process.exchange(nested(64)), -32602, "unknown_parameter", 1
            )
            check_error(self, process.exchange(nested(65)), -32001, "json_depth")
            check_error(
                self,
                process.exchange(b"[" * 100000 + b"]" * 100000),
                -32001,
                "json_depth",
            )
            # Brackets in a string are not levels.
            line = (
                b'{"jsonrpc":"2.0","id":"' + b"[{" * 200 + b'","method":"rpc.discover"}'
            )
            self.assertIn("result", process.exchange(line))
            line = (
                b'{"jsonrpc":"2.0","id":"\\"'
                + b"[" * 200
                + b'","method":"rpc.discover"}'
            )
            self.assertIn("result", process.exchange(line))


class IoFaultTest(unittest.TestCase):
    def start(self):
        return [
            EXECUTABLE,
            *SERVE,
            *default_options(),
            "--metadata-trust",
            "source",
        ]

    def test_closed_stdout_gives_status_1(self):
        process = subprocess.Popen(
            self.start(),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        process.stdout.close()
        try:
            process.stdin.write(DISCOVER + b"\n")
            process.stdin.flush()
        except BrokenPipeError:
            pass
        status = process.wait(timeout=10)
        error = process.stderr.read().decode()
        process.stderr.close()
        try:
            process.stdin.close()
        except BrokenPipeError:
            pass
        self.assertEqual(status, 1, error)
        self.assertIn("stdout is closed", error)

    def test_read_error_is_not_end_of_stdin(self):
        stdin = os.open(DIRECTORY, os.O_RDONLY)
        try:
            result = subprocess.run(
                self.start(),
                stdin=stdin,
                capture_output=True,
                timeout=10,
                check=False,
            )
        finally:
            os.close(stdin)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertEqual(result.stdout, b"")
        self.assertIn("stdin error", result.stderr.decode())


class ContractTest(unittest.TestCase):
    """openrpc.json against the process and the other contracts."""

    def test_version_of_the_interface(self):
        with Process() as process:
            interface = process.request("process.describe")["result"]["interface"]
            document = process.request("rpc.discover")["result"]
        self.assertEqual(document["info"]["version"], interface)

    def test_each_schema_has_a_reference(self):
        text = json.dumps(schema.DOCUMENT)
        for name in schema.DOCUMENT["components"]["schemas"]:
            with self.subTest(name=name):
                self.assertIn(f'"#/components/schemas/{name}"', text)

    def test_prefixes_of_an_extension_value(self):
        # The two schemas refuse a text that reads as a name with a prefix of the writer.
        with open(schema_path("descriptor.schema.json")) as file:
            text = file.read()
        value = schema.DOCUMENT["components"]["schemas"]["DescriptorExtensionValue"]
        self.assertIn(json.dumps(value["not"]["pattern"]), text)


class LogTest(unittest.TestCase):
    def test_log_has_one_line_for_each_request(self):
        process = Process()
        process.request("rpc.discover", request_id="first")
        process.exchange(b"not json")
        lines = process.log_lines()
        self.assertEqual(
            [line["event"] for line in lines], ["start", "request", "request", "stop"]
        )
        self.assertNotIn("settings_sha256", lines[0])
        self.assertEqual(lines[0]["metadata_trust"], "source")
        self.assertEqual(lines[0]["metadata_trust_certificates"], 0)
        self.assertEqual(lines[1]["id"], '"first"')
        self.assertEqual(lines[1]["method"], "rpc.discover")
        self.assertEqual(lines[1]["code"], 0)
        self.assertEqual(lines[2]["code"], -32700)
        self.assertEqual(lines[2]["level"], "warning")
        for line in lines:
            self.assertRegex(line["time"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_text_of_a_request_is_limited_and_cannot_make_a_log_line(self):
        process = Process()
        method = "line\nfeed" + "m" * 1000
        process.request(method, request_id="i" * 1000)
        lines = process.log_lines()
        self.assertEqual(len(lines), 3)
        self.assertEqual(len(lines[1]["method"]), 256)
        self.assertTrue(lines[1]["method"].startswith("line\nfeed"))
        self.assertEqual(len(lines[1]["id"]), 256)

    def test_text_of_a_request_is_cut_between_characters(self):
        process = Process()
        # The 256th byte of the method and of the JSON text of the ID is the first byte of a
        # two-byte character. The log text stops before it, so the line is strict UTF-8.
        method = "m" * 255 + "\u00e9" + "tail"
        request_id = "i" * 254 + "\u00e9" + "tail"
        process.request(method, request_id=request_id)
        lines = process.log_lines()
        self.assertEqual(lines[1]["method"], "m" * 255)
        self.assertEqual(lines[1]["id"], '"' + "i" * 254)


if __name__ == "__main__":
    unittest.main()
