"""Tests of the role mode commands and the mode allowlists.

SPECIFICATION.md, sections 4.1, 5 and 13.3.
"""

import json
import os
import subprocess
import unittest

from harness import (
    EXECUTABLE,
    IDP_MODE,
    MAX_REQUEST_BYTES,
    SP_MODE,
    Process,
    check_error,
    default_options,
    descriptor_file,
    idp_descriptor,
    key,
    key_directory,
    metadata_dir,
    schema_path,
    signing_key,
)


def start(*options):
    """Starts the process with these options only. Returns (exit status, stderr, stdout)."""
    result = subprocess.run(
        [EXECUTABLE, *options],
        capture_output=True,
        text=True,
        check=False,
        stdin=subprocess.DEVNULL,
        timeout=10,
    )
    return result.returncode, result.stderr, result.stdout


def mode_options(descriptor, key_file):
    """The options of a correct start of a key-bearing mode."""
    return [
        "--descriptor",
        descriptor,
        "--active-keys",
        key_directory(key_file),
        "--metadata-dir",
        metadata_dir(),
        "--metadata-trust",
        "source",
    ]


def idp_options(name="idp-mode.json"):
    main = key("main")
    descriptor = descriptor_file(name, idp_descriptor([signing_key(main.certificate)]))
    return mode_options(descriptor, main.path)


def openrpc_method_names(document):
    return {method["name"] for method in document["methods"]}


class ModeTest(unittest.TestCase):
    def test_sp_mode_has_only_sp_methods(self):
        with Process(command=SP_MODE) as process:
            discover = process.request("rpc.discover")
            info = process.request("process.describe")["result"]
        self.assertEqual(info["mode"], "sp")
        self.assertIs(info["sandbox"]["system_calls"], True)
        self.assertIsInstance(info["sandbox"]["files"], bool)
        for member in ["sources", "store_dir", "publisher", "input_dir"]:
            self.assertNotIn(member, info)
        self.assertIn("entity", info)
        names = openrpc_method_names(discover["result"])
        self.assertEqual(
            names,
            {
                "process.describe",
                "response.verify",
                "authn_request.create",
                "logout_request.verify",
                "logout_response.verify",
                "logout_request.create",
                "logout_response.create",
                "metadata.describe",
            },
        )
        self.assertEqual(
            set(info["methods"]),
            names | {"rpc.discover"},
        )

    def test_idp_mode_has_only_idp_methods(self):
        with Process(*idp_options(), command=IDP_MODE, entity=False) as process:
            discover = process.request("rpc.discover")
            info = process.request("process.describe")["result"]
        names = openrpc_method_names(discover["result"])
        self.assertEqual(
            names,
            {
                "process.describe",
                "authn_request.decode",
                "response.create",
                "logout_request.verify",
                "logout_response.verify",
                "logout_request.create",
                "logout_response.create",
                "metadata.describe",
            },
        )
        self.assertEqual(set(info["methods"]), names | {"rpc.discover"})

    def test_wrong_role_method_fails_before_parameter_decoding(self):
        # The methods of the other role, and those of the peers, feed and publish modes.
        foreign = ["feed.verify", "descriptor.sign"]
        with Process(command=SP_MODE) as process:
            for method in ["authn_request.decode", "response.create", *foreign]:
                with self.subTest(mode="sp", method=method):
                    response = process.request(method, {"bogus": 1})
                    check_error(self, response, -32601, "method_not_found", 1)
        with Process(*idp_options(), command=IDP_MODE, entity=False) as process:
            for method in ["response.verify", "authn_request.create", *foreign]:
                with self.subTest(mode="idp", method=method):
                    response = process.request(method, {"bogus": 1})
                    check_error(self, response, -32601, "method_not_found", 1)

    def test_mode_refuses_a_descriptor_of_the_other_role(self):
        main = key("main")
        sp_descriptor = default_options()[1]
        status, error, output = start(
            *SP_MODE, *mode_options(idp_options_file(), main.path)
        )
        self.assertEqual((status, output), (2, ""), error)
        self.assertIn("the sp mode needs a descriptor with the role sp", error)
        status, error, output = start(
            *IDP_MODE, *mode_options(sp_descriptor, main.path)
        )
        self.assertEqual((status, output), (2, ""), error)
        self.assertIn("the idp mode needs a descriptor with the role idp", error)

    def test_check_and_self_test_read_no_request(self):
        main = key("main")
        descriptor = default_options()[1]
        options = mode_options(descriptor, main.path)
        for subcommand in ["check", "self-test"]:
            result = subprocess.run(
                [EXECUTABLE, "sp", subcommand, *options],
                capture_output=True,
                text=True,
                check=False,
                stdin=subprocess.DEVNULL,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stderr, "")
            self.assertNotEqual(result.stdout, "")
        status, error, output = start("sp")
        self.assertEqual((status, output), (2, ""))
        self.assertIn("sp needs one of the commands", error)
        status, error, output = start("sp", "check", "--self-test", *options)
        self.assertEqual((status, output), (2, ""))
        self.assertIn("the option is not known: --self-test", error)

    def test_strict_json_rules_apply_in_a_mode(self):
        with Process(command=SP_MODE) as process:
            response = process.exchange(
                b'{"jsonrpc":"1.0","id":1,"method":"rpc.discover"}'
            )
            check_error(self, response, -32600, "version", 1)
            response = process.exchange(
                b'{"jsonrpc":"2.0","id":1,"id":2,"method":"rpc.discover"}'
            )
            check_error(self, response, -32600, "duplicate_member", 1)
            response = process.exchange(
                b'{"jsonrpc":"2.0","id":1,"method":"rpc.discover","extra":1}'
            )
            check_error(self, response, -32600, "unknown_member", 1)
            response = process.request("process.describe", {"extra": 1})
            check_error(self, response, -32602, "unknown_parameter", 1)

    def test_oversized_request_is_refused_in_a_mode(self):
        with Process(command=SP_MODE) as process:
            process.send(b"x" * (MAX_REQUEST_BYTES + 1) + b"\n")
            check_error(self, process.read_response(), -32001, "request_too_large")
            self.assertIn("result", process.request("rpc.discover"))

    def test_old_command_families_are_removed(self):
        for arguments, text in [
            (("jsonrpc",), "the command is not known: jsonrpc"),
            (("jsonrpc", "serve"), "the command is not known: jsonrpc"),
            (("metadata", "jsonrpc"), "the command is not known: metadata"),
            (("metadata", "sign"), "the command is not known: metadata"),
            (("feed", "verify"), "feed needs one of the commands"),
            (("peers", "self-test"), "peers needs one of the commands"),
            (("feed", "self-test"), "feed needs one of the commands"),
            (("publish", "--request", "x"), "publish needs one of the commands"),
        ]:
            with self.subTest(arguments=arguments):
                status, error, output = start(*arguments)
                self.assertEqual((status, output), (2, ""), arguments)
                self.assertIn(text, error)

    def test_mode_schemas_are_embedded(self):
        status, error, output = start("schema", "metadata-methods")
        self.assertEqual((status, output), (2, ""))
        for name in ["entity", "feed-methods", "publish-methods"]:
            result = subprocess.run(
                [EXECUTABLE, "schema", name],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            with open(schema_path(name + ".schema.json")) as file:
                self.assertEqual(result.stdout, file.read())
            value = json.loads(result.stdout)
            if name == "entity":
                params = value
            elif name == "feed-methods":
                params = value["definitions"]["FeedVerifyParams"]
            else:
                params = value["definitions"]["DescriptorSignParams"]
            self.assertIs(params["additionalProperties"], False)


def idp_options_file():
    main = key("main")
    return descriptor_file(
        "idp-mismatch.json", idp_descriptor([signing_key(main.certificate)])
    )


if __name__ == "__main__":
    unittest.main()
