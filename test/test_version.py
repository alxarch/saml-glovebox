"""Tests of the command line of saml-glovebox that need no request."""

import json
import os
import subprocess
import unittest

from harness import schema_path

EXECUTABLE = os.environ.get("SAML_GLOVEBOX", "/usr/bin/saml-glovebox")
# The file of the executable: run_tests.py can put a program in front of it.
EXECUTABLE_FILE = os.environ.get("SAML_GLOVEBOX_REAL", EXECUTABLE)
VERSION = os.environ.get("SAML_GLOVEBOX_VERSION", "0.0.0")
LIBRARIES = ["xmlsec", "libxml2", "openssl", "zlib", "yyjson"]


def run(*arguments):
    return subprocess.run(
        [EXECUTABLE, *arguments],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


class VersionTest(unittest.TestCase):
    def test_version_has_the_executable_and_each_library(self):
        result = run("version")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        lines = result.stdout.splitlines()
        self.assertEqual(lines[0], f"saml-glovebox {VERSION}")
        names = [line.split(" ")[0] for line in lines[1:]]
        self.assertEqual(names, LIBRARIES)
        for line in lines[1:]:
            name, version = line.split(" ", 1)
            self.assertRegex(version, r"^[0-9]+\.[0-9]+", name)

    def test_schema_is_the_openrpc_document(self):
        result = subprocess.run(
            [EXECUTABLE, "schema", "openrpc"],
            capture_output=True,
            timeout=10,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(schema_path("openrpc.json"), "rb") as file:
            expected = file.read()
        self.assertEqual(result.stdout, expected)
        document = json.loads(result.stdout)
        self.assertEqual(document["info"]["title"], "saml-glovebox")
        self.assertGreater(len(document["methods"]), 0)

    def test_unknown_option_is_an_error(self):
        result = run("--no-such-option")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(result.stdout, "")

    def test_the_executable_is_static(self):
        # The build `gcverify` (mk/config/gcverify.mk) is linked dynamically, and is not for
        # release. Its tests give SAML_GLOVEBOX_DYNAMIC=1.
        if os.environ.get("SAML_GLOVEBOX_DYNAMIC") == "1":
            self.skipTest("this build is linked dynamically")
        with open(EXECUTABLE_FILE, "rb") as file:
            header = file.read(64)
        self.assertEqual(header[:4], b"\x7fELF")
        # A static executable has no program interpreter: ldd reports that.
        result = subprocess.run(
            ["ldd", EXECUTABLE_FILE], capture_output=True, text=True, check=False
        )
        self.assertRegex(
            result.stdout + result.stderr, "statically linked|not a dynamic executable"
        )


if __name__ == "__main__":
    unittest.main()
