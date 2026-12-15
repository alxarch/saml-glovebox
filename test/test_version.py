"""Tests of the command line of saml-glovebox that need no request."""

import json
import os
import struct
import subprocess
import unittest

EXECUTABLE = os.environ.get("SAML_GLOVEBOX", "/usr/bin/saml-glovebox")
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
        with open(
            os.path.join(os.path.dirname(__file__), "openrpc.json"), "rb"
        ) as file:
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
        with open(EXECUTABLE, "rb") as file:
            header = file.read(64)
        self.assertEqual(header[:4], b"\x7fELF")
        # A static executable has no program interpreter (PT_INTERP). The ldd command
        # of glibc reports that a dynamic executable has an interpreter, and that a
        # static one has none. The ldd command of musl reports its loader for a static
        # PIE too, so read the ELF header and the program headers.
        with open(EXECUTABLE, "rb") as file:
            elf_class = header[4]
            unpack = "<" if header[5] == 1 else ">"
            if elf_class == 2:
                offset = struct.unpack_from(unpack + "Q", header, 32)[0]
                size = struct.unpack_from(unpack + "H", header, 54)[0]
                count = struct.unpack_from(unpack + "H", header, 56)[0]
            else:
                offset = struct.unpack_from(unpack + "I", header, 28)[0]
                size = struct.unpack_from(unpack + "H", header, 42)[0]
                count = struct.unpack_from(unpack + "H", header, 44)[0]
            file.seek(offset)
            program_headers = file.read(size * count)
        kinds = [
            struct.unpack_from(unpack + "I", program_headers, index * size)[0]
            for index in range(count)
        ]
        # PT_INTERP = 3.
        self.assertNotIn(3, kinds)


if __name__ == "__main__":
    unittest.main()
