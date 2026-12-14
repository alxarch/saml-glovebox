"""Tests of the private key files and of the memory that has the keys.

SPECIFICATION.md, sections 10.1, 10.2 and 10.4. Each command that reads a private key
reads it with the same code, so the rules of the file have one test for all the commands.
"""

import json
import os
import shutil
import subprocess
import tempfile
import unittest

from harness import (
    DIRECTORY,
    EXECUTABLE,
    Process,
    descriptor_file,
    encryption_key,
    key,
    metadata_dir,
    signing_and_encryption_key,
    signing_key,
    sp_descriptor,
    write_file,
)
from test_metadata_sign import until
from test_publish import Workspace

MAX_KEY_BYTES = 64 * 1024
# The user `nobody` of Debian.
NOBODY = 65534


def run(arguments):
    """Runs a command to its end. Returns (exit status, stdout and stderr)."""
    result = subprocess.run(
        [EXECUTABLE, *arguments],
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    return result.returncode, result.stdout + result.stderr


def warnings(output):
    """The log lines of the event key_permissions."""
    lines = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
    return [line for line in lines if line.get("event") == "key_permissions"]


def jsonrpc(command, path, *options):
    """The command line of a jsonrpc command for a service provider with the key `main`."""
    descriptor = descriptor_file(
        "key-files.json",
        sp_descriptor([signing_and_encryption_key(key("main").certificate)]),
    )
    return [
        "jsonrpc",
        command,
        "--descriptor",
        descriptor,
        "--key",
        path,
        "--metadata-dir",
        metadata_dir(),
        "--metadata-trust",
        "source",
        *options,
    ]


def metadata_sign(path):
    descriptor = descriptor_file(
        "key-files-sign.json", sp_descriptor([signing_key(key("main").certificate)])
    )
    directory = tempfile.mkdtemp(prefix="key-files-", dir=DIRECTORY)
    return [
        "metadata",
        "sign",
        "--descriptor",
        descriptor,
        "--key",
        path,
        "--valid-until",
        until(7),
        "--out",
        os.path.join(directory, "metadata.xml"),
    ]


def publish(path):
    """The command line of publish with no source: it reads the key and has no work."""
    workspace = Workspace()
    workspace.publisher = key("main")
    workspace.add_source("https://feed.example.org/feed.xml")
    arguments = workspace.publish_arguments()
    arguments[arguments.index("--key") + 1] = path
    return arguments


# Each command that reads a private key and ends, with the path of the key as `path`.
COMMANDS = {
    "serve": lambda path: jsonrpc("serve", path),
    "check": lambda path: jsonrpc("check", path),
    "self-test": lambda path: jsonrpc("self-test", path),
    "metadata sign": metadata_sign,
    "publish": publish,
}


def copy_of_key(name, mode=0o600, content=None):
    """A copy of the key file `main` with these permissions, or a file with `content`."""
    if content is None:
        with open(key("main").path) as file:
            content = file.read()
    path = write_file(name, content)
    os.chmod(path, mode)
    return path


class KeyFileTest(unittest.TestCase):
    def test_permissions_give_a_warning_in_each_command(self):
        for name, command in COMMANDS.items():
            for mode, expected in [
                (0o400, 0),
                (0o600, 0),
                (0o640, 1),
                (0o644, 1),
                (0o604, 1),
            ]:
                with self.subTest(command=name, mode=oct(mode)):
                    path = copy_of_key("mode.key", mode)
                    status, output = run(command(path))
                    self.assertNotEqual(status, 2, output)
                    found = warnings(output)
                    self.assertEqual(len(found), expected, output)
                    for line in found:
                        self.assertEqual(line["level"], "warning")
                        self.assertEqual(line["path"], path)
                    os.remove(path)

    def test_symbolic_links_of_a_kubernetes_secret(self):
        # A secret that is mounted: the file is a link to ..data/sp.key, and ..data is a link
        # to the directory of the present version.
        root = tempfile.mkdtemp(prefix="secret-", dir=DIRECTORY)
        version = os.path.join(root, "..2026_12_14")
        os.makedirs(version)
        shutil.copy(key("main").path, os.path.join(version, "sp.key"))
        os.chmod(os.path.join(version, "sp.key"), 0o600)
        os.symlink("..2026_12_14", os.path.join(root, "..data"))
        path = os.path.join(root, "sp.key")
        os.symlink("..data/sp.key", path)
        for name, command in COMMANDS.items():
            with self.subTest(command=name):
                status, output = run(command(path))
                self.assertNotEqual(status, 2, output)
                self.assertNotIn("the key file", output)

    def test_a_file_that_is_not_regular(self):
        # A pipe with no writer: the open must not wait.
        pipe = os.path.join(DIRECTORY, "pipe.key")
        os.mkfifo(pipe, 0o600)
        for name, command in COMMANDS.items():
            for path in [pipe, DIRECTORY]:
                with self.subTest(command=name, path=path):
                    status, output = run(command(path))
                    self.assertEqual(status, 2, output)
                    self.assertIn("the key file is not a regular file: " + path, output)

    def test_a_file_that_does_not_exist(self):
        # metadata sign has the status 1 for a failure of a file operation.
        for name, command in COMMANDS.items():
            with self.subTest(command=name):
                status, output = run(command("/no/such/key"))
                self.assertEqual(status, 1 if name == "metadata sign" else 2, output)
                self.assertIn("the key file cannot be read: /no/such/key", output)

    def test_the_size_of_a_file(self):
        with open(key("main").path) as file:
            text = file.read()
        for size, expected in [(MAX_KEY_BYTES, 0), (MAX_KEY_BYTES + 1, 2)]:
            with self.subTest(size=size):
                path = copy_of_key("size.key", content=text.ljust(size, "\n"))
                status, output = run(jsonrpc("check", path))
                self.assertEqual(status, expected, output)
                if expected == 2:
                    self.assertIn("the key file is too large: " + path, output)

    def test_no_command_writes_bytes_of_a_key(self):
        with open(key("main").path) as file:
            lines = file.read().splitlines()
        body = [line for line in lines if not line.startswith("-----")]
        # The same key with a fault: each command refuses it.
        damaged = "\n".join([lines[0], *body[2:], lines[-1]]) + "\n"
        # A key of no certificate, and a key with a text that is not base64.
        no_pem = "\n".join(body) + "\n"
        files = {
            "correct": (key("main").path, body),
            "damaged": (copy_of_key("damaged.key", content=damaged), body),
            "no PEM": (copy_of_key("no-pem.key", content=no_pem), body),
        }
        with open(key("key-files-other").path) as file:
            other = [line for line in file if not line.startswith("-----")]
        files["other"] = (key("key-files-other").path, [line.strip() for line in other])
        for name, command in COMMANDS.items():
            for kind, (path, secret_lines) in files.items():
                with self.subTest(command=name, file=kind):
                    status, output = run(command(path))
                    if kind != "correct":
                        self.assertEqual(status, 2, output)
                    self.assertNotIn("PRIVATE", output)
                    for line in secret_lines:
                        self.assertNotIn(line[:16], output)


class SigningKeyTest(unittest.TestCase):
    """The key that signs is the key of the first signing certificate that has a key, for
    each order of the options. --self-test signs, and verifies with that certificate."""

    def self_test(self, keys, paths):
        options = []
        for path in paths[1:]:
            options += ["--key", path]
        arguments = jsonrpc("self-test", paths[0], *options)
        arguments[arguments.index("--descriptor") + 1] = descriptor_file(
            "key-files-order.json", sp_descriptor(keys)
        )
        status, output = run(arguments)
        self.assertEqual(status, 0, output)

    def test_the_first_signing_certificate_has_no_key(self):
        main, second = key("main"), key("second")
        keys = [signing_key(second.certificate), signing_key(main.certificate)]
        self.self_test(keys, [main.path])

    def test_the_order_of_the_options_does_not_matter(self):
        main, ec = key("main"), key("key-files-ec", "ec:P-256")
        keys = [encryption_key(main.certificate), signing_key(ec.certificate)]
        self.self_test(keys, [main.path, ec.path])
        self.self_test(keys, [ec.path, main.path])


class MemoryTest(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0, "starts processes of a different user")
    def test_a_process_of_the_same_user_cannot_read_the_memory(self):
        # The files are in a directory that the other user can read.
        with tempfile.TemporaryDirectory(prefix="saml-glovebox-nobody-") as directory:
            os.chown(directory, NOBODY, NOBODY)
            descriptor = os.path.join(directory, "sp.json")
            shutil.copy(
                descriptor_file(
                    "memory.json",
                    sp_descriptor([signing_key(key("main").certificate)]),
                ),
                descriptor,
            )
            path = os.path.join(directory, "sp.key")
            shutil.copy(key("main").path, path)
            peers = os.path.join(directory, "metadata")
            os.mkdir(peers)
            for item in [descriptor, path, peers]:
                os.chown(item, NOBODY, NOBODY)

            def can_open_memory(pid):
                """True if a different process of the same user can open the memory."""
                result = subprocess.run(
                    ["head", "--bytes=0", f"/proc/{pid}/mem"],
                    user=NOBODY,
                    group=NOBODY,
                    capture_output=True,
                    check=False,
                )
                return result.returncode == 0

            # A process with no protection: it shows that the test can see the difference.
            other = subprocess.Popen(["sleep", "60"], user=NOBODY, group=NOBODY)
            try:
                if not can_open_memory(other.pid):
                    self.skipTest("the kernel permits ptrace to no process")
            finally:
                other.kill()
                other.wait()

            options = [
                "--descriptor",
                descriptor,
                "--key",
                path,
                "--metadata-dir",
                peers,
            ]
            with Process(*options, entity=False, user=NOBODY) as process:
                self.assertIn("result", process.request("process.info"))
                self.assertFalse(can_open_memory(process.process.pid))
                # The kernel makes no core dump of a process whose memory is private, and
                # gives the files of the process in /proc to root.
                status = os.stat(f"/proc/{process.process.pid}/mem")
                self.assertEqual(status.st_uid, 0)


if __name__ == "__main__":
    unittest.main()
