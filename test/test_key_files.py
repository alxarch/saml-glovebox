"""Tests of the private key files, the key options and the memory that has the keys.

SPECIFICATION.md, sections 10.1, 10.2 and 10.4. Each command that reads a private key
reads it with the same code, so the rules of the file have one test for all the commands.
`sp` and `idp` read the key files of the options --active-key and --retired-key;
`sign-metadata` and `publish` read one key file.
"""

import functools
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
    active_keys,
    descriptor_file,
    encryption_key,
    key,
    key_file_with,
    metadata_dir,
    retired_key,
    retired_keys,
    signing_and_encryption_key,
    signing_key,
    sp_descriptor,
    spki_sha256,
)
from test_metadata_sign import until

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


def main_text():
    """The text of the key file `main`."""
    with open(key("main").path) as file:
        return file.read()


def new_directory(prefix="keys-"):
    """A new empty directory in the test directory."""
    return tempfile.mkdtemp(prefix=prefix, dir=DIRECTORY)


def jsonrpc(command, path, *options):
    """The command line of an sp mode command for a service provider with the key `main`,
    with the active key file `path`."""
    descriptor = descriptor_file(
        "key-files.json",
        sp_descriptor([signing_and_encryption_key(key("main").certificate)]),
    )
    return [
        "sp",
        command,
        "--descriptor",
        descriptor,
        "--active-key",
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
    return [
        "sp",
        "sign-metadata",
        "--descriptor",
        descriptor,
        "--signing-key",
        path,
        "--valid-until",
        until(7),
    ]


def publish(path):
    """The command line of the publish mode check with the key `path`."""
    store = os.path.join(DIRECTORY, "key-files-store")
    os.makedirs(store, exist_ok=True)
    return [
        "publish",
        "check",
        "--publisher-key",
        path,
        "--publisher-certificate",
        key("main").certificate_path,
        "--store-dir",
        store,
        "--publish-max-validity-seconds",
        "86400",
    ]


def file_command(build):
    """A command that reads one key file. With a function that makes a file at a path, it
    returns the command line and the path of the key file."""

    def arguments(make):
        path = os.path.join(new_directory("key-"), "sp.key")
        make(path)
        return build(path), path

    return arguments


def entity_command(command):
    """A command of the sp mode that reads the active key file."""
    return file_command(lambda path: jsonrpc(command, path))


# Each command that reads a private key and ends.
COMMANDS = {
    "jsonrpc": entity_command("jsonrpc"),
    "check": entity_command("check"),
    "self-test": entity_command("self-test"),
    "sign-metadata": file_command(metadata_sign),
    "publish check": file_command(publish),
}


def key_text(mode=0o600, content=None):
    """A function that writes the key `main`, or `content`, with these permissions."""

    def make(path):
        with open(path, "w") as file:
            file.write(main_text() if content is None else content)
        os.chmod(path, mode)

    return make


def kubernetes_secret(path):
    """A file of a mounted secret: `path` is a link to ..data/NAME, and ..data is a link to
    the directory of the present version, in the same directory."""
    root, name = os.path.split(path)
    version = os.path.join(root, "..2026_12_14")
    os.makedirs(version)
    key_text()(os.path.join(version, name))
    os.symlink("..2026_12_14", os.path.join(root, "..data"))
    os.symlink("..data/" + name, path)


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
                    arguments, path = command(key_text(mode))
                    status, output = run(arguments)
                    self.assertNotEqual(status, 2, output)
                    found = warnings(output)
                    self.assertEqual(len(found), expected, output)
                    for line in found:
                        self.assertEqual(line["level"], "warning")
                        self.assertEqual(line["path"], path)

    def test_symbolic_links_of_a_kubernetes_secret(self):
        for name, command in COMMANDS.items():
            with self.subTest(command=name):
                arguments, _ = command(kubernetes_secret)
                status, output = run(arguments)
                self.assertNotEqual(status, 2, output)
                self.assertNotIn("the key file", output)

    def test_a_file_that_is_not_regular(self):
        # A pipe with no writer: the open must not wait.
        for name, command in COMMANDS.items():
            for kind, make in [
                ("pipe", lambda path: os.mkfifo(path, 0o600)),
                ("directory", os.mkdir),
            ]:
                with self.subTest(command=name, kind=kind):
                    arguments, path = command(make)
                    status, output = run(arguments)
                    self.assertEqual(status, 2, output)
                    self.assertIn("the key file is not a regular file: " + path, output)

    def test_a_file_that_does_not_exist(self):
        # Each command has the status 2 for a file that it cannot read.
        for name, build in [
            ("sign-metadata", metadata_sign),
            ("publish check", publish),
            *[
                (name, functools.partial(jsonrpc, name))
                for name in ["jsonrpc", "check", "self-test"]
            ],
        ]:
            with self.subTest(command=name):
                status, output = run(build("/no/such/key"))
                self.assertEqual(status, 2, output)
                self.assertIn("the key file cannot be read: /no/such/key", output)

    def test_the_size_of_a_file(self):
        text = main_text()
        for size, expected in [(MAX_KEY_BYTES, 0), (MAX_KEY_BYTES + 1, 2)]:
            with self.subTest(size=size):
                arguments, path = COMMANDS["check"](
                    key_text(content=text.ljust(size, "\n"))
                )
                status, output = run(arguments)
                self.assertEqual(status, expected, output)
                if expected == 2:
                    self.assertIn("the key file is too large: " + path, output)

    def test_a_file_has_one_pem_private_key_and_white_space_only(self):
        text = main_text()
        with open(key("key-files-other").path) as file:
            other = file.read()
        with open(key("main").certificate_path) as file:
            certificate = file.read()
        files = {
            "white space around the key": ("\n \t\r\n" + text + "\r\n\n  \n", 0),
            "two private keys": (text + other, 2),
            "a private key and a certificate": (text + certificate, 2),
            "a certificate and a private key": (certificate + text, 2),
            "text after the key": (text + "trailing\n", 2),
            "text before the key": ("leading\n" + text, 2),
        }
        for name, command in COMMANDS.items():
            for kind, (content, expected) in files.items():
                with self.subTest(command=name, file=kind):
                    arguments, path = command(key_text(content=content))
                    status, output = run(arguments)
                    if expected == 0:
                        self.assertNotEqual(status, 2, output)
                        self.assertNotIn("the key file", output)
                    else:
                        self.assertEqual(status, 2, output)
                        self.assertIn(
                            "the key file has data other than one PEM private key: "
                            + path,
                            output,
                        )

    def test_no_command_writes_bytes_of_a_key(self):
        lines = main_text().splitlines()
        body = [line for line in lines if not line.startswith("-----")]
        # The same key with a fault: each command refuses it.
        damaged = "\n".join([lines[0], *body[2:], lines[-1]]) + "\n"
        # A key of no certificate, and a key with a text that is not base64.
        no_pem = "\n".join(body) + "\n"
        with open(key("key-files-other").path) as file:
            other_text = file.read()
        other = [
            line for line in other_text.splitlines() if not line.startswith("-----")
        ]
        files = {
            "correct": (key_text(), body),
            "damaged": (key_text(content=damaged), body),
            "no PEM": (key_text(content=no_pem), body),
            "other": (key_text(content=other_text), other),
        }
        for name, command in COMMANDS.items():
            for kind, (make, secret_lines) in files.items():
                with self.subTest(command=name, file=kind):
                    arguments, _ = command(make)
                    status, output = run(arguments)
                    if kind != "correct":
                        self.assertEqual(status, 2, output)
                    self.assertNotIn("PRIVATE", output)
                    self.assertNotIn("".join(secret_lines), output)


class KeyOptionsTest(unittest.TestCase):
    """The options --active-key and --retired-key of `sp` and `idp` (SPECIFICATION.md, section
    10.1.1)."""

    def check(self, active, *options):
        return run(jsonrpc("check", active, *options))

    def check_retired(self, value):
        """A start with the active key `main` and the retired key option `value`."""
        return self.check(key("main").path, "--retired-key", value)

    def assert_refused(self, result, text):
        status, output = result
        self.assertEqual(status, 2, output)
        self.assertIn(text, output)

    def assert_correct(self, result):
        status, output = result
        self.assertEqual(status, 0, output)

    def test_a_key_file_has_any_name(self):
        for name in ["sp.key", "README", ".hidden", "..key", "a key: 10:30.pem"]:
            with self.subTest(name=name):
                path = os.path.join(new_directory(), name)
                key_text()(path)
                self.assert_correct(self.check(path))
                shutil.copy(key("other").path, path)
                self.assert_correct(self.check_retired(retired_key(path)))

    def test_the_files_beside_a_key_file_are_not_read(self):
        directory = new_directory()
        path = os.path.join(directory, "sp.key")
        key_text()(path)
        with open(os.path.join(directory, "other.key"), "w") as file:
            file.write("not a key\n")
        os.mkfifo(os.path.join(directory, "pipe"))
        self.assert_correct(self.check(path))

    def test_a_link_that_resolves_outside_its_folder(self):
        for name, start in [
            ("main", self.check),
            ("other", lambda path: self.check_retired(retired_key(path))),
        ]:
            outside = os.path.join(new_directory("outside-"), "sp.key")
            shutil.copy(key(name).path, outside)
            for kind, target in [
                ("absolute", lambda directory: outside),
                ("relative", lambda directory: os.path.relpath(outside, directory)),
            ]:
                with self.subTest(key=name, kind=kind):
                    directory = new_directory()
                    path = os.path.join(directory, "link.key")
                    os.symlink(target(directory), path)
                    self.assert_correct(start(path))

    def test_a_link_to_no_file(self):
        path = os.path.join(new_directory(), "link.key")
        os.symlink("..data/missing.pem", path)
        self.assert_refused(self.check(path), "the key file cannot be read: " + path)

    def test_a_file_that_is_not_a_private_key(self):
        # A PEM certificate and a PEM public key, for an active and for a retired key.
        main = key("main")
        public = subprocess.run(
            ["openssl", "pkey", "-in", main.path, "-pubout"],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        with open(main.certificate_path) as file:
            certificate = file.read()
        for kind, content in [("certificate", certificate), ("public key", public)]:
            path = key_file_with(content)
            for option, result in [
                ("--active-key", self.check(path)),
                ("--retired-key", self.check_retired("0" * 64 + ":" + path)),
            ]:
                with self.subTest(kind=kind, option=option):
                    self.assert_refused(
                        result,
                        "the key file is not a PEM private key with no password: "
                        + path,
                    )

    def test_a_retired_key_with_a_different_hash(self):
        # The error gives the hash that the file has.
        path = key("other").path
        actual, wrong = spki_sha256(path), spki_sha256(key("main").path)
        self.assert_refused(
            self.check_retired(wrong + ":" + path),
            f"the retired key file {path} has a key with a different SHA-256 of its public "
            f"key: {actual}, and --retired-key has {wrong}",
        )

    def test_the_hash_of_a_retired_key_has_upper_or_lower_case(self):
        path = key("other").path
        self.assert_correct(self.check_retired(spki_sha256(path).upper() + ":" + path))

    def test_a_retired_key_with_a_malformed_value(self):
        path = key("other").path
        digits = spki_sha256(path)
        for value in [
            path,
            digits,
            digits + ":",
            ":" + path,
            digits[:12] + ":" + path,
            digits + "0:" + path,
            "g" + digits[1:] + ":" + path,
            "sha256:" + digits + ":" + path,
            path + ":" + digits,
        ]:
            with self.subTest(value=value):
                self.assert_refused(
                    self.check_retired(value),
                    "--retired-key must be SHA256:FILE, with the SHA-256 of the public "
                    "key as 64 hexadecimal digits",
                )

    def test_one_key_given_two_times(self):
        main, other = key("main"), key("other")
        # The same path, and a copy of the key at a different path.
        main_copy = os.path.join(new_directory(), "copy.key")
        shutil.copy(main.path, main_copy)
        other_copy = os.path.join(new_directory(), "copy.key")
        shutil.copy(other.path, other_copy)
        for path in [main.path, main_copy]:
            with self.subTest(list="active", path=path):
                self.assert_refused(
                    self.check(main.path, "--active-key", path),
                    "one key is given two times: " + path,
                )
            with self.subTest(list="the two lists", path=path):
                self.assert_refused(
                    self.check_retired(retired_key(path)),
                    "a retired key is also an active key: " + path,
                )
        for path in [other.path, other_copy]:
            with self.subTest(list="retired", path=path):
                self.assert_refused(
                    self.check(main.path, *retired_keys(other.path, path)),
                    "one key is given two times: " + path,
                )

    def test_the_directory_options_are_not_known(self):
        for option in ["--active-keys", "--retired-keys"]:
            with self.subTest(option=option):
                self.assert_refused(
                    self.check(key("main").path, option, new_directory()),
                    "the option is not known: " + option,
                )

    def test_the_settings_file_names_no_key(self):
        """A path is only a command line option: a settings file with one refuses the
        start, and names the option."""
        main = key("main")
        for field, value, option in [
            ("active_key", [main.path], "--active-key"),
            ("retired_key", [retired_key(key("other").path)], "--retired-key"),
            ("certificates_dir", DIRECTORY, "--certificates-dir"),
            ("descriptor", "sp.json", "--descriptor"),
        ]:
            with self.subTest(field=field):
                settings = os.path.join(new_directory("settings-"), "settings.json")
                with open(settings, "w") as file:
                    json.dump({"mode": "sp", field: value}, file)
                self.assert_refused(
                    self.check(main.path, "--settings", settings),
                    f"the field {field} of the settings file is only a command line"
                    f" option: {option}",
                )


class SigningKeyTest(unittest.TestCase):
    """The key that signs is the key of the first signing certificate that has a key, for
    each order of the options. --self-test signs, and verifies with that
    certificate."""

    def self_test(self, keys, paths):
        arguments = jsonrpc("self-test", paths[0], *active_keys(*paths[1:]))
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
        for keys in [
            [encryption_key(main.certificate), signing_key(ec.certificate)],
            [signing_key(ec.certificate), encryption_key(main.certificate)],
        ]:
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
            key_file = os.path.join(directory, "sp.key")
            shutil.copy(key("main").path, key_file)
            peers = os.path.join(directory, "metadata")
            os.mkdir(peers)
            for item in [descriptor, key_file, peers]:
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
                "--active-key",
                key_file,
                "--metadata-dir",
                peers,
            ]
            with Process(*options, entity=False, user=NOBODY) as process:
                self.assertIn("result", process.request("process.describe"))
                self.assertFalse(can_open_memory(process.process.pid))
                # The kernel makes no core dump of a process whose memory is private, and
                # gives the files of the process in /proc to root.
                status = os.stat(f"/proc/{process.process.pid}/mem")
                self.assertEqual(status.st_uid, 0)


class OpensslFilesTest(unittest.TestCase):
    """The process reads no configuration file and no certificate file of OpenSSL, also
    when the environment names one. SPECIFICATION.md, section 4.1.

    Each variable names a pipe that no process writes. An open of it for reading waits
    with no end, so a process that opens one does not end before the time limit."""

    def environment(self):
        directory = new_directory("openssl-")
        environment = dict(os.environ)
        for name in ["OPENSSL_CONF", "SSL_CERT_FILE"]:
            path = os.path.join(directory, name)
            os.mkfifo(path)
            environment[name] = path
        environment["SSL_CERT_DIR"] = directory
        return environment

    def test_commands_do_not_open_the_files(self):
        for command in ["check", "self-test"]:
            with self.subTest(command):
                arguments = jsonrpc(command, key("main").path)
                try:
                    result = subprocess.run(
                        [EXECUTABLE, *arguments],
                        capture_output=True,
                        text=True,
                        timeout=20,
                        check=False,
                        env=self.environment(),
                        stdin=subprocess.DEVNULL,
                    )
                except subprocess.TimeoutExpired:
                    self.fail("the process waits at a file of OpenSSL")
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
