"""Tests of the private key files, the key directories and the memory that has the keys.

SPECIFICATION.md, sections 10.1, 10.2 and 10.4. Each command that reads a private key
reads it with the same code, so the rules of the file have one test for all the commands.
`sp` and `idp` read the key files of the key directories (--active-keys and
--retired-keys); `sign-metadata` and `publish` read one key file.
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
    key_directory,
    key_file_name,
    metadata_dir,
    signing_and_encryption_key,
    signing_key,
    sp_descriptor,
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


def jsonrpc(command, directory, *options):
    """The command line of an sp mode command for a service provider with the key `main`,
    with the active key directory `directory`."""
    descriptor = descriptor_file(
        "key-files.json",
        sp_descriptor([signing_and_encryption_key(key("main").certificate)]),
    )
    return [
        "sp",
        command,
        "--descriptor",
        descriptor,
        "--active-keys",
        directory,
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


def directory_command(command):
    """A command that reads a key directory. With a function that makes a file at a path, it
    returns the command line and the path of the key file: the file has the name of the key
    `main` in a new active key directory."""

    def arguments(make):
        directory = new_directory()
        path = os.path.join(directory, key_file_name(key("main").path))
        make(path)
        return jsonrpc(command, directory), path

    return arguments


# Each command that reads a private key and ends.
COMMANDS = {
    "jsonrpc": directory_command("jsonrpc"),
    "check": directory_command("check"),
    "self-test": directory_command("self-test"),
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
                self.assertNotIn("the name of the file", output)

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
        # sign-metadata has the status 1 for a failure of a file operation.
        for name in ["sign-metadata", "publish check"]:
            with self.subTest(command=name):
                build = metadata_sign if name == "sign-metadata" else publish
                status, output = run(build("/no/such/key"))
                self.assertEqual(status, 1 if name == "sign-metadata" else 2, output)
                self.assertIn("the key file cannot be read: /no/such/key", output)
        for name in ["jsonrpc", "check", "self-test"]:
            with self.subTest(command=name):
                status, output = run(jsonrpc(name, "/no/such/keys"))
                self.assertEqual(status, 2, output)
                self.assertIn(
                    "the key directory cannot be opened: /no/such/keys", output
                )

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


class KeyDirectoryTest(unittest.TestCase):
    """The rules of the key directories of `sp` and `idp` (SPECIFICATION.md, section 10.1)."""

    def check(self, active, *options):
        return run(jsonrpc("check", active, *options))

    def assert_refused(self, result, text):
        status, output = result
        self.assertEqual(status, 2, output)
        self.assertIn(text, output)

    def test_a_correct_directory(self):
        status, output = self.check(key_directory(key("main").path))
        self.assertEqual(status, 0, output)

    def test_a_file_that_is_not_a_private_key(self):
        # A PEM certificate, and a PEM public key, under the name of the key `main`.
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
            with self.subTest(kind=kind):
                directory = new_directory()
                path = os.path.join(directory, key_file_name(main.path))
                key_text(content=content)(path)
                self.assert_refused(
                    self.check(directory),
                    "the key file is not a PEM private key with no password: " + path,
                )

    def test_the_hash_of_the_name_must_be_the_hash_of_the_key(self):
        # The key `main` under the name of the key `other`.
        directory = new_directory()
        path = os.path.join(directory, key_file_name(key("other").path))
        key_text()(path)
        self.assert_refused(
            self.check(directory),
            "the SHA-256 of the public key of the key is not the one of the file name: "
            + path,
        )

    def test_a_file_with_a_name_that_is_not_a_key_name(self):
        digits = key_file_name(key("main").path)[len("spki-sha256-") : -len(".pem")]
        for name in [
            "sp.key",
            "README",
            ".hidden",
            "spki-sha256-" + digits.upper() + ".pem",
            "spki-sha256-" + digits[:12] + ".pem",
            "spki-sha256-" + digits + ".key",
            "spki-sha256-" + digits + ".pem.tmp",
            "spki-sha1-" + digits[:40] + ".pem",
        ]:
            with self.subTest(name=name):
                directory = key_directory(key("main").path)
                path = os.path.join(directory, name)
                key_text()(path)
                self.assert_refused(
                    self.check(directory),
                    "the name of the file is not spki-sha256-<64 lowercase hexadecimal "
                    "digits>.pem: " + path,
                )

    def test_names_that_start_with_two_dots_are_not_read(self):
        directory = key_directory(key("main").path)
        with open(os.path.join(directory, "..not-a-key"), "w") as file:
            file.write("not a key\n")
        os.mkdir(os.path.join(directory, "..2026_12_14"))
        status, output = self.check(directory)
        self.assertEqual(status, 0, output)

    def test_a_link_that_resolves_outside_the_directory(self):
        main = key("main")
        outside = os.path.join(new_directory("outside-"), "sp.key")
        key_text()(outside)
        for kind, target in [
            ("absolute", lambda directory: outside),
            ("relative", lambda directory: os.path.relpath(outside, directory)),
            ("dangling", lambda directory: "..data/missing.pem"),
        ]:
            with self.subTest(kind=kind):
                directory = new_directory()
                path = os.path.join(directory, key_file_name(main.path))
                os.symlink(target(directory), path)
                self.assert_refused(
                    self.check(directory),
                    "the key file cannot be read inside the key directory: " + path,
                )

    def test_an_empty_active_directory(self):
        directory = new_directory()
        self.assert_refused(
            self.check(directory),
            "the active key directory has no key file: " + directory,
        )

    def test_a_path_that_is_not_a_directory(self):
        self.assert_refused(
            self.check(key("main").path),
            "the key directory cannot be opened: " + key("main").path,
        )

    def test_the_retired_key_directory_is_optional_and_can_be_empty(self):
        active = key_directory(key("main").path)
        status, output = self.check(active, "--retired-keys", new_directory())
        self.assertEqual(status, 0, output)

    def test_the_retired_key_directory_has_the_same_rules(self):
        active = key_directory(key("main").path)
        retired = key_directory(key("other").path)
        path = os.path.join(retired, "other.key")
        key_text()(path)
        self.assert_refused(
            self.check(active, "--retired-keys", retired),
            "the name of the file is not spki-sha256-",
        )
        self.assert_refused(
            self.check(active, "--retired-keys", "/no/such/keys"),
            "the key directory cannot be opened: /no/such/keys",
        )

    def test_a_retired_key_that_is_an_active_key(self):
        # Key rotation moves a file from one directory to the other: a copy in both is
        # refused.
        main = key("main")
        active = key_directory(main.path)
        retired = key_directory(key("other").path, main.path)
        self.assert_refused(
            self.check(active, "--retired-keys", retired),
            "a retired key is also an active key: "
            + os.path.join(retired, key_file_name(main.path)),
        )

    def test_the_key_options_of_one_file_are_not_known(self):
        main = key("main")
        for option in ["--key", "--retired-key"]:
            with self.subTest(option=option):
                self.assert_refused(
                    self.check(key_directory(main.path), option, main.path),
                    "the option is not known: " + option,
                )

    def test_a_list_of_directories_is_refused(self):
        main = key("main")
        self.assert_refused(
            self.check(
                key_directory(main.path), "--active-keys", key_directory(main.path)
            ),
            "the option is given two times: --active-keys",
        )

    def test_the_settings_file_names_no_directory(self):
        """A path is only a command line option: a settings file with one refuses the
        start, and names the option."""
        root = new_directory("settings-")
        active = os.path.join(root, "active")
        shutil.copytree(key_directory(key("main").path), active)
        os.mkdir(os.path.join(root, "retired"))
        for field, option in [
            ("active_keys", "--active-keys"),
            ("retired_keys", "--retired-keys"),
            ("descriptor", "--descriptor"),
        ]:
            with self.subTest(field=field):
                settings = os.path.join(root, "settings.json")
                with open(settings, "w") as file:
                    json.dump({"mode": "sp", field: active}, file)
                status, output = run(jsonrpc("check", active, "--settings", settings))
                self.assertEqual(status, 2, output)
                self.assertIn(
                    f"the field {field} of the settings file is only a command line"
                    f" option: {option}",
                    output,
                )


class SigningKeyTest(unittest.TestCase):
    """The key that signs is the key of the first signing certificate that has a key, for
    each order of the names of the key files. --self-test signs, and verifies with that
    certificate."""

    def self_test(self, keys, paths):
        arguments = jsonrpc("self-test", key_directory(*paths))
        arguments[arguments.index("--descriptor") + 1] = descriptor_file(
            "key-files-order.json", sp_descriptor(keys)
        )
        status, output = run(arguments)
        self.assertEqual(status, 0, output)

    def test_the_first_signing_certificate_has_no_key(self):
        main, second = key("main"), key("second")
        keys = [signing_key(second.certificate), signing_key(main.certificate)]
        self.self_test(keys, [main.path])

    def test_the_order_of_the_names_does_not_matter(self):
        main, ec = key("main"), key("key-files-ec", "ec:P-256")
        keys = [encryption_key(main.certificate), signing_key(ec.certificate)]
        self.self_test(keys, [main.path, ec.path])
        keys = [signing_key(ec.certificate), encryption_key(main.certificate)]
        self.self_test(keys, [main.path, ec.path])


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
            keys = os.path.join(directory, "keys")
            shutil.copytree(key_directory(key("main").path), keys)
            peers = os.path.join(directory, "metadata")
            os.mkdir(peers)
            for item in [descriptor, keys, *[os.path.join(keys, name) for name in os.listdir(keys)], peers]:  # fmt: skip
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
                "--active-keys",
                keys,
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
                arguments = jsonrpc(command, key_directory(key("main").path))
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
