"""Tests of the peers, feed and publish modes and their methods.

SPECIFICATION.md, sections 4.1, 5, 13.3, 13.4.3, 13.5.1 and 13.5.2.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ElementTree

import schema
from harness import DIRECTORY, EXECUTABLE, key, key_directory
from publication_fixtures import FEED, OTHER, entity, feed, logo_idp, signed, utc
from test_descriptor_xml import rich_idp, rich_sp
from test_metadata_sign import EXAMPLE_KEYS, Signed, until

MD = "urn:oasis:names:tc:SAML:2.0:metadata"
DS = "http://www.w3.org/2000/09/xmldsig#"
SIGNATURE_METHODS = {
    "rsa-sha256": "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
    "rsa-pss-sha256": "http://www.w3.org/2007/05/xmldsig-more#sha256-rsa-MGF1",
    "ecdsa-sha256": "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256",
}
# The longest validity of the publish mode in the tests: four days.
MAX_VALIDITY = 4 * 86400


def rpc(command, requests, timeout=120):
    lines = [json.dumps(request, separators=(",", ":")) for request in requests]
    result = subprocess.run(
        [EXECUTABLE, *command],
        input="\n".join(lines) + "\n",
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    responses = [
        json.loads(line) for line in result.stdout.splitlines() if line.strip()
    ]
    log = []
    for line in result.stderr.splitlines():
        try:
            log.append(json.loads(line))
        except ValueError:
            log.append({"text": line})
    return result.returncode, responses, log


def run(*arguments):
    """Runs the executable with no request. Returns (exit status, stdout, stderr)."""
    result = subprocess.run(
        [EXECUTABLE, *arguments],
        capture_output=True,
        text=True,
        check=False,
        stdin=subprocess.DEVNULL,
        timeout=10,
    )
    return result.returncode, result.stdout, result.stderr


def request(method, params, request_id=1):
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return message


def certificate_path(name):
    return key(name).path.replace(".key", ".crt")


def fingerprint(name):
    """The SHA-256 fingerprint of the certificate of a key: 64 hexadecimal digits."""
    return hashlib.sha256(base64.b64decode(key(name).certificate)).hexdigest()


def pinned(name, path=None, sha256=None):
    """One pinned certificate of a feed source: the certificate of the key `name`. The
    file is in the folder of the keys of the tests, which is the certificate folder."""
    return {
        "sha256": sha256 or fingerprint(name),
        "path": path or os.path.basename(certificate_path(name)),
    }


def signature_source(require_valid_until=True):
    return {
        "mode": "signature",
        "certificates": [pinned("feed-signer")],
        "require_valid_until": require_valid_until,
    }


def configured_source(require_valid_until=False):
    return {"mode": "configured", "require_valid_until": require_valid_until}


class Workspace:
    """The folders of the feed and publish modes: the feed input folder and the store."""

    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="publication-", dir=DIRECTORY)
        self.input = os.path.join(self.root, "in")
        self.cas = os.path.join(self.root, "cas")
        os.makedirs(self.input)
        os.makedirs(self.cas)
        self.publisher = key("publisher")
        self.sources = {FEED: signature_source()}
        # The folder of the pinned certificate files: the folder of the keys of the tests.
        self.certificates = DIRECTORY

    def settings(self, name="feed-settings.json", **members):
        """The settings file of the feed mode with the feed sources of the workspace."""
        value = {
            "mode": "feed",
            "feed": {"sources": self.sources},
            **members,
        }
        path = os.path.join(self.root, name)
        with open(path, "w") as file:
            json.dump(value, file)
        return path

    def feed_options(self):
        """The options of the feed mode: the settings file names no path."""
        return [
            "--settings",
            self.settings(),
            "--feed-input-dir",
            self.input,
            "--store-dir",
            self.cas,
            "--feed-certificates-dir",
            self.certificates,
        ]

    def feed_command(self, *options):
        return ["feed", "jsonrpc", *self.feed_options(), *options]

    def publish_command(self, publisher=None, *options):
        publisher = publisher or self.publisher
        return [
            "publish",
            "jsonrpc",
            "--publisher-key",
            publisher.path,
            "--publisher-certificate",
            publisher.path.replace(".key", ".crt"),
            "--store-dir",
            self.cas,
            "--publish-max-validity-seconds",
            str(MAX_VALIDITY),
            *options,
        ]

    def write_body(self, body, name="feed.xml"):
        with open(os.path.join(self.input, name), "wb") as file:
            file.write(body)
        return name


def feed_params(name="feed.xml", url=FEED, **changes):
    return {"version": 1, "url": url, "input": name, **changes}


def foreign_methods_refused(test, command, methods):
    """Each method of another mode is method_not_found, before its parameters."""
    code, responses, log = rpc(
        command,
        [request(method, {"bogus": 1}, index) for index, method in enumerate(methods)],
    )
    test.assertEqual(code, 0, log)
    test.assertEqual(len(responses), len(methods))
    for method, response in zip(methods, responses):
        with test.subTest(method=method):
            test.assertEqual(response["error"]["code"], -32601, response)
            test.assertEqual(response["error"]["data"]["detail"], "method_not_found")


def help_options(test, arguments, present, absent):
    code, output, error = run(*arguments)
    test.assertEqual(code, 0, error)
    for option in present:
        test.assertIn("  " + option + " ", output)
    for option in absent:
        test.assertNotIn("  " + option + " ", output)


def check_facts(test, facts):
    """The facts of an entity agree with entity.schema.json."""
    problems = schema.problems(
        facts, schema.ENTITY_SCHEMA, "facts", schema.ENTITY_SCHEMA
    )
    test.assertEqual(problems, [])


def rich_entity(value, algorithms):
    """The md:EntityDescriptor of a descriptor, with no XML declaration and no signature of
    its own: the signature of the feed covers it."""
    metadata = Signed(value, algorithms)
    result = metadata.sign(valid_until=until(7))
    if result.returncode != 0:
        raise AssertionError(result.stderr)
    text = metadata.xml().split("?>", 1)[1]
    return re.sub(r"<ds:Signature[ >].*?</ds:Signature>", "", text, flags=re.DOTALL)


class PeersModeTest(unittest.TestCase):
    def command(self, root):
        metadata_path = os.path.join(root, "metadata")
        os.makedirs(metadata_path, exist_ok=True)
        return [
            "peers",
            "jsonrpc",
            "--metadata-trust",
            "source",
            "--metadata-dir",
            metadata_path,
        ]

    def test_mode_methods_and_describe(self):
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as root:
            code, responses, log = rpc(
                self.command(root),
                [request("process.describe", None), request("rpc.discover", None)],
            )
        self.assertEqual(code, 0, log)
        info = responses[0]["result"]
        self.assertEqual(info["mode"], "peers")
        self.assertIs(info["sandbox"]["system_calls"], True)
        self.assertIsInstance(info["sandbox"]["files"], bool)
        for member in ["entity", "policy", "replay", "sources", "store_dir"]:
            self.assertNotIn(member, info)
        self.assertIn("metadata_dir", info)
        self.assertIn("profile", info)
        self.assertEqual(info["metadata_trust"], "source")
        # The limits of the methods of the mode: metadata.describe reads metadata files,
        # not SAML messages.
        self.assertNotIn("signatures", info["limits"])
        self.assertNotIn("message_bytes", info["limits"])
        self.assertEqual(info["limits"]["metadata_bytes"], 1024 * 1024)
        self.assertEqual(
            set(info["methods"]),
            {"rpc.discover", "process.describe", "metadata.describe"},
        )
        names = {method["name"] for method in responses[1]["result"]["methods"]}
        self.assertEqual(names, {"process.describe", "metadata.describe"})
        self.assertEqual(
            schema.problems(info, schema.result_schema("process.describe")), []
        )

    def test_methods_of_other_modes_fail_before_parameter_decoding(self):
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as root:
            foreign_methods_refused(
                self,
                self.command(root),
                [
                    "response.verify",
                    "authn_request.decode",
                    "authn_request.create",
                    "response.create",
                    "logout_request.verify",
                    "logout_response.create",
                    "metadata.sign",
                    "feed.verify",
                    "descriptor.sign",
                ],
            )

    def test_metadata_describe_needs_the_role(self):
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as root:
            code, responses, log = rpc(
                self.command(root),
                [
                    request(
                        "metadata.describe", {"entity": "https://idp.example.org/idp"}
                    )
                ],
            )
        self.assertEqual(code, 0, log)
        self.assertEqual(responses[0]["error"]["code"], -32602)
        self.assertEqual(responses[0]["error"]["data"]["detail"], "missing_member")

    def test_check_accepts_the_settings_that_the_mode_uses(self):
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as root:
            path = os.path.join(root, "settings.json")
            with open(path, "w") as file:
                json.dump(
                    {"mode": "peers", "profile": {"default": {"name": "web_sso"}}}, file
                )
            code, output, error = run(
                "peers",
                "check",
                "--settings",
                path,
                "--metadata-dir",
                root,
                "--metadata-trust",
                "source",
                "--metadata-max-age-seconds",
                "60",
                "--limits-elements",
                "5000",
                "--process-max-requests",
                "10",
            )
        self.assertEqual(code, 0, error)
        self.assertNotEqual(output, "")

    def test_check_refuses_the_settings_of_other_modes(self):
        """The peers mode has no local entity, no store and no feed sources: their
        settings are start errors, from an option and from the settings file."""
        base = ["peers", "check", "--metadata-trust", "source"]
        for options, path in [
            (["--active-keys", key_directory(key("main").path)], "active_keys"),
            (["--descriptor", "/no/such.json"], "descriptor"),
            (["--response-signing", "both"], "response.signing"),
            (["--checks-allow-unsolicited", "true"], "checks.allow_unsolicited"),
            (["--signature-rsa-padding", "pss"], "signature.rsa_padding"),
            (["--decryption-signed-only", "true"], "decryption.signed_only"),
            (
                ["--self-metadata-valid-for-seconds", "3600"],
                "self_metadata.valid_for_seconds",
            ),
            (["--store-dir", "/tmp"], "store.dir"),
            (["--feed-input-dir", "/tmp"], "feed.input_dir"),
            (["--publisher-key", "/no/such.key"], "publisher.key"),
        ]:
            with self.subTest(path=path):
                code, output, error = run(*base, *options)
                self.assertEqual((code, output), (2, ""))
                self.assertIn(f"the setting {path} is not for the peers mode", error)
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as root:
            path = os.path.join(root, "settings.json")
            with open(path, "w") as file:
                json.dump({"mode": "peers", "response": {"encryption": "never"}}, file)
            code, output, error = run(*base, "--settings", path)
        self.assertEqual((code, output), (2, ""))
        self.assertIn(
            "the setting response.encryption is not for the peers mode", error
        )

    def test_help_has_only_the_settings_of_the_mode(self):
        for arguments in [("peers", "jsonrpc", "--help"), ("help", "peers", "check")]:
            with self.subTest(arguments=arguments):
                help_options(
                    self,
                    arguments,
                    [
                        "--metadata-dir",
                        "--metadata-trust",
                        "--limits-namespace-uri-bytes",
                        "--process-max-requests",
                    ],
                    [
                        "--descriptor",
                        "--active-keys",
                        "--retired-keys",
                        "--response-signing",
                        "--checks-allow-unsolicited",
                        "--self-metadata-valid-for-seconds",
                        "--store-dir",
                        "--publisher-key",
                    ],
                )


class MetadataFolderTest(unittest.TestCase):
    """Only the modes that read peer metadata (sp, idp, peers) need --metadata-dir. No
    mode makes a folder, and TMPDIR names none."""

    def check_in(self, temporary, *arguments):
        environment = {**os.environ, "TMPDIR": temporary}
        return subprocess.run(
            [EXECUTABLE, *arguments],
            capture_output=True,
            text=True,
            check=False,
            stdin=subprocess.DEVNULL,
            timeout=10,
            env=environment,
        )

    def test_feed_and_publish_need_no_metadata_folder(self):
        workspace = Workspace()
        for arguments in [
            ["feed", "check", *workspace.feed_options()],
            ["publish", "check", *workspace.publish_command()[2:]],
        ]:
            with self.subTest(mode=arguments[0]):
                with tempfile.TemporaryDirectory(dir=DIRECTORY) as temporary:
                    result = self.check_in(temporary, *arguments)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(os.listdir(temporary), [])

    def test_peers_needs_the_metadata_folder(self):
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as temporary:
            result = self.check_in(
                temporary, "peers", "check", "--metadata-trust", "source"
            )
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("--metadata-dir is necessary", result.stderr)
            # TMPDIR gives no folder, and the process makes none.
            self.assertEqual(os.listdir(temporary), [])
            folder = os.path.join(temporary, "metadata")
            os.mkdir(folder, 0o700)
            result = self.check_in(
                temporary,
                "peers",
                "check",
                "--metadata-trust",
                "source",
                "--metadata-dir",
                folder,
            )
            self.assertEqual(result.returncode, 0, result.stderr)


class FeedModeTest(unittest.TestCase):
    def test_mode_methods_and_describe(self):
        workspace = Workspace()
        workspace.sources[OTHER] = configured_source()
        code, responses, log = rpc(
            workspace.feed_command(),
            [request("process.describe", None), request("rpc.discover", None)],
        )
        self.assertEqual(code, 0, log)
        info = responses[0]["result"]
        self.assertEqual(info["mode"], "feed")
        self.assertIs(info["sandbox"]["system_calls"], True)
        self.assertIsInstance(info["sandbox"]["files"], bool)
        for member in ["entity", "metadata_dir", "metadata_trust", "policy", "profile"]:
            self.assertNotIn(member, info)
        # The mode reads no peer metadata, so the log has no trust to report.
        starts = [line for line in log if line.get("event") == "start"]
        self.assertEqual(len(starts), 1, log)
        self.assertNotIn("metadata_trust", starts[0])
        self.assertRegex(info["settings_sha256"], "^[0-9a-f]{64}$")
        self.assertEqual(starts[0]["settings_sha256"], info["settings_sha256"])
        self.assertNotIn("metadata_trust_certificates", starts[0])
        self.assertEqual(info["input_dir"], os.path.realpath(workspace.input))
        self.assertEqual(info["store_dir"], os.path.realpath(workspace.cas))
        with open(certificate_path("feed-signer"), "rb") as file:
            text = file.read().decode()
        self.assertEqual(len(info["sources"]), 2)
        by_url = {source["url"]: source for source in info["sources"]}
        self.assertEqual(by_url[FEED]["mode"], "signature")
        self.assertEqual(
            by_url[FEED]["certificate_sha256"], [fingerprint("feed-signer")]
        )
        # The end date of each pinned certificate is with its fingerprint: the process
        # does not check it, and a host can alert on it.
        (pin,) = by_url[FEED]["certificates"]
        self.assertEqual(pin["sha256"], fingerprint("feed-signer"))
        self.assertRegex(pin["not_after"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(by_url[OTHER]["certificates"], [])
        self.assertTrue(text.startswith("-----BEGIN CERTIFICATE-----"))
        self.assertEqual(by_url[OTHER]["mode"], "configured")
        self.assertEqual(by_url[OTHER]["certificate_sha256"], [])
        self.assertFalse(by_url[OTHER]["require_valid_until"])
        self.assertEqual(
            set(info["limits"]),
            {
                "request_bytes",
                "response_bytes",
                "feed_bytes",
                "namespace_uri_bytes",
                "namespace_prefix_bytes",
                "inclusive_prefixes",
            },
        )
        self.assertEqual(
            set(info["methods"]), {"rpc.discover", "process.describe", "feed.verify"}
        )
        names = {method["name"] for method in responses[1]["result"]["methods"]}
        self.assertEqual(names, {"process.describe", "feed.verify"})
        self.assertEqual(
            schema.problems(info, schema.result_schema("process.describe")), []
        )

    def test_methods_of_other_modes_fail_before_parameter_decoding(self):
        workspace = Workspace()
        foreign_methods_refused(
            self,
            workspace.feed_command(),
            [
                "response.verify",
                "authn_request.decode",
                "response.create",
                "logout_request.create",
                "metadata.describe",
                "metadata.sign",
                "descriptor.sign",
            ],
        )

    def test_check_and_its_refusals(self):
        workspace = Workspace()
        code, output, error = run("feed", "check", *workspace.feed_options())
        self.assertEqual(code, 0, error)
        self.assertIn("feed sources", output)
        for options, path in [
            (["--metadata-dir", "/tmp"], "metadata.dir"),
            (["--metadata-trust", "source"], "metadata.trust"),
            (["--active-keys", key_directory(key("main").path)], "active_keys"),
            (["--publisher-key", workspace.publisher.path], "publisher.key"),
            (["--response-signing", "both"], "response.signing"),
            (["--limits-signatures", "8"], "limits.signatures"),
            (["--mdrpi-publisher", "https://mdq.example.org/"], "mdrpi.publisher"),
        ]:
            with self.subTest(path=path):
                code, output, error = run(
                    "feed", "check", *workspace.feed_options(), *options
                )
                self.assertEqual((code, output), (2, ""))
                self.assertIn(f"the setting {path} is not for the feed mode", error)
        # The mode needs its sources, its input folder and its store.
        code, output, error = run(
            "feed",
            "check",
            "--feed-input-dir",
            workspace.input,
            "--store-dir",
            workspace.cas,
        )
        self.assertEqual((code, output), (2, ""))
        self.assertIn("feed.sources", error)
        # A store that other users can write is a start error.
        os.chmod(workspace.cas, 0o777)
        try:
            code, output, error = run("feed", "check", *workspace.feed_options())
        finally:
            os.chmod(workspace.cas, 0o755)
        self.assertEqual((code, output), (2, ""))
        self.assertIn("store", error)

    def check_pins(self, workspace, *certificates):
        """`feed check` with the pinned certificates of the source FEED."""
        workspace.sources[FEED] = {
            **signature_source(),
            "certificates": list(certificates),
        }
        return run("feed", "check", *workspace.feed_options())

    def certificates_folder(self, workspace):
        """A certificate folder of the workspace with the file signer.pem."""
        workspace.certificates = os.path.join(workspace.root, "certificates")
        os.makedirs(workspace.certificates)
        shutil.copy(
            certificate_path("feed-signer"),
            os.path.join(workspace.certificates, "signer.pem"),
        )

    def test_a_pinned_certificate_has_a_fingerprint_and_a_file(self):
        """The two forms of a fingerprint in each case, and a path that is relative to
        the certificate folder or absolute and beneath it."""
        workspace = Workspace()
        self.certificates_folder(workspace)
        digits = fingerprint("feed-signer")
        pairs = ":".join(digits[i : i + 2] for i in range(0, 64, 2))
        absolute = os.path.join(workspace.certificates, "signer.pem")
        for sha256, path in [
            (digits, "signer.pem"),
            (digits.upper(), "signer.pem"),
            (pairs, "signer.pem"),
            (pairs.upper(), "./signer.pem"),
            (digits, absolute),
        ]:
            with self.subTest(sha256=sha256, path=path):
                code, output, error = self.check_pins(
                    workspace, {"sha256": sha256, "path": path}
                )
                self.assertEqual(code, 0, error)

    def test_a_fingerprint_of_another_form_refuses_the_start(self):
        workspace = Workspace()
        self.certificates_folder(workspace)
        digits = fingerprint("feed-signer")
        sha1 = hashlib.sha1(base64.b64decode(key("feed-signer").certificate))
        for name, sha256 in [
            ("SHA-1", sha1.hexdigest()),
            ("SHA-1 with colons", ":".join(f"{byte:02X}" for byte in sha1.digest())),
            ("63 digits", digits[:63]),
            ("65 digits", digits + "0"),
            ("not hexadecimal", "g" + digits[1:]),
            ("a prefix", "sha256:" + digits),
            ("spaces", " ".join(digits[i : i + 2] for i in range(0, 64, 2))),
            ("a colon at the end", digits + ":"),
            ("colons at some pairs", digits[:2] + ":" + digits[2:]),
            ("empty", ""),
        ]:
            with self.subTest(name=name):
                code, output, error = self.check_pins(
                    workspace, {"sha256": sha256, "path": "signer.pem"}
                )
                self.assertEqual((code, output), (2, ""))
                self.assertIn(
                    "64 hexadecimal digits, or 32 pairs of digits with a colon", error
                )
                self.assertIn("A SHA-1 fingerprint is not accepted", error)

    def test_a_pinned_certificate_of_another_shape_refuses_the_start(self):
        workspace = Workspace()
        self.certificates_folder(workspace)
        digits = fingerprint("feed-signer")
        for name, certificate in [
            ("a path alone, the form before", "signer.pem"),
            ("no path", {"sha256": digits}),
            ("no fingerprint", {"path": "signer.pem"}),
            ("an empty path", {"sha256": digits, "path": ""}),
            ("a number", {"sha256": 5, "path": "signer.pem"}),
            ("one more member", {"sha256": digits, "path": "signer.pem", "use": "x"}),
        ]:
            with self.subTest(name=name):
                code, output, error = self.check_pins(workspace, certificate)
                self.assertEqual((code, output), (2, ""))
                self.assertIn("certificates", error)

    def test_a_different_certificate_in_the_file_refuses_the_start(self):
        """The fingerprint states the certificate: a file with another certificate does
        not replace it."""
        workspace = Workspace()
        self.certificates_folder(workspace)
        shutil.copy(
            certificate_path("publisher"),
            os.path.join(workspace.certificates, "signer.pem"),
        )
        code, output, error = self.check_pins(
            workspace, pinned("feed-signer", "signer.pem")
        )
        self.assertEqual((code, output), (2, ""))
        self.assertIn("a different SHA-256 fingerprint", error)
        self.assertIn(fingerprint("publisher"), error)
        self.assertIn(fingerprint("feed-signer"), error)

    def test_an_absent_certificate_file_refuses_the_start(self):
        workspace = Workspace()
        self.certificates_folder(workspace)
        code, output, error = self.check_pins(
            workspace, pinned("feed-signer", "missing.pem")
        )
        self.assertEqual((code, output), (2, ""))
        self.assertIn(
            "missing.pem of the feed source " + FEED + " does not exist", error
        )
        with open(os.path.join(workspace.certificates, "empty.pem"), "w"):
            pass
        code, output, error = self.check_pins(
            workspace, pinned("feed-signer", "empty.pem")
        )
        self.assertEqual((code, output), (2, ""))
        self.assertIn("is not one PEM certificate", error)

    def test_a_certificate_file_outside_the_folder_refuses_the_start(self):
        """The file is beneath the folder of --feed-certificates-dir after the symbolic
        links: an absolute path, a path with `..` and a link that leave the folder
        refuse the start, also with the correct fingerprint."""
        workspace = Workspace()
        self.certificates_folder(workspace)
        outside = os.path.join(workspace.root, "outside.pem")
        shutil.copy(certificate_path("feed-signer"), outside)
        os.symlink(outside, os.path.join(workspace.certificates, "link.pem"))
        os.symlink("signer.pem", os.path.join(workspace.certificates, "inside.pem"))
        for path in [outside, "../outside.pem", "link.pem", "sub/../../outside.pem"]:
            with self.subTest(path=path):
                code, output, error = self.check_pins(
                    workspace, pinned("feed-signer", path)
                )
                self.assertEqual((code, output), (2, ""))
                self.assertIn(
                    "is not beneath the folder of --feed-certificates-dir", error
                )
        # A link that stays in the folder is the file of its target.
        code, output, error = self.check_pins(
            workspace, pinned("feed-signer", "inside.pem")
        )
        self.assertEqual(code, 0, error)

    def test_the_certificate_folder_is_necessary_for_a_pinned_certificate(self):
        workspace = Workspace()
        options = workspace.feed_options()
        index = options.index("--feed-certificates-dir")
        del options[index : index + 2]
        code, output, error = run("feed", "check", *options)
        self.assertEqual((code, output), (2, ""))
        self.assertIn("--feed-certificates-dir is necessary", error)
        # A source of the mode configured pins no certificate.
        workspace.sources = {FEED: configured_source()}
        options = workspace.feed_options()
        del options[index : index + 2]
        code, output, error = run("feed", "check", *options)
        self.assertEqual(code, 0, error)
        # A folder that does not exist is a start error.
        workspace.sources = {FEED: signature_source()}
        workspace.certificates = os.path.join(workspace.root, "no-such-folder")
        code, output, error = run("feed", "check", *workspace.feed_options())
        self.assertEqual((code, output), (2, ""))

    def test_the_validity_of_a_pinned_certificate_is_not_checked(self):
        """The operator pins the certificate: its dates do not refuse the start, and
        process.describe gives its end date."""
        workspace = Workspace()
        self.certificates_folder(workspace)
        old = os.path.join(workspace.certificates, "old.pem")
        subprocess.run(
            [
                "openssl",
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-subj",
                "/CN=old",
                "-keyout",
                os.path.join(workspace.root, "old.key"),
                "-out",
                old,
                "-not_before",
                "20200101000000Z",
                "-not_after",
                "20210101000000Z",
            ],
            check=True,
            capture_output=True,
        )
        with open(old) as file:
            body = "".join(file.read().splitlines()[1:-1])
        digits = hashlib.sha256(base64.b64decode(body)).hexdigest()
        workspace.sources[FEED] = {
            **signature_source(),
            "certificates": [{"sha256": digits, "path": "old.pem"}],
        }
        code, responses, log = rpc(
            workspace.feed_command(), [request("process.describe", None)]
        )
        self.assertEqual(code, 0, log)
        (source,) = [s for s in responses[0]["result"]["sources"] if s["url"] == FEED]
        self.assertEqual(
            source["certificates"],
            [{"sha256": digits, "not_after": "2021-01-01T00:00:00Z"}],
        )

    def test_the_settings_file_names_no_folder(self):
        """feed.input_dir, feed.certificates_dir and store.dir are only options."""
        workspace = Workspace()
        for members, option in [
            (
                {"feed": {"sources": workspace.sources, "input_dir": workspace.input}},
                "--feed-input-dir",
            ),
            (
                {"feed": {"sources": workspace.sources, "certificates_dir": DIRECTORY}},
                "--feed-certificates-dir",
            ),
            ({"store": {"dir": workspace.cas}}, "--store-dir"),
            ({"sandbox": "off"}, "--sandbox"),
        ]:
            with self.subTest(option=option):
                path = workspace.settings("with-path.json", **members)
                options = workspace.feed_options()
                options[options.index("--settings") + 1] = path
                code, output, error = run("feed", "check", *options)
                self.assertEqual((code, output), (2, ""))
                self.assertIn("is only a command line option: " + option, error)

    def test_help_has_only_the_settings_of_the_mode(self):
        help_options(
            self,
            ("feed", "jsonrpc", "--help"),
            [
                "--feed-input-dir",
                "--store-dir",
                "--limits-namespace-uri-bytes",
                "--process-max-requests",
            ],
            [
                "--metadata-dir",
                "--metadata-trust",
                "--descriptor",
                "--active-keys",
                "--publisher-key",
                "--mdrpi-publisher",
                "--limits-signatures",
            ],
        )

    def test_feed_verify_writes_the_cas_bundle(self):
        workspace = Workspace()
        body = signed(feed([entity("https://idp.example.org/idp")]))
        params = feed_params(workspace.write_body(body))
        code, responses, log = rpc(
            workspace.feed_command(), [request("feed.verify", params)]
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        self.assertEqual(
            schema.problems(result, schema.result_schema("feed.verify")), []
        )
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["descriptor_count"], 1)
        self.assertEqual(result["body_sha256"], hashlib.sha256(body).hexdigest())
        bundle = os.path.join(workspace.cas, result["out"])
        for name in ["verified.json", "descriptors.jsonl", "logos.jsonl"]:
            self.assertTrue(os.path.isfile(os.path.join(bundle, name)))
        with open(os.path.join(bundle, "descriptors.jsonl")) as file:
            line = json.loads(file.readline())
        self.assertEqual(line["entity_id"], "https://idp.example.org/idp")
        self.assertEqual(line["roles"], ["idp"])
        self.assertRegex(line["sha256"], "^[0-9a-f]{64}$")
        descriptor_xml = os.path.join(bundle, "descriptors", line["sha256"] + ".xml")
        descriptor_json = os.path.join(bundle, "descriptors", line["sha256"] + ".json")
        with open(descriptor_xml, "rb") as file:
            self.assertEqual(hashlib.sha256(file.read()).hexdigest(), line["sha256"])
        with open(descriptor_json) as file:
            facts = json.load(file)
        check_facts(self, facts)
        self.assertEqual(facts["version"], 2)
        self.assertEqual(facts["protocol"], "saml")
        self.assertEqual(facts["entity_id"], line["entity_id"])
        with open(os.path.join(bundle, "verified.json")) as file:
            verified = json.load(file)
        self.assertEqual(verified["url"], FEED)
        self.assertEqual(verified["body_sha256"], result["body_sha256"])
        with open(os.path.join(bundle, "verified.json"), "rb") as file:
            verified_sha256 = hashlib.sha256(file.read()).hexdigest()
        self.assertEqual(result["verified_sha256"], verified_sha256)
        # No stage directory is left in the store.
        self.assertEqual(sorted(os.listdir(workspace.cas)), ["feeds"])
        # A second call reuses the content-addressed path.
        code, responses, log = rpc(
            workspace.feed_command(), [request("feed.verify", params)]
        )
        self.assertEqual(code, 0, log)
        self.assertEqual(responses[0]["result"], result)

    def test_a_descriptor_with_a_fault_is_skipped_with_a_line(self):
        # One descriptor with a fault does not stop the feed, and no descriptor leaves
        # the bundle with no line: the host decides what it does for the entity.
        def bad(name, old, new):
            text = entity(f"https://{name}.example.org/idp")
            self.assertIn(old, text)
            return text.replace(old, new, 1)

        good = entity("https://good.example.org/idp")
        location = re.search(r' Location="[^"]*"', good).group(0)
        certificate = re.search(
            r"<ds:X509Certificate>[^<]*</ds:X509Certificate>", good
        ).group(0)
        entities = [
            entity("https://a.example.org/idp"),
            bad("endpoint", location, ""),
            bad(
                "certificate",
                certificate,
                "<ds:X509Certificate>AAAA</ds:X509Certificate>",
            ),
            bad("saml1", "urn:oasis:names:tc:SAML:2.0:protocol", "urn:x"),
            bad("none", ' entityID="https://none.example.org/idp"', ""),
            entity("https://time.example.org/idp", attributes=' validUntil="soon"'),
            entity("https://c.example.org/idp"),
        ]
        workspace = Workspace()
        body = signed(feed(entities))
        code, responses, log = rpc(
            workspace.feed_command(),
            [request("feed.verify", feed_params(workspace.write_body(body)))],
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        self.assertEqual(
            schema.problems(result, schema.result_schema("feed.verify")), []
        )
        self.assertEqual((result["descriptor_count"], result["skipped_count"]), (2, 5))
        bundle = os.path.join(workspace.cas, result["out"])
        with open(os.path.join(bundle, "skipped.jsonl"), "rb") as file:
            skipped_bytes = file.read()
        lines = [json.loads(line) for line in skipped_bytes.splitlines()]
        self.assertEqual(
            [(line["entity_id"], line["reason"]) for line in lines],
            [
                ("https://endpoint.example.org/idp", "endpoint"),
                ("https://certificate.example.org/idp", "certificate"),
                ("https://saml1.example.org/idp", "no_role"),
                (None, "no_entity_id"),
                ("https://time.example.org/idp", "valid_until"),
            ],
        )
        for line in lines:
            self.assertEqual(sorted(line), ["entity_id", "message", "reason"])
            self.assertTrue(line["message"])
        with open(os.path.join(bundle, "verified.json")) as file:
            verified = json.load(file)
        self.assertEqual(
            verified["skipped"],
            {
                "certificate": 1,
                "endpoint": 1,
                "no_entity_id": 1,
                "no_role": 1,
                "valid_until": 1,
            },
        )
        self.assertEqual(
            verified["skipped_sha256"], hashlib.sha256(skipped_bytes).hexdigest()
        )
        # The bundle has the two good descriptors, and no file of a skipped one.
        with open(os.path.join(bundle, "descriptors.jsonl")) as file:
            descriptors = [json.loads(line) for line in file]
        self.assertEqual(
            [line["entity_id"] for line in descriptors],
            ["https://a.example.org/idp", "https://c.example.org/idp"],
        )
        self.assertEqual(
            sorted(os.listdir(os.path.join(bundle, "descriptors"))),
            sorted(
                line["sha256"] + suffix
                for line in descriptors
                for suffix in (".json", ".xml")
            ),
        )

    def test_a_descriptor_with_an_endpoint_that_is_not_a_web_url_is_skipped(self):
        # The rule of section 9.6 for peer metadata: the entity is skipped, and the
        # other entities of the feed are in the bundle.
        good = entity("https://bad.example.org/idp")
        location = re.search(r' Location="[^"]*"', good).group(0)
        workspace = Workspace()
        body = signed(
            feed(
                [
                    entity("https://a.example.org/idp"),
                    good.replace(location, ' Location="javascript:alert(1)"', 1),
                ]
            )
        )
        code, responses, log = rpc(
            workspace.feed_command(),
            [request("feed.verify", feed_params(workspace.write_body(body)))],
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        self.assertEqual((result["descriptor_count"], result["skipped_count"]), (1, 1))
        with open(os.path.join(workspace.cas, result["out"], "skipped.jsonl")) as file:
            line = json.loads(file.read())
        self.assertEqual(
            (line["entity_id"], line["reason"]),
            ("https://bad.example.org/idp", "endpoint"),
        )
        self.assertIn("Location", line["message"])

    def test_a_feed_with_no_fault_has_an_empty_skipped_file(self):
        workspace = Workspace()
        body = signed(feed([entity("https://idp.example.org/idp")]))
        code, responses, log = rpc(
            workspace.feed_command(),
            [request("feed.verify", feed_params(workspace.write_body(body)))],
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        self.assertEqual(result["skipped_count"], 0)
        bundle = os.path.join(workspace.cas, result["out"])
        self.assertEqual(os.path.getsize(os.path.join(bundle, "skipped.jsonl")), 0)
        with open(os.path.join(bundle, "verified.json")) as file:
            verified = json.load(file)
        self.assertEqual(verified["skipped"], {})
        self.assertEqual(verified["skipped_sha256"], hashlib.sha256(b"").hexdigest())

    def test_a_descriptor_inherits_the_validity_of_the_feed(self):
        workspace = Workspace()
        feed_end = utc(2 * 86400)
        body = signed(
            feed([entity("https://idp.example.org/idp")], valid_until=feed_end)
        )
        code, responses, log = rpc(
            workspace.feed_command(),
            [request("feed.verify", feed_params(workspace.write_body(body)))],
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        bundle = os.path.join(workspace.cas, result["out"])
        with open(os.path.join(bundle, "descriptors.jsonl")) as file:
            line = json.loads(file.readline())
        xml = ElementTree.parse(
            os.path.join(bundle, "descriptors", line["sha256"] + ".xml")
        ).getroot()
        self.assertEqual(xml.get("validUntil"), feed_end)

    def test_the_source_map_gives_the_trust_of_each_url(self):
        """The request names a source of the settings; its trust gives the verify key."""
        workspace = Workspace()
        workspace.sources[OTHER] = configured_source()
        body = feed([entity("https://idp.example.org/idp")]).encode()
        name = workspace.write_body(body)
        code, responses, log = rpc(
            workspace.feed_command(),
            [
                request("feed.verify", feed_params(name, url=OTHER), 1),
                request("feed.verify", feed_params(name, url=FEED), 2),
            ],
        )
        self.assertEqual(code, 0, log)
        # The configured source accepts the unsigned body; the signature source refuses it.
        self.assertIn("result", responses[0], responses[0])
        self.assertEqual(responses[1]["error"]["code"], -32003, responses[1])
        signed_name = workspace.write_body(signed(body.decode()), "signed.xml")
        code, more, log = rpc(
            workspace.feed_command(),
            [
                request("feed.verify", feed_params(signed_name, url=FEED), 1),
                request("feed.verify", feed_params(signed_name, url=OTHER), 2),
            ],
        )
        self.assertEqual(code, 0, log)
        first, second = more[0]["result"], more[1]["result"]
        self.assertEqual(first["body_sha256"], second["body_sha256"])
        self.assertNotEqual(first["verify_key"], second["verify_key"])

    def test_feed_verify_configured_trust_has_no_clock(self):
        workspace = Workspace()
        workspace.sources = {FEED: configured_source()}
        body = feed(
            [
                entity(
                    "https://idp.example.org/idp",
                    attributes=' validUntil="2000-01-01T00:00:00Z"',
                )
            ],
            valid_until="2000-01-01T00:00:00Z",
        ).encode()
        code, responses, log = rpc(
            workspace.feed_command(),
            [request("feed.verify", feed_params(workspace.write_body(body)))],
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        self.assertEqual(result["feed_valid_until"], "2000-01-01T00:00:00Z")
        self.assertEqual(result["descriptor_count"], 1)

    def test_feed_verify_requires_valid_until_when_configured_so(self):
        workspace = Workspace()
        workspace.sources = {FEED: configured_source(require_valid_until=True)}
        root = ElementTree.fromstring(
            feed([entity("https://idp.example.org/idp")]).encode()
        )
        root.attrib.pop("validUntil", None)
        name = workspace.write_body(ElementTree.tostring(root))
        code, responses, log = rpc(
            workspace.feed_command(), [request("feed.verify", feed_params(name))]
        )
        self.assertEqual(code, 0, log)
        self.assertEqual(responses[0]["error"]["code"], -32002)
        self.assertFalse(os.path.exists(os.path.join(workspace.cas, "feeds")))

    def test_feed_verify_refusal_writes_no_bundle(self):
        workspace = Workspace()
        body = feed([entity("https://idp.example.org/idp")]).encode()
        code, responses, log = rpc(
            workspace.feed_command(),
            [request("feed.verify", feed_params(workspace.write_body(body)))],
        )
        self.assertEqual(code, 0, log)
        self.assertEqual(responses[0]["error"]["code"], -32003)
        self.assertEqual(os.listdir(workspace.cas), [])

    def test_feed_verify_parameter_checks(self):
        workspace = Workspace()
        workspace.write_body(b"<x/>")
        base = feed_params()
        cases = [
            (
                "absolute input",
                {**base, "input": os.path.join(workspace.input, "feed.xml")},
                "wrong_type",
            ),
            ("parent input", {**base, "input": "../feed.xml"}, "wrong_type"),
            ("traversal", {**base, "input": "a/../../feed.xml"}, "wrong_type"),
            ("dot component", {**base, "input": "./feed.xml"}, "wrong_type"),
            (
                "not a source URL",
                {**base, "url": "ftp://feed.example.org/"},
                "wrong_type",
            ),
            (
                "a source URL with the control character U+007F",
                {**base, "url": FEED + "\x7f"},
                "wrong_type",
            ),
            (
                "a URL that the settings do not name",
                {**base, "url": OTHER},
                "not_permitted",
            ),
            ("trust data", {**base, "source": {"url": FEED}}, "unknown_parameter"),
            (
                "trust member",
                {**base, "trust": configured_source()},
                "unknown_parameter",
            ),
            ("an output path", {**base, "out_dir": workspace.cas}, "unknown_parameter"),
            ("wrong version", {**base, "version": 2}, "out_of_range"),
            (
                "missing input",
                {k: v for k, v in base.items() if k != "input"},
                "missing_parameter",
            ),
            (
                "missing url",
                {k: v for k, v in base.items() if k != "url"},
                "missing_parameter",
            ),
        ]
        for name, params, detail in cases:
            with self.subTest(name=name):
                code, responses, log = rpc(
                    workspace.feed_command(), [request("feed.verify", params)]
                )
                self.assertEqual(code, 0, log)
                self.assertEqual(responses[0]["error"]["code"], -32602, responses[0])
                self.assertEqual(responses[0]["error"]["data"]["detail"], detail)

    def test_the_input_folder_is_locked(self):
        """A name that leaves the input folder by a symbolic link is not read."""
        workspace = Workspace()
        body = feed([entity("https://idp.example.org/idp")]).encode()
        outside = os.path.join(workspace.root, "outside.xml")
        with open(outside, "wb") as file:
            file.write(body)
        os.symlink(outside, os.path.join(workspace.input, "link.xml"))
        os.symlink(workspace.root, os.path.join(workspace.input, "up"))
        workspace.sources = {FEED: configured_source()}
        for name in ["link.xml", "up/outside.xml", "missing.xml"]:
            with self.subTest(name=name):
                code, responses, log = rpc(
                    workspace.feed_command(),
                    [request("feed.verify", feed_params(name))],
                )
                self.assertEqual(code, 0, log)
                self.assertEqual(responses[0]["error"]["code"], -32603, responses[0])
                self.assertEqual(responses[0]["error"]["data"]["detail"], "read")
        self.assertEqual(os.listdir(workspace.cas), [])

    def test_max_requests(self):
        workspace = Workspace()
        code, responses, log = rpc(
            workspace.feed_command("--process-max-requests", "1"),
            [
                request("process.describe", None, 1),
                request("process.describe", None, 2),
            ],
        )
        self.assertEqual(code, 0, log)
        self.assertEqual(len(responses), 1)


class PublishModeTest(unittest.TestCase):
    def verify_feed(self, workspace, body):
        code, responses, log = rpc(
            workspace.feed_command(),
            [request("feed.verify", feed_params(workspace.write_body(body)))],
        )
        self.assertEqual(code, 0, log)
        self.assertIn("result", responses[0], responses[0])
        return responses[0]["result"]

    def descriptor_sha256(self, workspace, verified):
        bundle = os.path.join(workspace.cas, verified["out"])
        with open(os.path.join(bundle, "descriptors.jsonl")) as file:
            return json.loads(file.readline())["sha256"]

    def descriptor_path(self, workspace, verified, descriptor_sha256):
        return os.path.join(
            workspace.cas, verified["out"], "descriptors", descriptor_sha256 + ".xml"
        )

    def sign_params(self, verified, descriptor_sha256, **changes):
        params = {
            "version": 1,
            "body_sha256": verified["body_sha256"],
            "verify_key": verified["verify_key"],
            "descriptor_sha256": descriptor_sha256,
            "now": utc(0),
        }
        params.update(changes)
        return params

    def prepared(self, body=None, valid_until=None):
        workspace = Workspace()
        if body is None:
            body = signed(
                feed([entity("https://idp.example.org/idp")], valid_until=valid_until)
            )
        verified = self.verify_feed(workspace, body)
        return workspace, verified, self.descriptor_sha256(workspace, verified)

    def sign(self, workspace, params, publisher=None, *options):
        code, responses, log = rpc(
            workspace.publish_command(publisher, *options),
            [request("descriptor.sign", params)],
        )
        self.assertEqual(code, 0, log)
        return responses[0]

    def test_mode_methods_and_describe(self):
        workspace = Workspace()
        code, responses, log = rpc(
            workspace.publish_command(
                None,
                "--mdrpi-publisher",
                "https://mdq.example.org/",
                "--assets-base-url",
                "https://mdq.example.org/logos/",
            ),
            [request("process.describe", None), request("rpc.discover", None)],
        )
        self.assertEqual(code, 0, log)
        info = responses[0]["result"]
        self.assertEqual(info["mode"], "publish")
        self.assertIs(info["sandbox"]["system_calls"], True)
        self.assertIsInstance(info["sandbox"]["files"], bool)
        for member in ["entity", "metadata_dir", "sources", "input_dir", "profile"]:
            self.assertNotIn(member, info)
        self.assertEqual(info["store_dir"], os.path.realpath(workspace.cas))
        self.assertTrue(info["publisher"]["has_key"])
        self.assertEqual(info["mdrpi_publisher"], "https://mdq.example.org/")
        self.assertEqual(info["assets_base_url"], "https://mdq.example.org/logos/")
        self.assertEqual(info["max_validity_seconds"], MAX_VALIDITY)
        self.assertEqual(
            set(info["limits"]),
            {
                "request_bytes",
                "response_bytes",
                "metadata_bytes",
                "elements",
                "attributes",
                "namespaces",
                "namespace_uri_bytes",
                "namespace_prefix_bytes",
                "inclusive_prefixes",
            },
        )
        self.assertEqual(
            set(info["methods"]),
            {"rpc.discover", "process.describe", "descriptor.sign"},
        )
        names = {method["name"] for method in responses[1]["result"]["methods"]}
        self.assertEqual(names, {"process.describe", "descriptor.sign"})
        self.assertEqual(
            schema.problems(info, schema.result_schema("process.describe")), []
        )

    def test_methods_of_other_modes_fail_before_parameter_decoding(self):
        workspace = Workspace()
        foreign_methods_refused(
            self,
            workspace.publish_command(),
            [
                "response.verify",
                "authn_request.create",
                "response.create",
                "logout_request.create",
                "metadata.describe",
                "metadata.sign",
                "feed.verify",
            ],
        )

    def test_publish_check_and_self_test(self):
        workspace = Workspace()
        options = workspace.publish_command()[2:]
        code, output, error = run("publish", "check", *options)
        self.assertEqual(code, 0, error)
        other = key("publisher-other", "ec:P-256")
        mismatched = [*options]
        mismatched[3] = other.path.replace(".key", ".crt")
        code, output, error = run("publish", "check", *mismatched)
        self.assertEqual(code, 2)
        self.assertIn("not the key of the publisher certificate", error)
        code, output, error = run("publish", "self-test", *options)
        self.assertEqual(code, 0, error)
        self.assertIn("self-test passed", output)
        for extra, path in [
            (["--active-keys", key_directory(workspace.publisher.path)], "active_keys"),
            (["--metadata-dir", "/tmp"], "metadata.dir"),
            (["--feed-input-dir", "/tmp"], "feed.input_dir"),
        ]:
            with self.subTest(path=path):
                code, output, error = run("publish", "check", *options, *extra)
                self.assertEqual(code, 2)
                self.assertIn(f"the setting {path} is not for the publish mode", error)
        # The maximum validity is necessary, and has a range.
        code, output, error = run("publish", "check", *options[:-2])
        self.assertEqual(code, 2)
        self.assertIn("--publish-max-validity-seconds", error)
        code, output, error = run("publish", "check", *options[:-1], "60")
        self.assertEqual(code, 2)
        # The base URL of the logos ends with "/".
        code, output, error = run(
            "publish",
            "check",
            *options,
            "--assets-base-url",
            "https://mdq.example.org/logos",
        )
        self.assertEqual(code, 2)
        self.assertIn("assets_base_url", error)

    def test_help_has_only_the_settings_of_the_mode(self):
        help_options(
            self,
            ("help", "publish", "jsonrpc"),
            [
                "--publisher-key",
                "--publisher-certificate",
                "--store-dir",
                "--mdrpi-publisher",
                "--assets-base-url",
                "--publish-max-validity-seconds",
                "--process-max-requests",
            ],
            ["--active-keys", "--descriptor", "--metadata-dir", "--feed-input-dir"],
        )

    def test_descriptor_sign_writes_bundle_and_result(self):
        workspace, verified, descriptor = self.prepared()
        response = self.sign(workspace, self.sign_params(verified, descriptor))
        result = response["result"]
        self.assertEqual(
            schema.problems(result, schema.result_schema("descriptor.sign")), []
        )
        self.assertEqual(result["descriptor_sha256"], descriptor)
        bundle = os.path.join(workspace.cas, result["out"])
        signed_path = os.path.join(bundle, "signed.xml")
        result_path = os.path.join(bundle, "result.json")
        with open(result_path) as file:
            sidecar = json.load(file)
        self.assertEqual(sidecar["signed_sha256"], result["signed_sha256"])
        self.assertEqual(sidecar["valid_until"], result["valid_until"])
        self.assertEqual(sidecar["certificate_sha256"], result["certificate_sha256"])
        check_facts(self, sidecar["facts"])
        self.assertEqual(sidecar["facts"]["protocol"], "saml")
        self.assertEqual(sidecar["facts"]["entity_id"], "https://idp.example.org/idp")
        self.assertEqual(sidecar["facts"]["idp"]["conforms_to"], ["saml2int"])
        self.assertEqual(sidecar["logos"], [])
        self.assertIsNone(sidecar["removed_publication"])
        with open(result_path, "rb") as file:
            self.assertEqual(
                result["result_sha256"], hashlib.sha256(file.read()).hexdigest()
            )
        xml = ElementTree.parse(signed_path).getroot()
        self.assertEqual(xml.tag, f"{{{MD}}}EntityDescriptor")
        self.assertEqual(xml.get("validUntil"), result["valid_until"])
        method = xml.find(
            f"{{{DS}}}Signature/{{{DS}}}SignedInfo/{{{DS}}}SignatureMethod"
        )
        self.assertEqual(method.get("Algorithm"), SIGNATURE_METHODS["rsa-sha256"])
        claim = xml.find(
            f".//{{{MD}}}IDPSSODescriptor/{{{MD}}}Extensions/"
            f"{{urn:saml-glovebox:metadata:1}}ConformsTo"
        )
        self.assertEqual(claim.get("version"), "1")
        values = [
            item.text for item in claim.findall("{urn:saml-glovebox:metadata:1}Profile")
        ]
        self.assertEqual(values, ["saml2int"])

    def test_the_output_of_sign_metadata_can_be_in_a_feed(self):
        # InclusiveNamespaces of its signature declares a default namespace.
        own = Signed(rich_sp(), ["rsa:3072"] * 3)
        result = own.sign()
        self.assertEqual(result.returncode, 0, result.stderr)
        metadata = own.xml().partition("?>")[2].strip()
        declaration = '<InclusiveNamespaces xmlns="http://www.w3.org/2001/10/xml-exc'
        self.assertIn(declaration, metadata)
        workspace, verified, descriptor = self.prepared(signed(feed([metadata])))
        self.assertEqual(
            (verified["descriptor_count"], verified["skipped_count"]), (1, 0)
        )
        with open(self.descriptor_path(workspace, verified, descriptor)) as file:
            self.assertIn(declaration, file.read())
        publisher = key("publisher-rsa-3072", "rsa:3072")
        response = self.sign(
            workspace, self.sign_params(verified, descriptor), publisher
        )
        self.assertIn("result", response)

    def test_a_type_whose_prefix_the_feed_declares(self):
        # Only the value of xsi:type uses the prefix `xs`. The attribute stays in the facts
        # of the bundle and in those of the signed file, which verifies with signed trust.
        attribute = (
            '<mdattr:EntityAttributes xmlns:mdattr="urn:oasis:names:tc:SAML:metadata:'
            'attribute"><saml:Attribute xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"'
            ' Name="urn:x"><saml:AttributeValue xmlns:xsi="http://www.w3.org/2001/'
            'XMLSchema-instance" xsi:type="xs:string">v</saml:AttributeValue>'
            "</saml:Attribute></mdattr:EntityAttributes>"
        )
        text = feed([entity("https://idp.example.org/idp", extensions=attribute)])
        declaration = ' xmlns:xs="http://www.w3.org/2001/XMLSchema"'
        root = "<md:EntitiesDescriptor"
        text = text.replace(root, root + declaration, 1)
        workspace, verified, descriptor = self.prepared(signed(text))
        path = self.descriptor_path(workspace, verified, descriptor)
        with open(path) as file:
            self.assertEqual(file.read().count(declaration), 1)
        with open(path.removesuffix(".xml") + ".json") as file:
            facts = json.load(file)
        value = {
            "type": "typed_text",
            "xsi_type": {
                "namespace": "http://www.w3.org/2001/XMLSchema",
                "name": "string",
            },
            "text": "v",
        }
        expected = [{"name": "urn:x", "values": [value]}]
        self.assertEqual(facts["entity_attributes"], expected)
        response = self.sign(workspace, self.sign_params(verified, descriptor))
        out = os.path.join(workspace.cas, response["result"]["out"])
        with open(os.path.join(out, "result.json")) as file:
            self.assertEqual(json.load(file)["facts"]["entity_attributes"], expected)
        with open(os.path.join(out, "signed.xml")) as file:
            self.assertEqual(file.read().count(declaration), 1)

    def test_the_facts_of_each_member_agree_with_the_schema(self):
        for role, value, algorithms in [
            ("sp", rich_sp(), ["rsa:3072"] * 3),
            ("idp", rich_idp(), EXAMPLE_KEYS[("eidas", "idp")][0]),
        ]:
            with self.subTest(role=role):
                body = signed(feed([rich_entity(value, algorithms)]))
                workspace, verified, descriptor = self.prepared(body)
                path = self.descriptor_path(workspace, verified, descriptor)
                with open(path.removesuffix(".xml") + ".json") as file:
                    facts = json.load(file)
                check_facts(self, facts)
                self.assertEqual(facts["entity_id"], value["entity_id"])
                # The facts have each member of the descriptor that the schema has: the
                # check does not pass because the encoder left them out.
                definition = schema.ENTITY_SCHEMA["definitions"][role]["properties"]
                self.assertLessEqual(set(value) & set(definition), set(facts[role]))
                members = set(value) & set(schema.ENTITY_SCHEMA["properties"])
                self.assertLessEqual(members - {"conforms_to"}, set(facts))
                # The keys of the entity are strong, thus it has the eidas claim, and the
                # publisher needs a key that can make an RSA-PSS signature.
                # The key is made first: its certificate must be valid at the time `now`.
                publisher = key("publisher-rsa-3072", "rsa:3072")
                params = self.sign_params(verified, descriptor)
                response = self.sign(workspace, params, publisher)
                self.assertIn("result", response)
                out = response["result"]["out"]
                with open(os.path.join(workspace.cas, out, "result.json")) as file:
                    check_facts(self, json.load(file)["facts"])

    def test_the_signature_method_comes_from_the_key(self):
        """The table of section 13.4.3: an EC key signs with ECDSA-SHA256; the request
        names no signature method."""
        workspace, verified, descriptor = self.prepared()
        ec = key("publisher-ec", "ec:P-256")
        response = self.sign(workspace, self.sign_params(verified, descriptor), ec)
        result = response["result"]
        xml = ElementTree.parse(
            os.path.join(workspace.cas, result["out"], "signed.xml")
        )
        method = xml.getroot().find(
            f"{{{DS}}}Signature/{{{DS}}}SignedInfo/{{{DS}}}SignatureMethod"
        )
        self.assertEqual(method.get("Algorithm"), SIGNATURE_METHODS["ecdsa-sha256"])
        response = self.sign(
            workspace,
            self.sign_params(verified, descriptor, signature_method="rsa-sha256"),
        )
        self.assertEqual(response["error"]["data"]["detail"], "unknown_parameter")

    def test_conformance_claim_replaces_an_old_claim(self):
        workspace, verified, descriptor = self.prepared()
        with open(self.descriptor_path(workspace, verified, descriptor)) as file:
            text = file.read()
        old = (
            '<md:Extensions><sg:ConformsTo xmlns:sg="urn:saml-glovebox:metadata:1"'
            ' version="1"><sg:Profile>eidas</sg:Profile></sg:ConformsTo></md:Extensions>'
        )
        text = text.replace("</md:IDPSSODescriptor>", old + "</md:IDPSSODescriptor>")
        # The changed descriptor goes into the bundle under its own content address.
        changed = hashlib.sha256(text.encode()).hexdigest()
        with open(self.descriptor_path(workspace, verified, changed), "w") as file:
            file.write(text)
        response = self.sign(workspace, self.sign_params(verified, changed))
        result = response["result"]
        with open(os.path.join(workspace.cas, result["out"], "signed.xml")) as file:
            xml = file.read()
        self.assertEqual(xml.count("<sg:ConformsTo"), 1)
        self.assertNotIn(">eidas<", xml)

    def test_a_changed_descriptor_of_the_store_is_refused(self):
        workspace, verified, descriptor = self.prepared()
        path = self.descriptor_path(workspace, verified, descriptor)
        with open(path) as file:
            text = file.read()
        with open(path, "w") as file:
            file.write(text.replace("idp.example.org", "idq.example.org"))
        response = self.sign(workspace, self.sign_params(verified, descriptor))
        self.assertEqual(response["error"]["code"], -32603, response)
        self.assertEqual(response["error"]["data"]["detail"], "descriptor_hash")
        self.assertFalse(os.path.exists(os.path.join(workspace.cas, "signatures")))

    def test_valid_until_is_the_earliest_bound(self):
        # The maximum validity of the settings.
        workspace, verified, descriptor = self.prepared(valid_until=utc(20 * 86400))
        now = utc(0)
        result = self.sign(workspace, self.sign_params(verified, descriptor, now=now))[
            "result"
        ]
        self.assertGreater(result["valid_until"], utc(MAX_VALIDITY - 60))
        self.assertLessEqual(result["valid_until"], utc(MAX_VALIDITY + 60))
        # The validity of the feed, which the stored descriptor has.
        feed_end = utc(86400)
        workspace, verified, descriptor = self.prepared(valid_until=feed_end)
        result = self.sign(workspace, self.sign_params(verified, descriptor))["result"]
        self.assertEqual(result["valid_until"], feed_end)
        # The end of the publisher certificate (30 days).
        workspace, verified, descriptor = self.prepared(valid_until=utc(60 * 86400))
        code, responses, log = rpc(
            [
                *workspace.publish_command()[:-1],
                str(60 * 86400),
            ],
            [request("descriptor.sign", self.sign_params(verified, descriptor))],
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        with open(os.path.join(workspace.cas, result["out"], "result.json")) as file:
            certificate_not_after = json.load(file)["certificate_not_after"]
        self.assertEqual(result["valid_until"], certificate_not_after)

    def test_a_validity_that_is_over_is_a_condition_error(self):
        cases = [
            # (name, validUntil of the feed, now, message)
            (
                "the publisher certificate (30 days) is over",
                utc(90 * 86400),
                utc(60 * 86400),
                "the publisher certificate is not valid at now",
            ),
            (
                "the validUntil of the feed is over",
                utc(-86400),
                utc(0),
                "the effective validUntil is not after now",
            ),
        ]
        for name, valid_until, now, message in cases:
            with self.subTest(name):
                workspace, verified, descriptor = self.prepared(valid_until=valid_until)
                response = self.sign(
                    workspace, self.sign_params(verified, descriptor, now=now)
                )
                error = response["error"]
                self.assertEqual(error["message"], message)
                self.assertEqual(
                    error["data"],
                    {
                        "reason": "condition",
                        "detail": "valid_until",
                        "check": "valid_until",
                    },
                )

    def test_mdrpi_and_logos_come_from_the_settings(self):
        logo = "https://logos.example.org/logo.png"
        body = signed(feed([logo_idp("https://idp.example.org/idp", [logo])]))
        workspace, verified, descriptor = self.prepared(body)
        policy = [
            "--mdrpi-publisher",
            "https://mdq.example.org/",
            "--assets-base-url",
            "https://mdq.example.org/logos/",
        ]
        params = self.sign_params(
            verified,
            descriptor,
            publication_id="publication-1",
            creation_instant=utc(0),
        )
        result = self.sign(workspace, params, None, *policy)["result"]
        bundle = os.path.join(workspace.cas, result["out"])
        with open(os.path.join(bundle, "result.json")) as file:
            sidecar = json.load(file)
        self.assertEqual(len(sidecar["logos"]), 1)
        self.assertEqual(sidecar["logos"][0]["text"], logo)
        self.assertRegex(sidecar["logos"][0]["path"], "^[0-9a-f]{64}\\.png$")
        with open(os.path.join(bundle, "signed.xml")) as file:
            xml = file.read()
        self.assertIn("publication-1", xml)
        self.assertIn('publisher="https://mdq.example.org/"', xml)
        self.assertIn(
            "https://mdq.example.org/logos/" + sidecar["logos"][0]["path"], xml
        )
        # A different assets base URL of the settings gives a different sign inputs key.
        other = [*policy[:3], "https://mdq.example.org/other/"]
        second = self.sign(workspace, params, None, *other)["result"]
        self.assertNotEqual(second["sign_inputs_key"], result["sign_inputs_key"])

    def test_the_publisher_policy_members_follow_the_settings(self):
        """With no mdrpi.publisher the request has no MDRPI members; with it, the request
        has both."""
        workspace, verified, descriptor = self.prepared()
        response = self.sign(
            workspace,
            self.sign_params(verified, descriptor, publication_id="publication-1"),
        )
        self.assertEqual(response["error"]["code"], -32602, response)
        self.assertEqual(response["error"]["data"]["detail"], "not_permitted")
        response = self.sign(
            workspace,
            self.sign_params(verified, descriptor),
            None,
            "--mdrpi-publisher",
            "https://mdq.example.org/",
        )
        self.assertEqual(response["error"]["code"], -32602, response)
        self.assertEqual(response["error"]["data"]["detail"], "missing_parameter")
        # The policy itself is never a member of the request.
        for member, value in [
            ("mdrpi", {"publisher": "https://mdq.example.org/"}),
            ("assets_base_url", "https://mdq.example.org/logos/"),
            ("max_valid_until", utc(86400)),
            ("feed_publication", None),
            ("input", "descriptor.xml"),
            ("out_dir", workspace.cas),
        ]:
            with self.subTest(member=member):
                response = self.sign(
                    workspace, self.sign_params(verified, descriptor, **{member: value})
                )
                self.assertEqual(
                    response["error"]["data"]["detail"], "unknown_parameter"
                )
        self.assertFalse(os.path.exists(os.path.join(workspace.cas, "signatures")))

    def test_same_inputs_reuse_the_bundle(self):
        workspace, verified, descriptor = self.prepared()
        ec = key("publisher-ec", "ec:P-256")
        params = self.sign_params(verified, descriptor)
        first = self.sign(workspace, params, ec)
        second = self.sign(workspace, params, ec)
        self.assertEqual(first["result"], second["result"])

    def test_descriptor_sign_refusals_write_no_bundle(self):
        workspace, verified, descriptor = self.prepared()
        cases = [
            (
                "certificate not valid now",
                self.sign_params(verified, descriptor, now="2000-01-01T00:00:00Z"),
                -32005,
                None,
            ),
            (
                "no bundle of the body",
                self.sign_params(verified, descriptor, body_sha256="0" * 64),
                -32602,
                "missing",
            ),
            (
                "no descriptor in the bundle",
                self.sign_params(verified, "0" * 64),
                -32602,
                "missing",
            ),
            (
                "a content address that is a path",
                self.sign_params(verified, "../" + descriptor[3:]),
                -32602,
                "wrong_type",
            ),
            (
                "missing now",
                {
                    k: v
                    for k, v in self.sign_params(verified, descriptor).items()
                    if k != "now"
                },
                -32602,
                "missing_parameter",
            ),
            (
                "unknown member",
                {**self.sign_params(verified, descriptor), "extra": 1},
                -32602,
                "unknown_parameter",
            ),
        ]
        for name, params, code_value, detail in cases:
            with self.subTest(name=name):
                response = self.sign(workspace, params)
                self.assertEqual(response["error"]["code"], code_value, response)
                if detail is not None:
                    self.assertEqual(response["error"]["data"]["detail"], detail)
        self.assertFalse(os.path.exists(os.path.join(workspace.cas, "signatures")))

    def test_max_requests(self):
        workspace = Workspace()
        code, responses, log = rpc(
            workspace.publish_command(None, "--process-max-requests", "1"),
            [
                request("process.describe", None, 1),
                request("process.describe", None, 2),
            ],
        )
        self.assertEqual(code, 0, log)
        self.assertEqual(len(responses), 1)


if __name__ == "__main__":
    unittest.main()
