"""Tests of the start: the descriptor, the keys and the settings.

SPECIFICATION.md, section 13.
"""

import base64
import copy
import hashlib
import json
import os
import re
import ssl
import stat
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree

import saml
import schema
from harness import (
    BINDING_POST,
    BINDING_REDIRECT,
    DIRECTORY,
    EIDAS_ALGORITHM_SUPPORT,
    EXECUTABLE,
    EXIT_UNEXPECTED,
    Process,
    certificate_source,
    descriptor_file,
    eidas_encryption_key,
    encryption_key,
    entity_descriptor,
    idp_descriptor,
    idp_role,
    key,
    key_descriptor,
    active_keys,
    retired_keys,
    key_file_with,
    metadata_dir,
    schema_path,
    signing_and_encryption_key,
    signing_key,
    sp_descriptor,
    write_file,
)
from test_descriptor_xml import rich_idp, rich_sp


def start(*options, environment=None):
    """Starts the process with these options only. Returns (exit status, stderr, stdout)."""
    result = subprocess.run(
        [EXECUTABLE, *options],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
        env=environment,
        stdin=subprocess.DEVNULL,
    )
    return result.returncode, result.stderr, result.stdout


def mode_word(*options):
    """Returns the mode word for the descriptor in the options, or sp."""
    for index, option in enumerate(options):
        if option == "--descriptor" and index + 1 < len(options):
            try:
                with open(options[index + 1]) as file:
                    value = json.load(file)
                if value.get("role") == "idp":
                    return "idp"
            except (OSError, ValueError):
                pass
    return "sp"


def check(*options):
    """Runs the check subcommand with these options and a metadata directory."""
    return start(
        mode_word(*options),
        "check",
        "--metadata-dir",
        metadata_dir(),
        "--metadata-trust",
        "source",
        *options,
    )


def info(*options):
    """Starts the process with these options and returns the result of process.describe."""
    with Process("--metadata-dir", metadata_dir(), *options, entity=False) as process:
        response = process.request("process.describe")
    return response["result"]


MODES = ["sp", "idp", "peers", "feed", "publish"]


def settings_json(value, mode="sp"):
    """The JSON text of a settings file of mode with the settings of value."""
    return json.dumps({"mode": mode, **value})


def schema_settings_of_mode(schema, mode):
    """The settings of the branch of mode in settings.schema.json, by path, with the
    schema of each setting from definitions/settings."""

    def resolve(field):
        prefix = "#/definitions/settings/"
        return schema["definitions"]["settings"][field["$ref"].removeprefix(prefix)]

    found = {}
    for name, field in schema["definitions"]["modes"][mode]["properties"].items():
        if name == "mode":
            continue
        if "$ref" in field:
            found[name] = resolve(field)
        else:
            for leaf, setting in field["properties"].items():
                found[name + "." + leaf] = resolve(setting)
    return found


def settings_examples():
    """The examples of a settings file in SPECIFICATION.md: each JSON block that is an object
    with the `mode` of a role mode."""
    with open(schema_path("SPECIFICATION.md")) as file:
        blocks = re.findall(
            r"^```json\n(.*?)^```$", file.read(), re.MULTILINE | re.DOTALL
        )
    values = [json.loads(block) for block in blocks]
    return [value for value in values if value.get("mode") in MODES]


def main_sp(name="sp.json", **members):
    """The file of a service provider with the key "main" for the two uses."""
    keys = [signing_and_encryption_key(key("main").certificate)]
    return descriptor_file(name, sp_descriptor(keys, **members))


class StartTest(unittest.TestCase):
    def assert_start_error(self, result, text):
        status, error, output = result
        self.assertEqual(status, 2, error)
        self.assertEqual(output, "")
        self.assertIn(text, error)

    def test_self_test(self):
        main = key("main")
        status, error, output = start(
            "sp",
            "self-test",
            "--descriptor",
            main_sp("self-test-sp.json"),
            *active_keys(main.path),
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
        )
        self.assertEqual(status, 0, error)
        self.assertIn("self-test passed", output)

    def test_service_provider(self):
        main = key("main")
        descriptor = main_sp(authn_requests_signed=True, want_assertions_signed=True)
        with open(descriptor, "rb") as file:
            content = file.read()
        result = info("--descriptor", descriptor, *active_keys(main.path))
        entity = result["entity"]
        self.assertEqual(entity["entity_id"], "https://sp.example.org/sp")
        self.assertEqual(entity["role"], "sp")
        self.assertEqual(entity["conforms_to"], ["web_sso"])
        self.assertEqual(
            entity["descriptor_sha256"], hashlib.sha256(content).hexdigest()
        )
        self.assertEqual(entity["retired_keys"], 0)
        # A key for the two uses is a signing and a decryption certificate.
        self.assertEqual(len(entity["signing"]), 1)
        self.assertEqual(entity["signing"], entity["decryption"])
        certificate = entity["signing"][0]
        self.assertEqual(certificate["certificate"], main.certificate)
        self.assertEqual(certificate["has_key"], True)
        self.assertRegex(certificate["sha256"], "^[0-9a-f]{64}$")
        self.assertRegex(certificate["not_after"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertEqual(
            entity["endpoints"],
            [
                {
                    "kind": "assertion_consumer_service",
                    "binding": BINDING_POST,
                    "location": "https://sp.example.org/acs",
                    "index": 0,
                    "is_default": True,
                },
                {
                    "kind": "single_logout_service",
                    "binding": BINDING_REDIRECT,
                    "location": "https://sp.example.org/slo",
                },
            ],
        )
        self.assertEqual(result["name"], "saml-glovebox")
        self.assertEqual(result["interface"], "1")
        self.assertNotIn("settings_sha256", result)
        self.assertNotIn("request_ms", result["limits"])
        self.assertEqual(result["limits"]["request_bytes"], 4 * 1024 * 1024)
        self.assertEqual(result["limits"]["elements"], 10000)
        self.assertEqual(result["limits"]["certificates"], 8)
        self.assertEqual(result["limits"]["message_bytes"], 2 * 1024 * 1024)
        self.assertEqual(result["limits"]["metadata_bytes"], 1024 * 1024)
        self.assertEqual(result["metadata_dir"], os.path.realpath(metadata_dir()))
        self.assertEqual(result["metadata_max_age_seconds"], 3600)
        self.assertEqual(result["metadata_trust"], "source")
        self.assertEqual(result["metadata_trust_certificates"], 0)
        self.assertEqual(result["policy"]["verification"]["signature"], "descriptor")
        # A service provider builds no response: its policy has no response member.
        self.assertNotIn("response", result["policy"])
        self.assertFalse(result["policy"]["decryption"]["signed_only"])
        self.assertEqual(
            result["policy"]["checks"],
            {
                "allow_unsolicited": False,
                "enforce_audience": True,
                "enforce_destination_when_signed": True,
                "enforce_authn_statement": True,
                "clock_skew_seconds": 60,
                "max_message_age_seconds": 300,
            },
        )
        self.assertEqual(
            sorted(result["libraries"]),
            ["libxml2", "openssl", "xmlsec", "yyjson", "zlib"],
        )
        self.assertIn("process.describe", result["methods"])

    def test_info_agrees_with_the_schema(self):
        main = key("main")
        second = key("second")
        keys = [
            signing_and_encryption_key(main.certificate),
            signing_key(second.certificate),
        ]
        for value, role in [(sp_descriptor(keys), "sp"), (idp_descriptor(keys), "idp")]:
            result = info(
                "--descriptor",
                descriptor_file("schema.json", value),
                *active_keys(main.path),
                *retired_keys(key("other").path),
            )
            self.assertEqual(result["entity"]["role"], role)
            self.assertEqual(
                schema.problems(result, schema.result_schema("process.describe")), []
            )
        # The checker finds a result that is not correct, in the shape of its mode.
        result["entity"]["role"] = "other"
        del result["version"]
        result["extra"] = 1
        entity_shape = {"$ref": "#/components/schemas/ProcessInfoIdp"}
        self.assertEqual(len(schema.problems(result, entity_shape)), 3)
        self.assertNotEqual(
            schema.problems(result, schema.result_schema("process.describe")), []
        )

    def test_info_has_no_key_and_no_path_of_a_key(self):
        main = key("main")
        text = json.dumps(info("--descriptor", main_sp(), *active_keys(main.path)))
        self.assertNotIn(main.path, text)
        self.assertNotIn("PRIVATE", text)
        with open(main.path) as file:
            body = "".join(file.read().splitlines()[1:-1])
        self.assertNotIn(body[:40], text)

    def test_identity_provider(self):
        main = key("main")
        value = idp_descriptor(
            [signing_key(main.certificate)],
            entity_id="https://idp.example.org/idp",
            want_authn_requests_signed=True,
        )
        result = info(
            "--descriptor",
            descriptor_file("idp.json", value),
            *active_keys(main.path),
        )
        entity = result["entity"]
        self.assertEqual(entity["role"], "idp")
        self.assertEqual(entity["entity_id"], "https://idp.example.org/idp")
        self.assertEqual(len(entity["signing"]), 1)
        self.assertEqual(entity["decryption"], [])
        kinds = [endpoint["kind"] for endpoint in entity["endpoints"]]
        self.assertEqual(kinds, ["single_sign_on_service", "single_logout_service"])
        self.assertEqual(
            entity["endpoints"][1]["response_location"],
            "https://idp.example.org/slo-response",
        )

    def test_ec_key(self):
        ec = key("ec", "ec:P-256")
        descriptor = descriptor_file(
            "ec.json", sp_descriptor([signing_and_encryption_key(ec.certificate)])
        )
        self.assertEqual(
            check("--descriptor", descriptor, *active_keys(ec.path))[0],
            0,
        )

    def test_check_gives_status_0_and_does_not_read_stdin(self):
        main = key("main")
        descriptor = main_sp()
        status, error, output = check(
            "--descriptor", descriptor, *active_keys(main.path)
        )
        self.assertEqual((status, error), (0, ""))
        self.assertIn("correct", output)
        # The flags of the earlier command line are not commands and not options.
        for old in ["--check", "--self-test", "--schema", "--version", "--help"]:
            self.assert_start_error(start(old), "the command is not known: " + old)
        self.assert_start_error(
            check(
                "--descriptor",
                descriptor,
                *active_keys(main.path),
                "--check",
            ),
            "the option is not known: --check",
        )

    def test_descriptor_and_key_are_necessary(self):
        main = key("main")
        descriptor = main_sp()
        self.assert_start_error(start("sp", "jsonrpc"), "--descriptor is necessary")
        keys = active_keys(main.path)
        self.assert_start_error(check(*keys), "--descriptor is necessary")
        self.assert_start_error(
            check("--descriptor", descriptor), "--active-key is necessary"
        )
        self.assert_start_error(
            check("--descriptor", "/no/such/file", *keys),
            "cannot be read",
        )
        self.assert_start_error(
            check("--descriptor", descriptor, *active_keys("/no/such/key")),
            "the key file cannot be read: /no/such/key",
        )


class CommandLineTest(unittest.TestCase):
    """SPECIFICATION.md, section 4.1: one table gives the commands, their options and the
    help."""

    def assert_start_error(self, result, text):
        status, error, output = result
        self.assertEqual(status, 2, error)
        self.assertEqual(output, "")
        self.assertIn(text, error)

    def test_no_command(self):
        self.assert_start_error(start(), "the command line has no command")

    def test_help_lists_each_command(self):
        status, error, output = start("help")
        self.assertEqual((status, error), (0, ""))
        for usage in [
            "saml-glovebox sp jsonrpc --descriptor FILE",
            "saml-glovebox sp check --descriptor FILE",
            "saml-glovebox sp self-test --descriptor FILE",
            "saml-glovebox sp sign-metadata",
            "saml-glovebox schema NAME",
            "saml-glovebox version",
            "saml-glovebox help [COMMAND]",
        ]:
            self.assertIn(usage, output)

    def test_help_of_one_command(self):
        for arguments in [("help", "schema"), ("schema", "--help")]:
            status, error, output = start(*arguments)
            self.assertEqual((status, error), (0, ""), arguments)
            # The descriptions name other commands, so only the usage lines tell
            # which commands the help has.
            self.assertIn("usage: saml-glovebox schema NAME\n\n", output)
            self.assertIn("NAME: openrpc, settings, descriptor", output)
            self.assertNotIn("saml-glovebox sp jsonrpc --descriptor", output)
            self.assertNotIn("--limits-elements", output)
        status, error, output = start("sp", "jsonrpc", "--help")
        self.assertEqual((status, error), (0, ""))
        self.assertIn(
            "usage: saml-glovebox sp jsonrpc --descriptor FILE --active-key FILE",
            output,
        )
        self.assertIn("--limits-elements", output)
        self.assertNotIn("saml-glovebox schema NAME", output)
        self.assert_start_error(start("help", "sp"), "sp needs one of the commands")
        self.assert_start_error(
            start("help", "schema", "settings"), "help takes the words of one command"
        )

    def test_a_group_word_names_its_commands(self):
        self.assert_start_error(start("sp"), "sp needs one of the commands")
        self.assert_start_error(start("sp", "run"), "sp needs one of the commands")

    def test_each_schema_name(self):
        for name, member in [
            ("openrpc", "openrpc"),
            ("settings", "$schema"),
            ("descriptor", "$schema"),
        ]:
            status, error, output = start("schema", name)
            self.assertEqual((status, error), (0, ""), name)
            self.assertIn(member, json.loads(output), name)

    def test_schema_refuses_a_wrong_argument(self):
        self.assert_start_error(start("schema"), "saml-glovebox schema needs NAME")
        self.assert_start_error(
            start("schema", "--x"), "saml-glovebox schema needs NAME"
        )
        self.assert_start_error(
            start("schema", "openrpc2"), "NAME of saml-glovebox schema must be"
        )
        self.assert_start_error(
            start("schema", "settings", "--x", "1"), "the option is not known: --x"
        )
        self.assert_start_error(
            start("version", "extra"), "the option is not known: extra"
        )


class RoleTest(unittest.TestCase):
    """The role is the member `role` of the descriptor. There is no setting `role`."""

    def setUp(self):
        self.main = key("main")
        self.keys = [signing_and_encryption_key(self.main.certificate)]

    def test_role_of_the_descriptor(self):
        for value, role in [
            (sp_descriptor(self.keys), "sp"),
            (idp_descriptor(self.keys), "idp"),
        ]:
            descriptor = descriptor_file("role.json", value)
            result = info(
                "--descriptor",
                descriptor,
                *active_keys(self.main.path),
            )
            self.assertEqual(result["entity"]["role"], role)

    def test_role_option_is_removed(self):
        descriptor = descriptor_file("sp.json", sp_descriptor(self.keys))
        status, error, _ = check(
            "--descriptor",
            descriptor,
            *active_keys(self.main.path),
            "--role",
            "sp",
        )
        self.assertEqual(status, 2, error)
        self.assertIn("the option is not known: --role", error)
        path = write_file("settings.json", json.dumps({"role": "sp"}))
        status, error, _ = check(
            "--descriptor",
            descriptor,
            *active_keys(self.main.path),
            "--settings",
            path,
        )
        self.assertEqual(status, 2, error)
        self.assertIn("has a field that is not known: role", error)
        status, _, output = start("schema", "settings")
        schema = json.loads(output)
        self.assertNotIn("role", schema["definitions"]["settings"])
        for mode in MODES:
            self.assertNotIn("role", schema["definitions"]["modes"][mode]["properties"])

    def test_response_settings_are_only_for_idp_mode(self):
        sp = descriptor_file("settings-role-sp.json", sp_descriptor(self.keys))
        idp = descriptor_file("settings-role-idp.json", idp_descriptor(self.keys))
        result = check(
            "--descriptor",
            sp,
            *active_keys(self.main.path),
            "--response-signing",
            "both",
        )
        self.assertEqual(result[0], 2, result[1])
        self.assertIn("the setting response.signing is not for the sp mode", result[1])
        path = write_file(
            "response-settings.json",
            json.dumps({"mode": "sp", "response": {"encryption": "if_supported"}}),
        )
        result = check(
            "--descriptor",
            sp,
            *active_keys(self.main.path),
            "--settings",
            path,
        )
        self.assertEqual(result[0], 2, result[1])
        self.assertIn(
            "the setting response.encryption is not for the sp mode", result[1]
        )
        result = check(
            "--descriptor",
            idp,
            *active_keys(self.main.path),
            "--response-signing",
            "both",
        )
        self.assertEqual(result[0], 0, result[1])

    def test_response_verify_settings_are_only_for_sp_mode(self):
        """The settings of response.verify only: the idp mode refuses them, as the sp mode
        refuses response.*. The settings of the other incoming messages are for both."""
        sp = descriptor_file("verify-role-sp.json", sp_descriptor(self.keys))
        idp = descriptor_file("verify-role-idp.json", idp_descriptor(self.keys))
        sp_only = [
            ("--checks-allow-unsolicited", "true", "checks.allow_unsolicited"),
            ("--checks-enforce-audience", "false", "checks.enforce_audience"),
            (
                "--checks-enforce-authn-statement",
                "false",
                "checks.enforce_authn_statement",
            ),
            (
                "--verification-signature-policy",
                "assertions",
                "verification.signature_policy",
            ),
        ]
        for option, value, path in sp_only:
            with self.subTest(path=path):
                result = check(
                    "--descriptor",
                    idp,
                    *active_keys(self.main.path),
                    option,
                    value,
                )
                self.assertEqual(result[0], 2, result[1])
                self.assertIn(f"the setting {path} is not for the idp mode", result[1])
                result = check(
                    "--descriptor",
                    sp,
                    *active_keys(self.main.path),
                    option,
                    value,
                )
                self.assertEqual(result[0], 0, result[1])
        path = write_file(
            "verify-settings.json",
            json.dumps({"mode": "idp", "checks": {"allow_unsolicited": True}}),
        )
        result = check(
            "--descriptor",
            idp,
            *active_keys(self.main.path),
            "--settings",
            path,
        )
        self.assertEqual(result[0], 2, result[1])
        self.assertIn(
            "the setting checks.allow_unsolicited is not for the idp mode", result[1]
        )
        for option, value in [
            ("--checks-enforce-destination-when-signed", "false"),
            ("--checks-clock-skew-seconds", "120"),
            ("--checks-max-message-age-seconds", "600"),
            ("--decryption-signed-only", "true"),
        ]:
            for descriptor in [sp, idp]:
                with self.subTest(option=option, descriptor=descriptor):
                    result = check(
                        "--descriptor",
                        descriptor,
                        *active_keys(self.main.path),
                        option,
                        value,
                    )
                    self.assertEqual(result[0], 0, result[1])


class KeyPairingTest(unittest.TestCase):
    """SPECIFICATION.md, section 13.2: the codes descriptor-PAIR-01 to -04 and
    descriptor-CERT-02."""

    def setUp(self):
        self.main = key("main")
        self.second = key("second")
        self.other = key("other")

    def descriptor(self, name, keys):
        return descriptor_file(name, sp_descriptor(keys))

    def assert_error(self, result, text):
        self.assertEqual(result[0], 2, result[1])
        self.assertIn(text, result[1])

    def test_key_with_no_certificate(self):
        descriptor = self.descriptor(
            "one.json", [signing_and_encryption_key(self.main.certificate)]
        )
        result = check(
            "--descriptor",
            descriptor,
            *active_keys(self.main.path, self.other.path),
        )
        self.assert_error(
            result,
            "saml-glovebox: descriptor-PAIR-01: no certificate of the descriptor has the public "
            "key of the key",
        )
        result = check("--descriptor", descriptor, *active_keys(self.other.path))
        self.assert_error(result, "descriptor-PAIR-01")

    def test_encryption_certificate_with_no_key(self):
        for second in [
            encryption_key(self.second.certificate),
            signing_and_encryption_key(self.second.certificate),
        ]:
            keys = [signing_key(self.main.certificate), second]
            descriptor = self.descriptor("enc.json", keys)
            result = check(
                "--descriptor",
                descriptor,
                *active_keys(self.main.path),
            )
            self.assert_error(
                result,
                "saml-glovebox: descriptor-PAIR-02: the descriptor has an encryption",
            )

    def test_signing_certificate_with_no_key_is_permitted(self):
        # The state at the start of a key rotation: the new certificate is in the metadata,
        # and its key is not yet deployed.
        keys = [
            signing_and_encryption_key(self.main.certificate),
            signing_key(self.second.certificate),
        ]
        descriptor = self.descriptor("rotation.json", keys)
        result = info("--descriptor", descriptor, *active_keys(self.main.path))
        signing = result["entity"]["signing"]
        self.assertEqual(
            [certificate["has_key"] for certificate in signing], [True, False]
        )
        self.assertEqual(len(result["entity"]["decryption"]), 1)

    def test_signing_certificate_with_no_key_has_a_log_line(self):
        keys = [
            signing_and_encryption_key(self.main.certificate),
            signing_key(self.second.certificate),
        ]
        second = hashlib.sha256(base64.b64decode(self.second.certificate)).hexdigest()
        for name, names, active in [
            ("no key", [second], 1),
            ("each key", [], 2),
        ]:
            with self.subTest(name=name):
                paths = [self.main.path, self.second.path][:active]
                process = Process(
                    "--descriptor",
                    self.descriptor("rotation-log.json", keys),
                    *active_keys(*paths),
                    "--metadata-dir",
                    metadata_dir(),
                    entity=False,
                )
                process.request("process.describe")
                lines = process.log_lines()
                events = [line["event"] for line in lines]
                found = [
                    line for line in lines if line["event"] == "certificate_without_key"
                ]
                self.assertEqual([line["certificate"] for line in found], names)
                self.assertEqual({line["level"] for line in found} - {"info"}, set())
                self.assertEqual(events[len(found)], "start")

    def test_pss_needs_an_rsa_signing_key(self):
        for name, algorithm in [("ec-pss", "ec:P-256"), ("rsa-2048-pss", "rsa:2048")]:
            signer = key(name, algorithm)
            descriptor = self.descriptor(
                name + ".json", [signing_key(signer.certificate)]
            )
            result = check(
                "--descriptor",
                descriptor,
                *active_keys(signer.path),
                "--signature-rsa-padding",
                "pss",
            )
            self.assert_error(result, "signing key is not an RSA key")

    def test_no_signing_certificate_with_a_key(self):
        keys = [
            encryption_key(self.main.certificate),
            signing_key(self.second.certificate),
        ]
        descriptor = self.descriptor("nosign.json", keys)
        result = check("--descriptor", descriptor, *active_keys(self.main.path))
        self.assert_error(
            result,
            "saml-glovebox: descriptor-PAIR-03: no signing certificate of the descriptor has a key",
        )

    def test_two_keys(self):
        keys = [
            signing_key(self.main.certificate),
            encryption_key(self.second.certificate),
        ]
        descriptor = self.descriptor("two.json", keys)
        result = info(
            "--descriptor",
            descriptor,
            *active_keys(self.main.path, self.second.path),
        )
        self.assertEqual(
            result["entity"]["signing"][0]["certificate"], self.main.certificate
        )
        self.assertEqual(
            result["entity"]["decryption"][0]["certificate"], self.second.certificate
        )

    def test_one_certificate_in_a_signing_and_an_encryption_key(self):
        keys = [
            signing_key(self.main.certificate),
            encryption_key(self.main.certificate),
        ]
        descriptor = self.descriptor("twice.json", keys)
        result = info("--descriptor", descriptor, *active_keys(self.main.path))
        self.assertEqual(len(result["entity"]["signing"]), 1)
        self.assertEqual(len(result["entity"]["decryption"]), 1)

    def test_one_certificate_in_two_keys_with_a_use_in_common(self):
        # descriptor-CERT-02 on the text of the two sources.
        keys = [
            signing_key(self.main.certificate),
            signing_and_encryption_key(self.main.certificate),
        ]
        result = check(
            "--descriptor",
            self.descriptor("common.json", keys),
            *active_keys(self.main.path),
        )
        self.assert_error(result, "saml-glovebox: descriptor-CERT-02: at /keys/1")
        # descriptor-CERT-02 on the DER bytes: a file and an inline copy of the certificate.
        path = self.main.path.replace(".key", ".crt")
        keys = [
            signing_key(self.main.certificate),
            {"use": "signing", "certificate": {"source": "file", "path": path}},
        ]
        result = check(
            "--descriptor",
            self.descriptor("common.json", keys),
            *active_keys(self.main.path),
        )
        self.assert_error(result, "saml-glovebox: descriptor-CERT-02: at /keys/1")

    def test_retired_key(self):
        descriptor = self.descriptor(
            "one.json", [signing_and_encryption_key(self.main.certificate)]
        )
        result = info(
            "--descriptor",
            descriptor,
            *active_keys(self.main.path),
            *retired_keys(self.other.path),
        )
        self.assertEqual(result["entity"]["retired_keys"], 1)

    def test_retired_key_that_the_descriptor_has(self):
        keys = [
            signing_and_encryption_key(self.main.certificate),
            signing_key(self.second.certificate),
        ]
        descriptor = self.descriptor("rotation.json", keys)
        result = check(
            "--descriptor",
            descriptor,
            *active_keys(self.main.path),
            *retired_keys(self.second.path),
        )
        self.assert_error(
            result,
            "saml-glovebox: descriptor-PAIR-04: a certificate of the descriptor has the retired key",
        )

    def test_key_that_is_too_small(self):
        small = key("small", "rsa:1024")
        descriptor = self.descriptor(
            "small.json", [signing_and_encryption_key(small.certificate)]
        )
        self.assert_error(
            check("--descriptor", descriptor, *active_keys(small.path)),
            "the RSA key is too small",
        )

    def test_key_of_a_type_that_is_not_permitted(self):
        ed = key("ed", "ed25519")
        descriptor = self.descriptor(
            "ed.json", [signing_and_encryption_key(ed.certificate)]
        )
        self.assert_error(
            check("--descriptor", descriptor, *active_keys(ed.path)),
            "not an RSA key or an EC key",
        )

    def test_key_file_that_is_not_a_key(self):
        descriptor = self.descriptor(
            "one.json", [signing_and_encryption_key(self.main.certificate)]
        )
        for content in [
            "",
            "not a key",
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n",
        ]:
            path = key_file_with(content)
            self.assert_error(
                check("--descriptor", descriptor, *active_keys(path)),
                "not a PEM private key",
            )

    def test_key_with_a_password_is_refused_and_no_password_is_asked(self):
        encrypted = os.path.join(DIRECTORY, "encrypted.key")
        subprocess.run(
            [
                "openssl",
                "pkey",
                "-in",
                self.main.path,
                "-aes256",
                "-passout",
                "pass:secret",
                "-out",
                encrypted,
            ],
            check=True,
            capture_output=True,
        )
        descriptor = self.descriptor(
            "one.json", [signing_and_encryption_key(self.main.certificate)]
        )
        with open(encrypted) as file:
            path = key_file_with(file.read())
        self.assert_error(
            check("--descriptor", descriptor, *active_keys(path)),
            "not a PEM private key",
        )


class DescriptorFileTest(unittest.TestCase):
    """The descriptor file: SPECIFICATION.md, sections 13.1.1, 13.1.3 and 13.1.5. A start
    error starts with the code of the rule."""

    def setUp(self):
        self.main = key("main")
        self.keys = [signing_and_encryption_key(self.main.certificate)]
        self.good = sp_descriptor(self.keys)

    def start_with(self, value, *options, name="descriptor.json"):
        descriptor = descriptor_file(name, value)
        return check(
            "--descriptor",
            descriptor,
            *active_keys(self.main.path),
            *options,
        )

    def assert_refused(self, value, code, *options):
        status, error, output = self.start_with(value, *options)
        self.assertEqual(status, 2, error)
        self.assertEqual(output, "")
        self.assertTrue(error.startswith("saml-glovebox: " + code + ": "), error)
        # Two lines: the cause, and the line that names --help.
        self.assertEqual(len(error.splitlines()), 2, error)
        return error

    def test_valid_descriptor(self):
        status, error, _ = self.start_with(self.good)
        self.assertEqual(status, 0, error)

    def test_text_that_is_not_strict_json(self):
        text = json.dumps(self.good)
        for content in ["", "not json", text + " {}", text.replace("{", "{ // x\n", 1)]:
            with self.subTest(content=content[:20]):
                self.assert_refused(content, "descriptor-JSON-01")
        twice = text.replace('"role": "sp"', '"role": "sp", "role": "sp"', 1)
        self.assert_refused(twice, "descriptor-JSON-01")

    def test_file_that_is_too_large(self):
        text = json.dumps(self.good, indent=2)
        padding = " " * (1024 * 1024 - len(text))
        status, error, _ = self.start_with(text + padding)
        self.assertEqual(status, 0, error)
        self.assert_refused(text + padding + " ", "descriptor-JSON-01")

    def test_form_of_the_schema(self):
        value = copy.deepcopy(self.good)
        value["other"] = 1
        error = self.assert_refused(value, "descriptor-JSON-02")
        self.assertIn("/other", error)
        value = copy.deepcopy(self.good)
        value["keys"][0]["use"] = "other"
        error = self.assert_refused(value, "descriptor-JSON-02")
        self.assertIn("/keys/0", error)

    def test_version_and_protocol(self):
        self.assert_refused({**self.good, "version": 2}, "descriptor-VERSION-01")
        self.assert_refused({**self.good, "protocol": "oidc"}, "descriptor-PROTOCOL-01")

    def test_rule_with_a_code(self):
        services = {
            "default_index": 3,
            "endpoints": [
                {
                    "index": 0,
                    "binding": "post",
                    "location": "https://sp.example.org/acs",
                }
            ],
        }
        value = sp_descriptor(self.keys, assertion_consumer_services=services)
        error = self.assert_refused(value, "descriptor-INDEX-02")
        self.assertIn("/assertion_consumer_services/default_index", error)

    def test_profile_rule_of_conforms_to(self):
        # The descriptor obeys each profile of its list, also if no setting names it.
        value = sp_descriptor(self.keys, entity_id="urn:sp", conforms_to=["eidas"])
        self.assert_refused(value, "eidas-MD-04")

    def test_profiles_of_the_settings_are_in_conforms_to(self):
        settings = write_file(
            "conform-settings.json",
            json.dumps(
                {
                    "mode": "sp",
                    "profile": {
                        "default": {"name": "web_sso"},
                        "peers": {saml.IDP: {"name": "saml2int"}},
                    },
                    "checks": {"clock_skew_seconds": 180},
                    "metadata": {"require_valid_until": True},
                }
            ),
        )
        error = self.assert_refused(
            self.good, "descriptor-CONFORM-01", "--settings", settings
        )
        self.assertIn("saml2int", error)
        value = sp_descriptor(self.keys, conforms_to=["saml2int"])
        status, error, _ = self.start_with(value, "--settings", settings)
        self.assertEqual(status, 0, error)
        # A profile of the list that no setting names is permitted: it only adds checks.
        status, error, _ = self.start_with(value)
        self.assertEqual(status, 0, error)

    def test_certificate_that_cannot_be_read(self):
        for source in [
            {"source": "inline", "der_base64": "AAAA"},
            {"source": "inline", "der_base64": self.main.certificate[:-8]},
            {"source": "file", "path": "/no/such/file.pem"},
            {"source": "file", "path": self.main.path},
        ]:
            with self.subTest(source=source):
                value = sp_descriptor(
                    [{"use": "signing_and_encryption", "certificate": source}]
                )
                error = self.assert_refused(value, "descriptor-CERT-01")
                self.assertIn("/keys/0/certificate", error)

    def test_relative_certificate_path(self):
        # A relative path is relative to the directory of the descriptor file.
        with open(self.main.path.replace(".key", ".crt")) as file:
            write_file("relative/certs/main.pem", file.read())
        source = {"source": "file", "path": "certs/main.pem"}
        value = sp_descriptor(
            [{"use": "signing_and_encryption", "certificate": source}]
        )
        descriptor = descriptor_file("relative/sp.json", value)
        result = info("--descriptor", descriptor, *active_keys(self.main.path))
        self.assertEqual(
            result["entity"]["signing"][0]["certificate"], self.main.certificate
        )
        # The directory of the process is not the base.
        status, error, _ = start(
            "sp",
            "check",
            "--descriptor",
            descriptor_file("other/sp.json", value),
            *active_keys(self.main.path),
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
        )
        self.assertEqual(status, 2, error)
        self.assertIn("descriptor-CERT-01", error)

    def test_a_certificate_file_outside_the_directory_of_the_descriptor_is_refused(
        self,
    ):
        """The process knows each file that it reads from its command line: a
        certificate file is beneath the directory of the descriptor, after the symbolic
        links. The file outside is a correct certificate, so only its place refuses it.
        """
        with open(self.main.path.replace(".key", ".crt")) as file:
            text = file.read()
        outside = write_file("beneath-outside/main.pem", text)
        inside = write_file("beneath/certs/main.pem", text)
        root = os.path.dirname(os.path.dirname(inside))
        for target, name in [
            (outside, "link-out.pem"),
            ("certs/main.pem", "link-in.pem"),
            (os.path.dirname(outside), "folder-out"),
        ]:
            if not os.path.lexists(os.path.join(root, name)):
                os.symlink(target, os.path.join(root, name))

        def start_with_path(path):
            source = {"source": "file", "path": path}
            value = sp_descriptor(
                [{"use": "signing_and_encryption", "certificate": source}]
            )
            return start(
                "sp",
                "check",
                "--descriptor",
                descriptor_file("beneath/sp.json", value),
                *active_keys(self.main.path),
                "--metadata-dir",
                metadata_dir(),
                "--metadata-trust",
                "source",
            )

        for path in [
            outside,
            "../beneath-outside/main.pem",
            "certs/../../beneath-outside/main.pem",
            "link-out.pem",
            "folder-out/main.pem",
        ]:
            with self.subTest(path=path):
                status, error, output = start_with_path(path)
                self.assertEqual((status, output), (2, ""), error)
                self.assertIn("descriptor-CERT-01", error)
                self.assertIn("/keys/0/certificate", error)
                self.assertIn("is not beneath the directory of the descriptor", error)
        # An absolute path, a path with `..` and a link that stay beneath the directory.
        for path in [inside, "certs/../certs/main.pem", "link-in.pem"]:
            with self.subTest(path=path):
                status, error, output = start_with_path(path)
                self.assertEqual(status, 0, error)

    def certificates_folder(self, name):
        """A new folder with the certificate of the key `main`, and links in it and out of
        it. Returns its path and the path of a correct certificate outside it."""
        with open(self.main.path.replace(".key", ".crt")) as file:
            text = file.read()
        outside = write_file(name + "-outside/main.pem", text)
        inside = write_file(name + "/certs/main.pem", text)
        root = os.path.dirname(os.path.dirname(inside))
        for target, link in [
            (outside, "link-out.pem"),
            ("../" + name + "-outside/main.pem", "relative-link-out.pem"),
            ("certs/main.pem", "link-in.pem"),
            (os.path.dirname(outside), "folder-out"),
            # The files of a volume of Kubernetes.
            ("certs", "..data"),
            ("..data/main.pem", "volume.pem"),
        ]:
            if not os.path.lexists(os.path.join(root, link)):
                os.symlink(target, os.path.join(root, link))
        return root, outside

    def start_with_certificate_file(self, path, *options):
        """A start with the descriptor in a folder of its own, with no certificate file."""
        source = {"source": "file", "path": path}
        value = sp_descriptor(
            [{"use": "signing_and_encryption", "certificate": source}]
        )
        return self.start_with(value, *options, name="certificates-dir/sp.json")

    def test_a_certificate_file_in_the_folder_of_certificates_dir(self):
        root, _ = self.certificates_folder("pinned")
        inside = os.path.join(root, "certs/main.pem")
        for path in [
            "certs/main.pem",
            inside,
            "certs/../certs/main.pem",
            "link-in.pem",
            "volume.pem",
        ]:
            with self.subTest(path=path):
                status, error, _ = self.start_with_certificate_file(
                    path, "--certificates-dir", root
                )
                self.assertEqual(status, 0, error)

    def test_a_certificate_file_that_leaves_certificates_dir_is_refused(self):
        """The file outside is a correct certificate, so only its place refuses it."""
        root, outside = self.certificates_folder("pinned")
        # A certificate beside the descriptor: its directory is not the base with the option.
        with open(outside) as file:
            beside = write_file("certificates-dir/beside.pem", file.read())
        for path in [
            outside,
            "../pinned-outside/main.pem",
            "certs/../../pinned-outside/main.pem",
            "link-out.pem",
            "relative-link-out.pem",
            "folder-out/main.pem",
            beside,
        ]:
            with self.subTest(path=path):
                status, error, output = self.start_with_certificate_file(
                    path, "--certificates-dir", root
                )
                self.assertEqual((status, output), (2, ""), error)
                self.assertIn("descriptor-CERT-01: at /keys/0/certificate", error)
                self.assertIn(
                    "is not beneath the folder of --certificates-dir: " + root, error
                )
        for path in ["beside.pem", "certs"]:
            with self.subTest(path=path):
                status, error, _ = self.start_with_certificate_file(
                    path, "--certificates-dir", root
                )
                self.assertEqual(status, 2, error)
                self.assertIn("the certificate file cannot be read", error)

    def test_a_folder_of_certificates_dir_that_cannot_be_opened(self):
        # Also for a descriptor with no certificate file.
        for path in ["/no/such/folder", self.main.path]:
            with self.subTest(path=path):
                status, error, _ = self.start_with(
                    self.good, "--certificates-dir", path
                )
                self.assertEqual(status, 2, error)
                self.assertIn(
                    "the folder of --certificates-dir cannot be opened as a folder: "
                    + path,
                    error,
                )

    def test_descriptor_with_each_member_reads_back(self):
        # descriptor-SELF-01: the start writes the XML of the descriptor and reads it back
        # with the strict reader. A difference stops the start with the status 133; a
        # descriptor with each member must start. The identity provider advertises
        # RSA-PSS for a key of 3072 bits (descriptor-ALG-01).
        for name, value, algorithm, settings in [
            ("rich-sp", rich_sp(), "rsa:2048", []),
            ("rich-idp", rich_idp(), "rsa:3072", ["--signature-rsa-padding", "pss"]),
        ]:
            with self.subTest(name=name):
                paths = []
                for index, item in enumerate(value["keys"]):
                    pair = key(f"{name}-{index}", algorithm)
                    item["certificate"] = certificate_source(pair.certificate)
                    paths.append(pair.path)
                options = [*settings, *active_keys(*paths)]
                descriptor = descriptor_file(name + ".json", value)
                status, error, _ = check("--descriptor", descriptor, *options)
                self.assertEqual(status, 0, error)
                self.assertNotEqual(status, EXIT_UNEXPECTED)


class PeerMetadataParserTest(unittest.TestCase):
    """The metadata of a peer goes through the XML rules of SPECIFICATION.md, section 6.3."""

    def setUp(self):
        self.main = key("main")
        saml.clear_metadata()
        self.good = entity_descriptor(
            idp_role(key_descriptor(self.main.certificate, "signing")), saml.IDP
        )

    def describe(self, content):
        saml.write_metadata([], entity_id=saml.IDP, content=content)
        with Process() as process:
            return process.request("metadata.describe", {"entity": saml.IDP})

    def assert_refused(self, content, text):
        response = self.describe(content)
        self.assertIn("error", response, response)
        self.assertEqual(response["error"]["code"], -32004, response)
        self.assertIn(text, response["error"]["message"])

    def assert_accepted(self, content):
        response = self.describe(content)
        self.assertIn("result", response, response)

    def test_not_xml(self):
        for content in [b"", b"   ", b"text", b"<a>", b"<a></b>", b"{}"]:
            self.assert_refused(content, "is not XML")

    def test_document_type_declaration(self):
        content = self.good.replace(
            b"<md:EntityDescriptor",
            b'<!DOCTYPE a [<!ENTITY e "x">]><md:EntityDescriptor',
            1,
        )
        self.assert_refused(content, "document type declaration")

    def test_utf16(self):
        self.assert_refused(self.good.decode().encode("utf-16"), "is not XML")
        self.assert_refused(self.good.decode().encode("utf-16-le"), "encoding")

    def test_nul_byte(self):
        self.assert_refused(self.good.replace(b"Example", b"Exa\x00mple"), "encoding")

    def test_too_large(self):
        padding = b"<!--" + b"x" * (1024 * 1024) + b"-->"
        self.assert_refused(
            self.good.replace(b"<md:Extensions>", padding + b"<md:Extensions>"),
            "too large",
        )

    def test_size_at_the_limit(self):
        padding = b"x" * (1024 * 1024 - len(self.good) - len(b"<!---->"))
        content = self.good.replace(
            b"<md:Extensions>", b"<!--" + padding + b"-->" + b"<md:Extensions>"
        )
        self.assertEqual(len(content), 1024 * 1024)
        self.assert_accepted(content)

    def test_too_many_elements(self):
        def with_elements(count):
            return self.good.replace(
                b"<md:Extensions>", b"<md:Extensions>" + b"<a/>" * count
            )

        present = len(list(xml.etree.ElementTree.fromstring(self.good).iter()))
        self.assert_accepted(with_elements(10000 - present))
        self.assert_refused(with_elements(10000 - present + 1), "too many elements")
        # Before the parser: more than 20000 `<` bytes.
        self.assert_refused(with_elements(20001), "too many elements")

    def test_too_many_attributes(self):
        def element(count):
            attributes = "".join(f' a{number}="x"' for number in range(count))
            return self.good.replace(
                b"<md:Extensions>", f"<md:Extensions><a{attributes}/>".encode()
            )

        self.assert_accepted(element(64))
        self.assert_refused(element(65), "too many attributes")
        # 10000 attributes in all the document: 1000 elements with 10 attributes are over
        # the limit with the attributes that the document has.
        many = b"<a" + b"".join(b' a%d="x"' % number for number in range(10)) + b"/>"
        self.assert_refused(
            self.good.replace(b"<md:Extensions>", b"<md:Extensions>" + many * 1000),
            "too many attributes",
        )

    def test_too_many_levels(self):
        def nested(depth):
            # The elements are in md:Extensions, which is at level 2.
            return self.good.replace(
                b"<md:Extensions>",
                b"<md:Extensions>" + b"<a>" * depth + b"</a>" * depth,
            )

        self.assert_accepted(nested(62))
        self.assert_refused(nested(63), "too many levels")
        # The parser has its own limit of 256 levels.
        self.assert_refused(nested(300), "limit of the XML parser")

    def test_too_many_namespace_declarations(self):
        def element(count):
            declarations = "".join(
                f' xmlns:n{number}="urn:n{number}"' for number in range(count)
            )
            return self.good.replace(
                b"<md:Extensions>", f"<md:Extensions><a{declarations}/>".encode()
            )

        # The root has 2 declarations.
        self.assert_accepted(element(30))
        self.assert_refused(element(31), "too many namespace declarations")

    def test_root_that_is_not_an_entity_descriptor(self):
        self.assert_refused(b"<a/>", "not an md:EntityDescriptor")
        self.assert_refused(
            self.good.replace(b"urn:oasis:names:tc:SAML:2.0:metadata", b"urn:other"),
            "not an md:EntityDescriptor",
        )
        aggregate = (
            b'<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata"/>'
        )
        self.assert_refused(aggregate, "not an md:EntityDescriptor")

    def test_certificate_with_white_space(self):
        spaced = "\n   ".join(
            self.main.certificate[i : i + 64]
            for i in range(0, len(self.main.certificate), 64)
        )
        content = entity_descriptor(
            idp_role(key_descriptor("\n" + spaced + "\n", "signing")), saml.IDP
        )
        self.assert_accepted(content)

    def test_boolean_attribute_that_is_not_an_xs_boolean(self):
        # SPECIFICATION.md, section 6.3.1: such a value is not silently false.
        for attributes in [
            ' WantAuthnRequestsSigned="yes"',
            ' WantAuthnRequestsSigned="TRUE"',
            ' WantAuthnRequestsSigned=""',
        ]:
            with self.subTest(attributes=attributes):
                content = entity_descriptor(
                    idp_role(
                        key_descriptor(self.main.certificate, "signing"), attributes
                    ),
                    saml.IDP,
                )
                self.assert_refused(content, "is not true, false, 1 or 0")
        sso = b'Location="https://idp.example.org/sso"'
        self.assert_refused(
            self.good.replace(sso, sso + b' isDefault="yes"'),
            "isDefault of the metadata is not true, false, 1 or 0",
        )

    def test_entity_id(self):
        self.assert_refused(
            entity_descriptor(idp_role(key_descriptor(self.main.certificate)), ""),
            "entityID",
        )

    def test_key_use_that_is_not_known(self):
        content = entity_descriptor(
            idp_role(key_descriptor(self.main.certificate, "other")), saml.IDP
        )
        self.assert_refused(content, "use that is not signing or encryption")

    def test_endpoint_with_no_location(self):
        self.assert_refused(
            self.good.replace(b' Location="https://idp.example.org/sso"', b""),
            "no Location",
        )

    def test_endpoint_with_an_index_that_is_not_a_number(self):
        sso = b'Location="https://idp.example.org/sso"'
        self.assert_refused(self.good.replace(sso, sso + b' index="-1"'), "index")


class SettingsTest(unittest.TestCase):
    """SPECIFICATION.md, section 13.3."""

    def setUp(self):
        self.main = key("main")
        # conforms_to has saml2int: the settings of a test can name that profile.
        self.descriptor = main_sp(conforms_to=["saml2int"])
        self.base = [
            "--descriptor",
            self.descriptor,
            *active_keys(self.main.path),
        ]

    def test_each_example_of_the_specification_starts(self):
        """The test gives each path as an option. Only the pinned certificate of the feed
        example changes: the test has no certificate with the fingerprint of the example.
        """
        # The sp example signs with RSA-PSS, which needs a key of 3072 bits.
        signer = key("example", "rsa:3072")
        examples = settings_examples()
        self.assertEqual([item["mode"] for item in examples], ["sp", "idp", "feed"])
        for index, value in enumerate(examples):
            mode = value["mode"]
            with self.subTest(mode=mode):
                if mode == "feed":
                    certificates = tempfile.mkdtemp(dir=DIRECTORY)
                    with open(signer.certificate_path) as file:
                        pem = file.read()
                    fingerprint = hashlib.sha256(
                        ssl.PEM_cert_to_DER_cert(pem)
                    ).hexdigest()
                    for source in value["feed"]["sources"].values():
                        for pin in source["certificates"]:
                            pin["sha256"] = fingerprint
                            with open(
                                os.path.join(certificates, pin["path"]), "w"
                            ) as file:
                                file.write(pem)
                    options = [
                        "--feed-input-dir",
                        tempfile.mkdtemp(dir=DIRECTORY),
                        "--store-dir",
                        tempfile.mkdtemp(dir=DIRECTORY),
                        "--feed-certificates-dir",
                        certificates,
                    ]
                else:
                    describe = sp_descriptor if mode == "sp" else idp_descriptor
                    keys = [signing_key(signer.certificate)]
                    options = [
                        "--descriptor",
                        descriptor_file(f"example-{mode}.json", describe(keys)),
                        *active_keys(signer.path),
                        "--metadata-dir",
                        metadata_dir(),
                    ]
                path = write_file(f"example-{index}.json", json.dumps(value))
                status, error, _ = start(mode, "check", "--settings", path, *options)
                self.assertEqual((status, error), (0, ""))

    def assert_error(self, result, text):
        self.assertEqual(result[0], 2, result[1])
        self.assertIn(text, result[1])

    def saml2int_settings(self, **overrides):
        value = {
            "profile": {"default": {"name": "saml2int"}},
            "checks": {"clock_skew_seconds": 180},
            "metadata": {"require_valid_until": True},
            "signature": {"rsa_padding": "pkcs1"},
        }
        value.update(overrides)
        return write_file("saml2int-settings.json", settings_json(value))

    def eidas_sp(self, signer=None):
        eidas = signer or key("eidas", "ec:P-384")
        encryption = key("eidas-encryption", "rsa:3072")
        value = sp_descriptor(
            [
                signing_key(eidas.certificate),
                eidas_encryption_key(encryption.certificate),
            ],
            entity_id="https://sp.example.org/sp",
            conforms_to=["eidas"],
            authn_requests_signed=True,
            eidas={"node_country": "SE", "sp_type": "public"},
            algorithm_support=EIDAS_ALGORITHM_SUPPORT,
        )
        descriptor = descriptor_file(
            f"eidas-sp-{eidas.path.split('/')[-1]}.json", value
        )
        return eidas, encryption, descriptor

    def eidas_settings(self):
        return write_file(
            "eidas-settings.json",
            settings_json(
                {
                    "profile": {"default": {"name": "eidas"}},
                    "metadata": {"require_valid_until": True},
                }
            ),
        )

    def test_option(self):
        idp = descriptor_file(
            "settings-idp.json",
            idp_descriptor([signing_and_encryption_key(self.main.certificate)]),
        )
        result = info(
            "--descriptor",
            idp,
            *active_keys(self.main.path),
            "--limits-elements",
            "20000",
            "--metadata-max-age-seconds",
            "0",
            "--response-signing",
            "assertions",
            "--response-encryption",
            "required",
            "--response-encryption-algorithm",
            "aes128-gcm",
            "--decryption-signed-only",
            "true",
            "--checks-enforce-destination-when-signed",
            "false",
        )
        self.assertEqual(result["limits"]["elements"], 20000)
        self.assertEqual(result["metadata_max_age_seconds"], 0)
        # An identity provider has no response.verify: no verification policy and no
        # checks of a response.
        self.assertNotIn("verification", result["policy"])
        self.assertEqual(
            result["policy"]["response"],
            {
                "signing": "assertions",
                "encryption": "required",
                "encryption_algorithm": "aes128-gcm",
            },
        )
        self.assertTrue(result["policy"]["decryption"]["signed_only"])
        self.assertEqual(
            result["policy"]["checks"],
            {
                "enforce_destination_when_signed": False,
                "clock_skew_seconds": 60,
                "max_message_age_seconds": 300,
            },
        )

    def test_response_only_signing_is_not_permitted(self):
        result = check(*self.base, "--response-signing", "response")
        self.assert_error(result, "must be one of: both, assertions")

    def test_profile_default(self):
        result = info(*self.base)
        self.assertEqual(
            result["profile"],
            {"default": "web_sso", "peers": {}, "rules": {"web_sso": []}},
        )

    def test_profile_peers(self):
        settings = {
            "profile": {
                "default": {"name": "web_sso"},
                "peers": {"https://idp.example.org/metadata": {"name": "web_sso"}},
            }
        }
        path = write_file("settings.json", settings_json(settings))
        result = info(*self.base, "--settings", path)
        self.assertEqual(result["profile"]["default"], "web_sso")
        self.assertEqual(
            result["profile"]["peers"],
            {"https://idp.example.org/metadata": "web_sso"},
        )
        self.assertEqual(result["profile"]["rules"], {"web_sso": []})

    def test_profile_names_round_trip(self):
        status, error, output = start("schema", "settings")
        self.assertEqual((status, error), (0, ""))
        names = json.loads(output)["definitions"]["settings"]["profile"]["properties"][
            "default"
        ]["properties"]["name"]["enum"]
        for name in names:
            if name == "web_sso":
                self.assertEqual(info(*self.base)["profile"]["default"], name)
            elif name == "saml2int":
                settings = self.saml2int_settings()
                result = info(*self.base, "--settings", settings)
                self.assertEqual(result["profile"]["default"], name)
            else:
                eidas, encryption, descriptor = self.eidas_sp()
                settings = self.eidas_settings()
                result = info(
                    "--descriptor",
                    descriptor,
                    *active_keys(eidas.path, encryption.path),
                    "--settings",
                    settings,
                )
                self.assertEqual(result["profile"]["default"], name)
        # An unknown name is refused with the complete list from profiles::names_text().
        path = write_file(
            "settings.json",
            settings_json({"profile": {"default": {"name": "unknown"}}}),
        )
        result = check(*self.base, "--settings", path)
        for name in names:
            self.assertIn(name, result[1])

    def test_profile_has_no_option(self):
        self.assert_error(
            check(*self.base, "--profile", "web_sso"),
            "only in the settings file",
        )

    def test_saml2int_start_rules(self):
        settings = self.saml2int_settings()
        result = info(*self.base, "--settings", settings)
        self.assertEqual(result["profile"]["default"], "saml2int")
        self.assertIn("saml2int-SDP-G01", result["profile"]["rules"]["saml2int"])
        # The clock skew is the profile's 3 to 5 minutes.
        bad = write_file(
            "settings.json",
            settings_json(
                {
                    "profile": {"default": {"name": "saml2int"}},
                    "metadata": {"require_valid_until": True},
                }
            ),
        )
        self.assert_error(check(*self.base, "--settings", bad), "saml2int-SDP-G01")
        # The metadata must have validUntil.
        bad = write_file(
            "settings.json",
            settings_json(
                {
                    "profile": {"default": {"name": "saml2int"}},
                    "checks": {"clock_skew_seconds": 180},
                }
            ),
        )
        self.assert_error(check(*self.base, "--settings", bad), "saml2int-SDP-MD03")
        # PSS is not in the saml2int signature algorithm.
        bad = write_file(
            "settings.json",
            settings_json(
                {
                    "profile": {"default": {"name": "saml2int"}},
                    "checks": {"clock_skew_seconds": 180},
                    "metadata": {"require_valid_until": True},
                    "signature": {"rsa_padding": "pss"},
                }
            ),
        )
        self.assert_error(check(*self.base, "--settings", bad), "saml2int-SDP-ALG01")
        # A certificate key below 2048 bits is refused.
        weak = key("weak", "rsa:1024")
        descriptor = descriptor_file(
            "weak.json",
            sp_descriptor(
                [
                    signing_and_encryption_key(self.main.certificate),
                    signing_key(weak.certificate),
                ],
                conforms_to=["saml2int"],
            ),
        )
        self.assert_error(
            check(
                "--descriptor",
                descriptor,
                *active_keys(self.main.path),
                "--settings",
                settings,
            ),
            "saml2int-SDP-MD06",
        )

    def test_eidas_start_rules(self):
        eidas, encryption, descriptor = self.eidas_sp()
        settings = self.eidas_settings()
        result = info(
            "--descriptor",
            descriptor,
            *active_keys(eidas.path, encryption.path),
            "--settings",
            settings,
        )
        self.assertEqual(result["profile"]["default"], "eidas")
        self.assertIn("eidas-SIG-01", result["profile"]["rules"]["eidas"])
        # An RSA signing key must use PSS and at least 3072 bits.
        for name, algorithm, rule in [
            ("eidas-rsa-2048", "rsa:2048", "eidas-SIG-02"),
            ("eidas-rsa-3072", "rsa:3072", "eidas-SIG-02"),
        ]:
            signer, encryption, port = self.eidas_sp(key(name, algorithm))
            self.assert_error(
                check(
                    "--descriptor",
                    port,
                    *active_keys(signer.path, encryption.path),
                    "--settings",
                    settings,
                ),
                rule,
            )

    def test_profile_shape(self):
        for profile, text in [
            ({"default": {"name": "any"}}, "must be one of: web_sso, saml2int, eidas"),
            ({"default": {"name": "web_sso", "other": 1}}, "must have only a name"),
            ({"default": "web_sso"}, "must be an object with a name"),
            ({"peers": {"": {"name": "web_sso"}}}, "empty or too long entity ID"),
            ({"peers": 1}, "peers must be an object"),
            ({"other": 1}, "has a field that is not known: other"),
            (5, "must be an object"),
        ]:
            path = write_file("settings.json", settings_json({"profile": profile}))
            self.assert_error(check(*self.base, "--settings", path), text)

    def test_eidas_key_transport_needs_aes_gcm(self):
        # The response settings are in the column of the idp mode only.
        idp = descriptor_file(
            "aes-gcm-idp.json", idp_descriptor([signing_key(self.main.certificate)])
        )
        for transport in ["rsa-oaep-sha256", "ecdh-es"]:
            result = check(
                "--descriptor",
                idp,
                *active_keys(self.main.path),
                "--response-key-transport",
                transport,
                "--response-encryption-algorithm",
                "aes128-cbc",
            )
            self.assert_error(result, "is not AES-GCM")

    def test_file_with_all_the_settings(self):
        settings = {
            "limits": {"elements": 300},
            "metadata": {"max_age_seconds": 60},
        }
        path = write_file("settings.json", settings_json(settings))
        # The file names no path: the options give each file and folder.
        with Process("--settings", path) as process:
            result = process.request("process.describe")["result"]
        with open(path, "rb") as file:
            digest = hashlib.sha256(file.read()).hexdigest()
        self.assertEqual(result["settings_sha256"], digest)
        self.assertEqual(result["limits"]["elements"], 300)
        self.assertEqual(result["metadata_max_age_seconds"], 60)
        self.assertEqual(result["metadata_dir"], os.path.realpath(metadata_dir()))
        self.assertEqual(result["entity"]["role"], "sp")

    def test_option_overrides_the_file(self):
        path = write_file(
            "settings.json",
            settings_json({"limits": {"elements": 300, "attributes": 700}}),
        )
        result = info(*self.base, "--settings", path, "--limits-elements", "400")
        self.assertEqual(result["limits"]["elements"], 400)
        self.assertEqual(result["limits"]["attributes"], 700)

    def test_the_file_names_no_path_and_does_not_turn_the_sandbox_off(self):
        """Each path of a file or a folder and sandbox are only command line
        options: the process knows each file that it reads before it opens the settings
        file. A file with one refuses the start, with each value."""
        cases = [
            ({"descriptor": "sp.json"}, "descriptor", "--descriptor"),
            ({"descriptor": 1}, "descriptor", "--descriptor"),
            ({"certificates_dir": "certs"}, "certificates_dir", "--certificates-dir"),
            ({"active_key": ["sp.key"]}, "active_key", "--active-key"),
            ({"active_key": "sp.key"}, "active_key", "--active-key"),
            ({"retired_key": ["old.key"]}, "retired_key", "--retired-key"),
            ({"metadata": {"dir": "metadata"}}, "metadata.dir", "--metadata-dir"),
            (
                {"metadata": {"trust_certificate": ["a.pem"]}},
                "metadata.trust_certificate",
                "--metadata-trust-certificate",
            ),
            ({"sandbox": "off"}, "sandbox", "--sandbox"),
            ({"sandbox": "full"}, "sandbox", "--sandbox"),
            ({"sandbox": False}, "sandbox", "--sandbox"),
        ]
        for settings, field, option in cases:
            with self.subTest(field=field):
                path = write_file("settings.json", settings_json(settings))
                self.assert_error(
                    check(*self.base, "--settings", path),
                    f"the field {field} of the settings file is only a command line"
                    f" option: {option}",
                )

    def test_unknown_option(self):
        self.assert_error(
            check(*self.base, "--no-such-option", "1"),
            "the option is not known: --no-such-option",
        )
        self.assert_error(
            check(*self.base, "--limits-namespace_uri_bytes", "100"),
            "the option is not known",
        )

    def test_option_with_no_value(self):
        self.assert_error(
            check(*self.base, "--limits-elements"), "the option has no value"
        )

    def test_option_given_two_times(self):
        result = check(
            *self.base, "--limits-elements", "100", "--limits-elements", "200"
        )
        self.assert_error(result, "the option is given two times")

    def test_settings_option_is_not_empty(self):
        self.assert_error(
            check(*self.base, "--settings", ""), "--settings must not be empty"
        )

    def test_settings_option_given_two_times(self):
        path = write_file("settings.json", "{}")
        self.assert_error(
            check(*self.base, "--settings", path, "--settings", path),
            "the option is given two times: --settings",
        )

    def test_value_out_of_range(self):
        for value in ["99", "100001", "-1", "abc", "", "1.5"]:
            self.assert_error(
                check(*self.base, "--limits-elements", value),
                "--limits-elements must be",
            )
        self.assert_error(
            check(*self.base, "--metadata-max-age-seconds", "31536001"),
            "must be from 0 to 31536000",
        )
        # The maximum age of a message cannot be turned off.
        for value in ["0", "59", "86401"]:
            self.assert_error(
                check(*self.base, "--checks-max-message-age-seconds", value),
                "must be from 60 to 86400",
            )

    def test_unknown_field_in_the_file(self):
        for settings in [
            {"other": 1},
            {"limits": {"other": 1}},
            {"limits": {"elements": {"deep": 1}}},
            {"limits": 5},
        ]:
            path = write_file("settings.json", settings_json(settings))
            result = check(*self.base, "--settings", path)
            self.assertEqual(result[0], 2, settings)
            self.assertIn("settings file", result[1])

    def test_repeated_field_in_the_file(self):
        for content, field in [
            (
                '{"limits": {"elements": 300}, "limits": {"elements": 400}}',
                "limits",
            ),
            (
                '{"limits": {"elements": 300, "elements": 400}}',
                "limits.elements",
            ),
            (
                '{"profile": {"default": {"name": "web_sso"}}, '
                '"profile": {"default": {"name": "saml2int"}}}',
                "profile",
            ),
        ]:
            path = write_file("settings.json", content)
            self.assert_error(
                check(*self.base, "--settings", path),
                f"the settings file has the field {field} two times",
            )

    def test_wrong_type_in_the_file(self):
        cases = [
            (
                {"limits": {"elements": "500"}},
                "limits.elements of the settings file must be a whole number",
            ),
            ({"limits": {"elements": 5.5}}, "must be a whole number"),
            ({"limits": {"elements": -5}}, "must be a whole number"),
            ({"limits": {"elements": 10}}, "must be from 100 to 100000"),
            (
                {"metadata": {"trust": ["source"]}},
                "metadata.trust of the settings file must be text",
            ),
            (
                {"signature": {"rsa_padding": "any"}},
                "must be one of: pkcs1, pss",
            ),
            (
                {"response": {"key_transport": "any"}},
                "must be one of: rsa-oaep-mgf1p, rsa-oaep-sha256",
            ),
        ]
        for settings, text in cases:
            path = write_file("settings.json", settings_json(settings))
            self.assert_error(check(*self.base, "--settings", path), text)

    def test_file_that_is_not_json(self):
        for content in ["", "not json", "[]", "1"]:
            path = write_file("settings.json", content)
            self.assert_error(
                check(*self.base, "--settings", path), "the settings file"
            )
        self.assert_error(
            check(*self.base, "--settings", "/no/such/file"), "cannot be read"
        )

    def test_file_names_its_mode(self):
        """A settings file is for one mode: its mode field is the mode of the command."""
        for settings, text in [
            ({}, 'the settings file has no field mode; for this command it is "sp"'),
            ({"mode": "idp"}, "the settings file is for the idp mode, not the sp mode"),
            ({"mode": "proxy"}, "the field mode of the settings file must be one of"),
            ({"mode": 1}, "the field mode of the settings file must be text"),
        ]:
            path = write_file("mode.json", json.dumps(settings))
            self.assert_error(check(*self.base, "--settings", path), text)
        path = write_file("mode.json", json.dumps({"mode": "sp"}))
        self.assertEqual(check(*self.base, "--settings", path)[:2], (0, ""))

    def test_file_with_too_many_json_levels(self):
        content = '{"limits":' + "[" * 64 + "]" * 64 + "}"
        path = write_file("settings.json", content)
        self.assert_error(
            check(*self.base, "--settings", path),
            "the settings file has too many JSON levels",
        )

    def test_help_has_each_setting(self):
        status, error, output = start("help")
        self.assertEqual((status, error), (0, ""))
        for option in ["--descriptor", "--certificates-dir", "--active-key",
                       "--retired-key SHA256:FILE", "--limits-elements",
                       "--metadata-dir", "--metadata-trust", "--metadata-max-age-seconds",
                       "--verification-signature-policy", "--response-signing",
                       "--response-encryption", "--response-encryption-algorithm",
                       "--response-key-transport", "--signature-rsa-padding",
                       "--decryption-signed-only", "--checks-enforce-audience",
                       "--settings", "--signing-key", "--publisher-key",
                       "--publisher-certificate", "--feed-input-dir", "--store-dir",
                       "--publish-max-validity-seconds", "--mdrpi-publisher",
                       "--assets-base-url", "feed.sources", "sp check", "peers check",
                       "feed check", "publish self-test"]:  # fmt: skip
            self.assertIn(option, output)

    def test_settings_schema_is_the_file_of_the_repository(self):
        status, error, output = start("schema", "settings")
        self.assertEqual((status, error), (0, ""))
        with open(schema_path("settings.schema.json")) as file:
            self.assertEqual(output, file.read())
        schema = json.loads(output)
        self.assertEqual(
            schema["oneOf"], [{"$ref": f"#/definitions/modes/{mode}"} for mode in MODES]
        )
        for mode in MODES:
            branch = schema["definitions"]["modes"][mode]
            self.assertEqual(branch["additionalProperties"], False, mode)
            self.assertEqual(branch["required"], ["mode"], mode)
            self.assertEqual(branch["properties"]["mode"]["const"], mode)
        self.assertEqual(
            schema["definitions"]["settings"]["limits.elements"]["maximum"], 100000
        )

    def test_settings_schema_states_the_table_of_the_settings(self):
        """The executable has settings.schema.json as bytes, and the table of the settings
        gives the options, --help and the fields of the file: --help shows the table, and
        each setting of it has the same form in the schema."""
        status, error, output = start("schema", "settings")
        self.assertEqual((status, error), (0, ""))
        schema = json.loads(output)
        status, error, help_text = start("help")
        self.assertEqual((status, error), (0, ""))
        # One entry of --help for each setting: the value of the option, the
        # description, the path in the file and the modes of its column.
        entries = re.findall(
            r"^  --\S+ (.*)\n      (.*)\n      In the settings file: (\S+)\n"
            r"      Modes: (.*)$",
            help_text,
            re.MULTILINE,
        )
        settings = {path: (value, text, modes) for value, text, path, modes in entries}
        # The settings with no command line option: each one is an object.
        objects = {
            path: (text, modes)
            for path, text, modes in re.findall(
                r"^  In the settings file: (\S+)\n      (.*)\n      Modes: (.*)$",
                help_text,
                re.MULTILINE,
            )
        }
        self.assertEqual(set(objects), {"profile", "restrictions", "feed.sources"})
        # The settings that are only an option: each path, and sandbox. The
        # schema of the file has none of them.
        only_options = set(
            re.findall(
                r"^  (--\S+) .*\n      .*\n      Only on the command line\.\n"
                r"      Modes: .*$",
                help_text,
                re.MULTILINE,
            )
        )
        self.assertEqual(
            only_options,
            {
                "--descriptor",
                "--certificates-dir",
                "--active-key",
                "--retired-key",
                "--metadata-dir",
                "--metadata-trust-certificate",
                "--feed-certificates-dir",
                "--feed-input-dir",
                "--store-dir",
                "--publisher-key",
                "--publisher-certificate",
                "--sandbox",
            },
        )

        found = schema["definitions"]["settings"]
        self.assertEqual(set(found), set(settings) | set(objects))
        # The column of each mode is the branch of the mode: a setting is in the
        # branch of each mode of its column, and in no other.
        branches = {mode: schema_settings_of_mode(schema, mode) for mode in MODES}

        def modes_of(path):
            return [mode for mode in MODES if path in branches[mode]]

        for path, (text, modes) in objects.items():
            self.assertEqual(found[path]["description"], text, path)
            self.assertEqual(modes_of(path), modes.split(", "), path)
        for path, (value, text, modes) in settings.items():
            field = found[path]
            self.assertEqual(modes_of(path), modes.split(", "), path)
            if value == "NUMBER":
                description = (
                    f"{field['description']} From {field['minimum']} to"
                    f" {field['maximum']}."
                )
                if "default" in field:
                    description += f" Default: {field['default']}."
                self.assertEqual((field["type"], text), ("integer", description), path)
            elif value == "true|false":
                default = "true" if field["default"] else "false"
                description = f"{field['description']} Default: {default}."
                self.assertEqual((field["type"], text), ("boolean", description), path)
            elif value == "TEXT":
                self.assertEqual(
                    (field["type"], field["minLength"], field["description"]),
                    ("string", 1, text),
                    path,
                )
            elif value == "ALGORITHM (can be given more than one time)":
                words = ", ".join(field["items"]["enum"])
                self.assertEqual(
                    (field["type"], f"{field['description']} One of: {words}."),
                    ("array", text),
                    path,
                )
            else:
                self.assertEqual(
                    (field["type"], "|".join(field["enum"]), field["description"]),
                    ("string", value, text),
                    path,
                )

    def test_the_help_of_each_mode_names_only_its_settings(self):
        """The column of each mode in the table gives the options of its help."""
        status, error, output = start("schema", "settings")
        schema = json.loads(output)
        found = schema["definitions"]["settings"]
        for mode in MODES:
            with self.subTest(mode=mode):
                branch = schema_settings_of_mode(schema, mode)
                status, error, output = start("help", mode, "jsonrpc")
                self.assertEqual((status, error), (0, ""))
                for path in found:
                    option = "  --" + re.sub("[._]", "-", path) + " "
                    if path in ("profile", "restrictions", "feed.sources"):
                        option = "  In the settings file: " + path + "\n"
                    if path in branch:
                        self.assertIn(option, output, path)
                    else:
                        self.assertNotIn(option, output, path)
                self.assertNotIn("      Modes: ", output)


class MetadataDirectoryTest(unittest.TestCase):
    """SPECIFICATION.md, section 9.1."""

    def setUp(self):
        self.main = key("main")
        descriptor = main_sp()
        self.base = [
            "--descriptor",
            descriptor,
            *active_keys(self.main.path),
            "--metadata-trust",
            "source",
        ]
        self.tmp = os.path.join(DIRECTORY, "tmp-" + self.id().split(".")[-1])
        os.makedirs(self.tmp)

    def test_directory_that_does_not_exist(self):
        status, error, _ = start(
            mode_word(*self.base),
            "check",
            *self.base,
            "--metadata-dir",
            "/no/such/directory",
        )
        self.assertEqual(status, 2)
        self.assertIn("the metadata directory does not exist", error)

    def test_directory_that_is_a_file(self):
        status, error, _ = start(
            mode_word(*self.base), "check", *self.base, "--metadata-dir", self.main.path
        )
        self.assertEqual(status, 2)
        self.assertIn("is not a directory", error)

    def test_configured_directory_must_not_be_writable_by_others(self):
        path = os.path.join(self.tmp, "shared")
        os.makedirs(path)
        os.chmod(path, 0o777)
        status, error, _ = start(
            mode_word(*self.base), "check", *self.base, "--metadata-dir", path
        )
        self.assertEqual(status, 2)
        self.assertIn("other users can write", error)

    def test_configured_directory_with_private_permissions(self):
        path = os.path.join(self.tmp, "private")
        os.makedirs(path)
        os.chmod(path, 0o700)
        status, error, _ = start(
            mode_word(*self.base), "check", *self.base, "--metadata-dir", path
        )
        self.assertEqual(status, 0, error)

    def test_no_directory_is_refused(self):
        # There is no default folder: sp, idp and peers do not start without the option.
        idp = [
            "--descriptor",
            descriptor_file(
                "no-dir-idp.json",
                idp_descriptor([signing_and_encryption_key(self.main.certificate)]),
            ),
            *active_keys(self.main.path),
            "--metadata-trust",
            "source",
        ]
        for name, mode, options in [
            ("sp", "sp", self.base),
            ("idp", "idp", idp),
            ("peers", "peers", ["--metadata-trust", "source"]),
        ]:
            for action in ["check", "jsonrpc"]:
                with self.subTest(mode=name, action=action):
                    status, error, output = start(mode, action, *options)
                    self.assertEqual(status, 2, error)
                    self.assertIn("--metadata-dir is necessary", error)
                    self.assertEqual(output, "")

    def test_an_empty_value_is_refused(self):
        status, error, _ = start("sp", "check", *self.base, "--metadata-dir", "")
        self.assertEqual(status, 2, error)

    def test_the_environment_names_no_directory(self):
        # TMPDIR gave the place of a default folder before. It has no effect now, and the
        # process makes no folder.
        status, error, _ = start(
            "sp", "check", *self.base, environment={"TMPDIR": self.tmp}
        )
        self.assertEqual(status, 2, error)
        self.assertIn("--metadata-dir is necessary", error)
        self.assertEqual(os.listdir(self.tmp), [])

    def test_process_writes_nothing_in_the_directory(self):
        path = os.path.join(self.tmp, "private")
        os.makedirs(path, 0o700)
        with Process(*self.base, "--metadata-dir", path, entity=False) as process:
            info = process.request("process.describe")["result"]
        self.assertEqual(info["metadata_dir"], os.path.realpath(path))
        self.assertEqual(os.listdir(path), [])


class WeakSettingTest(unittest.TestCase):
    """A setting that makes a check weaker than its default has a warning in the log."""

    def weak(self, *options, mode=None):
        if mode is None:
            process = Process(*options)
        else:
            process = Process(
                *options,
                "--metadata-dir",
                metadata_dir(),
                entity=False,
                command=[mode, "jsonrpc"],
            )
        lines = process.log_lines()
        events = [line["event"] for line in lines]
        # The warnings are after the start line and before each request.
        self.assertEqual(events[0], "start", events)
        self.assertEqual(events[-1], "stop", events)
        found = {}
        for line in lines:
            if line["event"] == "weak_setting":
                self.assertEqual(line["level"], "warning")
                found[line["setting"]] = (line["value"], line["default"])
        return found

    def test_the_defaults_have_no_warning(self):
        self.assertEqual(self.weak(), {})

    def test_each_weak_setting_has_one_warning(self):
        for option, setting, value, usual in [
            ("--metadata-max-age-seconds", "metadata.max_age_seconds", 0, 3600),
            ("--metadata-max-age-seconds", "metadata.max_age_seconds", 3601, 3600),
            ("--checks-clock-skew-seconds", "checks.clock_skew_seconds", 61, 60),
            ("--checks-clock-skew-seconds", "checks.clock_skew_seconds", 600, 60),
            (
                "--checks-max-message-age-seconds",
                "checks.max_message_age_seconds",
                301,
                300,
            ),
        ]:
            with self.subTest(setting=setting, value=value):
                self.assertEqual(
                    self.weak(option, str(value)), {setting: (value, usual)}
                )

    def test_a_value_at_the_default_or_stricter_has_no_warning(self):
        for option, value in [
            ("--metadata-max-age-seconds", 3600),
            ("--metadata-max-age-seconds", 1),
            ("--checks-clock-skew-seconds", 60),
            ("--checks-clock-skew-seconds", 0),
            ("--checks-max-message-age-seconds", 300),
            ("--checks-max-message-age-seconds", 60),
        ]:
            with self.subTest(option=option, value=value):
                self.assertEqual(self.weak(option, str(value)), {})

    def test_all_three_together(self):
        found = self.weak(
            "--metadata-max-age-seconds",
            "0",
            "--checks-clock-skew-seconds",
            "600",
            "--checks-max-message-age-seconds",
            "86400",
        )
        self.assertEqual(
            found,
            {
                "metadata.max_age_seconds": (0, 3600),
                "checks.clock_skew_seconds": (600, 60),
                "checks.max_message_age_seconds": (86400, 300),
            },
        )

    def test_peers_has_the_warning_of_its_own_setting_only(self):
        found = self.weak(
            "--metadata-trust",
            "source",
            "--metadata-max-age-seconds",
            "0",
            mode="peers",
        )
        self.assertEqual(found, {"metadata.max_age_seconds": (0, 3600)})


class MetadataTrustTest(unittest.TestCase):
    """SPECIFICATION.md, section 9.5: the trust decision is explicit."""

    def setUp(self):
        self.main = key("main")
        self.federation = key("federation")
        descriptor = main_sp("trust-sp.json")
        self.base = [
            "--descriptor",
            descriptor,
            *active_keys(self.main.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        self.certificate = self.federation.path.replace(".key", ".crt")

    def start_error(self, *options):
        status, error, _ = start(mode_word(*self.base), "jsonrpc", *self.base, *options)
        self.assertEqual(status, 2, error)
        return error

    def test_start_refuses_an_implicit_trust_decision(self):
        self.assertIn("metadata.trust", self.start_error())

    def test_signed_needs_a_trust_certificate(self):
        self.assertIn(
            "metadata.trust_certificate", self.start_error("--metadata-trust", "signed")
        )

    def test_source_refuses_a_trust_certificate(self):
        self.assertIn(
            "metadata.trust_certificate",
            self.start_error(
                "--metadata-trust",
                "source",
                "--metadata-trust-certificate",
                self.certificate,
            ),
        )

    def test_source_is_explicit_and_reported(self):
        with Process(*self.base, entity=False) as process:
            result = process.request("process.describe")["result"]
        self.assertEqual(result["metadata_trust"], "source")
        self.assertEqual(result["metadata_trust_certificates"], 0)

    def test_certificates_mean_signed_without_a_setting(self):
        with Process(
            *self.base,
            "--metadata-trust-certificate",
            self.certificate,
            entity=False,
        ) as process:
            result = process.request("process.describe")["result"]
        self.assertEqual(result["metadata_trust"], "signed")
        self.assertEqual(result["metadata_trust_certificates"], 1)


if __name__ == "__main__":
    unittest.main()
