"""Tests of the metadata and publish modes and the feed.verify and descriptor.sign methods.

SPECIFICATION.md, sections 13.5.1 and 13.5.2.
"""

import hashlib
import json
import os
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ElementTree

import saml
import schema
from harness import DIRECTORY, EXECUTABLE, key, key_directory, schema_path
from publication_fixtures import FEED, entity, feed, logo_idp, pem, signed, utc

MD = "urn:oasis:names:tc:SAML:2.0:metadata"
MDRPI = "urn:oasis:names:tc:SAML:metadata:rpi"
DS = "http://www.w3.org/2000/09/xmldsig#"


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


def metadata_command():
    return ["metadata", "jsonrpc", "--metadata-trust", "source"]


def publish_command(key_item):
    return [
        "publish",
        "jsonrpc",
        "--publisher-key",
        key_item.path,
        "--certificate",
        key_item.path.replace(".key", ".crt"),
    ]


def source_signature():
    return {
        "url": FEED,
        "trust": {
            "mode": "signature",
            "certificates": [pem("feed-signer")],
            "require_valid_until": True,
        },
    }


def source_configured(require_valid_until=False):
    return {
        "url": FEED,
        "trust": {
            "mode": "configured",
            "require_valid_until": require_valid_until,
        },
    }


def request(method, params, request_id=1):
    message = {"jsonrpc": "2.0", "id": request_id, "method": method}
    if params is not None:
        message["params"] = params
    return message


class Workspace:
    def __init__(self):
        self.root = tempfile.mkdtemp(prefix="publication-", dir=DIRECTORY)
        self.cas = os.path.join(self.root, "cas")
        os.makedirs(self.cas)
        self.body = os.path.join(self.root, "feed.xml")
        self.publisher = key("publisher")


class MetadataModeTest(unittest.TestCase):
    def test_mode_methods_and_discover(self):
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as root:
            metadata_path = os.path.join(root, "metadata")
            os.makedirs(metadata_path)
            command = [
                "metadata",
                "jsonrpc",
                "--metadata-trust",
                "source",
                "--metadata-dir",
                metadata_path,
            ]
            code, responses, log = rpc(
                command,
                [request("process.describe", None), request("rpc.discover", None)],
            )
        self.assertEqual(code, 0, log)
        info = responses[0]["result"]
        self.assertEqual(info["mode"], "metadata")
        self.assertNotIn("entity", info)
        self.assertEqual(
            set(info["methods"]),
            {"rpc.discover", "process.describe", "metadata.describe", "feed.verify"},
        )
        names = {method["name"] for method in responses[1]["result"]["methods"]}
        self.assertEqual(
            names, {"process.describe", "metadata.describe", "feed.verify"}
        )
        self.assertEqual(
            schema.problems(info, schema.result_schema("process.describe")), []
        )

    def test_metadata_mode_has_no_key_option(self):
        result = subprocess.run(
            [
                EXECUTABLE,
                "metadata",
                "check",
                "--metadata-trust",
                "source",
                "--active-keys",
                key_directory(key("main").path),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("no descriptor or key option", result.stderr)

    def test_check_accepts_the_metadata_settings(self):
        result = subprocess.run(
            [EXECUTABLE, "metadata", "check", "--metadata-trust", "source"],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotEqual(result.stdout, "")

    def test_check_refuses_the_settings_of_a_local_entity(self):
        """The metadata mode has no local entity: a setting that only a local entity uses
        is a start error, from an option and from the settings file."""
        base = [EXECUTABLE, "metadata", "check", "--metadata-trust", "source"]
        for options, path in [
            (["--response-signing", "both"], "response.signing"),
            (["--checks-allow-unsolicited", "true"], "checks.allow_unsolicited"),
            (["--signature-rsa-padding", "pss"], "signature.rsa_padding"),
            (["--decryption-signed-only", "true"], "decryption.signed_only"),
            (
                ["--self-metadata-valid-for-seconds", "3600"],
                "self_metadata.valid_for_seconds",
            ),
            (
                ["--verification-signature-policy", "assertions"],
                "verification.signature_policy",
            ),
        ]:
            with self.subTest(path=path):
                result = subprocess.run(
                    [*base, *options],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual((result.returncode, result.stdout), (2, ""))
                self.assertIn(
                    f"the setting {path} is not for the metadata mode", result.stderr
                )
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as root:
            path = os.path.join(root, "settings.json")
            with open(path, "w") as file:
                json.dump({"response": {"encryption": "never"}}, file)
            result = subprocess.run(
                [*base, "--settings", path],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertIn(
            "the setting response.encryption is not for the metadata mode",
            result.stderr,
        )

    def test_check_accepts_the_settings_that_the_mode_uses(self):
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as root:
            path = os.path.join(root, "settings.json")
            with open(path, "w") as file:
                json.dump({"profile": {"default": {"name": "web_sso"}}}, file)
            result = subprocess.run(
                [
                    EXECUTABLE,
                    "metadata",
                    "check",
                    "--settings",
                    path,
                    "--metadata-trust",
                    "source",
                    "--metadata-max-age-seconds",
                    "60",
                    "--limits-request-ms",
                    "250",
                    "--limits-elements",
                    "5000",
                    "--process-max-requests",
                    "10",
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_help_has_only_the_settings_of_the_mode(self):
        for arguments in [
            ("metadata", "jsonrpc", "--help"),
            ("help", "metadata", "check"),
        ]:
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    [EXECUTABLE, *arguments],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                for option in [
                    "--metadata-dir",
                    "--metadata-trust",
                    "--limits-request-ms",
                    "--process-max-requests",
                ]:
                    self.assertIn("  " + option + " ", result.stdout)
                for option in [
                    "--descriptor",
                    "--active-keys",
                    "--retired-keys",
                    "--response-signing",
                    "--checks-allow-unsolicited",
                    "--signature-rsa-padding",
                    "--self-metadata-valid-for-seconds",
                ]:
                    self.assertNotIn("  " + option + " ", result.stdout)

    def test_methods_of_other_modes_fail_before_parameter_decoding(self):
        methods = [
            "response.verify",
            "authn_request.decode",
            "authn_request.create",
            "response.create",
            "logout_request.verify",
            "logout_response.create",
            "metadata.sign",
            "descriptor.sign",
        ]
        code, responses, log = rpc(
            metadata_command(),
            [
                request(method, {"bogus": 1}, index)
                for index, method in enumerate(methods)
            ],
        )
        self.assertEqual(code, 0, log)
        self.assertEqual(len(responses), len(methods))
        for method, response in zip(methods, responses):
            with self.subTest(method=method):
                self.assertEqual(response["error"]["code"], -32601, response)
                self.assertEqual(
                    response["error"]["data"]["detail"], "method_not_found"
                )

    def test_feed_verify_writes_the_cas_bundle(self):
        workspace = Workspace()
        body = signed(feed([entity("https://idp.example.org/idp")]))
        with open(workspace.body, "wb") as file:
            file.write(body)
        params = {
            "version": 1,
            "input": workspace.body,
            "out_dir": workspace.cas,
            "source": source_signature(),
        }
        code, responses, log = rpc(metadata_command(), [request("feed.verify", params)])
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        self.assertEqual(
            schema.problems(result, schema.result_schema("feed.verify")), []
        )
        self.assertEqual(result["version"], 1)
        self.assertEqual(result["descriptor_count"], 1)
        self.assertEqual(result["body_sha256"], hashlib.sha256(body).hexdigest())
        bundle = os.path.join(workspace.cas, result["out"])
        self.assertTrue(os.path.isfile(os.path.join(bundle, "verified.json")))
        self.assertTrue(os.path.isfile(os.path.join(bundle, "descriptors.jsonl")))
        self.assertTrue(os.path.isfile(os.path.join(bundle, "logos.jsonl")))
        with open(os.path.join(bundle, "descriptors.jsonl")) as file:
            line = json.loads(file.readline())
        self.assertEqual(line["entity_id"], "https://idp.example.org/idp")
        self.assertEqual(line["roles"], ["idp"])
        self.assertRegex(line["sha256"], "^[0-9a-f]{64}$")
        descriptor_xml = os.path.join(bundle, "descriptors", line["sha256"] + ".xml")
        descriptor_json = os.path.join(bundle, "descriptors", line["sha256"] + ".json")
        self.assertTrue(os.path.isfile(descriptor_xml))
        self.assertTrue(os.path.isfile(descriptor_json))
        with open(descriptor_json) as file:
            facts = json.load(file)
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
        # A second call reuses the content-addressed path.
        code, responses, log = rpc(metadata_command(), [request("feed.verify", params)])
        self.assertEqual(code, 0, log)
        self.assertEqual(responses[0]["result"], result)

    def test_feed_verify_configured_trust_has_no_clock(self):
        workspace = Workspace()
        body = feed(
            [
                entity(
                    "https://idp.example.org/idp",
                    attributes=' validUntil="2000-01-01T00:00:00Z"',
                )
            ],
            valid_until="2000-01-01T00:00:00Z",
        ).encode()
        with open(workspace.body, "wb") as file:
            file.write(body)
        params = {
            "version": 1,
            "input": workspace.body,
            "out_dir": workspace.cas,
            "source": source_configured(),
        }
        code, responses, log = rpc(metadata_command(), [request("feed.verify", params)])
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        self.assertEqual(result["feed_valid_until"], "2000-01-01T00:00:00Z")
        self.assertEqual(result["descriptor_count"], 1)

    def test_feed_verify_requires_valid_until_when_configured_so(self):
        workspace = Workspace()
        body = feed(
            [entity("https://idp.example.org/idp")],
        ).replace(' validUntil="', ' data-x="')
        # Remove the root validUntil attribute.
        root = ElementTree.fromstring(body.encode())
        root.attrib.pop("validUntil", None)
        body = ElementTree.tostring(root)
        with open(workspace.body, "wb") as file:
            file.write(body)
        params = {
            "version": 1,
            "input": workspace.body,
            "out_dir": workspace.cas,
            "source": source_configured(require_valid_until=True),
        }
        code, responses, log = rpc(metadata_command(), [request("feed.verify", params)])
        self.assertEqual(code, 0, log)
        self.assertIn("error", responses[0])
        self.assertEqual(responses[0]["error"]["code"], -32002)
        self.assertFalse(os.path.exists(os.path.join(workspace.cas, "feeds")))

    def test_feed_verify_refusal_writes_no_bundle(self):
        workspace = Workspace()
        body = feed([entity("https://idp.example.org/idp")]).encode()
        with open(workspace.body, "wb") as file:
            file.write(body)
        params = {
            "version": 1,
            "input": workspace.body,
            "out_dir": workspace.cas,
            "source": source_signature(),
        }
        code, responses, log = rpc(metadata_command(), [request("feed.verify", params)])
        self.assertEqual(code, 0, log)
        self.assertEqual(responses[0]["error"]["code"], -32003)
        self.assertFalse(os.path.exists(os.path.join(workspace.cas, "feeds")))
        self.assertFalse(os.path.exists(os.path.join(workspace.cas, "logos")))

    def test_feed_verify_parameter_checks(self):
        workspace = Workspace()
        base = {
            "version": 1,
            "input": workspace.body,
            "out_dir": workspace.cas,
            "source": source_configured(),
        }
        cases = [
            ("relative input", {**base, "input": "feed.xml"}, "wrong_type"),
            ("traversal", {**base, "input": "/a/../b.xml"}, "wrong_type"),
            ("relative out_dir", {**base, "out_dir": "cas"}, "wrong_type"),
            ("wrong version", {**base, "version": 2}, "out_of_range"),
            ("unknown member", {**base, "extra": 1}, "unknown_parameter"),
            (
                "missing input",
                {k: v for k, v in base.items() if k != "input"},
                "missing_parameter",
            ),
        ]
        for name, params, detail in cases:
            with self.subTest(name=name):
                code, responses, log = rpc(
                    metadata_command(), [request("feed.verify", params)]
                )
                self.assertEqual(code, 0, log)
                self.assertEqual(responses[0]["error"]["code"], -32602, responses[0])
                self.assertEqual(responses[0]["error"]["data"]["detail"], detail)

    def test_metadata_describe_needs_role_in_metadata_mode(self):
        with tempfile.TemporaryDirectory(dir=DIRECTORY) as root:
            metadata_path = os.path.join(root, "metadata")
            os.makedirs(metadata_path)
            command = [
                "metadata",
                "jsonrpc",
                "--metadata-trust",
                "source",
                "--metadata-dir",
                metadata_path,
            ]
            code, responses, log = rpc(
                command,
                [
                    request(
                        "metadata.describe",
                        {"entity": "https://idp.example.org/idp"},
                    )
                ],
            )
        self.assertEqual(code, 0, log)
        self.assertEqual(responses[0]["error"]["code"], -32602)
        self.assertEqual(responses[0]["error"]["data"]["detail"], "missing_member")


class PublishModeTest(unittest.TestCase):
    def verify_feed(self, workspace, body, source=None):
        with open(workspace.body, "wb") as file:
            file.write(body)
        params = {
            "version": 1,
            "input": workspace.body,
            "out_dir": workspace.cas,
            "source": source or source_signature(),
        }
        code, responses, log = rpc(metadata_command(), [request("feed.verify", params)])
        self.assertEqual(code, 0, log)
        self.assertIn("result", responses[0], responses[0])
        return responses[0]["result"]

    def descriptor_path(self, workspace, verified):
        bundle = os.path.join(workspace.cas, verified["out"])
        with open(os.path.join(bundle, "descriptors.jsonl")) as file:
            line = json.loads(file.readline())
        return os.path.join(bundle, "descriptors", line["sha256"] + ".xml")

    def sign_params(self, workspace, descriptor_path, **changes):
        params = {
            "version": 1,
            "input": descriptor_path,
            "out_dir": workspace.cas,
            "now": utc(0),
            "max_valid_until": utc(4 * 86400),
            "signature_method": "rsa-sha256",
            "mdrpi": None,
            "feed_publication": None,
            "assets_base_url": None,
        }
        params.update(changes)
        return params

    def test_mode_methods_and_discover(self):
        workspace = Workspace()
        code, responses, log = rpc(
            publish_command(workspace.publisher),
            [request("process.describe", None), request("rpc.discover", None)],
        )
        self.assertEqual(code, 0, log)
        info = responses[0]["result"]
        self.assertEqual(info["mode"], "publish")
        self.assertNotIn("entity", info)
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
        methods = [
            "response.verify",
            "authn_request.create",
            "response.create",
            "logout_request.create",
            "metadata.describe",
            "metadata.sign",
            "feed.verify",
        ]
        code, responses, log = rpc(
            publish_command(workspace.publisher),
            [
                request(method, {"bogus": 1}, index)
                for index, method in enumerate(methods)
            ],
        )
        self.assertEqual(code, 0, log)
        self.assertEqual(len(responses), len(methods))
        for method, response in zip(methods, responses):
            with self.subTest(method=method):
                self.assertEqual(response["error"]["code"], -32601, response)
                self.assertEqual(
                    response["error"]["data"]["detail"], "method_not_found"
                )

    def test_publish_check(self):
        workspace = Workspace()
        result = subprocess.run(
            [
                EXECUTABLE,
                "publish",
                "check",
                "--publisher-key",
                workspace.publisher.path,
                "--certificate",
                workspace.publisher.path.replace(".key", ".crt"),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        other = key("publisher-other", "ec:P-256")
        result = subprocess.run(
            [
                EXECUTABLE,
                "publish",
                "check",
                "--publisher-key",
                workspace.publisher.path,
                "--certificate",
                other.path.replace(".key", ".crt"),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("not the key of the publisher certificate", result.stderr)
        result = subprocess.run(
            [
                EXECUTABLE,
                "publish",
                "self-test",
                "--publisher-key",
                workspace.publisher.path,
                "--certificate",
                workspace.publisher.path.replace(".key", ".crt"),
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("self-test passed", result.stdout)

    def test_descriptor_sign_writes_bundle_and_result(self):
        workspace = Workspace()
        verified = self.verify_feed(
            workspace, signed(feed([entity("https://idp.example.org/idp")]))
        )
        descriptor = self.descriptor_path(workspace, verified)
        params = self.sign_params(workspace, descriptor)
        code, responses, log = rpc(
            publish_command(workspace.publisher), [request("descriptor.sign", params)]
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        self.assertEqual(
            schema.problems(result, schema.result_schema("descriptor.sign")), []
        )
        bundle = os.path.join(workspace.cas, result["out"])
        signed_path = os.path.join(bundle, "signed.xml")
        result_path = os.path.join(bundle, "result.json")
        self.assertTrue(os.path.isfile(signed_path))
        self.assertTrue(os.path.isfile(result_path))
        with open(result_path) as file:
            sidecar = json.load(file)
        self.assertEqual(sidecar["signed_sha256"], result["signed_sha256"])
        self.assertEqual(sidecar["valid_until"], result["valid_until"])
        self.assertEqual(sidecar["certificate_sha256"], result["certificate_sha256"])
        self.assertEqual(sidecar["facts"]["protocol"], "saml")
        self.assertEqual(sidecar["facts"]["entity_id"], "https://idp.example.org/idp")
        self.assertEqual(sidecar["facts"]["idp"]["conforms_to"], ["saml2int"])
        self.assertEqual(sidecar["logos"], [])
        self.assertIsNone(sidecar["removed_publication"])
        with open(result_path, "rb") as file:
            result_sha256 = hashlib.sha256(file.read()).hexdigest()
        self.assertEqual(result["result_sha256"], result_sha256)
        xml = ElementTree.parse(signed_path).getroot()
        self.assertEqual(xml.tag, f"{{{MD}}}EntityDescriptor")
        self.assertEqual(xml.get("entityID"), "https://idp.example.org/idp")
        self.assertEqual(xml.get("validUntil"), result["valid_until"])
        self.assertIsNotNone(xml.find(f"{{{DS}}}Signature"))
        claim = xml.find(
            f".//{{{MD}}}IDPSSODescriptor/{{{MD}}}Extensions/"
            f"{{urn:saml-glovebox:metadata:1}}ConformsTo"
        )
        self.assertIsNotNone(claim)
        self.assertEqual(claim.get("version"), "1")
        values = [
            item.text
            for item in claim.findall(
                "{urn:saml-glovebox:metadata:1}Profile"
            )
        ]
        self.assertEqual(values, ["saml2int"])

    def test_conformance_claim_replaces_an_old_claim(self):
        workspace = Workspace()
        verified = self.verify_feed(
            workspace, signed(feed([entity("https://idp.example.org/idp")]))
        )
        descriptor = self.descriptor_path(workspace, verified)
        with open(descriptor) as file:
            text = file.read()
        old = (
            '<md:Extensions><sg:ConformsTo xmlns:sg="urn:saml-glovebox:metadata:1"'
            ' version="1"><sg:Profile>eidas</sg:Profile></sg:ConformsTo></md:Extensions>'
        )
        text = text.replace("</md:IDPSSODescriptor>", old + "</md:IDPSSODescriptor>")
        with open(descriptor, "w") as file:
            file.write(text)
        params = self.sign_params(workspace, descriptor)
        code, responses, log = rpc(
            publish_command(workspace.publisher), [request("descriptor.sign", params)]
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        with open(os.path.join(workspace.cas, result["out"], "signed.xml")) as file:
            xml = file.read()
        self.assertEqual(xml.count("<sg:ConformsTo"), 1)
        self.assertNotIn(">eidas<", xml)

    def test_valid_until_is_capped_at_certificate_end(self):
        workspace = Workspace()
        verified = self.verify_feed(
            workspace, signed(feed([entity("https://idp.example.org/idp")]))
        )
        descriptor = self.descriptor_path(workspace, verified)
        params = self.sign_params(
            workspace, descriptor, max_valid_until=utc(60 * 86400)
        )
        code, responses, log = rpc(
            publish_command(workspace.publisher), [request("descriptor.sign", params)]
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        certificate_not_after = None
        with open(os.path.join(workspace.cas, result["out"], "result.json")) as file:
            certificate_not_after = json.load(file)["certificate_not_after"]
        self.assertEqual(result["valid_until"], certificate_not_after)

    def test_mdrpi_and_logos_and_input_key(self):
        workspace = Workspace()
        logo = "https://logos.example.org/logo.png"
        body = signed(feed([logo_idp("https://idp.example.org/idp", [logo])]))
        verified = self.verify_feed(workspace, body)
        descriptor = self.descriptor_path(workspace, verified)
        mdrpi = {
            "publisher": "https://mdq.example.org/",
            "creation_instant": utc(0),
            "publication_id": "publication-1",
        }
        params = self.sign_params(
            workspace,
            descriptor,
            mdrpi=mdrpi,
            assets_base_url="https://mdq.example.org/logos/",
        )
        code, responses, log = rpc(
            publish_command(workspace.publisher), [request("descriptor.sign", params)]
        )
        self.assertEqual(code, 0, log)
        result = responses[0]["result"]
        bundle = os.path.join(workspace.cas, result["out"])
        with open(os.path.join(bundle, "result.json")) as file:
            sidecar = json.load(file)
        self.assertEqual(len(sidecar["logos"]), 1)
        self.assertEqual(sidecar["logos"][0]["text"], logo)
        self.assertRegex(sidecar["logos"][0]["path"], "^[0-9a-f]{64}\\.png$")
        with open(os.path.join(bundle, "signed.xml")) as file:
            xml = file.read()
        self.assertIn("publication-1", xml)
        self.assertIn(
            "https://mdq.example.org/logos/" + sidecar["logos"][0]["path"], xml
        )
        # A different assets base URL gives a different sign inputs key.
        params2 = {**params, "assets_base_url": "https://mdq.example.org/other/"}
        code, second, log = rpc(
            publish_command(workspace.publisher), [request("descriptor.sign", params2)]
        )
        self.assertEqual(code, 0, log)
        self.assertNotEqual(
            second[0]["result"]["sign_inputs_key"], result["sign_inputs_key"]
        )

    def test_same_inputs_reuse_the_bundle(self):
        workspace = Workspace()
        verified = self.verify_feed(
            workspace, signed(feed([entity("https://idp.example.org/idp")]))
        )
        descriptor = self.descriptor_path(workspace, verified)
        ec = key("publisher-ec", "ec:P-256")
        params = self.sign_params(
            workspace, descriptor, signature_method="ecdsa-sha256"
        )
        command = publish_command(ec)
        code, first, log = rpc(command, [request("descriptor.sign", params)])
        self.assertEqual(code, 0, log)
        code, second, log = rpc(command, [request("descriptor.sign", params)])
        self.assertEqual(code, 0, log)
        self.assertEqual(first[0]["result"], second[0]["result"])
        self.assertEqual(first[0]["result"]["out"], second[0]["result"]["out"])

    def test_descriptor_sign_refusals_write_no_bundle(self):
        workspace = Workspace()
        verified = self.verify_feed(
            workspace, signed(feed([entity("https://idp.example.org/idp")]))
        )
        descriptor = self.descriptor_path(workspace, verified)
        cases = [
            (
                "certificate not valid now",
                self.sign_params(workspace, descriptor, now="2000-01-01T00:00:00Z"),
                -32005,
            ),
            (
                "validity before now",
                self.sign_params(
                    workspace,
                    descriptor,
                    now=utc(0),
                    max_valid_until="2000-01-01T00:00:00Z",
                ),
                -32005,
            ),
            (
                "missing nullable member",
                {
                    k: v
                    for k, v in self.sign_params(workspace, descriptor).items()
                    if k != "feed_publication"
                },
                -32602,
            ),
            (
                "unknown member",
                {**self.sign_params(workspace, descriptor), "extra": 1},
                -32602,
            ),
            (
                "relative path",
                self.sign_params(workspace, descriptor, input="descriptor.xml"),
                -32602,
            ),
            (
                "traversal",
                self.sign_params(workspace, descriptor, input="/a/../b.xml"),
                -32602,
            ),
        ]
        for name, params, code_value in cases:
            with self.subTest(name=name):
                code, responses, log = rpc(
                    publish_command(workspace.publisher),
                    [request("descriptor.sign", params)],
                )
                self.assertEqual(code, 0, log)
                self.assertEqual(
                    responses[0]["error"]["code"], code_value, responses[0]
                )
        self.assertFalse(os.path.exists(os.path.join(workspace.cas, "signatures")))

    def test_signature_method_must_agree_with_key(self):
        workspace = Workspace()
        verified = self.verify_feed(
            workspace, signed(feed([entity("https://idp.example.org/idp")]))
        )
        descriptor = self.descriptor_path(workspace, verified)
        params = self.sign_params(
            workspace, descriptor, signature_method="ecdsa-sha256"
        )
        code, responses, log = rpc(
            publish_command(workspace.publisher), [request("descriptor.sign", params)]
        )
        self.assertEqual(code, 0, log)
        self.assertEqual(responses[0]["error"]["code"], -32007)


if __name__ == "__main__":
    unittest.main()
