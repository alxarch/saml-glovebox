"""Tests of the method metadata.sign: SPECIFICATION.md, section 13.1.6.

The XML is the write of the descriptor with validUntil and a signature. The signature
verifies with the signing certificate (the xmlsec1 command of Debian), has the method of
the messages of the process, and has `xs` in its PrefixList. validUntil is the time of the
call and the period, and not after the end of a certificate. Two calls give the same
document but for validUntil, DigestValue and SignatureValue.
"""

import calendar
import hashlib
import json
import os
import re
import subprocess
import time
import unittest
import xml.etree.ElementTree as ElementTree

import saml
import schema
from harness import (
    DIRECTORY,
    EXECUTABLE,
    Process,
    certificate_source,
    descriptor_file,
    encryption_key,
    idp_descriptor,
    key,
    key_directory,
    metadata_dir,
    signing_and_encryption_key,
    signing_key,
    sp_descriptor,
)

DS = "{http://www.w3.org/2000/09/xmldsig#}"
EXCLUSIVE = "{http://www.w3.org/2001/10/xml-exc-c14n#}"
PERIOD = 3600


def seconds(text):
    """The seconds of a time in UTC such as "2026-12-06T10:00:00Z"."""
    return calendar.timegm(time.strptime(text, "%Y-%m-%dT%H:%M:%SZ"))


def certificate_with_dates(name, not_before, not_after):
    """The base64 text of a new certificate with these dates ("20990101000000Z")."""
    path = os.path.join(DIRECTORY, name + ".crt")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-subj",
            "/CN=" + name,
            "-not_before",
            not_before,
            "-not_after",
            not_after,
            "-keyout",
            os.path.join(DIRECTORY, name + ".key"),
            "-out",
            path,
        ],
        check=True,
        capture_output=True,
    )
    with open(path) as file:
        return "".join(
            line for line in file.read().splitlines() if not line.startswith("-----")
        )


def xmlsec1_verifies(key_item, document):
    """True if the xmlsec1 command of Debian verifies the signature of the document."""
    path = os.path.join(DIRECTORY, "self-verify.xml")
    with open(path, "wb") as file:
        file.write(document)
    command = [
        "xmlsec1",
        "--verify",
        "--pubkey-cert-pem",
        key_item.path.replace(".key", ".crt"),
        path,
    ]
    return subprocess.run(command, capture_output=True, check=False).returncode == 0


def without_signature(text):
    """The XML with no ds:Signature element."""
    return re.sub(r"<ds:Signature\b.*?</ds:Signature>", "", text, flags=re.DOTALL)


class MetadataSelfTest(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.value = sp_descriptor([signing_and_encryption_key(self.main.certificate)])

    def options(self, value=None, *more, period=PERIOD, keys=None):
        descriptor = descriptor_file("self.json", value or self.value)
        paths = keys or [self.main.path]
        options = ["--descriptor", descriptor, "--active-keys", key_directory(*paths)]
        options += ["--metadata-dir", metadata_dir()]
        if period is not None:
            options += ["--self-metadata-valid-for-seconds", str(period)]
        return [*options, *more]

    def call(self, *options):
        with Process(*options, entity=False) as process:
            return process.request("metadata.sign")

    def result(self, *options):
        response = self.call(*options)
        self.assertIn("result", response, response)
        result = response["result"]
        self.assertEqual(
            schema.problems(result, schema.result_schema("metadata.sign")), []
        )
        return result

    def test_no_method_with_no_setting(self):
        with Process(*self.options(period=None), entity=False) as process:
            methods = process.request("process.describe")["result"]["methods"]
            discovered = process.request("rpc.discover")["result"]["methods"]
            response = process.request("metadata.sign")
            # The allowlist runs before the parameters are read: a parameter does not
            # change method_not_found into invalid_params.
            with_params = process.request("metadata.sign", {"bogus": 1})
        self.assertNotIn("metadata.sign", methods)
        self.assertNotIn("metadata.sign", {method["name"] for method in discovered})
        self.assertEqual(response["error"]["code"], -32601, response)
        self.assertEqual(with_params["error"]["code"], -32601, with_params)
        self.assertEqual(with_params["error"]["data"]["detail"], "method_not_found")
        with Process(*self.options(), entity=False) as process:
            methods = process.request("process.describe")["result"]["methods"]
            discovered = process.request("rpc.discover")["result"]["methods"]
        self.assertIn("metadata.sign", methods)
        self.assertIn("metadata.sign", {method["name"] for method in discovered})

    def test_setting_range(self):
        for period in ["3599", "31622401", "0", "x"]:
            result = subprocess.run(
                [
                    EXECUTABLE,
                    "sp",
                    "check",
                    *self.options(period=None),
                    "--metadata-trust",
                    "source",
                    "--self-metadata-valid-for-seconds",
                    period,
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 2, period)
            self.assertIn("--self-metadata-valid-for-seconds", result.stderr)
        status = subprocess.run(
            [EXECUTABLE, "schema", "settings"],
            capture_output=True,
            text=True,
            check=True,
        )
        setting = json.loads(status.stdout)["definitions"]["settings"][
            "self_metadata.valid_for_seconds"
        ]
        self.assertEqual((setting["minimum"], setting["maximum"]), (3600, 31622400))
        self.assertNotIn("default", setting)

    def test_no_parameter(self):
        with Process(*self.options(), entity=False) as process:
            response = process.request("metadata.sign", {"profile": "saml2int"})
        self.assertEqual(response["error"]["code"], -32602, response)

    def test_xml_is_the_write_of_the_descriptor(self):
        options = self.options()
        result = self.result(*options)
        self.assertEqual(
            result["sha256"], hashlib.sha256(result["xml"].encode()).hexdigest()
        )
        written = subprocess.run(
            [
                EXECUTABLE,
                "sp",
                "sign-metadata",
                "--descriptor",
                options[1],
                "--signing-key",
                self.main.path,
                "--valid-until",
                result["valid_until"],
            ],
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        self.assertEqual(written.returncode, 0, written.stderr)
        written_xml = written.stdout
        self.assertEqual(
            without_signature(result["xml"]), without_signature(written_xml)
        )

    def test_signature(self):
        for name, algorithm, more, method in [
            ("self-rsa", "rsa:2048", [], saml.RSA_SHA256),
            # The table of SPECIFICATION.md, section 13.4.3, gives the method of a
            # descriptor signature: signature.rsa_padding is for messages, and a
            # descriptor that does not conform to eidas has RSA-SHA256.
            (
                "self-pss",
                "rsa:3072",
                ["--signature-rsa-padding", "pss"],
                saml.RSA_SHA256,
            ),
            ("self-ec", "ec:P-256", [], saml.ECDSA_SHA256),
        ]:
            with self.subTest(name=name):
                signer = key(name, algorithm)
                value = sp_descriptor(
                    [
                        signing_key(signer.certificate),
                        encryption_key(self.main.certificate),
                    ]
                )
                options = self.options(value, *more, keys=[self.main.path, signer.path])
                result = self.result(*options, "--limits-request-ms", "5000")
                document = result["xml"].encode()
                if method == saml.RSA_PSS_SHA256:
                    # The xmlsec1 command of Debian has no RSA-PSS: the openssl command
                    # verifies the signature value of ds:SignedInfo.
                    self.assertTrue(saml.verify_pss(result["xml"], signer))
                    self.assertFalse(
                        saml.verify_pss(result["xml"], key("pss", "rsa:3072"))
                    )
                else:
                    self.assertTrue(xmlsec1_verifies(signer, document))
                    changed = document.replace(
                        b"https://sp.example.org/acs", b"https://evil/"
                    )
                    self.assertFalse(xmlsec1_verifies(signer, changed))
                    self.assertFalse(xmlsec1_verifies(self.main, document))

                root = ElementTree.fromstring(document)
                signature = root[0]
                self.assertEqual(signature.tag, DS + "Signature")
                self.assertEqual(len(root.findall(DS + "Signature")), 1)
                info = signature.find(DS + "SignedInfo")
                self.assertEqual(
                    info.find(DS + "CanonicalizationMethod").get("Algorithm"),
                    saml.EXCLUSIVE,
                )
                self.assertEqual(
                    info.find(DS + "SignatureMethod").get("Algorithm"), method
                )
                references = info.findall(DS + "Reference")
                self.assertEqual(len(references), 1)
                self.assertEqual(references[0].get("URI"), "")
                self.assertEqual(
                    references[0].find(DS + "DigestMethod").get("Algorithm"),
                    saml.SHA256,
                )
                transforms = references[0].findall(
                    DS + "Transforms/" + DS + "Transform"
                )
                self.assertEqual(
                    [item.get("Algorithm") for item in transforms],
                    [saml.ENVELOPED, saml.EXCLUSIVE],
                )
                prefixes = transforms[1].find(EXCLUSIVE + "InclusiveNamespaces")
                self.assertIn("xs", prefixes.get("PrefixList").split())
                certificate = signature.find(
                    DS + "KeyInfo/" + DS + "X509Data/" + DS + "X509Certificate"
                ).text
                self.assertEqual("".join(certificate.split()), signer.certificate)

    def test_valid_until(self):
        before = int(time.time())
        result = self.result(*self.options())
        after = int(time.time())
        valid_until = seconds(result["valid_until"])
        self.assertGreaterEqual(valid_until, before + PERIOD)
        self.assertLessEqual(valid_until, after + PERIOD)
        root = ElementTree.fromstring(result["xml"].encode())
        self.assertEqual(root.get("validUntil"), result["valid_until"])
        # The certificates of the tests end after 30 days: a longer period ends with the
        # earliest end of a certificate.
        with Process(*self.options(period=31622400), entity=False) as process:
            not_after = process.request("process.describe")["result"]["entity"][
                "signing"
            ][0]["not_after"]
            result = process.request("metadata.sign")["result"]
        self.assertEqual(result["valid_until"], not_after)

    def test_certificate_that_is_not_valid_now(self):
        # descriptor-CERT-03. A signing certificate with no key is permitted at the start.
        for name, not_before, not_after in [
            ("self-later", "20990101000000Z", "20991231000000Z"),
            ("self-expired", "20000101000000Z", "20010101000000Z"),
        ]:
            with self.subTest(name=name):
                other = certificate_with_dates(name, not_before, not_after)
                value = sp_descriptor(
                    [
                        signing_and_encryption_key(self.main.certificate),
                        {"use": "signing", "certificate": certificate_source(other)},
                    ]
                )
                response = self.call(*self.options(value))
                self.assertEqual(response["error"]["code"], -32603, response)
                self.assertEqual(
                    response["error"]["data"]["rule"], "descriptor-CERT-03"
                )

    def test_two_calls_differ_only_in_the_issuance_values(self):
        value = idp_descriptor([signing_key(self.main.certificate)])
        with Process(*self.options(value), entity=False) as process:
            first = process.request("metadata.sign")["result"]["xml"]
            time.sleep(1.1)
            second = process.request("metadata.sign")["result"]["xml"]
        self.assertNotEqual(first, second)

        def without_issuance_values(text):
            text = re.sub(r'validUntil="[^"]*"', 'validUntil=""', text)
            text = re.sub(r"<ds:DigestValue>[^<]*</ds:DigestValue>", "", text)
            return re.sub(r"<ds:SignatureValue>[^<]*</ds:SignatureValue>", "", text)

        self.assertEqual(
            without_issuance_values(first), without_issuance_values(second)
        )

    def test_metadata_self_is_described_with_the_types_its_signature_covers(self):
        entity_id = saml.IDP
        typed = {
            "type": "typed_text",
            "xsi_type": {
                "namespace": "http://www.w3.org/2001/XMLSchema",
                "name": "anyURI",
            },
            "text": "https://example.org/category",
        }
        value = idp_descriptor(
            [signing_key(self.main.certificate)],
            entity_id=entity_id,
            entity_attributes=[
                {
                    "name": "http://macedir.org/entity-category",
                    "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
                    "values": [typed],
                }
            ],
        )
        result = self.result(*self.options(value))
        root = ElementTree.fromstring(result["xml"].encode())
        self.assertIsNone(root.get("ID"))
        reference = root.find(DS + "Signature/" + DS + "SignedInfo/" + DS + "Reference")
        self.assertEqual(reference.get("URI"), "")
        saml.clear_metadata()
        self.addCleanup(saml.clear_metadata)
        saml.write_metadata([], entity_id=entity_id, content=result["xml"].encode())
        with Process(
            "--metadata-trust",
            "signed",
            "--metadata-trust-certificate",
            self.main.certificate_path,
        ) as process:
            response = process.request("metadata.describe", {"entity": entity_id})
        self.assertIn("result", response, response)
        self.assertEqual(response["result"]["entity_attributes"][0]["values"], [typed])


class SigningMethodRuleTest(unittest.TestCase):
    """descriptor-ALG-01 at the start: the advertised signing methods have the method that
    signs the metadata, for the size of the signing key."""

    def check(self, signing_methods):
        main = key("main")
        value = sp_descriptor(
            [signing_and_encryption_key(main.certificate)],
            algorithm_support={"signing_methods": signing_methods},
        )
        return subprocess.run(
            [
                EXECUTABLE,
                "sp",
                "check",
                "--descriptor",
                descriptor_file("alg.json", value),
                "--active-keys",
                key_directory(main.path),
                "--metadata-dir",
                metadata_dir(),
                "--metadata-trust",
                "source",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

    def test_signing_methods(self):
        for methods, status in [
            ([{"method": "rsa-sha256"}], 0),
            (
                [
                    {"method": "ecdsa-sha256"},
                    {"method": "rsa-sha256", "min_key_bits": 2048},
                ],
                0,
            ),
            ([{"method": "ecdsa-sha256"}], 2),
            ([{"method": "rsa-pss-sha256"}], 2),
            ([{"method": "rsa-sha256", "min_key_bits": 3072}], 2),
            ([{"method": "rsa-sha256", "max_key_bits": 1024}], 2),
        ]:
            with self.subTest(methods=methods):
                result = self.check(methods)
                self.assertEqual(result.returncode, status, result.stderr)
                if status:
                    self.assertTrue(
                        result.stderr.startswith("saml-glovebox: descriptor-ALG-01: "),
                        result.stderr,
                    )


if __name__ == "__main__":
    unittest.main()
