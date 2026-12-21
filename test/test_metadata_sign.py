"""Tests of the offline subcommand `saml-glovebox sp|idp sign-metadata`: SPECIFICATION.md, section 13.4.

The command reads the descriptor of section 13.1, the file that the process reads. The
tests take the valid examples of test/descriptor/valid, give each one new keys, and sign
it. The process then starts with the same descriptor and key (`saml-glovebox sp|idp check`), the
signature verifies, and the command itself has already checked the XML with the strict
reader (the internal reader tests are in src/testing/descriptor_xml_tests.cpp).
"""

import copy
import datetime
import hashlib
import json
import os
import random
import re
import resource
import shutil
import signal
import subprocess
import tempfile
import time
import unittest
import xml.etree.ElementTree as ElementTree

import saml
from descriptor_reference import EXAMPLES, SCHEMA_PATH
from harness import (
    DIRECTORY,
    EXECUTABLE,
    key,
    active_keys,
    metadata_dir,
    write_file,
)

DS = "{http://www.w3.org/2000/09/xmldsig#}"
EXCLUSIVE = "{http://www.w3.org/2001/10/xml-exc-c14n#}"
SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256"
FIXTURES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fixtures")
_counter = 0

# For each valid example: the algorithm (of harness.key) of the key of each item of
# `keys`, and the signature method of the metadata. The first key signs.
EXAMPLE_KEYS = {
    ("web_sso", "sp"): (["rsa:2048"], saml.RSA_SHA256),
    ("web_sso", "idp"): (["ec:P-256"], saml.ECDSA_SHA256),
    ("saml2int", "sp"): (["rsa:2048", "rsa:2048"], saml.RSA_SHA256),
    ("saml2int", "idp"): (["rsa:2048", "rsa:2048"], saml.RSA_SHA256),
    ("eidas", "sp"): (["rsa:3072", "rsa:3072"], saml.RSA_PSS_SHA256),
    ("eidas", "idp"): (["rsa:3072"], saml.RSA_PSS_SHA256),
    ("saml2int-and-eidas", "sp"): (["ec:P-384", "rsa:3072"], saml.ECDSA_SHA256),
    ("saml2int-and-eidas", "idp"): (["ec:P-384"], saml.ECDSA_SHA256),
}


def unique(name):
    global _counter
    _counter = _counter + 1
    return f"{name}-{_counter}"


def run(*options, preexec_fn=None):
    return subprocess.run(
        [EXECUTABLE, *options],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        stdin=subprocess.DEVNULL,
        preexec_fn=preexec_fn,
    )


def until(days):
    now = datetime.datetime.now(datetime.timezone.utc)
    return (now + datetime.timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def example(directory, role):
    """The descriptor of test/descriptor/valid/DIRECTORY/ROLE.json, as a dict."""
    with open(os.path.join(EXAMPLES, "valid", directory, role + ".json")) as file:
        return json.load(file)


class KeyFile:
    """A key file that harness.key did not make."""

    def __init__(self, path):
        self.path = path


class Signed:
    """A descriptor in its own directory, with a new key for each item of `keys`. Each
    certificate is a file of the subdirectory certs, with a path relative to the
    descriptor."""

    def __init__(self, value, algorithms):
        self.directory = tempfile.mkdtemp(prefix="metadata-sign-", dir=DIRECTORY)
        os.makedirs(os.path.join(self.directory, "certs"))
        self.value = copy.deepcopy(value)
        self.keys = []
        for index, algorithm in enumerate(algorithms):
            item = key(unique("metadata-sign"), algorithm)
            name = f"certs/key-{index}.pem"
            shutil.copy(item.certificate_path, os.path.join(self.directory, name))
            self.value["keys"][index]["certificate"] = {"source": "file", "path": name}
            self.keys.append(item)
        self.path = os.path.join(self.directory, "descriptor.json")
        self.write()
        self.out = os.path.join(self.directory, "metadata.xml")

    def write(self):
        with open(self.path, "w") as file:
            json.dump(self.value, file, indent=2)

    def resolved(self):
        """The descriptor with each certificate inline, as the strict reader gives it."""
        value = copy.deepcopy(self.value)
        for index, item in enumerate(self.keys):
            value["keys"][index]["certificate"] = {
                "source": "inline",
                "der_base64": item.certificate,
            }
        return value

    def sign(self, key_item=None, valid_until=None, out=None, now=None):
        options = [
            self.value["role"],
            "sign-metadata",
            "--descriptor",
            self.path,
            "--signing-key",
            (key_item or self.keys[0]).path,
            "--valid-until",
            valid_until or until(7),
        ]
        if now is not None:
            options += ["--now", now]
        result = run(*options)
        if result.returncode == 0:
            with open(out or self.out, "w") as file:
                file.write(result.stdout)
        return result

    def xml(self, out=None):
        with open(out or self.out) as file:
            return file.read()


def check_settings(conforms_to, role, key_item):
    """A settings file of a process whose default profile is the last profile of
    conforms_to, with the settings that its start rules need."""
    profile = conforms_to[-1]
    value = {"mode": role, "profile": {"default": {"name": profile}}}
    if profile == "web_sso":
        return write_file(unique("metadata-settings") + ".json", json.dumps(value))
    value["metadata"] = {"require_valid_until": True}
    if role == "idp":
        value["response"] = {
            "signing": "both",
            "encryption": "required",
            "encryption_algorithm": "aes256-gcm",
        }
    if profile == "saml2int":
        value["checks"] = {"clock_skew_seconds": 180}
        value["signature"] = {"rsa_padding": "pkcs1"}
        if role == "idp":
            value["response"]["key_transport"] = "rsa-oaep-mgf1p"
    else:
        padding = "pkcs1"
        if not key_item.algorithm.startswith("ec:"):
            padding = "pss"
        value["signature"] = {"rsa_padding": padding}
        if role == "idp":
            value["response"]["key_transport"] = "rsa-oaep-sha256"
    return write_file(unique("metadata-settings") + ".json", json.dumps(value))


def check(signed):
    """`saml-glovebox sp|idp check` with the descriptor and the signing key of `signed`. The key of
    each certificate that encrypts is a key of the process too (descriptor-PAIR-02)."""
    paths = [signed.keys[0].path]
    for index, item in enumerate(signed.keys):
        if index > 0 and signed.value["keys"][index]["use"] != "signing":
            paths.append(item.path)
    options = [
        signed.value["role"],
        "check",
        "--descriptor",
        signed.path,
        *active_keys(*paths),
        "--metadata-dir",
        metadata_dir(),
        "--metadata-trust",
        "source",
        "--settings",
        check_settings(
            signed.value["conforms_to"], signed.value["role"], signed.keys[0]
        ),
    ]
    return run(*options)


def xmlsec1_verifies(certificate_path, xml):
    """True if the xmlsec1 command of Debian verifies the signature of the XML."""
    path = os.path.join(DIRECTORY, unique("metadata-verify") + ".xml")
    with open(path, "w") as file:
        file.write(xml)
    command = ["xmlsec1", "--verify", "--pubkey-cert-pem", certificate_path, path]
    return subprocess.run(command, capture_output=True, check=False).returncode == 0


def verifies(method, xml, key_item):
    """True if the signature of the XML verifies with the key of `key_item`."""
    if method == saml.RSA_PSS_SHA256:
        # The xmlsec1 command of Debian has no RSA-PSS: the openssl command verifies the
        # signature value of ds:SignedInfo.
        return saml.verify_pss(xml, key_item)
    return xmlsec1_verifies(key_item.certificate_path, xml)


def certificate_of_key(key_item, name):
    """The path of a new certificate for the key of `key_item`."""
    path = os.path.join(DIRECTORY, name + ".crt")
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-new",
            "-key",
            key_item.path,
            "-days",
            "30",
            "-subj",
            "/CN=" + name,
            "-out",
            path,
        ],
        check=True,
        capture_output=True,
    )
    return path


class SchemaTest(unittest.TestCase):
    def test_schema_is_the_descriptor_schema(self):
        result = run("schema", "descriptor")
        self.assertEqual(result.returncode, 0, result.stderr)
        with open(SCHEMA_PATH) as file:
            self.assertEqual(result.stdout, file.read())

    def test_mode_needs_one_of_its_subcommands(self):
        result = run("sp")
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertIn("sp needs one of the commands", result.stderr)


class SignTest(unittest.TestCase):
    def signed(self, directory, role):
        algorithms, _ = EXAMPLE_KEYS[(directory, role)]
        return Signed(example(directory, role), algorithms)

    def test_each_example_is_signed_and_accepted_by_check(self):
        for directory, role in EXAMPLE_KEYS:
            with self.subTest(example=directory, role=role):
                signed = self.signed(directory, role)
                valid_until = until(7)
                result = signed.sign(valid_until=valid_until)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue(result.stdout.startswith("<?xml"))
                checked = check(signed)
                self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_signature(self):
        for directory, role in EXAMPLE_KEYS:
            with self.subTest(example=directory, role=role):
                _, method = EXAMPLE_KEYS[(directory, role)]
                signed = self.signed(directory, role)
                result = signed.sign()
                self.assertEqual(result.returncode, 0, result.stderr)
                xml = signed.xml()
                signer = signed.keys[0]
                self.assertTrue(verifies(method, xml, signer))
                if method != saml.RSA_PSS_SHA256:
                    # saml.verify_pss examines only the signature value of ds:SignedInfo.
                    changed = xml.replace(signed.value["entity_id"], "https://evil/", 1)
                    self.assertFalse(verifies(method, changed, signer))
                other = key("metadata-sign-other-" + signer.algorithm, signer.algorithm)
                self.assertFalse(verifies(method, xml, other))

                root = ElementTree.fromstring(xml.encode())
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
                    references[0].find(DS + "DigestMethod").get("Algorithm"), SHA256
                )
                transforms = references[0].findall(f"{DS}Transforms/{DS}Transform")
                prefixes = transforms[-1].find(EXCLUSIVE + "InclusiveNamespaces")
                self.assertEqual(prefixes.get("PrefixList"), "xs")
                certificate = signature.find(
                    f"{DS}KeyInfo/{DS}X509Data/{DS}X509Certificate"
                )
                self.assertEqual("".join(certificate.text.split()), signer.certificate)

    def test_rsa_key_and_conforms_to_give_the_method(self):
        # One RSA key: RSA-SHA256 with web_sso and saml2int, RSA-PSS with eidas.
        for directory, method in [
            ("web_sso", saml.RSA_SHA256),
            ("saml2int", saml.RSA_SHA256),
            ("eidas", saml.RSA_PSS_SHA256),
        ]:
            with self.subTest(example=directory):
                value = example(directory, "idp")
                signed = Signed(value, ["rsa:3072"] * len(value["keys"]))
                result = signed.sign()
                self.assertEqual(result.returncode, 0, result.stderr)
                root = ElementTree.fromstring(signed.xml().encode())
                found = root.find(f"{DS}Signature/{DS}SignedInfo/{DS}SignatureMethod")
                self.assertEqual(found.get("Algorithm"), method)

    def test_two_runs_differ_only_in_the_signature_value(self):
        signed = self.signed("eidas", "sp")
        valid_until = until(7)
        first = os.path.join(signed.directory, "first.xml")
        second = os.path.join(signed.directory, "second.xml")
        self.assertEqual(signed.sign(valid_until=valid_until, out=first).returncode, 0)
        self.assertEqual(signed.sign(valid_until=valid_until, out=second).returncode, 0)
        pattern = re.compile(r"<ds:SignatureValue>.*?</ds:SignatureValue>", re.DOTALL)
        first_xml = signed.xml(first)
        second_xml = signed.xml(second)
        self.assertNotEqual(first_xml, second_xml)
        self.assertEqual(
            pattern.sub("<ds:SignatureValue/>", first_xml),
            pattern.sub("<ds:SignatureValue/>", second_xml),
        )

    def test_log_line(self):
        signed = self.signed("saml2int-and-eidas", "sp")
        valid_until = until(7)
        result = signed.sign(valid_until=valid_until)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("<?xml"))
        with open(signed.keys[0].path) as file:
            private = file.read().strip()
        self.assertNotIn(private, result.stderr)
        lines = [line for line in result.stderr.splitlines() if line.strip()]
        self.assertEqual(len(lines), 1, result.stderr)
        line = json.loads(lines[0])
        self.assertEqual(line["event"], "metadata_sign")
        self.assertEqual(line["conforms_to"], ["saml2int", "eidas"])
        self.assertEqual(line["valid_until"], valid_until)
        self.assertEqual(
            line["sha256"], hashlib.sha256(result.stdout.encode()).hexdigest()
        )


class RefusalTest(unittest.TestCase):
    def refused(self, signed, code, **options):
        result = signed.sign(**options)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn(code, result.stderr)
        self.assertEqual(result.stdout, "")
        return result

    def test_pair05(self):
        # A key that no certificate of the descriptor has.
        signed = Signed(example("saml2int", "sp"), ["rsa:2048", "rsa:2048"])
        result = self.refused(signed, "descriptor-PAIR-05", key_item=key("main"))
        self.assertIn(
            "descriptor-PAIR-05: --signing-key must agree with exactly one certificate",
            result.stderr,
        )
        # The key of a certificate of a key that only encrypts.
        self.refused(signed, "descriptor-PAIR-05", key_item=signed.keys[1])
        # Two keys that sign have a certificate of the same key.
        signed = Signed(example("saml2int", "idp"), ["rsa:2048", "rsa:2048"])
        shutil.copy(
            certificate_of_key(signed.keys[0], unique("metadata-same-key")),
            os.path.join(signed.directory, "certs/key-1.pem"),
        )
        self.refused(signed, "descriptor-PAIR-05")
        # The key of the second key that signs is correct.
        signed = Signed(example("saml2int", "idp"), ["rsa:2048", "rsa:2048"])
        result = signed.sign(key_item=signed.keys[1])
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_profile_rules(self):
        # A rule of the descriptor.
        value = example("eidas", "sp")
        value["entity_id"] = "http://connector.example.eu/metadata"
        self.refused(Signed(value, ["rsa:3072", "rsa:3072"]), "eidas-MD-04")
        # A rule of the certificates: eIDAS refuses a local P-256 key.
        value = example("saml2int-and-eidas", "idp")
        value["algorithm_support"]["signing_methods"][0]["min_key_bits"] = 256
        self.refused(Signed(value, ["ec:P-256"]), "eidas-KEY-04")
        # eIDAS refuses an RSA encryption key of less than 3072 bits.
        self.refused(
            Signed(example("eidas", "sp"), ["rsa:3072", "rsa:2048"]), "eidas-KEY-01"
        )

    def test_alg01(self):
        # The signing methods of algorithm_support do not have the method of the key.
        value = example("eidas", "idp")
        value["algorithm_support"]["signing_methods"] = [
            {"method": "ecdsa-sha256", "min_key_bits": 384}
        ]
        self.refused(Signed(value, ["rsa:3072"]), "descriptor-ALG-01")
        # The size of the key is not in the range.
        value = example("saml2int", "sp")
        value["algorithm_support"]["signing_methods"] = [
            {"method": "rsa-sha256", "min_key_bits": 4096}
        ]
        self.refused(Signed(value, ["rsa:2048", "rsa:2048"]), "descriptor-ALG-01")

    def test_descriptor_codes(self):
        signed = Signed(example("web_sso", "sp"), ["rsa:2048"])
        signed.value["other"] = True
        signed.write()
        self.refused(signed, "descriptor-JSON-02")
        signed.value.pop("other")
        signed.value["version"] = 2
        signed.write()
        self.refused(signed, "descriptor-VERSION-01")
        signed.value["version"] = 1
        signed.value["keys"][0]["certificate"]["path"] = "certs/missing.pem"
        signed.write()
        self.refused(signed, "descriptor-CERT-01")
        with open(signed.path, "w") as file:
            file.write('{"document": "saml-glovebox-descriptor", "document": 1}')
        self.refused(signed, "descriptor-JSON-01")

    def test_certificates_dir(self):
        """The certificates of the descriptor are beneath the folder of --certificates-dir,
        and not beneath the directory of the descriptor."""
        signed = Signed(example("web_sso", "sp"), ["rsa:2048"])
        certificates = tempfile.mkdtemp(prefix="metadata-certificates-", dir=DIRECTORY)
        name = "key-0.pem"
        shutil.move(os.path.join(signed.directory, "certs", name), certificates)
        signed.value["keys"][0]["certificate"]["path"] = name
        signed.write()
        self.refused(signed, "descriptor-CERT-01")
        command = [
            "sp",
            "sign-metadata",
            "--descriptor",
            signed.path,
            "--signing-key",
            signed.keys[0].path,
            "--valid-until",
            until(7),
            "--certificates-dir",
        ]
        result = run(*command, certificates)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(signed.keys[0].certificate, result.stdout)
        # A link out of the folder: the file is a correct certificate.
        outside = os.path.join(signed.directory, name)
        shutil.move(os.path.join(certificates, name), outside)
        os.symlink(outside, os.path.join(certificates, name))
        result = run(*command, certificates)
        self.assertEqual((result.returncode, result.stdout), (2, ""), result.stderr)
        self.assertIn("descriptor-CERT-01", result.stderr)
        self.assertIn(
            "is not beneath the folder of --certificates-dir: " + certificates,
            result.stderr,
        )

    def test_valid_until(self):
        signed = Signed(example("web_sso", "sp"), ["rsa:2048"])
        past = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() - 60))
        for value in [
            past,
            until(367),
            "2030-01-01",
            "2030-01-01T00:00:00+01:00",
            "2030-01-01T00:00:00",
            "tomorrow",
        ]:
            with self.subTest(valid_until=value):
                self.refused(signed, "--valid-until", valid_until=value)
        # The certificate ends before validUntil.
        self.refused(signed, "descriptor-CERT-03", valid_until=until(60))

    def test_certificate_not_valid_now(self):
        for name in ["expired", "notyet"]:
            with self.subTest(certificate=name):
                signed = Signed(example("web_sso", "sp"), ["rsa:2048"])
                shutil.copy(
                    os.path.join(FIXTURES, name + ".crt"),
                    os.path.join(signed.directory, "certs/key-0.pem"),
                )
                key_item = KeyFile(os.path.join(FIXTURES, name + ".key"))
                self.refused(signed, "descriptor-CERT-03", key_item=key_item)

    def test_now_option(self):
        signed = Signed(example("web_sso", "sp"), ["rsa:2048"])
        now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
        now_text = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        valid_until = (now + datetime.timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ")
        result = signed.sign(now=now_text, valid_until=valid_until)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(result.stdout.startswith("<?xml"))
        for value in ["2030-01-01", "tomorrow", "2030-01-01T00:00:00+01:00"]:
            with self.subTest(now=value):
                self.refused(signed, "--now", now=value)
        # A time before the certificate start is refused.
        self.refused(
            signed,
            "descriptor-CERT-03",
            now="2000-01-01T00:00:00Z",
            valid_until="2000-01-02T00:00:00Z",
        )

    def test_options(self):
        signed = Signed(example("web_sso", "sp"), ["rsa:2048"])
        for options in [
            ["--descriptor-json", signed.path],
            ["--descriptor", signed.path, "--profile", "eidas"],
            ["--descriptor", signed.path, "--descriptor", signed.path],
            ["--descriptor", signed.path, "--force"],
            ["--descriptor", ""],
        ]:
            with self.subTest(options=options):
                result = run(
                    "sp",
                    "sign-metadata",
                    *options,
                    "--signing-key",
                    signed.keys[0].path,
                    "--valid-until",
                    until(7),
                )
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, "")
        result = run("sp", "sign-metadata", "--help")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--descriptor FILE", result.stdout)
        self.assertIn("--signing-key FILE", result.stdout)
        self.assertNotIn("--key FILE", result.stdout)
        self.assertNotIn("--descriptor-json", result.stdout)
        # The mode refuses a descriptor of the other role.
        other = Signed(example("web_sso", "idp"), ["ec:P-256"])
        result = run(
            "idp",
            "sign-metadata",
            "--descriptor",
            signed.path,
            "--signing-key",
            signed.keys[0].path,
            "--valid-until",
            until(7),
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("needs a descriptor with the role idp", result.stderr)
        result = run(
            "sp",
            "sign-metadata",
            "--descriptor",
            other.path,
            "--signing-key",
            other.keys[0].path,
            "--valid-until",
            until(7),
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("needs a descriptor with the role sp", result.stderr)

    def test_files_that_cannot_be_read(self):
        signed = Signed(example("web_sso", "sp"), ["rsa:2048"])
        os.remove(signed.path)
        result = signed.sign()
        # The status of refused input, as in a role mode.
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("cannot be read", result.stderr)
        self.assertFalse(os.path.exists(signed.out))
        # The key file must be a regular file.
        signed = Signed(example("web_sso", "sp"), ["rsa:2048"])
        self.refused(signed, "not a regular file", key_item=KeyFile(signed.directory))

    def test_truncated_descriptor(self):
        randomizer = random.Random(1234)
        signed = Signed(example("eidas", "sp"), ["rsa:3072", "rsa:3072"])
        with open(signed.path) as file:
            text = file.read()
        for _ in range(20):
            with open(signed.path, "w") as file:
                file.write(text[: randomizer.randrange(1, len(text) - 2)])
            result = signed.sign()
            self.assertEqual(result.returncode, 2, result.stderr)
            self.assertIn("descriptor-JSON-01", result.stderr)
            self.assertFalse(os.path.exists(signed.out))


if __name__ == "__main__":
    unittest.main()
