"""The worst message of each shape, at the size that the limits permit.

SPECIFICATION.md, section 15.2, "Worst messages". Each message goes to a new process. The
request must complete in WORST_SECONDS, and the process must not use more than
WORST_MEGABYTES of memory. WORST_SECONDS is a regression bound for the shared CI runner;
the product target remains the 500 ms request limit. If a change makes a message slower or
larger than these limits, change the code or add a limit.

The messages use valid signed assertions, so the sealed executable can verify them. Tests
that need the exact internal boundary or removed-element count without the checks of the
production interface are in src/testing/worst_tests.cpp.
"""

import os
import time
import unittest

import saml
from harness import (
    Process,
    descriptor_file,
    key,
    key_directory,
    metadata_dir,
    signing_and_encryption_key,
    sp_descriptor,
)
from saml import ACS, IDP, encode

# The time limit of a request is 500 ms by default, which is the product target. The CI
# runner is shared, and when it is busy it can be more than 4 times as slow as a
# development machine, so this test uses a larger regression bound. The tests give the
# process 5000 ms, so that a slow message gives a measurement and not only a stopped
# process.
WORST_SECONDS = float(os.environ.get("WORST_SECONDS", "4.0"))
WORST_MEGABYTES = int(os.environ.get("WORST_MEGABYTES", "200"))
# The limit of the process for the private key operations of one message.
MAX_KEY_OPERATIONS = 64

RESULTS = []


def peak_megabytes(process):
    """The largest resident memory that the process had, from /proc."""
    with open(f"/proc/{process.process.pid}/status") as file:
        for line in file:
            if line.startswith("VmHWM:"):
                return int(line.split()[1]) // 1024
    return 0


def signed_element(element_id, content="", signature=None):
    """An element with a signature that is not an assertion: a bad signature removes it."""
    if signature is None:
        signature = saml.fake_signature(element_id)
    return f'<Signed ID="{element_id}">{signature}{content}</Signed>'


class WorstMessageTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.idp = key("idp")
        saml.clear_metadata()
        # 8 certificates, which is the limit. The one that is correct is the last.
        saml.write_metadata([key(f"extra{number}") for number in range(7)] + [cls.idp])

    @classmethod
    def tearDownClass(cls):
        print()
        for name, size, seconds, megabytes, outcome in RESULTS:
            print(
                f"worst message: {name:62} {size:8} bytes {seconds:6.3f} s {megabytes:4} MB  {outcome}"
            )

    def document(
        self,
        extensions="",
        *,
        assertions="",
        carrier=True,
        carrier_signed=True,
        root_signature="",
    ):
        """A Response with a valid signed carrier assertion.

        The hostile content is in samlp:Extensions, so the SAML content checks see only the
        carrier assertion. A test that signs another element or the root does it after
        this call, before it sends the document.
        """
        carrier_xml = ""
        if carrier:
            signature = (
                saml.signature_template("_carrier") if carrier_signed else ""
            )
            carrier_xml = saml.login_assertion(
                "_carrier", signature=signature, attributes=""
            )
        if extensions:
            extensions = "<samlp:Extensions>" + extensions + "</samlp:Extensions>"
        document = saml.login_response(
            carrier_xml + assertions,
            extensions=extensions,
            signature=root_signature,
        )
        if carrier and carrier_signed:
            document = saml.sign(document, self.idp, "_carrier")
        return document

    def run_message(self, name, document):
        """Sends the message to a new process, records the measurements, returns the response."""
        if isinstance(document, str):
            document = document.encode()
        request = {
            "message": {"binding": "post", "encoded": encode(document)},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with Process("--limits-request-ms", "5000") as process:
            start = time.monotonic()
            result = process.request("response.verify", request)
            seconds = time.monotonic() - start
            self.assertIsNotNone(result, f"{name}: the process stopped")
            megabytes = peak_megabytes(process)
        outcome = result["error"]["data"]["detail"] if "error" in result else "accepted"
        RESULTS.append((name, len(document), seconds, megabytes, outcome))
        self.assertLess(seconds, WORST_SECONDS, name)
        self.assertLess(megabytes, WORST_MEGABYTES, name)
        return result

    def accepted(self, name, document):
        result = self.run_message(name, document)
        self.assertIn("result", result, result)
        return result["result"]

    def refused(self, name, document, detail):
        result = self.run_message(name, document)
        self.assertIn("error", result, name)
        self.assertEqual(result["error"]["data"]["detail"], detail, name)

    # The size of the message.

    def test_one_text_node_of_1_8_mib(self):
        self.accepted(
            "one text node of 1.8 MiB",
            self.document("<a>" + "x" * 1800000 + "</a>"),
        )

    def test_elements_within_and_over_the_limit(self):
        self.accepted("9000 elements", self.document("<a/>" * 9000))
        self.refused(
            "15000 elements, refused after the parser",
            self.document("<a/>" * 15000),
            "too_many_elements",
        )

    def test_attributes_within_and_over_the_limit(self):
        attrs = "".join(f' a{number}="x"' for number in range(64))
        self.accepted("64 attributes on one element", self.document(f"<a{attrs}/>"))
        content = (
            "<a" + "".join(f' a{number}="x"' for number in range(60)) + "/>"
        ) * 450
        self.refused(
            "27000 attributes, refused before the parser",
            self.document(content),
            "too_many_attributes",
        )

    def test_depth_within_and_over_the_limit(self):
        self.accepted(
            "60 levels, 1.8 MiB of text",
            self.document("<a>" * 60 + "x" * 1800000 + "</a>" * 60),
        )
        self.refused(
            "70 levels",
            self.document("<a>" * 70 + "</a>" * 70),
            "too_deep",
        )

    def test_namespaces_within_and_over_the_limit(self):
        declarations = "".join(
            f' xmlns:n{number}="urn:n{number}"' for number in range(27)
        )
        self.accepted(
            "27 namespaces and 9000 elements",
            self.document(f"<a{declarations}/>" + "<a/>" * 9000),
        )
        declarations = "".join(
            f' xmlns:n{number}="urn:n{number}"' for number in range(44)
        )
        self.refused(
            "44 namespaces",
            self.document(f"<a{declarations}/>"),
            "too_many_namespaces",
        )

    def test_namespace_uri_at_the_limit(self):
        uri = "urn:" + "u" * 2044
        self.accepted(
            "namespace URI of 2048 bytes",
            self.document(f'<a xmlns:p="{uri}"/>'),
        )
        self.refused(
            "namespace URI of 1 MB",
            self.document(
                f'<a xmlns:p="urn:{"u" * 1000000}"/>'
            ),
            "namespace_too_long",
        )

    def test_prefix_list_at_the_limit(self):
        prefixes = (
            '<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="'
            + " ".join(["samlp"] * 100000)
            + '"/>'
        )
        signature = saml.fake_signature(
            "_s1",
            transforms=saml.transform(saml.ENVELOPED)
            + saml.transform(saml.EXCLUSIVE, prefixes),
        )
        document = self.document(
            "<Signed ID=\"_s1\">"
            + signature
            + "<a/>" * 9000
            + "</Signed>"
        )
        result = self.accepted(
            "PrefixList with 100000 prefixes, 9000 elements", document
        )
        self.assertEqual(
            [item["reason"] for item in result["removed"]], ["not_permitted"]
        )

    # Signatures that xmlsec must not get.

    def test_signed_elements_that_do_not_verify(self):
        content = "".join(
            signed_element(f"_s{number}", "<a/>" * 150) for number in range(60)
        )
        document = self.document(content)
        result = self.accepted("60 signed elements that do not verify", document)
        self.assertEqual(len(result["removed"]), 60)

    def test_63_signatures_in_a_large_document(self):
        signatures = "".join(signed_element(f"_s{number}") for number in range(63))
        deep = "<d>" * 55 + "<a/>" * 9000 + "</d>" * 55
        document = self.document(signatures + deep)
        result = self.accepted("63 signatures that do not verify", document)
        self.assertEqual(len(result["removed"]), 63)

    def test_65_signatures(self):
        content = "".join(signed_element(f"_s{number}") for number in range(65))
        self.refused(
            "65 signatures",
            self.document(content),
            "too_many_signatures",
        )

    def test_signature_removal_reasons(self):
        cases = [
            (
                "XPointer expression",
                saml.fake_signature(
                    "_s0", uri="#xpointer(//*[count(//*)&gt;0])"
                ),
                "wrong_reference",
            ),
            (
                "200 transforms",
                saml.fake_signature(
                    "_s0", transforms=saml.transform(saml.EXCLUSIVE) * 200
                ),
                "not_permitted",
            ),
        ]
        for name, signature, reason in cases:
            with self.subTest(name=name):
                document = self.document(
                    signed_element("_s0", "<a/>" * 5000, signature)
                )
                result = self.accepted(name, document)
                self.assertEqual(result["removed"][0]["reason"], reason)

    def test_signed_response_of_1_8_mb_with_a_signed_assertion(self):
        assertion = saml.login_assertion(
            "_a1",
            signature=saml.signature_template("_a1"),
            attributes="",
            more="<saml:Advice><a>" + "x" * 1800000 + "</a></saml:Advice>",
        )
        document = saml.login_response(
            assertion,
            signature=saml.signature_template("_r1"),
        )
        document = saml.sign(document, self.idp, "_a1")
        document = saml.sign(document, self.idp, "_r1")
        result = self.accepted(
            "signed response of 1.8 MB with a signed assertion", document
        )
        self.assertEqual(len(result["signatures"]), 2)

    def test_signed_element_with_a_large_namespace_and_elements(self):
        uri = "urn:" + "u" * 2044
        elements = (
            f'<Signed ID="_s1">{saml.signature_template("_s1")}'
            + "<p:a/>" * 9000
            + "</Signed>"
        )
        document = self.document(
            f'<p:Elements xmlns:p="{uri}">{elements}</p:Elements>'
        )
        document = saml.sign(document, self.idp, "_s1")
        result = self.accepted(
            "namespace URI of 2048 bytes that 9000 signed elements use", document
        )
        self.assertEqual(len(result["signatures"]), 2)


class WorstEncryptedMessageTest(unittest.TestCase):
    """Encrypted elements, for a local entity with 8 decryption keys.

    A private key operation takes much more time than other work: the limit is
    MAX_KEY_OPERATIONS for one message.
    """

    @classmethod
    def setUpClass(cls):
        cls.idp = key("idp")
        saml.clear_metadata()
        saml.write_metadata([cls.idp])
        # A service provider with 8 keys. The key "main" is the last one.
        cls.keys = [key(f"extra{number}") for number in range(7)] + [key("main")]
        keys = [signing_and_encryption_key(item.certificate) for item in cls.keys]
        descriptor = descriptor_file("eight-keys.json", sp_descriptor(keys))
        cls.options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(*[item.path for item in cls.keys]),
            "--metadata-dir",
            metadata_dir(),
        ]

    def root_signed(self, content="", *, carrier=False):
        carrier_xml = ""
        if carrier:
            carrier_xml = saml.login_assertion("_carrier", attributes="")
        document = saml.login_response(
            carrier_xml + content,
            signature=saml.signature_template("_r1"),
        )
        return saml.sign(document, self.idp, "_r1")

    def run_message(self, name, document):
        if isinstance(document, str):
            document = document.encode()
        request = {
            "message": {"binding": "post", "encoded": encode(document)},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with Process(
            *self.options,
            "--limits-request-ms",
            "5000",
            entity=False,
        ) as process:
            start = time.monotonic()
            result = process.request("response.verify", request)
            seconds = time.monotonic() - start
            self.assertIsNotNone(result, f"{name}: the process stopped")
            megabytes = peak_megabytes(process)
        outcome = result["error"]["data"]["detail"] if "error" in result else "accepted"
        RESULTS.append((name, len(document), seconds, megabytes, outcome))
        self.assertLess(seconds, WORST_SECONDS, name)
        self.assertLess(megabytes, WORST_MEGABYTES, name)
        return result

    def accepted(self, name, document):
        result = self.run_message(name, document)
        self.assertIn("result", result, result)
        return result["result"]

    def refused(self, name, document, detail):
        result = self.run_message(name, document)
        self.assertIn("error", result, name)
        self.assertEqual(result["error"]["data"]["detail"], detail, name)

    @classmethod
    def tearDownClass(cls):
        print()
        for name, size, seconds, megabytes, outcome in RESULTS:
            if "ncrypt" in name or "CipherReference" in name:
                print(
                    f"worst message: {name:62} {size:8} bytes {seconds:6.3f} s {megabytes:4} MB  {outcome}"
                )

    def encrypted_assertions(self, count, recipient, *, carrier=False):
        """`count` encrypted assertions with 150 elements each."""
        carrier_xml = (
            saml.login_assertion("_carrier", attributes="") if carrier else ""
        )
        plain = "".join(
            saml.encrypted(
                saml.login_assertion(
                    f"_e{number}",
                    attributes="",
                    more="<saml:Advice>" + "<b/>" * 150 + "</saml:Advice>",
                )
            )
            for number in range(count)
        )
        document = saml.login_response(
            carrier_xml + plain,
            signature=saml.signature_template("_r1"),
        )
        for number in range(count):
            document = saml.encrypt(document, recipient, f"_e{number}")
        return saml.sign(document, self.idp, "_r1")

    def test_encrypted_elements_that_the_last_key_decrypts(self):
        # The first element needs 8 tries. The key that decrypted it is tried first for the
        # next ones.
        result = self.accepted(
            "56 encrypted elements that the last of 8 keys decrypts",
            self.encrypted_assertions(56, key("main")),
        )
        self.assertEqual(len(result["assertions"]), 56)

    def test_encrypted_elements_that_no_key_decrypts_at_the_limit(self):
        count = MAX_KEY_OPERATIONS // 8
        result = self.accepted(
            f"{count} encrypted elements that none of 8 keys decrypts",
            self.encrypted_assertions(count, key("other"), carrier=True),
        )
        self.assertEqual(result["not_decrypted"], count)

    def test_encrypted_elements_that_no_key_decrypts_over_the_limit(self):
        count = MAX_KEY_OPERATIONS // 8 + 1
        self.refused(
            f"{count} encrypted elements that none of 8 keys decrypts",
            self.encrypted_assertions(count, key("other"), carrier=True),
            "key_operations",
        )

    def test_unauthenticated_data_counts_the_operations_of_each_key(self):
        # No verified signature covers these elements. The first key decrypts each one,
        # and the 8 keys count for each element: the limit must not tell which try gave
        # XML. With a signature of the root, 9 such elements use 9 operations.
        def document(count):
            content = saml.login_assertion(
                "_carrier", signature=saml.signature_template("_carrier")
            )
            for number in range(count):
                content += saml.encrypted(
                    saml.encrypt_bytes(saml.assertion(f"_e{number}"), self.keys[0])
                )
            return saml.sign(saml.login_response(content), self.idp, "_carrier")

        count = MAX_KEY_OPERATIONS // 8
        result = self.accepted(
            f"{count} unauthenticated encrypted elements, 8 keys", document(count)
        )
        self.assertEqual(result["not_decrypted"], count)
        self.refused(
            f"{count + 1} unauthenticated encrypted elements, 8 keys",
            document(count + 1),
            "key_operations",
        )

    def many_keys(self, encrypted_keys):
        """An encrypted element with `encrypted_keys` encrypted keys that no key decrypts."""
        one = (
            f'<xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="{saml.RSA_OAEP}"/><xenc:CipherData>'
            f'<xenc:CipherValue>{"A" * 342}==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>'
        )
        return (
            f'<saml:EncryptedAssertion><xenc:EncryptedData {saml.XENC} Type="http://www.w3.org/2001/04/xmlenc#Element">'
            f'<xenc:EncryptionMethod Algorithm="{saml.AES128_CBC}"/><ds:KeyInfo>{one * encrypted_keys}</ds:KeyInfo>'
            f'<xenc:CipherData><xenc:CipherValue>{"A" * 64}</xenc:CipherValue></xenc:CipherData>'
            "</xenc:EncryptedData></saml:EncryptedAssertion>"
        )

    def test_encrypted_element_with_2000_encrypted_keys(self):
        result = self.accepted(
            "encrypted element with 2000 encrypted keys",
            self.root_signed(self.many_keys(2000), carrier=True),
        )
        self.assertEqual(result["not_decrypted"], 1)

    def test_elements_with_8_encrypted_keys_at_the_limit(self):
        count = MAX_KEY_OPERATIONS // 64
        result = self.accepted(
            f"{count} encrypted elements with 8 encrypted keys, 8 keys",
            self.root_signed(self.many_keys(8) * count, carrier=True),
        )
        self.assertEqual(result["not_decrypted"], count)

    def test_elements_with_8_encrypted_keys_over_the_limit(self):
        count = MAX_KEY_OPERATIONS // 64 + 1
        self.refused(
            f"{count} encrypted elements with 8 encrypted keys, 8 keys",
            self.root_signed(self.many_keys(8) * count, carrier=True),
            "key_operations",
        )

    def test_encrypted_assertion_of_1_8_mb(self):
        content = "<saml:Advice><a>" + "x" * 1300000 + "</a></saml:Advice>"
        assertion = saml.login_assertion(
            "_a1",
            signature=saml.signature_template("_a1"),
            attributes="",
            more=content,
        )
        plain = saml.login_response(
            saml.encrypted(assertion)
        )
        document = saml.encrypt(saml.sign(plain, self.idp, "_a1"), key("main"), "_a1")
        result = self.accepted(
            "signed and encrypted assertion of 1.3 MB (1.8 MB encrypted)", document
        )
        self.assertEqual((len(result["assertions"]), len(result["signatures"])), (1, 1))


if __name__ == "__main__":
    unittest.main()
