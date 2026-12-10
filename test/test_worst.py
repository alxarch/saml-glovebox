"""The worst message of each shape, at the size that the limits permit.

SPECIFICATION.md, section 15.2, "Worst messages". Each message goes to a new process. The
request must complete in WORST_SECONDS, and the process must not use more than
WORST_MEGABYTES of memory. WORST_SECONDS is a regression bound for the shared CI runner;
the product target remains the 500 ms request limit. If a change makes a message slower or
larger than these limits, change the code or add a limit.
"""

import os
import time
import unittest

import saml
from harness import (
    TEST_EXECUTABLE,
    Process,
    descriptor_file,
    entity_descriptor,
    key,
    key_descriptor,
    metadata_dir,
    signing_and_encryption_key,
    sp_descriptor,
    sp_role,
    write_file,
)
from saml import (
    assertion,
    encode,
    fake_signature,
    response,
    sign,
    signature_template,
    transform,
)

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
        signature = fake_signature(element_id)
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

    def run_message(self, name, document):
        """Sends the message to a new process, records the measurements, returns the response."""
        if isinstance(document, str):
            document = document.encode()
        with Process(
            "--limits-request-ms", "5000", executable=TEST_EXECUTABLE
        ) as process:
            start = time.monotonic()
            result = process.request(
                "test.verify_signatures", {"saml_response": encode(document)}
            )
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

    def test_one_text_node_of_2_mib(self):
        self.accepted(
            "one text node of 2 MiB", response("<a>" + "x" * 2090000 + "</a>")
        )

    def test_2_mib_of_characters_with_an_escape_sequence(self):
        self.accepted("2 MiB of &amp;", response("<a>" + "&amp;" * 418000 + "</a>"))

    def test_one_id_of_2_mib(self):
        self.accepted("one ID of 2 MiB", response(f'<a ID="{"x" * 2090000}"/>'))

    def test_signed_element_with_an_id_of_1_mb(self):
        long_id = "x" * 1000000
        document = response(
            "<samlp:Extensions>" + signed_element(long_id) + "</samlp:Extensions>"
        )
        result = self.accepted("signed element with an ID of 1 MB", document)
        self.assertEqual(
            [item["reason"] for item in result["removed"]], ["not_permitted"]
        )

    # Elements, attributes, levels and namespace declarations.

    def test_9990_elements(self):
        self.accepted("9990 elements", response("<a/>" * 9990))

    def test_9990_elements_with_an_id(self):
        content = "".join(f'<a ID="i{number}"/>' for number in range(9990))
        self.accepted("9990 elements with an ID", response(content))

    def test_19990_elements_refused_after_the_parser(self):
        self.refused(
            "19990 elements, refused after the parser",
            response("<a/>" * 19990),
            "too_many_elements",
        )

    def test_500000_elements_refused_before_the_parser(self):
        self.refused(
            "500000 elements, refused before the parser",
            response("<a/>" * 500000),
            "too_many_elements",
        )

    def test_27000_attributes_refused_before_the_parser(self):
        content = (
            "<a" + ' b="c"' * 0 + "".join(f' a{n}="x"' for n in range(60)) + "/>"
        ) * 450
        self.refused(
            "27000 attributes, refused before the parser",
            response(content),
            "too_many_attributes",
        )

    def test_64_attributes_on_one_element(self):
        self.accepted(
            "64 attributes on one element",
            response("<a" + "".join(f' a{n}="x"' for n in range(64)) + "/>"),
        )

    def test_63_levels_with_2_mb_of_text(self):
        content = "<a>" * 62 + "x" * 2000000 + "</a>" * 62
        self.accepted("63 levels, 2 MB of text", response(content))

    def test_65_levels(self):
        self.refused("65 levels", response("<a>" * 64 + "</a>" * 64), "too_deep")

    def test_300_levels_refused_by_the_parser(self):
        self.refused(
            "300 levels, refused by the parser",
            response("<a>" * 300 + "</a>" * 300),
            "parser_limit",
        )

    def test_name_of_60000_bytes_refused_by_the_parser(self):
        name = "a" * 60000
        result = self.run_message(
            "name of 60000 bytes, refused by the parser", response(f"<{name}/>")
        )
        self.assertIn("error", result)

    def test_32_namespaces_and_a_signed_element_with_9900_elements(self):
        declarations = "".join(
            f' xmlns:n{number}="urn:n{number}"' for number in range(28)
        )
        document = response(
            f"<samlp:Extensions{declarations}>"
            + signed_element("_s1", "<a/>" * 9900)
            + "</samlp:Extensions>"
        )
        result = self.accepted(
            "32 namespaces, signed element with 9900 elements", document
        )
        self.assertEqual(
            [item["reason"] for item in result["removed"]], ["not_verified"]
        )

    def test_32_namespaces_and_32_removed_elements(self):
        declarations = "".join(
            f' xmlns:n{number}="urn:n{number}"' for number in range(28)
        )
        content = "".join(
            signed_element(f"_s{number}", "<a/>" * 280) for number in range(32)
        )
        result = self.accepted(
            "32 namespaces, 32 removed elements",
            response(f"<samlp:Extensions{declarations}>{content}</samlp:Extensions>"),
        )
        self.assertEqual(len(result["removed"]), 32)

    def test_44_namespaces(self):
        declarations = "".join(
            f' xmlns:n{number}="urn:n{number}"' for number in range(44)
        )
        self.refused(
            "44 namespaces", response(f"<a{declarations}/>"), "too_many_namespaces"
        )

    def test_entity_with_100000_elements(self):
        entity = '<!DOCTYPE a [<!ENTITY e "' + "&#60;b/&#62;" * 100 + '">]>'
        self.refused(
            "entity with 100000 elements", entity + response("&e;" * 1000), "doctype"
        )

    # Namespaces. One declaration can be in use by each element: canonicalization writes it
    # again for each element that uses it, and the JSON of an element has its namespace.

    def test_namespace_uri_at_the_limit_that_9000_elements_use(self):
        uri = "urn:" + "u" * 2044
        elements = (
            f'<Signed ID="_s1">{signature_template("_s1")}'
            + "<p:a/>" * 9000
            + "</Signed>"
        )
        document = response(
            f'<samlp:Extensions xmlns:p="{uri}">{elements}</samlp:Extensions>',
            signature=signature_template("_r1"),
        )
        # The signatures are correct, so canonicalization does all its work, two times.
        document = sign(sign(document, self.idp, "_s1"), self.idp, "_r1")
        result = self.accepted(
            "namespace URI of 2048 bytes that 9000 signed elements use", document
        )
        self.assertEqual(len(result["signatures"]), 2)

    def test_namespace_uri_of_1_mb(self):
        uri = "urn:" + "u" * 1000000
        content = (
            f'<samlp:Extensions xmlns:p="{uri}"><Signed ID="_s1">{fake_signature("_s1")}'
            + "<p:a/>" * 2000
            + "</Signed></samlp:Extensions>"
        )
        self.refused(
            "namespace URI of 1 MB that 2000 elements use",
            response(content),
            "namespace_too_long",
        )

    def test_prefix_list_with_100000_prefixes(self):
        prefixes = (
            '<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="'
            + " ".join(["samlp"] * 100000)
            + '"/>'
        )
        signature = fake_signature(
            "_s1",
            transforms=transform(saml.ENVELOPED) + transform(saml.EXCLUSIVE, prefixes),
        )
        document = response(
            "<samlp:Extensions>"
            + signed_element("_s1", "<a/>" * 9000, signature)
            + "</samlp:Extensions>"
        )
        result = self.accepted(
            "PrefixList with 100000 prefixes, 9000 elements", document
        )
        self.assertEqual(
            [item["reason"] for item in result["removed"]], ["not_permitted"]
        )

    def test_prefix_list_at_the_limit(self):
        words = " ".join(f"n{number}" for number in range(28)) + " samlp saml ds x"
        words += "".join(f" m{number}" for number in range(32))
        declarations = "".join(
            f' xmlns:n{number}="urn:n{number}"' for number in range(28)
        )
        prefixes = f'<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="{words}"/>'
        template = signature_template(
            "_s1",
            transforms=transform(saml.ENVELOPED) + transform(saml.EXCLUSIVE, prefixes),
        )
        content = (
            f'<samlp:Extensions{declarations}><Signed ID="_s1">{template}'
            + "<a/>" * 9000
            + "</Signed></samlp:Extensions>"
        )
        document = sign(response(content), self.idp, "_s1")
        result = self.accepted(
            "PrefixList with 64 prefixes, 28 namespaces, 9000 signed elements", document
        )
        self.assertEqual(len(result["signatures"]), 1)

    def test_9000_sibling_elements_each_with_its_own_namespace(self):
        elements = "".join(
            f'<n{number}:a xmlns:n{number}="urn:n{number}"/>' for number in range(9000)
        )
        content = f'<samlp:Extensions><Signed ID="_s1">{signature_template("_s1")}{elements}</Signed></samlp:Extensions>'
        result = self.accepted(
            "9000 signed sibling elements, each with its own namespace",
            sign(response(content), self.idp, "_s1"),
        )
        self.assertEqual(len(result["signatures"]), 1)

    # Signatures that xmlsec must not get.

    def removed_reasons(self, name, signature, count=1):
        content = "".join(
            signed_element(
                f"_s{number}", signature=signature.replace("#_s0", f"#_s{number}")
            )
            for number in range(count)
        )
        result = self.accepted(
            name, response("<samlp:Extensions>" + content + "</samlp:Extensions>")
        )
        return sorted(set(item["reason"] for item in result["removed"]))

    def test_xpointer_expression_in_a_reference(self):
        signature = fake_signature("_s0", uri="#xpointer(//*[count(//*)&gt;0])")
        content = signed_element("_s0", "<a/>" * 5000, signature)
        result = self.accepted(
            "XPointer expression in a reference",
            response("<samlp:Extensions>" + content + "</samlp:Extensions>"),
        )
        self.assertEqual(result["removed"][0]["reason"], "wrong_reference")

    def test_200_transforms_in_a_reference(self):
        signature = fake_signature("_s0", transforms=transform(saml.EXCLUSIVE) * 200)
        self.assertEqual(
            self.removed_reasons("200 transforms in a reference", signature),
            ["not_permitted"],
        )

    def test_manifest_with_200_references(self):
        reference = (
            '<ds:Reference URI="#_s0"><ds:DigestMethod Algorithm="'
            + saml.SHA256
            + '"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>'
        )
        signature = fake_signature(
            "_s0",
            more="<ds:Object><ds:Manifest>"
            + reference * 200
            + "</ds:Manifest></ds:Object>",
        )
        self.assertEqual(
            self.removed_reasons("manifest with 200 references", signature),
            ["not_permitted"],
        )

    def test_200_references_in_a_signature(self):
        reference = (
            '<ds:Reference URI="#_s0"><ds:DigestMethod Algorithm="'
            + saml.SHA256
            + '"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>'
        )
        signature = fake_signature("_s0", more_references=reference * 199)
        self.assertEqual(
            self.removed_reasons("200 references in a signature", signature),
            ["wrong_reference"],
        )

    def test_63_signatures_with_a_reference_to_a_different_element(self):
        signature = fake_signature("_other")
        self.assertEqual(
            self.removed_reasons(
                "63 signatures with a reference to a different element", signature, 63
            ),
            ["wrong_reference"],
        )

    def test_65_signatures(self):
        # The signatures have a reference to a different element, so xmlsec gets none of
        # them, and the limit for the number of signatures stops the message.
        content = "".join(
            signed_element(f"_s{number}", signature=fake_signature("_other"))
            for number in range(65)
        )
        self.refused(
            "65 signatures",
            response("<samlp:Extensions>" + content + "</samlp:Extensions>"),
            "too_many_signatures",
        )

    # Signatures that xmlsec gets, with 8 certificates.

    def test_60_signed_elements_that_do_not_verify(self):
        # The signature value is valid for no certificate: the process calculates no digest.
        content = "".join(
            signed_element(f"_s{number}", "<a/>" * 150) for number in range(60)
        )
        document = response("<samlp:Extensions>" + content + "</samlp:Extensions>")
        result = self.accepted("60 signed elements that do not verify", document)
        self.assertEqual(len(result["removed"]), 60)

    def test_63_signatures_that_do_not_verify_in_a_large_document(self):
        # The canonical form of each ds:SignedInfo is made with a walk of all the document.
        # The document has the largest number of elements, at the largest depth.
        signatures = "".join(signed_element(f"_s{number}") for number in range(63))
        deep = "<d>" * 55 + "<a/>" * 9000 + "</d>" * 55
        document = response(
            "<samlp:Extensions>" + signatures + deep + "</samlp:Extensions>"
        )
        result = self.accepted(
            "63 signatures that do not verify, 9000 elements at 58 levels", document
        )
        self.assertEqual(len(result["removed"]), 63)

    def correct_digest_wrong_value(self, count, content):
        """`count` signed elements with a correct digest and a signature value that is not valid.

        The digest is not a secret: an attacker can make it. The process tries the signature
        value with each of the 8 certificates, and calculates no digest.
        """
        elements = "".join(
            f'<Signed ID="_s{number}">{signature_template(f"_s{number}")}{content}</Signed>'
            for number in range(count)
        )
        document = response("<samlp:Extensions>" + elements + "</samlp:Extensions>")
        other = key("other")
        for number in range(count):
            document = sign(document, other, f"_s{number}")
        return document

    def test_30_signed_elements_with_a_correct_digest_and_a_wrong_value(self):
        result = self.accepted(
            "30 elements, correct digest, wrong value, 8 certificates",
            self.correct_digest_wrong_value(30, "<a/>" * 300),
        )
        self.assertEqual(
            [item["reason"] for item in result["removed"]], ["not_verified"] * 30
        )

    def test_one_element_of_1_8_mb_with_a_correct_digest_and_a_wrong_value(self):
        document = self.correct_digest_wrong_value(1, "<a>" + "x" * 1800000 + "</a>")
        result = self.accepted(
            "1.8 MB element, correct digest, wrong value, 8 certificates", document
        )
        self.assertEqual(len(result["removed"]), 1)

    def test_one_signed_element_of_1_8_mb_that_does_not_verify(self):
        content = signed_element("_s1", "<a>" + "x" * 1800000 + "</a>")
        result = self.accepted(
            "one signed element of 1.8 MB that does not verify",
            response("<samlp:Extensions>" + content + "</samlp:Extensions>"),
        )
        self.assertEqual(len(result["removed"]), 1)

    def test_signed_element_with_9800_elements_at_61_levels(self):
        deep = "<a>" * 58 + "<b/>" * 9700 + "</a>" * 58
        content = signed_element("_s1", deep)
        result = self.accepted(
            "signed element with 9800 elements at 61 levels",
            response("<samlp:Extensions>" + content + "</samlp:Extensions>"),
        )
        self.assertEqual(len(result["removed"]), 1)

    def nested(self, levels, text_bytes):
        """`levels` signed elements, each one in the one before it, with correct signatures."""
        inner = "<a>" + "x" * text_bytes + "</a>"
        for level in range(levels, 1, -1):
            inner = f'<Signed ID="_n{level}">{signature_template(f"_n{level}")}{inner}</Signed>'
        document = response(
            "<samlp:Extensions>" + inner + "</samlp:Extensions>",
            signature=signature_template("_r1"),
        )
        for level in range(levels, 1, -1):
            document = sign(document, self.idp, f"_n{level}")
        return sign(document, self.idp, "_r1")

    def test_4_signed_elements_in_signed_elements_of_1_8_mb(self):
        result = self.accepted(
            "4 signed elements in signed elements, 1.8 MB, correct",
            self.nested(4, 1800000),
        )
        self.assertEqual(len(result["signatures"]), 4)

    def test_5_signed_elements_in_signed_elements(self):
        self.refused(
            "5 signed elements in signed elements", self.nested(5, 1000), "signed_depth"
        )

    def test_signed_response_of_1_8_mb_with_a_signed_assertion(self):
        content = assertion(
            signature=signature_template("_a1"),
            content="<saml:Advice><a>" + "x" * 1800000 + "</a></saml:Advice>",
        )
        document = sign(
            response(content, signature=signature_template("_r1")), self.idp, "_a1"
        )
        result = self.accepted(
            "signed response of 1.8 MB with a signed assertion",
            sign(document, self.idp, "_r1"),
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
        cls.options = ["--descriptor", descriptor, "--metadata-dir", metadata_dir()]
        for item in cls.keys:
            cls.options += ["--key", item.path]

    def run_message(self, name, document):
        if isinstance(document, str):
            document = document.encode()
        with Process(
            *self.options,
            "--limits-request-ms",
            "5000",
            executable=TEST_EXECUTABLE,
            entity=False,
        ) as process:
            start = time.monotonic()
            result = process.request(
                "test.verify_signatures", {"saml_response": encode(document)}
            )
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

    def encrypted_assertions(self, count, recipient):
        """`count` encrypted assertions with 150 elements each, 8 in each child of the root."""
        plain = ""
        for number in range(count):
            if number % 8 == 0:
                plain += (
                    "<samlp:Extensions>"
                    if number == 0
                    else "</samlp:Extensions><samlp:Extensions>"
                )
            plain += saml.encrypted(
                assertion(
                    f"_e{number}",
                    content="<saml:Advice>" + "<b/>" * 150 + "</saml:Advice>",
                )
            )
        document = response(plain + "</samlp:Extensions>")
        for number in range(count):
            document = saml.encrypt(document, recipient, f"_e{number}")
        return document

    def test_encrypted_elements_that_the_last_key_decrypts(self):
        # The first element needs 8 tries. The key that decrypted it is tried first for the
        # next ones.
        result = self.accepted(
            "56 encrypted elements that the last of 8 keys decrypts",
            self.encrypted_assertions(56, key("main")),
        )
        self.assertEqual(result["decrypted"], 56)

    def test_encrypted_elements_that_no_key_decrypts_at_the_limit(self):
        count = MAX_KEY_OPERATIONS // 8
        result = self.accepted(
            f"{count} encrypted elements that none of 8 keys decrypts",
            self.encrypted_assertions(count, key("other")),
        )
        self.assertEqual(result["not_decrypted"], count)

    def test_encrypted_elements_that_no_key_decrypts_over_the_limit(self):
        count = MAX_KEY_OPERATIONS // 8 + 1
        self.refused(
            f"{count} encrypted elements that none of 8 keys decrypts",
            self.encrypted_assertions(count, key("other")),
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
            "encrypted element with 2000 encrypted keys", response(self.many_keys(2000))
        )
        self.assertEqual(result["not_decrypted"], 1)

    def test_elements_with_8_encrypted_keys_at_the_limit(self):
        # Each key is tried with each encrypted key: 8 keys and 8 encrypted keys are 64
        # private key operations for one element.
        count = MAX_KEY_OPERATIONS // 64
        result = self.accepted(
            f"{count} encrypted elements with 8 encrypted keys, 8 keys",
            response(self.many_keys(8) * count),
        )
        self.assertEqual(result["not_decrypted"], count)

    def test_elements_with_8_encrypted_keys_over_the_limit(self):
        count = MAX_KEY_OPERATIONS // 64 + 1
        self.refused(
            f"{count} encrypted elements with 8 encrypted keys, 8 keys",
            response(self.many_keys(8) * count),
            "key_operations",
        )

    def test_cipher_reference_with_an_xpointer_expression(self):
        data = (
            f'<saml:EncryptedAssertion><xenc:EncryptedData {saml.XENC}><xenc:EncryptionMethod Algorithm="{saml.AES128_CBC}"/>'
            '<xenc:CipherData><xenc:CipherReference URI="#xpointer(//*[count(//*[count(//*)&gt;0])&gt;0])"/></xenc:CipherData>'
            "</xenc:EncryptedData></saml:EncryptedAssertion>"
        )
        document = response(
            "<samlp:Extensions>" + "<a/>" * 800 + "</samlp:Extensions>" + data
        )
        result = self.accepted("CipherReference with an XPointer expression", document)
        self.assertEqual(result["not_decrypted"], 1)

    def test_encrypted_assertion_of_1_8_mb(self):
        content = "<saml:Advice><a>" + "x" * 1300000 + "</a></saml:Advice>"
        plain = response(
            saml.encrypted(
                assertion("_a1", content=content, signature=signature_template("_a1"))
            )
        )
        document = saml.encrypt(sign(plain, self.idp, "_a1"), key("main"), "_a1")
        result = self.accepted(
            "signed and encrypted assertion of 1.3 MB (1.8 MB encrypted)", document
        )
        self.assertEqual((result["decrypted"], len(result["signatures"])), (1, 1))


# The tests of the class above run one time, with its name.
if __name__ == "__main__":
    unittest.main()
