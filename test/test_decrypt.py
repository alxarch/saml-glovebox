"""Tests of the decryption of an incoming message: SPECIFICATION.md, section 6.7.

The messages are encrypted with the xmlsec1 command of the test image. The local entity of the tests
is a service provider with the key "main".
"""

import re
import unittest

import saml
from harness import (
    TEST_EXECUTABLE,
    Process,
    check_error,
    descriptor_file,
    encryption_key,
    entity_descriptor,
    key,
    key_descriptor,
    metadata_dir,
    signing_key,
    sp_descriptor,
    sp_role,
    write_file,
)
from saml import (
    assertion,
    encode,
    encrypt,
    encrypted,
    fake_signature,
    response,
    sign,
    signature_template,
)
from test_signatures import SignatureTestCase, verify


class DecryptTestCase(SignatureTestCase):
    def encrypted_response(
        self, recipient=None, assertion_id="_a1", signed=True, **options
    ):
        """A response with one encrypted assertion, which has a signature if `signed`."""
        signature = signature_template(assertion_id) if signed else ""
        document = response(encrypted(assertion(assertion_id, signature=signature)))
        if signed:
            document = sign(document, self.idp, assertion_id)
        return encrypt(document, recipient or self.main, assertion_id, **options)

    def assert_not_decrypted(self, document):
        result = self.result(document)
        self.assertEqual(
            (result["decrypted"], result["not_decrypted"]), (0, 1), document[:300]
        )
        self.assertEqual(result["assertions"], [])


class DecryptTest(DecryptTestCase):
    def test_encrypted_assertion(self):
        document = self.encrypted_response()
        self.assertNotIn("user@example.org", document)
        result = self.result(document)
        self.assertEqual((result["decrypted"], result["not_decrypted"]), (1, 0))
        self.assertEqual(len(result["assertions"]), 1)
        item = result["assertions"][0]
        self.assertEqual(
            (item["id"], item["signed"], item["encrypted"]), ("_a1", True, True)
        )
        self.assertIn("user@example.org", item["text"])
        self.assertEqual(
            [signature["element"] for signature in result["signatures"]], ["Assertion"]
        )

    def test_algorithms(self):
        for data, transport in [
            (saml.AES128_CBC, saml.RSA_OAEP),
            (saml.AES256_CBC, saml.RSA_1_5),
            (saml.TRIPLE_DES, saml.RSA_OAEP),
            (saml.AES256_GCM, saml.RSA_OAEP),
        ]:
            result = self.result(
                self.encrypted_response(data=data, transport=transport)
            )
            self.assertEqual(result["decrypted"], 1, (data, transport))

    def test_mgf_that_is_not_permitted(self):
        document = self.encrypted_response()
        method = f'<xenc:EncryptionMethod Algorithm="{saml.RSA_OAEP}"/>'
        self.assertIn(method, document)
        document = document.replace(
            method,
            f'<xenc:EncryptionMethod Algorithm="{saml.RSA_OAEP}">'
            '<xenc11:MGF xmlns:xenc11="http://www.w3.org/2009/xmlenc11#" '
            'Algorithm="urn:unknown"/></xenc:EncryptionMethod>',
            1,
        )
        self.assert_not_decrypted(document)

    def test_encrypted_key_key_info_is_not_used(self):
        document = self.encrypted_response()
        method = f'<xenc:EncryptionMethod Algorithm="{saml.RSA_OAEP}"/>'
        self.assertIn(method, document)
        # A KeyInfo in the EncryptedKey, with a valid certificate that is not the key of the
        # local entity. It is outside the ciphertext, so it does not change the encryption.
        key_info = (
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
            + self.other.certificate
            + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
        )
        document = document.replace(method, method + key_info, 1)
        self.assertIn(self.other.certificate, document)
        result = self.result(document)
        self.assertEqual(result["decrypted"], 1)

    def test_assertion_for_a_different_recipient_stays_encrypted(self):
        result = self.result(self.encrypted_response(recipient=self.other))
        self.assertEqual((result["decrypted"], result["not_decrypted"]), (0, 1))
        self.assertEqual(result["assertions"], [])

    def test_assertion_after_one_for_a_different_recipient_is_read(self):
        # A response for two recipients, in each sequence. The process decrypts each
        # encrypted assertion by itself: an assertion that it cannot decrypt does not stop
        # the reading of the one that is for it.
        for first, second in [("_other", "_a1"), ("_a1", "_other")]:
            document = response(
                encrypted(assertion(first, signature=signature_template(first)))
                + encrypted(assertion(second, signature=signature_template(second)))
            )
            document = sign(sign(document, self.idp, "_a1"), self.idp, "_other")
            document = encrypt(document, self.other, "_other")
            document = encrypt(document, self.main, "_a1")
            result = self.result(document)
            self.assertEqual((result["decrypted"], result["not_decrypted"]), (1, 1))
            self.assertEqual([item["id"] for item in result["assertions"]], ["_a1"])

    def test_retired_key_decrypts(self):
        result = self.result(
            self.encrypted_response(recipient=self.other),
            "--retired-key",
            self.other.path,
        )
        self.assertEqual(result["decrypted"], 1)

    def test_key_of_a_signing_certificate_does_not_decrypt(self):
        second = key("second")
        keys = [signing_key(self.main.certificate), encryption_key(second.certificate)]
        descriptor = descriptor_file("split.json", sp_descriptor(keys))
        options = [
            "--descriptor",
            descriptor,
            "--key",
            self.main.path,
            "--key",
            second.path,
            "--metadata-dir",
            metadata_dir(),
        ]
        with Process(*options, executable=TEST_EXECUTABLE, entity=False) as process:
            for recipient, decrypted in [(self.main, 0), (second, 1)]:
                document = self.encrypted_response(recipient=recipient)
                result = process.request(
                    "test.verify_signatures", {"saml_response": encode(document)}
                )
                self.assertEqual(result["result"]["decrypted"], decrypted)

    def test_signed_response_with_an_encrypted_assertion(self):
        # The signature of the response is for the encrypted data: it is verified first.
        document = response(
            encrypted(assertion("_a1")), signature=signature_template("_r1")
        )
        document = sign(encrypt(document, self.main, "_a1"), self.idp, "_r1")
        result = self.result(document, policy="response")
        self.assertEqual(
            [signature["element"] for signature in result["signatures"]], ["Response"]
        )
        self.assertEqual(
            [(item["id"], item["signed"]) for item in result["assertions"]],
            [("_a1", False)],
        )

    def test_assertion_with_no_signature_in_encrypted_data(self):
        result = self.result(self.encrypted_response(signed=False))
        self.assertEqual(result["decrypted"], 1)
        self.assertEqual(result["assertions"], [])
        self.assertEqual(
            result["removed"],
            [{"name": "Assertion", "id": "_a1", "reason": "not_signed"}],
        )

    def test_assertion_with_a_bad_signature_in_encrypted_data(self):
        document = response(
            encrypted(assertion("_a1", signature=fake_signature("_a1")))
        )
        self.assert_refused(
            verify(encrypt(document, self.main, "_a1")), -32003, "not_verified"
        )

    def test_assertion_of_a_different_issuer_in_encrypted_data(self):
        document = response(
            encrypted(assertion("_a1", issuer="https://other.example.org/idp")),
            signature=signature_template("_r1"),
        )
        document = sign(encrypt(document, self.main, "_a1"), self.idp, "_r1")
        self.assert_refused(verify(document), -32006, "assertion_issuer")

    def test_id_that_is_on_two_elements_after_decryption(self):
        document = response(
            encrypted(assertion("_a1"))
            + '<samlp:Extensions><e ID="_dup"/></samlp:Extensions>'
        )
        document = encrypt(document, self.main, "_a1").replace('ID="_dup"', 'ID="_a1"')
        self.assert_not_decrypted(document)

    def test_decrypted_data_that_is_not_an_assertion(self):
        content = '<saml:Attribute ID="_x" Name="mail"/>'
        document = encrypt(response(encrypted(content)), self.main, "_x")
        self.assert_not_decrypted(document)

    def test_decrypted_assertion_of_a_different_namespace(self):
        content = '<Assertion xmlns="urn:attacker" ID="_x"/>'
        document = encrypt(response(encrypted(content)), self.main, "_x")
        self.assert_not_decrypted(document)

    def test_assertion_in_the_advice_of_an_encrypted_assertion(self):
        inner = encrypted(assertion("_advice", text="advice@example.org"))
        outer = assertion(
            "_a1",
            content="<saml:Advice>" + inner + "</saml:Advice>",
            signature=signature_template("_a1"),
        )
        document = encrypt(response(encrypted(outer)), self.main, "_advice")
        document = encrypt(sign(document, self.idp, "_a1"), self.main, "_a1")
        result = self.result(document)
        self.assertEqual(result["decrypted"], 2)
        self.assertIn("advice@example.org", result["assertions"][0]["text"])

    def test_setting_only_in_signed(self):
        unsigned = self.encrypted_response()
        result = self.result(unsigned, "--decryption-signed-only", "true")
        self.assertEqual((result["decrypted"], result["not_decrypted"]), (0, 1))
        document = response(
            encrypted(assertion("_a1")), signature=signature_template("_r1")
        )
        document = sign(encrypt(document, self.main, "_a1"), self.idp, "_r1")
        result = self.result(document, "--decryption-signed-only", "true")
        self.assertEqual(result["decrypted"], 1)
        with Process("--decryption-signed-only", "yes") as process:
            self.assertEqual(process.close(), 2)


class EncryptedShapeTest(DecryptTestCase):
    """The examination of an encrypted element before xmlsec gets it.

    An element that does not obey a rule stays encrypted, and the answer is the same as for
    an element for a different recipient.
    """

    def setUp(self):
        super().setUp()
        self.document = self.encrypted_response()

    def replace(self, pattern, replacement, count=1):
        changed, number = re.subn(
            pattern, replacement, self.document, count=count, flags=re.S
        )
        self.assertGreater(number, 0, pattern)
        return changed

    def test_changed_encrypted_data(self):
        changed = self.replace(
            r"(</xenc:EncryptedKey></ds:KeyInfo>\s*<xenc:CipherData>\s*<xenc:CipherValue>)(.{8})",
            r"\1AAAAAAAA",
        )
        self.assert_not_decrypted(changed)

    def test_changed_encrypted_key(self):
        changed = self.replace(
            r"(<xenc:EncryptedKey[^>]*>.*?<xenc:CipherValue>)(.{8})", r"\1AAAAAAAA"
        )
        self.assert_not_decrypted(changed)

    def test_cipher_reference(self):
        changed = self.replace(
            r"(</ds:KeyInfo>\s*<xenc:CipherData>)\s*<xenc:CipherValue>.*?</xenc:CipherValue>",
            r'\1<xenc:CipherReference URI="#xpointer(//*)"/>',
        )
        self.assert_not_decrypted(changed)

    def test_algorithm_that_is_not_permitted(self):
        self.assert_not_decrypted(
            self.document.replace("xmlenc#aes128-cbc", "xmlenc#aes128-ecb")
        )
        self.assert_not_decrypted(
            self.document.replace("xmlenc#rsa-oaep-mgf1p", "xmlenc#rsa-other")
        )

    def test_element_that_is_not_in_the_lists(self):
        self.assert_not_decrypted(
            self.replace(r"<ds:KeyInfo>", "<ds:KeyInfo><ds:Transforms/>")
        )
        self.assert_not_decrypted(
            self.replace(r"<xenc:EncryptedData ", "<other/><xenc:EncryptedData ")
        )
        self.assert_not_decrypted(
            self.replace(
                r"</xenc:EncryptedData>",
                '</xenc:EncryptedData><saml:Assertion ID="_evil"/>',
            )
        )

    def test_key_name_in_the_key_info_of_the_data(self):
        self.assert_not_decrypted(
            self.replace(r"<ds:KeyInfo>", "<ds:KeyInfo><ds:KeyName>other</ds:KeyName>")
        )

    def test_key_info_in_the_encrypted_key_is_permitted_and_not_used(self):
        changed = self.replace(
            r"(<xenc:EncryptedKey[^>]*>\s*<xenc:EncryptionMethod[^>]*/>)",
            r"\1<ds:KeyInfo><ds:KeyName>some other key</ds:KeyName></ds:KeyInfo>",
        )
        self.assertEqual(self.result(changed)["decrypted"], 1)

    def test_no_encrypted_key(self):
        self.assert_not_decrypted(self.replace(r"<ds:KeyInfo>.*?</ds:KeyInfo>", ""))

    def test_nine_encrypted_keys(self):
        key_element = re.search(
            r"<xenc:EncryptedKey.*?</xenc:EncryptedKey>", self.document, flags=re.S
        ).group(0)
        copy = re.sub(r' Id="[^"]*"', "", key_element)
        eight = self.document.replace(key_element, copy * 7 + key_element)
        self.assertEqual(self.result(eight)["decrypted"], 1)
        nine = self.document.replace(key_element, copy * 8 + key_element)
        self.assert_not_decrypted(nine)

    def test_retrieval_method_to_an_encrypted_key_in_the_element(self):
        # The form that Shibboleth makes: the encrypted key is beside the encrypted data.
        key_element = re.search(
            r"<xenc:EncryptedKey.*?</xenc:EncryptedKey>", self.document, flags=re.S
        ).group(0)
        key_id = re.search(r'Id="([^"]*)"', key_element).group(1)
        retrieval = f'<ds:RetrievalMethod Type="http://www.w3.org/2001/04/xmlenc#EncryptedKey" URI="#{key_id}"/>'
        beside = key_element.replace(
            "<xenc:EncryptedKey ", f"<xenc:EncryptedKey {saml.XENC} ", 1
        )
        changed = self.document.replace(key_element, retrieval).replace(
            "</xenc:EncryptedData>", "</xenc:EncryptedData>" + beside
        )
        self.assertEqual(self.result(changed)["decrypted"], 1)
        # A reference to an element that is not in the encrypted element.
        outside = changed.replace(f'URI="#{key_id}"', 'URI="#_r1"')
        self.assert_not_decrypted(outside)
        self.assert_not_decrypted(
            changed.replace(f'URI="#{key_id}"', 'URI="#xpointer(//*)"')
        )
        with_transform = changed.replace(
            f'URI="#{key_id}"/>',
            f'URI="#{key_id}"><ds:Transforms/></ds:RetrievalMethod>',
        )
        self.assert_not_decrypted(with_transform)

    def hidden_signature(self):
        """A ds:Signature that has an ID, so that the test can encrypt it by itself."""
        return fake_signature("_a1").replace(
            "<ds:Signature", '<ds:Signature ID="_sig"', 1
        )

    def test_signature_that_only_a_second_decryption_shows(self):
        # The attack on pysaml2 on an encrypted signature. The attacker has only the
        # encryption certificate of the service provider. The ds:Signature of the assertion
        # is encrypted a second time, so that the assertion has no signature when it is
        # examined, and an encrypted assertion in saml:Advice makes a reader decrypt again.
        # A reader that decrypts in rounds and then looks for a ds:Signature finds one that
        # no one verified.
        advice = "<saml:Advice>" + encrypted(assertion("_advice")) + "</saml:Advice>"
        body = assertion(
            "_a1",
            signature=self.hidden_signature(),
            content=advice,
            text="evil@example.org",
        )
        document = encrypt(response(encrypted(body)), self.main, "_advice")
        document = encrypt(document, self.main, "_sig")
        self.assertNotIn("<ds:Signature", document)
        document = encrypt(document, self.main, "_a1")
        result = self.result(document)
        # The assertion is decrypted, has no signature, and is removed. The process does not
        # decrypt the data in the place of the signature, and not the advice of an assertion
        # that it removed.
        self.assertEqual(result["decrypted"], 1)
        self.assertEqual(result["assertions"], [])
        self.assertEqual(result["signatures"], [])
        self.assertEqual(
            result["removed"],
            [{"name": "Assertion", "id": "_a1", "reason": "not_signed"}],
        )

    def test_encrypted_data_in_the_place_of_a_signature_is_never_decrypted(self):
        # The same, in a response that the identity provider signed: the assertion stays,
        # and the encrypted data that is in no SAML encrypted element stays encrypted.
        body = assertion("_a1", signature=self.hidden_signature())
        document = response(body, signature=signature_template("_r1"))
        document = sign(encrypt(document, self.main, "_sig"), self.idp, "_r1")
        result = self.result(document, policy="response")
        self.assertEqual((result["decrypted"], result["not_decrypted"]), (0, 0))
        self.assertEqual(
            [(item["id"], item["signed"]) for item in result["assertions"]],
            [("_a1", False)],
        )
        self.assertEqual(
            [signature["element"] for signature in result["signatures"]], ["Response"]
        )

    def test_signature_in_an_encrypted_element_of_an_assertion(self):
        # A ds:Signature in a SAML encrypted element: the decrypted data must be the element
        # that the encrypted element is for.
        for name in ["EncryptedID", "EncryptedAttribute", "EncryptedAssertion"]:
            body = assertion("_a1", content=encrypted(self.hidden_signature(), name))
            document = response(body, signature=signature_template("_r1"))
            document = sign(encrypt(document, self.main, "_sig"), self.idp, "_r1")
            result = self.result(document, policy="response")
            self.assertEqual((result["decrypted"], result["not_decrypted"]), (0, 1))

    def test_plain_assertion_beside_encrypted_data_is_never_read(self):
        # Signature wrapping with an encrypted assertion: the attacker puts a plain assertion
        # in the saml:EncryptedAssertion, beside encrypted data that the process cannot
        # decrypt or does not examine.
        evil = assertion("_evil", text="evil@example.org")
        for document in [
            self.replace(r"</xenc:EncryptedData>", "</xenc:EncryptedData>" + evil),
            self.replace(r"<xenc:EncryptedData ", evil + "<xenc:EncryptedData "),
            self.encrypted_response(recipient=self.other).replace(
                "</saml:EncryptedAssertion>", evil + "</saml:EncryptedAssertion>"
            ),
            response(encrypted(evil)),
            response(encrypted(evil + self.fake_data())),
        ]:
            result = verify(document)
            if "result" in result:
                self.assertEqual(result["result"]["assertions"], [], document[:200])

    def fake_data(self):
        return f"<xenc:EncryptedData {saml.XENC}><xenc:CipherData><xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"

    def test_two_encrypted_data(self):
        data = re.search(
            r"<xenc:EncryptedData.*?</xenc:EncryptedData>", self.document, flags=re.S
        ).group(0)
        self.assert_not_decrypted(
            self.document.replace(data, data + re.sub(r' Id="[^"]*"', "", data))
        )


class DecryptLimitTest(DecryptTestCase):
    def fake_encrypted(self, name="EncryptedAssertion"):
        """An encrypted element with the correct shape that no key decrypts."""
        return (
            f'<saml:{name}><xenc:EncryptedData {saml.XENC} Type="http://www.w3.org/2001/04/xmlenc#Element">'
            f'<xenc:EncryptionMethod Algorithm="{saml.AES128_CBC}"/><ds:KeyInfo><xenc:EncryptedKey>'
            f'<xenc:EncryptionMethod Algorithm="{saml.RSA_OAEP}"/><xenc:CipherData><xenc:CipherValue>'
            + "A" * 344
            + "</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData>"
            f'<xenc:CipherValue>{"A" * 64}</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData></saml:{name}>'
        )

    def test_encrypted_elements_in_one_child_of_the_root(self):
        def document(count):
            return response(
                "<samlp:Extensions>"
                + self.fake_encrypted() * count
                + "</samlp:Extensions>"
            )

        self.assertEqual(self.result(document(8))["not_decrypted"], 8)
        self.assert_refused(verify(document(9)), -32001, "too_many_encrypted")
        # The limit is for each child of the root.
        two_children = response(
            ("<samlp:Extensions>" + self.fake_encrypted() * 8 + "</samlp:Extensions>")
            * 2
        )
        self.assertEqual(self.result(two_children)["not_decrypted"], 16)

    def test_signatures_and_encrypted_elements_have_one_limit(self):
        def document(count):
            return response(self.fake_encrypted() * count)

        self.assertEqual(self.result(document(64))["not_decrypted"], 64)
        self.assert_refused(verify(document(65)), -32001, "too_many_signatures")

    def test_other_encrypted_names(self):
        for name in ["EncryptedID", "EncryptedAttribute"]:
            self.assertEqual(
                self.result(response(self.fake_encrypted(name)))["not_decrypted"], 1
            )
        # samlp:NewEncryptedID is in the protocol namespace.
        new_id = self.fake_encrypted("NewEncryptedID").replace(
            "saml:NewEncryptedID", "samlp:NewEncryptedID"
        )
        self.assertEqual(self.result(response(new_id))["not_decrypted"], 1)
        # An element with a different name, or with the name in the wrong SAML namespace, is
        # not an encrypted element: the process does not give it to xmlsec.
        self.assertEqual(
            self.result(response(self.fake_encrypted("Other")))["not_decrypted"], 0
        )
        wrong = self.fake_encrypted().replace(
            "saml:EncryptedAssertion", "samlp:EncryptedAssertion"
        )
        self.assertEqual(self.result(response(wrong))["not_decrypted"], 0)
        self.assertEqual(
            self.result(response(self.fake_encrypted("NewEncryptedID")))[
                "not_decrypted"
            ],
            0,
        )

    def test_each_cause_of_a_failed_decryption_has_one_answer(self):
        # An attacker who changes the encrypted data must not see if the decrypted data is
        # XML. Data that is not XML, XML with an error, XML over a limit and XML that is not
        # the expected element give the same result.
        answers = []
        for content in [
            "not xml",
            "<saml:Assertion",
            "<gone:Assertion/>",
            "<saml:Attribute/>",
            "<saml:Assertion/><saml:Assertion/>",
            '<saml:Assertion xml:id="_x"/>',
            assertion(
                "_d",
                content="<saml:Advice>" + "<a>" * 70 + "</a>" * 70 + "</saml:Advice>",
            ),
        ]:
            data = saml.encrypt_bytes(content, self.main)
            result = self.result(response(encrypted(data)))
            answers.append(
                (result["decrypted"], result["not_decrypted"], result["assertions"])
            )
        self.assertEqual(answers, [(0, 1, [])] * len(answers))
        # The same function gives data that decrypts.
        data = saml.encrypt_bytes(assertion("_a1"), self.main)
        self.assertEqual(self.result(response(encrypted(data)))["decrypted"], 1)

    def test_decrypted_data_with_a_prefix_that_has_no_declaration(self):
        # The prefix is declared on the response when the assertion is encrypted, and the
        # attacker removes the declaration: the decrypted data then has a namespace error.
        content = "<saml:Advice><gone:a/></saml:Advice>"
        document = response(encrypted(assertion("_a1", content=content))).replace(
            "<samlp:Response ", '<samlp:Response xmlns:gone="urn:gone" ', 1
        )
        document = encrypt(document, self.main, "_a1")
        self.assertEqual(self.result(document)["decrypted"], 1)
        self.assert_not_decrypted(document.replace(' xmlns:gone="urn:gone"', "", 1))

    def nested(self, levels):
        """`levels` encrypted assertions, each one in the advice of the one before it."""
        inner = ""
        for level in range(levels, 0, -1):
            inner = encrypted(
                assertion(
                    f"_n{level}",
                    content=f"<saml:Advice>{inner}</saml:Advice>" if inner else "",
                )
            )
        document = response(inner, signature=signature_template("_r1"))
        for level in range(levels, 0, -1):
            document = encrypt(document, self.main, f"_n{level}")
        return sign(document, self.idp, "_r1")

    def test_encrypted_elements_in_encrypted_elements(self):
        self.assertEqual(self.result(self.nested(4))["decrypted"], 4)
        self.assert_refused(verify(self.nested(5)), -32001, "encrypted_depth")

    def test_elements_of_decrypted_data_count(self):
        def document(inner_elements):
            content = "<saml:Advice>" + "<a/>" * inner_elements + "</saml:Advice>"
            plain = response(
                encrypted(assertion("_a1", content=content))
                + "<samlp:Extensions>"
                + "<b/>" * 5000
                + "</samlp:Extensions>"
            )
            return encrypt(plain, self.main, "_a1")

        self.assertEqual(self.result(document(4000))["decrypted"], 1)
        # Over a limit, the data is not decrypted: the same answer as for each other cause.
        self.assert_not_decrypted(document(5000))

    def test_levels_of_decrypted_data_count_from_the_root(self):
        def document(depth):
            content = (
                "<saml:Advice>" + "<a>" * depth + "</a>" * depth + "</saml:Advice>"
            )
            return encrypt(
                response(encrypted(assertion("_a1", content=content))), self.main, "_a1"
            )

        # Response, EncryptedAssertion, Assertion, Advice: the content starts at level 5.
        self.assertEqual(self.result(document(60))["decrypted"], 1)
        # Over a limit, the data is not decrypted: the same answer as for each other cause.
        self.assert_not_decrypted(document(61))


if __name__ == "__main__":
    unittest.main()
