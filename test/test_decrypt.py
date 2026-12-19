"""Tests of the decryption of an incoming message: SPECIFICATION.md, section 6.7.

The messages are encrypted with the xmlsec1 command of Debian. The local entity of the tests
is a service provider with the key "main".
"""

import json
import re
import unittest

import saml
from harness import (
    Process,
    check_error,
    descriptor_file,
    encryption_key,
    key,
    key_descriptor,
    key_directory,
    metadata_dir,
    signing_key,
    sp_descriptor,
)
from saml import (
    ACS,
    IDP,
    assertion,
    encode,
    encrypt,
    encrypted,
    fake_signature,
    login_assertion,
    login_response,
    response,
    sign,
    signature_template,
)
from test_response import ResponseTestCase, requirement

REQUESTER = "urn:oasis:names:tc:SAML:2.0:status:Requester"


class DecryptTestCase(ResponseTestCase):
    def setUp(self):
        super().setUp()
        self.other = key("other")

    def verify(self, document, *options, entity=True, **params):
        if "require" not in params:
            params["require"] = requirement("_request1", IDP, ACS)
        with Process(*options, entity=entity) as process:
            return process.request(
                "response.verify",
                {"message": {"binding": "post", "encoded": encode(document)}, **params},
            )

    def result(self, document, *options, **params):
        response = self.verify(document, *options, **params)
        # A response that is not a success is the error `status`. Its data has
        # `not_decrypted`, as a result has.
        if response.get("error", {}).get("code") == -32008:
            return response["error"]["data"]
        self.assertIn("result", response, response)
        return response["result"]

    def encrypted_response(
        self, recipient=None, assertion_id="_a1", signed=True, **options
    ):
        """A valid response with one encrypted assertion, signed if `signed`."""
        signature = signature_template(assertion_id) if signed else ""
        document = login_response(
            encrypted(login_assertion(assertion_id, signature=signature))
        )
        if signed:
            document = sign(document, self.idp, assertion_id)
        return encrypt(document, recipient or self.main, assertion_id, **options)

    def assert_not_decrypted(self, document, *options):
        answer = self.verify(document, *options)
        self.assertIn("error", answer, answer)
        self.assertIn(answer["error"]["code"], (-32003, -32002), answer)

    def unverified_root(self, content="", extensions=""):
        """A signed root with a non-success status, so no content checks follow."""
        document = login_response(
            content,
            status=REQUESTER,
            extensions=extensions,
            signature=signature_template("_r1"),
        )
        return sign(document, self.idp, "_r1")


class DecryptTest(DecryptTestCase):
    def test_encrypted_assertion(self):
        document = self.encrypted_response()
        self.assertNotIn("user@example.org", document)
        result = self.result(document)
        self.assertEqual(len(result["assertions"]), 1)
        item = result["assertions"][0]
        self.assertEqual((item["id"], item["covered_by"], item["encrypted"]), ("_a1", "own_signature", True))
        self.assertEqual(item["subject"]["name_id"]["value"], "u7x2k")
        self.assertEqual(
            [signature["element"] for signature in result["signatures"]],
            [saml.ASSERTION_NAME],
        )

    def test_algorithms(self):
        for data, transport in [
            (saml.AES128_CBC, saml.RSA_OAEP),
            (saml.AES256_CBC, saml.RSA_1_5),
            (saml.TRIPLE_DES, saml.RSA_OAEP),
            (saml.AES256_GCM, saml.RSA_OAEP),
        ]:
            with self.subTest(data=data, transport=transport):
                # A signature of the root covers the encrypted data.
                document = login_response(
                    encrypted(login_assertion("_a1")),
                    signature=signature_template("_r1"),
                )
                document = encrypt(
                    document, self.main, "_a1", data=data, transport=transport
                )
                result = self.result(sign(document, self.idp, "_r1"))
                self.assertEqual(len(result["assertions"]), 1)
                self.assertTrue(result["assertions"][0]["encrypted"])

    def test_cbc_data_with_no_signature_around_it_is_not_decrypted(self):
        # CBC data can be changed with no key. The signature of the assertion in it does
        # not cover all of the plain text, so only a signature around the data permits
        # the decryption. The answer is the one of data for a different recipient.
        for data in [saml.AES128_CBC, saml.AES256_CBC, saml.TRIPLE_DES]:
            with self.subTest(data=data):
                answer = self.verify(self.encrypted_response(data=data))
                check_error(self, answer, -32003, "not_signed", 1)
                other = self.verify(
                    self.encrypted_response(recipient=self.other, data=data)
                )
                self.assertEqual(answer["error"], other["error"])
        # The same assertion in AES-GCM data is a login.
        result = self.result(self.encrypted_response(data=saml.AES128_GCM))
        self.assertEqual(len(result["assertions"]), 1)

    def test_digest_of_rsa_oaep_mgf1p(self):
        # OpenSAML, and so each Shibboleth identity provider, names the default digest.
        document = self.encrypted_response()
        method = f'<xenc:EncryptionMethod Algorithm="{saml.RSA_OAEP}"/>'
        self.assertEqual(document.count(method), 1)

        def with_digest(uri):
            return document.replace(
                method,
                f'<xenc:EncryptionMethod Algorithm="{saml.RSA_OAEP}">'
                f'<ds:DigestMethod Algorithm="{uri}"/></xenc:EncryptionMethod>',
            )

        result = self.result(with_digest("http://www.w3.org/2000/09/xmldsig#sha1"))
        self.assertEqual(len(result["assertions"]), 1)
        # A digest that is not the one of the encryption and a digest that is not
        # permitted have the answer of data for a different recipient.
        other = self.verify(self.encrypted_response(recipient=self.other))
        for uri in [saml.SHA256, "urn:unknown"]:
            with self.subTest(uri=uri):
                answer = self.verify(with_digest(uri))
                check_error(self, answer, -32003, "not_signed", 1)
                self.assertEqual(answer["error"], other["error"])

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
        key_info = (
            "<ds:KeyInfo><ds:X509Data><ds:X509Certificate>"
            + self.other.certificate
            + "</ds:X509Certificate></ds:X509Data></ds:KeyInfo>"
        )
        document = document.replace(method, method + key_info, 1)
        self.assertIn(self.other.certificate, document)
        self.assertEqual(len(self.result(document)["assertions"]), 1)

    def test_assertion_for_a_different_recipient_stays_encrypted(self):
        self.assert_not_decrypted(self.encrypted_response(recipient=self.other))

    def test_assertion_after_one_for_a_different_recipient_is_read(self):
        for first, second in [("_other", "_a1"), ("_a1", "_other")]:
            document = login_response(
                encrypted(login_assertion(first, signature=signature_template(first)))
                + encrypted(login_assertion(second, signature=signature_template(second)))
            )
            document = sign(sign(document, self.idp, "_a1"), self.idp, "_other")
            document = encrypt(document, self.other, "_other")
            document = encrypt(document, self.main, "_a1")
            result = self.result(document)
            self.assertEqual([item["id"] for item in result["assertions"]], ["_a1"])
            self.assertEqual(result["not_decrypted"], 1)

    def test_retired_key_decrypts(self):
        result = self.result(
            self.encrypted_response(recipient=self.other),
            "--retired-keys",
            key_directory(self.other.path),
        )
        self.assertEqual(len(result["assertions"]), 1)

    def test_key_of_a_signing_certificate_does_not_decrypt(self):
        second = key("second")
        keys = [signing_key(self.main.certificate), encryption_key(second.certificate)]
        descriptor = descriptor_file("split.json", sp_descriptor(keys))
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path, second.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        for recipient, readable in [(self.main, False), (second, True)]:
            with self.subTest(recipient=recipient.path):
                document = self.encrypted_response(recipient=recipient)
                answer = self.verify(document, *options, entity=False)
                if readable:
                    self.assertIn("result", answer, answer)
                    self.assertEqual(len(answer["result"]["assertions"]), 1)
                else:
                    self.assertEqual(answer["error"]["code"], -32003, answer)

    def test_multiple_active_encryption_keys(self):
        second = key("second")
        keys = [
            signing_key(self.main.certificate),
            encryption_key(second.certificate),
            encryption_key(self.other.certificate),
        ]
        descriptor = descriptor_file("multiple-encryption.json", sp_descriptor(keys))
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path, second.path, self.other.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        for recipient in (second, self.other):
            with self.subTest(recipient=recipient.path):
                document = self.encrypted_response(recipient=recipient)
                result = self.result(document, *options, entity=False)
                self.assertEqual(len(result["assertions"]), 1)

    def test_signed_response_with_an_encrypted_assertion(self):
        document = login_response(
            encrypted(login_assertion("_a1")),
            signature=signature_template("_r1"),
        )
        document = sign(encrypt(document, self.main, "_a1"), self.idp, "_r1")
        result = self.result(document)
        self.assertEqual(
            [signature["element"] for signature in result["signatures"]],
            [saml.RESPONSE_NAME],
        )
        self.assertEqual(
            [(item["id"], item["covered_by"]) for item in result["assertions"]],
            [("_a1", "response_signature")],
        )

    def test_signed_depth_through_an_encrypted_assertion(self):
        # A signed assertion inside an encrypted assertion is a second signed element in
        # the signed response, also after the decryption.
        document = response(
            encrypted(assertion("_a1", signature=signature_template("_a1"))),
            signature=signature_template("_r1"),
        )
        document = sign(document, self.idp, "_a1")
        document = encrypt(document, self.main, "_a1")
        document = sign(document, self.idp, "_r1")
        check_error(
            self,
            self.verify(document, "--limits-nested-levels", "1"),
            -32001,
            "signed_depth",
            1,
        )

    def test_assertion_with_no_signature_in_encrypted_data(self):
        self.assert_not_decrypted(self.encrypted_response(signed=False))

    def test_assertion_with_a_bad_signature_in_encrypted_data(self):
        # No verified signature covers the encrypted data, so an attacker can change it.
        # Changed data that is still an assertion has a signature that is not valid: the
        # answer is the one of data that is not XML, and not `not_verified`.
        document = login_response(
            encrypted(
                login_assertion("_a1", signature=fake_signature("_a1"))
            )
        )
        bad_signature = self.verify(encrypt(document, self.main, "_a1"))
        check_error(self, bad_signature, -32003, "not_signed", 1)
        not_xml = login_response(encrypted(saml.encrypt_bytes("not xml", self.main)))
        no_signature = self.encrypted_response(signed=False)
        for other in [not_xml, no_signature]:
            self.assertEqual(self.verify(other)["error"], bad_signature["error"])

    def test_unauthenticated_data_beside_a_signed_assertion_has_one_answer(self):
        # The attacker has a signed assertion of their own and adds changed encrypted
        # data. The login must not tell if the changed data was XML: each case is a
        # result with one element that is not decrypted, and nothing is removed.
        own = login_assertion("_own", signature=signature_template("_own"))
        two_signatures = login_assertion(
            "_a1", signature=fake_signature("_a1") + fake_signature("_a1")
        )
        answers = []
        for data in [
            saml.encrypt_bytes("not xml", self.main),
            saml.encrypt_bytes(login_assertion("_a1"), self.main),
            saml.encrypt_bytes(
                login_assertion("_a1", signature=fake_signature("_a1")), self.main
            ),
            saml.encrypt_bytes(two_signatures, self.main),
            saml.encrypt_bytes(login_assertion("_a1"), self.other),
        ]:
            document = sign(login_response(own + encrypted(data)), self.idp, "_own")
            result = self.result(document)
            answers.append(
                (
                    result["not_decrypted"],
                    result["removed"],
                    [item["id"] for item in result["assertions"]],
                    [item["element"] for item in result["signatures"]],
                )
            )
        self.assertEqual(answers, [(1, [], ["_own"], [saml.ASSERTION_NAME])] * 5)

    def test_assertion_of_a_different_issuer_in_encrypted_data(self):
        document = login_response(
            encrypted(
                login_assertion(
                    "_a1",
                    issuer="https://other.example.org/idp",
                )
            ),
            signature=signature_template("_r1"),
        )
        document = sign(encrypt(document, self.main, "_a1"), self.idp, "_r1")
        check_error(self, self.verify(document), -32006, "assertion_issuer", 1)

    def test_id_that_is_on_two_elements_after_decryption(self):
        document = login_response(
            encrypted(login_assertion("_a1", signature=signature_template("_a1")))
            + '<samlp:Extensions><e ID="_dup"/></samlp:Extensions>'
        )
        document = sign(document, self.idp, "_a1")
        document = encrypt(document, self.main, "_a1").replace(
            'ID="_dup"', 'ID="_a1"'
        )
        self.assert_not_decrypted(document)

    def test_decrypted_data_that_is_not_an_assertion(self):
        content = '<saml:Attribute ID="_x" Name="mail"/>'
        document = encrypt(
            login_response(encrypted(content)), self.main, "_x"
        )
        self.assert_not_decrypted(document)

    def test_decrypted_assertion_of_a_different_namespace(self):
        content = '<Assertion xmlns="urn:attacker" ID="_x"/>'
        document = encrypt(
            login_response(encrypted(content)), self.main, "_x"
        )
        self.assert_not_decrypted(document)

    def test_assertion_in_the_advice_of_an_encrypted_assertion(self):
        inner = encrypted(
            login_assertion("_advice", name_id="advice@example.org")
        )
        outer = login_assertion(
            "_a1",
            more="<saml:Advice>" + inner + "</saml:Advice>",
            signature=signature_template("_a1"),
        )
        document = login_response(encrypted(outer))
        document = encrypt(document, self.main, "_advice")
        document = encrypt(sign(document, self.idp, "_a1"), self.main, "_a1")
        result = self.result(document)
        assertion = result["assertions"][0]
        self.assertEqual(assertion["id"], "_a1")
        self.assertEqual(
            assertion["advice"]["assertions"][0]["subject"]["name_id"]["value"],
            "advice@example.org",
        )

    def test_setting_only_in_signed(self):
        self.assert_not_decrypted(
            self.encrypted_response(), "--decryption-signed-only", "true"
        )
        document = login_response(
            encrypted(login_assertion("_a1")),
            signature=signature_template("_r1"),
        )
        document = sign(encrypt(document, self.main, "_a1"), self.idp, "_r1")
        result = self.result(document, "--decryption-signed-only", "true")
        self.assertEqual(len(result["assertions"]), 1)
        with Process("--decryption-signed-only", "yes") as process:
            self.assertEqual(process.close(), 2)


class EncryptedShapeTest(DecryptTestCase):
    """The examination of an encrypted element before xmlsec gets it."""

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
            self.document.replace("xmlenc11#aes128-gcm", "xmlenc#aes128-ecb")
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
        self.assertEqual(len(self.result(changed)["assertions"]), 1)

    def test_encrypted_key_in_an_encrypted_key(self):
        # The examination refuses it: the sanitizing would remove the inner key with the
        # ds:KeyInfo of the outer key.
        changed = self.replace(
            r"(<xenc:EncryptedKey[^>]*>\s*)(<xenc:EncryptionMethod[^>]*/>)",
            r"\1\2<ds:KeyInfo><xenc:EncryptedKey>\2<xenc:CipherData>"
            r"<xenc:CipherValue>AAAA</xenc:CipherValue></xenc:CipherData>"
            r"</xenc:EncryptedKey></ds:KeyInfo>",
        )
        self.assert_not_decrypted(changed)

    def test_no_encrypted_key(self):
        self.assert_not_decrypted(
            self.replace(r"<ds:KeyInfo>.*?</ds:KeyInfo>", "")
        )

    def test_nine_encrypted_keys(self):
        key_element = re.search(
            r"<xenc:EncryptedKey.*?</xenc:EncryptedKey>", self.document, flags=re.S
        ).group(0)
        copy = re.sub(r' Id="[^"]*"', "", key_element)
        eight = self.document.replace(key_element, copy * 7 + key_element)
        self.assertEqual(len(self.result(eight)["assertions"]), 1)
        nine = self.document.replace(key_element, copy * 8 + key_element)
        self.assert_not_decrypted(nine)

    def test_retrieval_method_to_an_encrypted_key_in_the_element(self):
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
        self.assertEqual(len(self.result(changed)["assertions"]), 1)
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

    def test_retrieval_method_beside_the_key_that_it_names(self):
        # The key is already in the ds:KeyInfo. The process removes the reference, so
        # xmlsec reads the key and not the reference or its Type.
        key_element = re.search(
            r"<xenc:EncryptedKey.*?</xenc:EncryptedKey>", self.document, flags=re.S
        ).group(0)
        key_id = re.search(r'Id="([^"]*)"', key_element).group(1)
        for kind in [
            "http://www.w3.org/2001/04/xmlenc#EncryptedKey",
            "http://www.w3.org/2000/09/xmldsig#rawX509Certificate",
            "urn:example:unknown",
        ]:
            retrieval = f'<ds:RetrievalMethod Type="{kind}" URI="#{key_id}"/>'
            for content in [retrieval + key_element, key_element + retrieval]:
                with self.subTest(kind=kind, first=content[:10]):
                    changed = self.document.replace(key_element, content)
                    self.assertEqual(len(self.result(changed)["assertions"]), 1)

    def hidden_signature(self):
        return fake_signature("_a1").replace(
            "<ds:Signature", '<ds:Signature ID="_sig"', 1
        )

    def test_signature_that_only_a_second_decryption_shows(self):
        advice = "<saml:Advice>" + encrypted(assertion("_advice")) + "</saml:Advice>"
        body = assertion(
            "_a1",
            signature=self.hidden_signature(),
            content=advice,
            text="evil@example.org",
        )
        document = encrypt(login_response(encrypted(body)), self.main, "_advice")
        document = encrypt(document, self.main, "_sig")
        self.assertNotIn("<ds:Signature", document)
        document = encrypt(document, self.main, "_a1")
        self.assert_not_decrypted(document)

    def test_encrypted_data_in_the_place_of_a_signature_is_never_decrypted(self):
        body = login_assertion("_a1", signature=self.hidden_signature())
        document = login_response(
            body,
            status=REQUESTER,
            signature=signature_template("_r1"),
        )
        document = sign(encrypt(document, self.main, "_sig"), self.idp, "_r1")
        # The root signature is verified: the answer is the error `status` with the
        # signed status, and it is not a signature error.
        result = self.result(document)
        self.assertEqual((result["reason"], result["signed"]), ("status", True))
        self.assertEqual(result["not_decrypted"], 0)

    def test_signature_in_an_encrypted_element_of_an_assertion(self):
        for name in ["EncryptedID", "EncryptedAttribute", "EncryptedAssertion"]:
            with self.subTest(name=name):
                body = assertion(
                    "_a1", content=encrypted(self.hidden_signature(), name)
                )
                document = login_response(
                    body,
                    status=REQUESTER,
                    signature=signature_template("_r1"),
                )
                document = sign(
                    encrypt(document, self.main, "_sig"), self.idp, "_r1"
                )
                self.assertEqual(self.result(document)["not_decrypted"], 1)

    def test_plain_assertion_beside_encrypted_data_is_never_read(self):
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
            answer = self.verify(document)
            self.assertNotIn("_evil", json.dumps(answer), document[:200])

    def test_signed_encrypted_wrapper_is_not_decrypted(self):
        # A ds:Signature direct child of an encrypted element is not the shape that SAML
        # defines; the encrypted element stays encrypted though its signature is examined.
        document = login_response(
            encrypted(login_assertion("_a1")),
            status=REQUESTER,
            signature=signature_template("_r1"),
        )
        document = encrypt(document, self.main, "_a1")
        document = document.replace(
            "<saml:EncryptedAssertion>",
            '<saml:EncryptedAssertion ID="_e1">'
            + signature_template("_e1"),
            1,
        )
        document = sign(document, self.idp, "_e1")
        document = sign(document, self.idp, "_r1")
        result = self.result(document)
        self.assertEqual((result["reason"], result["signed"]), ("status", True))
        self.assertEqual(result["not_decrypted"], 1)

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
            return self.unverified_root(
                extensions="<samlp:Extensions>"
                + self.fake_encrypted() * count
                + "</samlp:Extensions>"
            )

        self.assertEqual(self.result(document(8))["not_decrypted"], 8)
        check_error(
            self, self.verify(document(9)), -32001, "too_many_encrypted", 1
        )
        two_children = self.unverified_root(
            extensions="<samlp:Extensions>"
            + self.fake_encrypted() * 8
            + "</samlp:Extensions>",
            content=self.fake_encrypted() * 8,
        )
        self.assertEqual(self.result(two_children)["not_decrypted"], 16)

    def test_signatures_and_encrypted_elements_have_one_limit(self):
        def document(count):
            return self.unverified_root(content=self.fake_encrypted() * count)

        self.assertEqual(self.result(document(63))["not_decrypted"], 63)
        check_error(
            self, self.verify(document(64)), -32001, "too_many_signatures", 1
        )

    def test_malformed_encrypted_wrappers_count_towards_the_limit(self):
        def document(count):
            return self.unverified_root(
                extensions="<samlp:Extensions>"
                + "<saml:EncryptedAssertion/>" * count
                + "</samlp:Extensions>"
            )

        self.assertEqual(self.result(document(8))["not_decrypted"], 8)
        check_error(self, self.verify(document(9)), -32001, "too_many_encrypted", 1)

    def test_other_encrypted_names(self):
        for name in ["EncryptedID", "EncryptedAttribute"]:
            with self.subTest(name=name):
                self.assertEqual(
                    self.result(
                        self.unverified_root(
                            extensions="<samlp:Extensions>"
                            + self.fake_encrypted(name)
                            + "</samlp:Extensions>"
                        )
                    )["not_decrypted"],
                    1,
                )
        new_id = self.fake_encrypted("NewEncryptedID").replace(
            "saml:NewEncryptedID", "samlp:NewEncryptedID"
        )
        self.assertEqual(
            self.result(
                self.unverified_root(
                    extensions="<samlp:Extensions>" + new_id + "</samlp:Extensions>"
                )
            )["not_decrypted"],
            1,
        )
        self.assertEqual(
            self.result(
                self.unverified_root(
                    extensions="<samlp:Extensions>"
                    + self.fake_encrypted("Other")
                    + "</samlp:Extensions>"
                )
            )["not_decrypted"],
            0,
        )
        wrong = self.fake_encrypted().replace(
            "saml:EncryptedAssertion", "samlp:EncryptedAssertion"
        )
        self.assertEqual(
            self.result(
                self.unverified_root(
                    extensions="<samlp:Extensions>" + wrong + "</samlp:Extensions>"
                )
            )["not_decrypted"],
            0,
        )
        self.assertEqual(
            self.result(
                self.unverified_root(
                    extensions="<samlp:Extensions>"
                    + self.fake_encrypted("NewEncryptedID")
                    + "</samlp:Extensions>"
                )
            )["not_decrypted"],
            0,
        )

    def test_each_cause_of_a_failed_decryption_has_one_answer(self):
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
            result = self.result(
                self.unverified_root(content=encrypted(data))
            )
            answers.append(result)
        # One answer for each cause: the same error data, with one element not decrypted.
        self.assertEqual(answers, [answers[0]] * len(answers))
        self.assertEqual((answers[0]["reason"], answers[0]["not_decrypted"]), ("status", 1))
        data = saml.encrypt_bytes(assertion("_a1"), self.main)
        result = self.result(self.unverified_root(content=encrypted(data)))
        self.assertEqual(result["not_decrypted"], 0)

    def test_decrypted_data_with_a_prefix_that_has_no_declaration(self):
        content = "<saml:Advice><gone:a/></saml:Advice>"
        document = login_response(
            encrypted(assertion("_a1", content=content)),
            status=REQUESTER,
            signature=signature_template("_r1"),
        ).replace("<samlp:Response ", '<samlp:Response xmlns:gone="urn:gone" ', 1)
        document = encrypt(document, self.main, "_a1")
        self.assertEqual(
            self.result(sign(document, self.idp, "_r1"))["not_decrypted"], 0
        )
        without_declaration = sign(
            document.replace(' xmlns:gone="urn:gone"', "", 1), self.idp, "_r1"
        )
        self.assertEqual(
            self.result(without_declaration)["not_decrypted"], 1
        )

    def nested(self, levels):
        inner = ""
        for level in range(levels, 0, -1):
            inner = encrypted(
                assertion(
                    f"_n{level}",
                    content=f"<saml:Advice>{inner}</saml:Advice>" if inner else "",
                )
            )
        document = login_response(
            inner,
            status=REQUESTER,
            signature=signature_template("_r1"),
        )
        for level in range(levels, 0, -1):
            document = encrypt(document, self.main, f"_n{level}")
        return sign(document, self.idp, "_r1")

    def test_encrypted_elements_in_encrypted_elements(self):
        self.assertEqual(self.result(self.nested(4))["not_decrypted"], 0)
        check_error(
            self, self.verify(self.nested(5)), -32001, "encrypted_depth", 1
        )

    def test_elements_of_decrypted_data_count(self):
        def document(inner_elements):
            content = "<saml:Advice>" + "<a/>" * inner_elements + "</saml:Advice>"
            plain = login_response(
                encrypted(assertion("_a1", content=content))
                + "<samlp:Extensions>" + "<b/>" * 5000 + "</samlp:Extensions>",
                status=REQUESTER,
                signature=signature_template("_r1"),
            )
            document = encrypt(plain, self.main, "_a1")
            return sign(document, self.idp, "_r1")

        self.assertEqual(self.result(document(4000))["not_decrypted"], 0)
        self.assertEqual(self.result(document(5000))["not_decrypted"], 1)

    def test_levels_of_decrypted_data_count_from_the_root(self):
        def document(depth):
            content = (
                "<saml:Advice>" + "<a>" * depth + "</a>" * depth + "</saml:Advice>"
            )
            document = login_response(
                encrypted(assertion("_a1", content=content)),
                status=REQUESTER,
                signature=signature_template("_r1"),
            )
            return sign(encrypt(document, self.main, "_a1"), self.idp, "_r1")

        self.assertEqual(self.result(document(60))["not_decrypted"], 0)
        self.assertEqual(self.result(document(61))["not_decrypted"], 1)


if __name__ == "__main__":
    unittest.main()
