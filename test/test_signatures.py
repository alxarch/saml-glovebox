"""Tests of the signature rules of an incoming message: SPECIFICATION.md, sections 6.3 to 6.5
and section 9.

The tests use the method test.verify_signatures of the test executable, which gives what the
verification found.
"""

import base64
import os
import time
import unittest

import saml
from harness import (
    QUICK_REFUSAL_SECONDS,
    TEST_EXECUTABLE,
    Process,
    check_error,
    entity_descriptor,
    idp_role,
    key,
    key_descriptor,
    sp_role,
)
from saml import (
    IDP,
    assertion,
    encode,
    fake_signature,
    response,
    sign,
    sign_node,
    signature_template,
    transform,
)


def verify(document, *options, **params):
    """Sends one message to a new process and returns the response."""
    with Process(*options, executable=TEST_EXECUTABLE) as process:
        return process.request(
            "test.verify_signatures", {"saml_response": encode(document), **params}
        )


class SignatureTestCase(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.idp = key("idp")
        self.other = key("other")
        saml.clear_metadata()
        saml.write_metadata([self.idp])

    def signed_response(self, content="", **options):
        return sign(
            response(content, signature=signature_template("_r1"), **options),
            self.idp,
            "_r1",
        )

    def signed_assertion(self, assertion_id="_a1", **options):
        document = assertion(
            assertion_id, signature=signature_template(assertion_id), **options
        )
        return sign(response(document), self.idp, assertion_id)

    def assert_refused(self, result, code, detail):
        check_error(self, result, code, detail, 1)

    def result(self, document, *options, **params):
        result = verify(document, *options, **params)
        self.assertIn("result", result, result)
        return result["result"]


class VerifyTest(SignatureTestCase):
    def test_signed_response(self):
        result = self.result(self.signed_response(assertion()))
        self.assertEqual(result["issuer"], IDP)
        self.assertEqual(result["root_signed"], True)
        self.assertEqual(result["removed"], [])
        self.assertEqual(len(result["signatures"]), 1)
        signature = result["signatures"][0]
        self.assertEqual((signature["element"], signature["id"]), ("Response", "_r1"))
        self.assertEqual(signature["algorithm"], saml.RSA_SHA256)
        self.assertEqual(signature["digest"], saml.SHA256)
        self.assertRegex(signature["certificate_sha256"], "^[0-9a-f]{64}$")
        # An assertion with no signature in a signed response is acceptable.
        self.assertEqual(
            [(item["id"], item["signed"]) for item in result["assertions"]],
            [("_a1", False)],
        )
        self.assertEqual(result["metadata_path"], saml.metadata_file_path())

    def test_encrypted_element_with_no_encrypted_data(self):
        # An EncryptedAssertion with no EncryptedData is not decrypted, and its plain
        # assertion is not read.
        document = self.signed_response(
            "<saml:EncryptedAssertion>"
            + assertion("_a1")
            + "</saml:EncryptedAssertion>"
        )
        result = self.result(document)
        self.assertEqual(result["not_decrypted"], 1)
        self.assertEqual(result["decrypted"], 0)
        self.assertEqual(result["assertions"], [])

    def test_signed_assertion_in_a_response_with_no_signature(self):
        result = self.result(self.signed_assertion())
        self.assertEqual(result["root_signed"], False)
        self.assertEqual(
            [item["element"] for item in result["signatures"]], ["Assertion"]
        )
        self.assertEqual(
            [(item["id"], item["signed"]) for item in result["assertions"]],
            [("_a1", True)],
        )

    def test_signed_response_with_a_signed_assertion(self):
        inner = sign(
            response(
                assertion(signature=signature_template("_a1")),
                signature=signature_template("_r1"),
            ),
            self.idp,
            "_a1",
        )
        document = sign(inner, self.idp, "_r1")
        result = self.result(document, policy="both")
        self.assertEqual([item["id"] for item in result["signatures"]], ["_r1", "_a1"])

    def test_signed_id_must_be_an_ncname(self):
        # An ID with a space is not an xs:ID. A URI resolver could normalize it, so the
        # signed element's ID must be an NCName.
        document = self.signed_response(assertion()).replace("_r1", "a b")
        self.assertIn('ID="a b"', document)
        self.assert_refused(verify(document), -32003, "not_permitted")

    def test_changed_response(self):
        document = self.signed_response(assertion()).replace(
            "user@example.org", "evil@example.org"
        )
        self.assert_refused(verify(document), -32003, "not_verified")

    def test_changed_assertion(self):
        document = self.signed_assertion().replace(
            "user@example.org", "evil@example.org"
        )
        self.assert_refused(verify(document), -32003, "not_verified")

    def test_signer_that_the_metadata_does_not_have(self):
        document = sign(
            response(signature=signature_template("_r1")), self.other, "_r1"
        )
        self.assert_refused(verify(document), -32003, "not_verified")

    def test_key_info_of_the_message_is_not_used(self):
        # The message has the certificate of its signer in ds:KeyInfo. The signer is not in
        # the metadata, so the signature is not valid.
        document = sign(
            response(signature=signature_template("_r1")),
            self.other,
            "_r1",
            certificate=True,
        )
        self.assertIn("<ds:X509Certificate>", document)
        self.assert_refused(verify(document), -32003, "not_verified")

    def test_each_certificate_of_the_metadata_is_tried(self):
        saml.write_metadata([self.other, self.main, self.idp])
        result = self.result(self.signed_response())
        sha256 = (
            __import__("hashlib")
            .sha256(base64.b64decode(self.idp.certificate))
            .hexdigest()
        )
        self.assertEqual(result["signatures"][0]["certificate_sha256"], sha256)

    def test_ec_signature(self):
        ec = key("ec", "ec:P-256")
        saml.write_metadata([ec])
        template = signature_template(
            "_r1", method="http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
        )
        result = self.result(sign(response(signature=template), ec, "_r1"))
        self.assertEqual(result["root_signed"], True)

    def test_only_8_certificates_of_the_metadata_are_used(self):
        others = [key(f"extra{number}") for number in range(8)]
        saml.write_metadata(others[:7] + [self.idp])
        self.assertEqual(self.result(self.signed_response())["certificates_ignored"], 0)
        saml.write_metadata(others[:7] + [self.idp, others[7]])
        self.assertEqual(self.result(self.signed_response())["certificates_ignored"], 1)
        saml.write_metadata(others + [self.idp])
        self.assert_refused(verify(self.signed_response()), -32003, "not_verified")

    def test_base64_with_white_space(self):
        encoded = encode(self.signed_response())
        spaced = (
            "\r\n".join(encoded[i : i + 76] for i in range(0, len(encoded), 76)) + "\n"
        )
        with Process(executable=TEST_EXECUTABLE) as process:
            result = process.request(
                "test.verify_signatures", {"saml_response": spaced}
            )
        self.assertEqual(result["result"]["root_signed"], True)

    def test_not_base64(self):
        for text in ["", "!!!!", "AAA", "AA=A", "<samlp:Response/>"]:
            with Process(executable=TEST_EXECUTABLE) as process:
                result = process.request(
                    "test.verify_signatures", {"saml_response": text}
                )
            self.assert_refused(result, -32002, "base64")

    def test_message_size(self):
        def padded(size):
            start = response()
            return start.replace(
                "<samlp:Status>",
                "<!--" + "x" * (size - len(start) - 7) + "--><samlp:Status>",
            )

        limit = 2 * 1024 * 1024
        self.assertEqual(len(padded(limit)), limit)
        # The message at the limit goes to the signature policy, which removes nothing here.
        self.assertIn("result", verify(padded(limit)))
        self.assert_refused(verify(padded(limit + 1)), -32001, "message_too_large")
        # A message whose base64 text is near the limit of a request line (4 MiB).
        self.assert_refused(verify(padded(limit + 900000)), -32001, "message_too_large")

    def test_message_type(self):
        self.assert_refused(
            verify(response(name="LogoutResponse")), -32007, "message_type"
        )
        document = response().replace(
            "urn:oasis:names:tc:SAML:2.0:protocol", "urn:other"
        )
        self.assert_refused(verify(document), -32007, "message_type")
        self.assert_refused(
            verify(response().replace('Version="2.0"', 'Version="1.1"', 1)),
            -32007,
            "version",
        )
        self.assert_refused(
            verify(response().replace(' Version="2.0"', "", 1)), -32007, "version"
        )

    def test_xml_rules_apply_to_a_message(self):
        self.assert_refused(verify("not xml"), -32002, "not_xml")
        self.assert_refused(
            verify('<!DOCTYPE a [<!ENTITY e "x">]>' + response()), -32002, "doctype"
        )
        self.assert_refused(verify(response().encode("utf-16")), -32002, "not_xml")
        self.assert_refused(
            verify(response("<a>" * 70 + "</a>" * 70)), -32001, "too_deep"
        )
        # A prefix with no namespace declaration: the parser can continue after this error.
        self.assert_refused(verify(response("<undeclared:a/>")), -32002, "not_xml")
        self.assert_refused(
            verify(response('<a undeclared:b="c"/>')), -32002, "not_xml"
        )


class NamespaceTest(SignatureTestCase):
    """The rules for namespaces: SPECIFICATION.md, section 6.3."""

    def test_length_of_a_namespace_declaration(self):
        def with_uri(length):
            return response(f'<a xmlns:p="{"urn:" + "u" * (length - 4)}"/>')

        self.assertIn("result", verify(with_uri(2048)))
        self.assert_refused(verify(with_uri(2049)), -32001, "namespace_too_long")
        self.assertIn("result", verify(response(f'<a xmlns:{"p" * 64}="urn:x"/>')))
        self.assert_refused(
            verify(response(f'<a xmlns:{"p" * 65}="urn:x"/>')),
            -32001,
            "namespace_too_long",
        )
        # A default namespace has the same limit.
        self.assert_refused(
            verify(response(f'<a xmlns="{"urn:" + "u" * 3000}"/>')),
            -32001,
            "namespace_too_long",
        )

    def test_two_attributes_with_one_name_after_the_namespaces(self):
        document = response('<a xmlns:p="urn:x" xmlns:q="urn:x" p:b="1" q:b="2"/>')
        self.assert_refused(verify(document), -32002, "not_xml")

    def test_elements_of_saml_in_a_different_namespace_are_not_saml(self):
        # An assertion with the correct local name in a different namespace, by a prefix that
        # is declared again and by a default namespace.
        for evil in [
            '<saml:Assertion xmlns:saml="urn:evil" ID="_e1"><saml:Issuer>x</saml:Issuer>evil</saml:Assertion>',
            '<Assertion xmlns="urn:evil" ID="_e2">evil</Assertion>',
            '<Assertion ID="_e3">evil</Assertion>',
        ]:
            result = self.result(self.signed_response(evil))
            self.assertEqual(result["assertions"], [], evil)

    def test_signature_in_a_different_namespace_is_not_a_signature(self):
        # The element is not signed for the process: with the policy, an assertion with such a
        # "signature" is an assertion with no signature.
        fake = fake_signature("_a1").replace(
            "<ds:Signature>", '<ds:Signature xmlns:ds="urn:evil">'
        )
        result = self.result(response(assertion(signature=fake)))
        self.assertEqual(
            result["removed"],
            [{"name": "Assertion", "id": "_a1", "reason": "not_signed"}],
        )

    def test_id_attribute_with_a_namespace_is_not_an_id(self):
        document = response('<a xmlns:p="urn:x" p:ID="_r1"/>')
        self.assertIn("result", verify(document))

    def test_default_namespace_for_saml_elements(self):
        # The same response with no prefixes and the protocol namespace as the default
        # namespace. `Issuer` and `Assertion` are then elements of the protocol namespace,
        # which are not the SAML elements: the process must not read them by their local
        # name, so the message has no issuer.
        document = (
            self.signed_response(assertion()).replace("samlp:", "").replace("saml:", "")
        )
        document = document.replace(
            'xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"',
            'xmlns="urn:oasis:names:tc:SAML:2.0:protocol"',
        )
        self.assertNotIn("<samlp:", document)
        self.assert_refused(verify(document), -32006, "no_issuer")


class LimitSettingTest(SignatureTestCase):
    """A setting changes a limit: SPECIFICATION.md, section 11."""

    def test_namespace_limits(self):
        document = response(f'<a xmlns:p="{"urn:" + "u" * 96}"/>')
        self.assertIn("result", verify(document))
        self.assert_refused(
            verify(document, "--limits-namespace-uri-bytes", "64"),
            -32001,
            "namespace_too_long",
        )
        long_uri = response(f'<a xmlns:p="{"urn:" + "u" * 5000}"/>')
        self.assertIn(
            "result", verify(long_uri, "--limits-namespace-uri-bytes", "8192")
        )
        document = response('<a xmlns:pppppppppp="urn:x"/>')
        self.assert_refused(
            verify(document, "--limits-namespace-prefix-bytes", "8"),
            -32001,
            "namespace_too_long",
        )
        declarations = "".join(
            f' xmlns:n{number}="urn:n{number}"' for number in range(9)
        )
        self.assert_refused(
            verify(response(f"<a{declarations}/>"), "--limits-namespaces", "8"),
            -32001,
            "too_many_namespaces",
        )

    def test_prefix_list_limit(self):
        prefixes = '<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="a b"/>'
        transforms = transform(saml.ENVELOPED) + transform(saml.EXCLUSIVE, prefixes)
        document = response(signature=fake_signature("_r1", transforms=transforms))
        self.assert_refused(verify(document), -32003, "not_verified")
        self.assert_refused(
            verify(document, "--limits-inclusive-prefixes", "1"),
            -32003,
            "not_permitted",
        )

    def test_element_and_attribute_limits(self):
        document = response("<a/>" * 100)
        self.assertIn("result", verify(document))
        self.assert_refused(
            verify(document, "--limits-elements", "100"), -32001, "too_many_elements"
        )
        document = response('<a b="1"/>' * 100)
        self.assert_refused(
            verify(document, "--limits-attributes", "100"),
            -32001,
            "too_many_attributes",
        )

    def test_signature_limits(self):
        two = "".join(
            f'<Signed ID="_s{n}">{fake_signature(f"_s{n}")}</Signed>' for n in range(2)
        )
        document = response("<samlp:Extensions>" + two + "</samlp:Extensions>")
        self.assertIn("result", verify(document))
        self.assert_refused(
            verify(document, "--limits-signatures", "1"), -32001, "too_many_signatures"
        )
        # The process looks in a signed element only if its signature is valid.
        nested = f'<Signed ID="_s1">{signature_template("_s1")}<Signed ID="_s2">{signature_template("_s2")}</Signed></Signed>'
        document = response("<samlp:Extensions>" + nested + "</samlp:Extensions>")
        document = sign(sign(document, self.idp, "_s2"), self.idp, "_s1")
        self.assertEqual(len(self.result(document)["signatures"]), 2)
        self.assert_refused(
            verify(document, "--limits-nested-levels", "1"), -32001, "signed_depth"
        )

    def test_certificate_limit(self):
        saml.write_metadata([self.other, self.idp])
        self.assertEqual(self.result(self.signed_response())["certificates_ignored"], 0)
        refused = verify(self.signed_response(), "--limits-certificates", "1")
        self.assert_refused(refused, -32003, "not_verified")

    def test_value_out_of_range(self):
        for option, value in [
            ("--limits-namespace-uri-bytes", "63"),
            ("--limits-elements", "100001"),
            ("--limits-certificates", "0"),
        ]:
            with Process(option, value, executable=TEST_EXECUTABLE) as process:
                self.assertIsNone(process.request("process.info"))


class IdTest(SignatureTestCase):
    def test_two_elements_with_one_id(self):
        document = self.signed_assertion().replace(
            "</samlp:Response>", assertion("_a1", text="evil") + "</samlp:Response>"
        )
        self.assert_refused(verify(document), -32002, "duplicate_id")

    def test_xml_id_is_refused(self):
        # The parser registers xml:id as an ID by itself.
        document = self.signed_assertion().replace(
            "<samlp:Status>",
            '<samlp:Extensions><e xml:id="_a1"/></samlp:Extensions><samlp:Status>',
        )
        self.assert_refused(verify(document), -32002, "xml_id")


class SignatureRuleTest(SignatureTestCase):
    """SPECIFICATION.md, section 6.4.1: the examination before xmlsec."""

    def refused_template(self, detail, **options):
        document = sign(
            response(signature=signature_template("_r1", **options)), self.idp, "_r1"
        )
        self.assert_refused(verify(document), -32003, detail)

    def test_inclusive_canonicalization_of_signed_info(self):
        self.refused_template("not_permitted", canonicalization=saml.INCLUSIVE)

    def test_inclusive_canonicalization_transform(self):
        self.refused_template(
            "not_permitted",
            transforms=transform(saml.ENVELOPED) + transform(saml.INCLUSIVE),
        )

    def test_xpath_transform(self):
        xpath = transform(
            "http://www.w3.org/TR/1999/REC-xpath-19991116",
            "<ds:XPath>not(ancestor-or-self::saml:AttributeStatement)</ds:XPath>",
        )
        document = response(
            assertion(),
            signature=signature_template(
                "_r1", transforms=transform(saml.ENVELOPED) + xpath
            ),
        )
        document = sign(document, self.idp, "_r1")
        # The signature is not for the attribute statement: a change there keeps it valid for
        # xmlsec. The process does not give this signature to xmlsec.
        self.assert_refused(
            verify(document.replace("user@example.org", "evil@example.org")),
            -32003,
            "not_permitted",
        )

    def test_three_transforms(self):
        transforms = (
            transform(saml.ENVELOPED)
            + transform(saml.EXCLUSIVE)
            + transform(saml.EXCLUSIVE)
        )
        self.refused_template("not_permitted", transforms=transforms)

    def test_no_transforms_element_is_permitted_by_the_examination(self):
        # With no enveloped signature transform the digest is also for the signature: xmlsec
        # cannot verify it, and the answer is "not_verified", not "not_permitted".
        document = response(
            signature=fake_signature("_r1", transforms=transform(saml.EXCLUSIVE))
        )
        self.assert_refused(verify(document), -32003, "not_verified")

    def test_inclusive_namespaces_in_a_transform_is_permitted(self):
        prefixes = '<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="saml"/>'
        transforms = transform(saml.ENVELOPED) + transform(saml.EXCLUSIVE, prefixes)
        document = sign(
            response(signature=signature_template("_r1", transforms=transforms)),
            self.idp,
            "_r1",
        )
        self.assertEqual(self.result(document)["root_signed"], True)

    def test_prefix_list_of_inclusive_namespaces_has_a_limit(self):
        def prefixes(count):
            words = " ".join(f"p{number}" for number in range(count))
            return f'<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="{words}"/>'

        def in_transform(count):
            transforms = transform(saml.ENVELOPED) + transform(
                saml.EXCLUSIVE, prefixes(count)
            )
            return response(signature=fake_signature("_r1", transforms=transforms))

        # 64 prefixes pass the examination: xmlsec gets the signature, which is not valid.
        self.assert_refused(verify(in_transform(64)), -32003, "not_verified")
        self.assert_refused(verify(in_transform(65)), -32003, "not_permitted")

        # The same for the canonicalization method of ds:SignedInfo.
        def in_method(count):
            method = f'<ds:CanonicalizationMethod Algorithm="{saml.EXCLUSIVE}">{prefixes(count)}</ds:CanonicalizationMethod>'
            return response(signature=fake_signature("_r1")).replace(
                f'<ds:CanonicalizationMethod Algorithm="{saml.EXCLUSIVE}"/>', method
            )

        self.assert_refused(verify(in_method(64)), -32003, "not_verified")
        self.assert_refused(verify(in_method(65)), -32003, "not_permitted")
        two = prefixes(1) + prefixes(1)
        document = response(
            signature=fake_signature(
                "_r1",
                transforms=transform(saml.ENVELOPED) + transform(saml.EXCLUSIVE, two),
            )
        )
        self.assert_refused(verify(document), -32003, "not_permitted")

    def test_method_elements_with_content(self):
        document = response(signature=fake_signature("_r1"))
        for name in ["SignatureMethod", "DigestMethod", "CanonicalizationMethod"]:
            start = document.index(f"<ds:{name} ")
            end = document.index("/>", start)
            changed = document[:end] + f"><ds:Other/></ds:{name}>" + document[end + 2 :]
            self.assert_refused(verify(changed), -32003, "not_permitted")

    def test_other_element_in_a_transform(self):
        transforms = transform(saml.ENVELOPED) + transform(
            saml.EXCLUSIVE, "<ds:Other/>"
        )
        self.assert_refused(
            verify(response(signature=fake_signature("_r1", transforms=transforms))),
            -32003,
            "not_permitted",
        )

    def test_hmac(self):
        document = self.signed_response().replace(
            "xmldsig-more#rsa-sha256", "xmldsig-more#hmac-sha256"
        )
        self.assert_refused(verify(document), -32003, "not_permitted")

    def test_md5_digest(self):
        document = response(
            signature=fake_signature(
                "_r1", digest="http://www.w3.org/2001/04/xmldsig-more#md5"
            )
        )
        self.assert_refused(verify(document), -32003, "not_permitted")

    def pss_signed_response(self):
        # The eIDAS cryptographic profile needs an RSA key of 3072 bits at least.
        signer = key("pss", "rsa:3072")
        saml.write_metadata([signer])
        document = sign(
            response(assertion(), signature=signature_template("_r1")), signer, "_r1"
        )
        return document, signer

    def test_rsa_pss_signature(self):
        # The signature is over ds:SignedInfo with OpenSSL and the PSS padding, as the
        # eIDAS cryptographic profile requires. The process verifies it.
        signed, signer = self.pss_signed_response()
        document = saml.sign_pss(signed, signer)
        self.assertTrue(saml.verify_pss(document, signer))
        result = self.result(document)
        self.assertEqual(result["signatures"][0]["algorithm"], saml.RSA_PSS_SHA256)
        self.assertEqual(result["signatures"][0]["digest"], saml.SHA256)

    def test_rsa_pss_parameters(self):
        signed, signer = self.pss_signed_response()
        # The default parameters of RFC 9231 are permitted, also when they are explicit.
        document = saml.sign_pss(signed, signer, params=saml.pss_params())
        self.assertEqual(
            self.result(document)["signatures"][0]["algorithm"], saml.RSA_PSS_SHA256
        )
        # Every parameter is optional in RFC 9231; an absent one takes the default of the
        # algorithm URI.
        minimal = (
            '<dsig11:RSAPSSParams xmlns:dsig11="http://www.w3.org/2007/05/xmldsig-more#">'
            f'<ds:DigestMethod Algorithm="{saml.SHA256}"/>'
            "</dsig11:RSAPSSParams>"
        )
        document = saml.sign_pss(signed, signer, params=minimal)
        self.assertEqual(
            self.result(document)["signatures"][0]["algorithm"], saml.RSA_PSS_SHA256
        )
        # A parameter that the algorithm URI does not mean is a rule that is refused.
        for params in [
            saml.pss_params(salt_length=20),
            saml.pss_params(trailer=2),
            saml.pss_params(mgf="http://www.w3.org/2009/xmlenc11#mgf1sha1"),
            saml.pss_params(digest="http://www.w3.org/2001/04/xmlenc#sha512"),
            saml.pss_params(mgf="http://www.w3.org/2009/xmlenc11#mgf1sha256"),
            '<dsig11:RSAPSSParams xmlns:dsig11="http://www.w3.org/2007/05/xmldsig-more#">'
            "<dsig11:MaskGenerationFunction><ds:Other/></dsig11:MaskGenerationFunction>"
            "</dsig11:RSAPSSParams>",
        ]:
            document = saml.sign_pss(signed, signer, params=params)
            self.assert_refused(verify(document), -32003, "not_permitted")

    def test_rsa_pss_hashes_below_eidas_are_not_permitted(self):
        # The eIDAS cryptographic profile permits SHA-256 and above for RSA-PSS.
        signed = self.signed_response(assertion())
        for uri in [
            "http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1",
            "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1",
        ]:
            document = signed.replace(saml.RSA_SHA256, uri)
            self.assert_refused(verify(document), -32003, "not_permitted")

    def test_sha1_and_sha512_are_permitted(self):
        for method, digest in [
            (
                "http://www.w3.org/2000/09/xmldsig#rsa-sha1",
                "http://www.w3.org/2000/09/xmldsig#sha1",
            ),
            (
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
                "http://www.w3.org/2001/04/xmlenc#sha512",
            ),
        ]:
            template = signature_template("_r1", method=method, digest=digest)
            document = sign(response(signature=template), self.idp, "_r1")
            self.assertEqual(
                self.result(document)["signatures"][0]["algorithm"], method
            )

    def test_object_in_the_signature(self):
        template = fake_signature(
            "_r1", more='<ds:Object><saml:Assertion ID="_evil"/></ds:Object>'
        )
        self.assert_refused(
            verify(response(signature=template)), -32003, "not_permitted"
        )

    def test_two_references(self):
        more = (
            '<ds:Reference URI="#_r1"><ds:DigestMethod Algorithm="'
            + saml.SHA256
            + '"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>'
        )
        self.assert_refused(
            verify(response(signature=fake_signature("_r1", more_references=more))),
            -32003,
            "wrong_reference",
        )

    def test_reference_to_a_different_element(self):
        document = response(
            assertion("_a1"), signature=fake_signature("_r1", uri="#_a1")
        )
        self.assert_refused(verify(document), -32003, "wrong_reference")

    def test_reference_to_a_url_or_a_file(self):
        # A ds:Reference URI must be "#" and the ID of the signed element. A URL or a file
        # would make the signature library read it, and a relative URI could reach a
        # second document (CVE-2013-6440, OpenSAML).
        for uri in ["file:///etc/passwd", "http://127.0.0.1:1/x", "x", "urn:example"]:
            start = time.monotonic()
            self.assert_refused(
                verify(response(signature=fake_signature("_r1", uri=uri))),
                -32003,
                "wrong_reference",
            )
            self.assertLess(time.monotonic() - start, QUICK_REFUSAL_SECONDS)

    def test_reference_with_an_xpointer_expression(self):
        document = response(
            signature=fake_signature("_r1", uri="#xpointer(//*[count(//*)&gt;0])")
        )
        start = time.monotonic()
        self.assert_refused(verify(document), -32003, "wrong_reference")
        self.assertLess(time.monotonic() - start, QUICK_REFUSAL_SECONDS)

    def test_empty_reference_uri_is_for_the_root_only(self):
        document = sign(
            response(signature=signature_template("_r1", uri="")), self.idp, "_r1"
        )
        self.assertEqual(self.result(document)["root_signed"], True)
        document = response(assertion(signature=fake_signature("_a1", uri="")))
        self.assert_refused(verify(document), -32003, "wrong_reference")

    def test_id_of_a_signed_element_that_is_too_long(self):
        for length, reason in [(256, "not_verified"), (257, "not_permitted")]:
            long_id = "i" * length
            extension = f'<samlp:Extensions><Signed ID="{long_id}">{fake_signature(long_id)}</Signed></samlp:Extensions>'
            result = self.result(
                self.signed_assertion().replace(
                    "<samlp:Status>", extension + "<samlp:Status>"
                )
            )
            self.assertEqual([item["reason"] for item in result["removed"]], [reason])

    def test_many_signed_elements_that_do_not_verify(self):
        # The process looks for the certificate with the signature value before it
        # calculates a digest, so a signature that is not valid has a small cost. The limit
        # is the number of signatures in a message.
        elements = "".join(
            f'<Signed ID="_s{n}">{fake_signature(f"_s{n}")}</Signed>' for n in range(60)
        )
        document = self.signed_assertion().replace(
            "<samlp:Status>",
            "<samlp:Extensions>" + elements + "</samlp:Extensions><samlp:Status>",
        )
        removed = self.result(document)["removed"]
        self.assertEqual([item["reason"] for item in removed], ["not_verified"] * 60)

    def test_canonicalization_of_signed_info(self):
        # The process makes the canonical ds:SignedInfo itself to find the certificate. The
        # result must agree with the xmlsec1 command for each permitted method, also with a
        # comment in ds:SignedInfo and with a PrefixList.
        prefixes = '<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="saml x #default"/>'
        for method in [saml.EXCLUSIVE, saml.EXCLUSIVE + "WithComments"]:
            for content in ["", prefixes]:
                template = signature_template("_r1", canonicalization=method)
                template = template.replace(
                    f'<ds:CanonicalizationMethod Algorithm="{method}"/>',
                    f'<ds:CanonicalizationMethod Algorithm="{method}">{content}</ds:CanonicalizationMethod>',
                ).replace(
                    "<ds:SignatureMethod", "<!-- a comment --><ds:SignatureMethod"
                )
                document = response(signature=template).replace(
                    "<samlp:Response ", '<samlp:Response xmlns:x="urn:x" '
                )
                signed = sign(document, self.idp, "_r1")
                self.assertIn("<!-- a comment -->", signed)
                self.assertEqual(self.result(signed)["removed"], [], (method, content))
                # A change in ds:SignedInfo makes the signature value not valid.
                changed = signed.replace("<!-- a comment -->", "<!-- a  comment -->")
                if method == saml.EXCLUSIVE:
                    self.assertEqual(self.result(changed)["removed"], [])
                else:
                    self.assert_refused(verify(changed), -32003, "not_verified")

    def test_two_signatures_on_one_element(self):
        signed = self.signed_response()
        start = signed.index("<ds:Signature")
        end = signed.index("</ds:Signature>") + len("</ds:Signature>")
        document = signed[:end] + signed[start:end] + signed[end:]
        self.assert_refused(verify(document), -32003, "two_signatures")

    def test_signature_moved_to_a_different_assertion(self):
        signed = self.signed_assertion("_a1")
        start = signed.index("<ds:Signature")
        end = signed.index("</ds:Signature>") + len("</ds:Signature>")
        evil = assertion("_evil", signature=signed[start:end], text="evil@example.org")
        document = signed[:start] + signed[end:]
        document = document.replace("</samlp:Response>", evil + "</samlp:Response>")
        self.assert_refused(verify(document), -32003, "wrong_reference")

    def test_signed_element_that_is_not_an_assertion_is_removed(self):
        # An element with a signature in an extension: a signature that is not valid removes
        # the element, and the message continues.
        for attributes, signature, reason in [
            (' ID="_s1"', fake_signature("_s1"), "not_verified"),
            ("", fake_signature("_s1"), "no_id"),
            (
                ' ID="_s1"',
                fake_signature("_s1") + fake_signature("_s1"),
                "two_signatures",
            ),
            (
                ' ID="_s1"',
                fake_signature("_s1", canonicalization=saml.INCLUSIVE),
                "not_permitted",
            ),
            (' ID="_s1"', fake_signature("_other"), "wrong_reference"),
        ]:
            extension = f"<samlp:Extensions><Signed{attributes}>{signature}secret</Signed></samlp:Extensions>"
            document = self.signed_assertion().replace(
                "<samlp:Status>", extension + "<samlp:Status>"
            )
            result = self.result(document)
            self.assertEqual([item["reason"] for item in result["removed"]], [reason])
            self.assertEqual(result["removed"][0]["name"], "Signed")
            self.assertEqual(len(result["assertions"]), 1)


class PolicyTest(SignatureTestCase):
    """SPECIFICATION.md, section 6.4.4."""

    def test_no_signature_at_all(self):
        result = self.result(response(assertion()))
        self.assertEqual(result["assertions"], [])
        self.assertEqual(
            result["removed"],
            [{"name": "Assertion", "id": "_a1", "reason": "not_signed"}],
        )

    def test_response_policy_needs_a_signed_root(self):
        self.assert_refused(
            verify(self.signed_assertion(), policy="response"), -32003, "not_signed"
        )
        self.assertEqual(
            self.result(self.signed_response(assertion()), policy="response")[
                "root_signed"
            ],
            True,
        )

    def test_assertions_policy_removes_an_assertion_with_no_signature(self):
        result = self.result(self.signed_response(assertion()), policy="assertions")
        self.assertEqual(result["assertions"], [])
        self.assertEqual([item["reason"] for item in result["removed"]], ["not_signed"])
        result = self.result(self.signed_assertion(), policy="assertions")
        self.assertEqual(len(result["assertions"]), 1)

    def test_want_assertions_signed_of_the_descriptor_is_not_weaker_than_either(self):
        result = self.result(self.signed_response(assertion()))
        self.assertEqual(len(result["assertions"]), 1)

    def test_assertion_in_the_advice_of_a_signed_assertion(self):
        advice = (
            "<saml:Advice>"
            + assertion("_advice", text="advice@example.org")
            + "</saml:Advice>"
        )
        document = assertion("_a1", content=advice, signature=signature_template("_a1"))
        result = self.result(sign(response(document), self.idp, "_a1"))
        self.assertEqual(result["removed"], [])
        self.assertIn("advice@example.org", result["assertions"][0]["text"])

    def test_assertion_in_the_advice_of_an_assertion_with_no_signature_is_never_in_the_result(
        self,
    ):
        # The owner's rule. The assertion around it has no signature, so it is removed with
        # all its content.
        advice = (
            "<saml:Advice>"
            + assertion("_advice", text="advice@example.org")
            + "</saml:Advice>"
        )
        result = self.result(response(assertion("_a1", content=advice)))
        self.assertEqual(result["assertions"], [])
        self.assertEqual([item["id"] for item in result["removed"]], ["_a1"])

    def test_signed_assertion_in_the_advice_that_does_not_verify_is_removed(self):
        advice = (
            "<saml:Advice>"
            + assertion(
                "_advice",
                signature=fake_signature("_advice"),
                text="advice@example.org",
            )
            + "</saml:Advice>"
        )
        document = assertion("_a1", content=advice, signature=signature_template("_a1"))
        result = self.result(sign(response(document), self.idp, "_a1"))
        self.assertEqual(
            result["removed"],
            [{"name": "Assertion", "id": "_advice", "reason": "not_verified"}],
        )
        self.assertNotIn("advice@example.org", result["assertions"][0]["text"])


class IssuerTest(SignatureTestCase):
    """SPECIFICATION.md, section 6.5."""

    def test_no_issuer(self):
        result = verify(response(issuer=None))
        self.assert_refused(result, -32006, "no_issuer")

    def test_issuer_of_the_first_assertion_if_the_root_has_none(self):
        document = sign(
            response(assertion(signature=signature_template("_a1")), issuer=None),
            self.idp,
            "_a1",
        )
        self.assertEqual(self.result(document)["issuer"], IDP)

    def test_expected_issuer(self):
        document = self.signed_response()
        self.assertEqual(self.result(document, expected_issuer=IDP)["issuer"], IDP)
        result = verify(document, expected_issuer="https://other.example.org/idp")
        self.assert_refused(result, -32006, "not_expected")
        self.assertEqual(result["error"]["data"]["entity"], IDP)

    def test_assertion_of_a_different_issuer(self):
        document = self.signed_response(
            assertion(issuer="https://other.example.org/idp")
        )
        self.assert_refused(verify(document), -32006, "assertion_issuer")

    def test_issuer_format(self):
        entity = 'Format="urn:oasis:names:tc:SAML:2.0:nameid-format:entity"'
        document = sign(
            response(signature=signature_template("_r1")).replace(
                "<saml:Issuer>", f"<saml:Issuer {entity}>", 1
            ),
            self.idp,
            "_r1",
        )
        self.assertEqual(self.result(document)["issuer"], IDP)
        document = response().replace(
            "<saml:Issuer>", '<saml:Issuer Format="urn:other">', 1
        )
        self.assert_refused(verify(document), -32006, "format")

    def test_two_issuers(self):
        document = response().replace(
            "<saml:Issuer>",
            "<saml:Issuer>https://evil.example.org</saml:Issuer><saml:Issuer>",
            1,
        )
        self.assert_refused(verify(document), -32006, "two_issuers")

    def test_issuer_with_white_space_and_a_comment(self):
        # The text of the issuer is all its text, with no white space around it.
        document = response(issuer=f"\n  {IDP}  \n")
        self.assertIn("result", verify(document))
        document = response(issuer=IDP.replace("idp.", "idp.<!-- x -->"))
        self.assertIn("result", verify(document))

    def test_issuer_that_is_too_long(self):
        self.assert_refused(
            verify(response(issuer="https://idp.example.org/" + "x" * 1024)),
            -32006,
            "not_an_entity_id",
        )


class MetadataTest(SignatureTestCase):
    """SPECIFICATION.md, section 9."""

    def assert_metadata_error(self, result, cause, entity=IDP):
        self.assertIn("error", result, result)
        self.assertEqual(result["error"]["code"], -32004)
        data = result["error"]["data"]
        self.assertEqual(
            (data["reason"], data["cause"], data["detail"]), ("metadata", cause, cause)
        )
        self.assertEqual(data["entity"], entity)
        self.assertEqual(data["path"], saml.metadata_file_path(entity))
        return data

    def test_missing_file_then_the_caller_writes_it(self):
        saml.clear_metadata()
        document = self.signed_response()
        with Process(executable=TEST_EXECUTABLE) as process:
            params = {"saml_response": encode(document)}
            data = self.assert_metadata_error(
                process.request("test.verify_signatures", params), "missing"
            )
            # The caller writes the bytes to the path of the error, and sends the same
            # request again to the same process.
            content = entity_descriptor(
                idp_role(key_descriptor(self.idp.certificate, "signing")), IDP
            )
            with open(data["path"] + ".tmp", "wb") as file:
                file.write(content)
            os.replace(data["path"] + ".tmp", data["path"])
            result = process.request("test.verify_signatures", params)
            self.assertEqual(result["result"]["root_signed"], True)

    def test_path_has_no_text_of_the_issuer(self):
        saml.clear_metadata()
        issuer = "../../../etc/passwd"
        result = verify(response(issuer=issuer))
        data = self.assert_metadata_error(result, "missing", issuer)
        self.assertRegex(os.path.basename(data["path"]), "^[0-9a-f]{40}\\.xml$")
        self.assertEqual(
            os.path.dirname(data["path"]), os.path.realpath(saml.metadata_dir())
        )

    def test_stale_file(self):
        path = saml.write_metadata([self.idp])
        old = time.time() - 3700
        os.utime(path, (old, old))
        self.assert_metadata_error(verify(self.signed_response()), "stale")
        os.utime(path, (time.time() - 3500, time.time() - 3500))
        self.assertIn("result", verify(self.signed_response()))
        os.utime(path, (old, old))
        self.assertIn(
            "result", verify(self.signed_response(), "--metadata-max-age-seconds", "0")
        )
        self.assert_metadata_error(
            verify(self.signed_response(), "--metadata-max-age-seconds", "60"), "stale"
        )

    def test_valid_until(self):
        saml.write_metadata([self.idp], attributes=' validUntil="2099-01-01T00:00:00Z"')
        self.assertIn("result", verify(self.signed_response()))
        saml.write_metadata(
            [self.idp], attributes=' validUntil="2020-01-01T00:00:00.5Z"'
        )
        self.assert_metadata_error(verify(self.signed_response()), "expired")
        # 2096 has a leap day. A day that the month does not have must not be normalized to
        # a later date.
        saml.write_metadata([self.idp], attributes=' validUntil="2096-02-29T00:00:00Z"')
        self.assertIn("result", verify(self.signed_response()))
        for value in [
            "2099-01-01",
            "2099-01-01T00:00:00",
            "2099-01-01T00:00:00+01:00",
            "soon",
            "2099-13-01T00:00:00Z",
            "2099-02-30T00:00:00Z",
            "2099-04-31T00:00:00Z",
            "2100-02-29T00:00:00Z",
        ]:
            saml.write_metadata([self.idp], attributes=f' validUntil="{value}"')
            self.assert_metadata_error(verify(self.signed_response()), "invalid")

    def test_setting_require_valid_until(self):
        # A file with no validUntil is usable, except with the setting.
        saml.write_metadata([self.idp])
        self.assertIn("result", verify(self.signed_response()))
        option = ("--metadata-require-valid-until", "true")
        self.assert_metadata_error(verify(self.signed_response(), *option), "invalid")
        saml.write_metadata([self.idp], attributes=' validUntil="2099-01-01T00:00:00Z"')
        self.assertIn("result", verify(self.signed_response(), *option))

    def test_file_of_a_different_entity(self):
        content = entity_descriptor(
            idp_role(key_descriptor(self.idp.certificate, "signing")),
            "https://evil.example.org/idp",
        )
        saml.write_metadata([], content=content)
        self.assert_metadata_error(verify(self.signed_response()), "invalid")

    def test_file_that_is_not_metadata(self):
        for content in [
            b"",
            b"not xml",
            b"<a/>",
            b'<!DOCTYPE a [<!ENTITY e "x">]><a/>',
            b"x" * (1024 * 1024 + 1),
        ]:
            saml.write_metadata([], content=content)
            self.assert_metadata_error(verify(self.signed_response()), "invalid")

    def test_file_with_no_identity_provider_role(self):
        saml.write_metadata([], role=sp_role(key_descriptor(self.idp.certificate)))
        self.assert_metadata_error(verify(self.signed_response()), "no_role")

    def test_file_with_one_role_two_times(self):
        role = idp_role(key_descriptor(self.idp.certificate, "signing"))
        saml.write_metadata([], role=role + role)
        self.assert_metadata_error(verify(self.signed_response()), "invalid")

    def test_file_with_no_signing_certificate(self):
        saml.write_metadata(
            [], role=idp_role(key_descriptor(self.idp.certificate, "encryption"))
        )
        self.assert_metadata_error(verify(self.signed_response()), "no_certificate")

    def test_file_with_a_different_name_is_not_read(self):
        saml.clear_metadata()
        path = saml.metadata_file_path()
        content = entity_descriptor(
            idp_role(key_descriptor(self.idp.certificate, "signing")), IDP
        )
        for name in [
            path + ".tmp",
            path.replace(".xml", ""),
            os.path.join(os.path.dirname(path), "idp.xml"),
        ]:
            with open(name, "wb") as file:
                file.write(content)
        self.assert_metadata_error(verify(self.signed_response()), "missing")

    def test_process_does_not_change_the_directory(self):
        path = saml.write_metadata([self.idp])
        before = (
            os.listdir(saml.metadata_dir()),
            os.stat(path).st_mtime_ns,
            open(path, "rb").read(),
        )
        verify(self.signed_response())
        verify(response(issuer="https://unknown.example.org/idp"))
        after = (
            os.listdir(saml.metadata_dir()),
            os.stat(path).st_mtime_ns,
            open(path, "rb").read(),
        )
        self.assertEqual(before, after)

    def test_a_message_with_no_signature_also_needs_the_metadata(self):
        saml.clear_metadata()
        self.assert_metadata_error(verify(response()), "missing")


class WrappingTest(SignatureTestCase):
    """Signature wrapping: a valid signature, and content that the signature is not for.

    For each form, the text "evil" must not be in an assertion of the result.
    """

    def assert_no_evil(self, document, **params):
        result = verify(document, **params)
        if "error" in result:
            return result["error"]["data"]["detail"]
        for item in result["result"]["assertions"]:
            self.assertNotIn("evil", item["text"], result)
        return result["result"]

    def setUp(self):
        super().setUp()
        self.signed = self.signed_assertion("_a1")
        start = self.signed.index("<saml:Assertion")
        end = self.signed.index("</saml:Assertion>") + len("</saml:Assertion>")
        self.original = self.signed[start:end]
        self.before = self.signed[:start]
        self.after = self.signed[end:]
        self.evil = assertion("_evil", text="evil@example.org")

    def test_evil_assertion_before_the_signed_assertion(self):
        result = self.assert_no_evil(
            self.before + self.evil + self.original + self.after
        )
        self.assertEqual([item["id"] for item in result["assertions"]], ["_a1"])

    def test_evil_assertion_after_the_signed_assertion(self):
        result = self.assert_no_evil(
            self.before + self.original + self.evil + self.after
        )
        self.assertEqual([item["id"] for item in result["assertions"]], ["_a1"])

    def test_evil_assertion_with_the_id_of_the_signed_assertion(self):
        evil = assertion("_a1", text="evil@example.org")
        self.assertEqual(
            self.assert_no_evil(self.before + evil + self.original + self.after),
            "duplicate_id",
        )

    def test_signed_assertion_moved_to_an_extension(self):
        extensions = "<samlp:Extensions>" + self.original + "</samlp:Extensions>"
        document = (
            self.before.replace("<samlp:Status>", extensions + "<samlp:Status>")
            + self.evil
            + self.after
        )
        result = self.assert_no_evil(document)
        self.assertEqual(result["assertions"], [])

    def test_signed_assertion_moved_into_the_advice_of_the_evil_assertion(self):
        evil = assertion(
            "_evil",
            content="<saml:Advice>" + self.original + "</saml:Advice>",
            text="evil@example.org",
        )
        result = self.assert_no_evil(self.before + evil + self.after)
        self.assertEqual(result["assertions"], [])

    def test_evil_assertion_in_the_signed_assertion_is_not_possible_without_a_change(
        self,
    ):
        changed = self.original.replace(
            "<saml:AttributeStatement>",
            "<saml:Advice>" + self.evil + "</saml:Advice><saml:AttributeStatement>",
            1,
        )
        self.assertEqual(
            self.assert_no_evil(self.before + changed + self.after), "not_verified"
        )

    def test_evil_assertion_in_an_object_of_the_signature(self):
        changed = self.original.replace(
            "</ds:Signature>",
            "<ds:Object>" + self.evil + "</ds:Object></ds:Signature>",
            1,
        )
        self.assertEqual(
            self.assert_no_evil(self.before + changed + self.after), "not_permitted"
        )

    def test_signed_response_in_an_extension_of_an_evil_response(self):
        signed = self.signed_response(assertion("_a1"))
        inner = signed[signed.index("<samlp:Response") :]
        evil = response(
            "<samlp:Extensions>" + inner + "</samlp:Extensions>" + self.evil,
            response_id="_evil_response",
        )
        document = evil.replace("<samlp:Status>", "", 1).replace(
            '<samlp:StatusCode Value="urn:oasis:names:tc:SAML:2.0:status:Success"/></samlp:Status>',
            "",
            1,
        )
        result = self.assert_no_evil(document)
        if isinstance(result, dict):
            self.assertEqual(result["root_signed"], False)
            self.assertEqual(result["assertions"], [])

    def test_comment_in_the_text_of_a_signed_assertion(self):
        # Canonicalization does not cover comments: a comment can be added to signed text and
        # the signature stays valid. The text that a reader gets must be all the text.
        changed = self.original.replace(
            "user@example.org", "user@example.org<!-- x -->.evil.example"
        )
        result = verify(self.before + changed + self.after)
        self.assertIn("error", result)


if __name__ == "__main__":
    unittest.main()


class MetadataSignatureTest(SignatureTestCase):
    """SPECIFICATION.md, section 9.4: the setting metadata.trust_certificate."""

    def signed_metadata(self, signer, entity_id=IDP):
        """The metadata of the identity provider, with a signature of `signer`."""
        content = entity_descriptor(
            idp_role(key_descriptor(self.idp.certificate, "signing")), entity_id
        ).decode()
        content = content.replace(" entityID=", ' ID="_md1" entityID=', 1)
        content = content.replace(
            "<md:Extensions>", signature_template("_md1") + "<md:Extensions>", 1
        )
        return sign(content, signer, "_md1").encode()

    def signed_metadata_without_id(self, signer, entity_id=IDP):
        """The metadata with a whole-document signature, and no ID."""
        content = entity_descriptor(
            idp_role(key_descriptor(self.idp.certificate, "signing")), entity_id
        ).decode()
        content = content.replace(
            "<md:Extensions>", signature_template("_md1", uri="") + "<md:Extensions>", 1
        )
        return sign_node(
            content,
            signer,
            "urn:oasis:names:tc:SAML:2.0:metadata:EntityDescriptor",
        ).encode()

    def setUp(self):
        super().setUp()
        self.federation = key("federation")
        self.trust = [
            "--metadata-trust-certificate",
            self.federation.path.replace(".key", ".crt"),
        ]

    def assert_signature_error(self, response):
        self.assertIn("error", response, response)
        self.assertEqual(
            (response["error"]["code"], response["error"]["data"]["cause"]),
            (-32004, "signature"),
        )

    def test_signed_metadata(self):
        saml.write_metadata([], content=self.signed_metadata(self.federation))
        self.assertEqual(
            self.result(self.signed_response(), *self.trust)["root_signed"], True
        )

    def test_signed_metadata_without_id(self):
        saml.write_metadata(
            [], content=self.signed_metadata_without_id(self.federation)
        )
        self.assertEqual(
            self.result(self.signed_response(), *self.trust)["root_signed"], True
        )

    def test_metadata_with_no_signature(self):
        self.assert_signature_error(verify(self.signed_response(), *self.trust))
        # With no trust certificate the same file is used.
        self.assertIn("result", verify(self.signed_response()))

    def test_metadata_of_a_different_signer(self):
        saml.write_metadata([], content=self.signed_metadata(self.other))
        self.assert_signature_error(verify(self.signed_response(), *self.trust))

    def test_metadata_that_was_changed_after_the_signature(self):
        # The attacker puts a certificate of its own in signed metadata.
        content = self.signed_metadata(self.federation).replace(
            self.idp.certificate.encode(), self.other.certificate.encode()
        )
        saml.write_metadata([], content=content)
        self.assert_signature_error(verify(self.signed_response(), *self.trust))

    def test_one_of_two_trust_certificates(self):
        saml.write_metadata([], content=self.signed_metadata(self.federation))
        options = [
            "--metadata-trust-certificate",
            self.other.path.replace(".key", ".crt"),
            *self.trust,
        ]
        self.assertIn("result", verify(self.signed_response(), *options))

    def test_trust_certificate_file_that_is_not_a_certificate(self):
        with Process("--metadata-trust-certificate", self.main.path) as process:
            self.assertEqual(process.close(), 2)
            self.assertIn("not a PEM certificate", process.log_text())
