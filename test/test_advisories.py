"""Tests from published security advisories for SAML implementations.

Each test builds the hostile message of one advisory, or of a group of advisories with the
same cause, and sends it to the process. The text of a test has the identifier of the
advisory, the product, a link, and the cause in a few words.

The advisories are for other implementations (Java, Python, C and C++, Go, PHP, .NET, Ruby,
Node.js). The tests show that the same message does not have the same effect here.

docs/assurance/advisories.md has the table of the advisories and the test for each one.
"""

import base64
import hashlib
import json
import re
import socket
import subprocess
import time
import unittest
import urllib.parse

import saml
from harness import QUICK_REFUSAL_SECONDS, Process, check_error, key
from saml import (
    IDP,
    assertion,
    authn_request,
    encode,
    encrypt,
    encrypted,
    fake_signature,
    login_assertion,
    login_response,
    logout_request,
    redirect_query,
    response,
    sign,
    signature_template,
    transform,
)
from test_requests import RequestTestCase
from test_response import ResponseTestCase

SIGNATURE = re.compile(r"<ds:Signature[ >].*?</ds:Signature>", re.S)
DIGEST = re.compile(r"<ds:DigestValue>(.*?)</ds:DigestValue>", re.S)


def verify(document, *options, **params):
    """Sends a response to the production executable for verification."""
    request = {
        "message": {"binding": "post", "encoded": encode(document)},
        "require": {
            "mode": "solicited",
            "request_id": "_request1",
            "issuer": IDP,
            "recipient": saml.ACS,
        },
    }
    request.update(params)
    with Process(*options) as process:
        return process.request("response.verify", request)


def without_signature(element):
    """The XML of an element with its ds:Signature removed."""
    return SIGNATURE.sub("", element, count=1)


def signature_of(element):
    """The XML of the ds:Signature of an element."""
    return SIGNATURE.search(element).group(0)


def into_signature(signature, content):
    """The ds:Signature with `content` as its last child."""
    return signature.replace("</ds:Signature>", content + "</ds:Signature>")


class AdvisorySignatureCase(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.idp = key("idp")
        self.other = key("other")
        saml.clear_metadata()
        saml.write_metadata([self.idp])

    def signed_assertion(self, assertion_id="_a1"):
        document = login_response(
            login_assertion(
                assertion_id,
                signature=signature_template(assertion_id),
                name_id="user@example.org",
            )
        )
        return sign(document, self.idp, assertion_id)

    def signed_response(self, content=None):
        if content is None:
            content = login_assertion()
        document = login_response(content, signature=signature_template("_r1"))
        return sign(document, self.idp, "_r1")

    def assert_refused(self, result, code, detail):
        check_error(self, result, code, detail, 1)

    def result(self, document, *options, **params):
        answer = verify(document, *options, **params)
        self.assertIn("result", answer, answer)
        return answer["result"]


class WrappingCase(AdvisorySignatureCase):
    """A response with one signed assertion, and an assertion of the attacker."""

    def setUp(self):
        super().setUp()
        self.signed = self.signed_assertion("_a1")
        start = self.signed.index("<saml:Assertion")
        end = self.signed.index("</saml:Assertion>") + len("</saml:Assertion>")
        # The signed assertion, and the text of the response before it and after it.
        self.original = self.signed[start:end]
        self.before = self.signed[:start]
        self.after = self.signed[end:]
        self.evil = assertion("_evil", text="evil@example.org")

    def assert_no_evil(self, document, *options):
        """The message is refused, or no assertion of the result has text of the attacker."""
        answer = verify(document, *options)
        self.assertIsNotNone(answer, "the process stopped")
        if "error" in answer:
            return answer["error"]["data"]["detail"]
        for item in answer["result"]["assertions"]:
            self.assertNotIn("evil", json.dumps(item), answer)
        return answer["result"]

    def digest_of_evil_content(self):
        """The digest value that a signature of the changed assertion would have.

        A digest is not a secret: the attacker makes it with a key of their own.
        """
        document = assertion(
            "_a1", signature=signature_template("_a1"), text="evil@example.org"
        )
        return DIGEST.search(sign(response(document), self.other, "_a1")).group(1)


class SignatureWrappingTest(WrappingCase):
    def test_assertion_added_beside_the_signed_assertion(self):
        """CVE-2020-5407, Spring Security (Java): https://nvd.nist.gov/vuln/detail/CVE-2020-5407
        CVE-2022-41912, crewjam/saml (Go): https://github.com/advisories/GHSA-j2jp-wvqg-wc2g
        CVE-2021-28091, Lasso (C): https://nvd.nist.gov/vuln/detail/CVE-2021-28091
        CVE-2017-18122, SimpleSAMLphp (PHP): https://github.com/advisories/GHSA-j4qf-3w33-8cgc

        The response has one signed assertion and one assertion of the attacker with no
        signature. The library verified one and read the other, or joined the two.
        """
        for document in [
            self.before + self.evil + self.original + self.after,
            self.before + self.original + self.evil + self.after,
            self.before
            + self.evil
            + self.original
            + self.evil.replace("_evil", "_evil2")
            + self.after,
        ]:
            result = self.assert_no_evil(document)
            self.assertEqual([item["id"] for item in result["assertions"]], ["_a1"])

    def test_wrapping_positions_of_a_signed_assertion(self):
        """CVE-2011-1411, OpenSAML and Shibboleth (Java): https://nvd.nist.gov/vuln/detail/CVE-2011-1411
        CVE-2024-8698, Keycloak (Java): https://nvd.nist.gov/vuln/detail/CVE-2024-8698
        Somorovsky and others, "On Breaking SAML: Be Whoever You Want to Be" (2012):
        https://www.usenix.org/conference/usenixsecurity12/technical-sessions/presentation/somorovsky

        The signed assertion stays in the message, in a place where the reader does not look,
        and the assertion of the attacker is in the place of an assertion. These are the
        positions of the paper for a signed assertion.
        """
        signature = signature_of(self.original)
        plain = without_signature(self.original)
        evil_with = {
            # The attacker's assertion has the signed assertion as a child.
            "original in evil": assertion(
                "_evil", content=self.original, text="evil@example.org"
            ),
            # The attacker's assertion has a copy of the signature. The signed assertion,
            # without its signature, is the next element.
            "signature on evil, original after": assertion(
                "_evil", signature=signature, text="evil@example.org"
            )
            + plain,
            # The signed assertion is in the copy of the signature.
            "original in the signature": assertion(
                "_evil",
                signature=into_signature(signature, plain),
                text="evil@example.org",
            ),
            # The same, in a ds:Object.
            "original in an object": assertion(
                "_evil",
                signature=into_signature(
                    signature, "<ds:Object>" + plain + "</ds:Object>"
                ),
                text="evil@example.org",
            ),
        }
        for name, content in evil_with.items():
            with self.subTest(name):
                result = self.assert_no_evil(self.before + content + self.after)
                if isinstance(result, dict):
                    self.assertEqual(result["assertions"], [])
        # The signed assertion is in an extension, and the attacker's is in its place.
        extensions = "<samlp:Extensions>" + self.original + "</samlp:Extensions>"
        document = (
            self.before.replace("<samlp:Status>", extensions + "<samlp:Status>")
            + self.evil
            + self.after
        )
        result = self.assert_no_evil(document)
        if isinstance(result, dict):
            self.assertEqual(result["assertions"], [])
        # The attacker's assertion is in an extension, before the signed assertion.
        extensions = "<samlp:Extensions>" + self.evil + "</samlp:Extensions>"
        document = (
            self.before.replace("<samlp:Status>", extensions + "<samlp:Status>")
            + self.original
            + self.after
        )
        result = self.assert_no_evil(document)
        self.assertEqual([item["id"] for item in result["assertions"]], ["_a1"])

    def test_wrapping_positions_of_a_signed_response(self):
        """CVE-2011-1411, OpenSAML and Shibboleth (Java): https://nvd.nist.gov/vuln/detail/CVE-2011-1411

        The positions of the same paper for a signed response: the root is a response of
        the attacker, and the signed response is in it.
        """
        signed = self.signed_response(login_assertion())
        signature = signature_of(signed)
        plain = without_signature(signed)
        documents = {
            # The signed response is a child of the root of the attacker.
            "original in evil": response(signed + self.evil, response_id="_evil_r"),
            # The root of the attacker has a copy of the signature with the response in it.
            "original in the signature": response(
                self.evil,
                response_id="_evil_r",
                signature=into_signature(signature, plain),
            ),
            # The root of the attacker has the ID of the signed response and its signature.
            "same id": response(
                self.evil + plain, response_id="_r1", signature=signature
            ),
        }
        for name, document in documents.items():
            with self.subTest(name):
                result = self.assert_no_evil(document)
                if isinstance(result, dict):
                    self.assertEqual(result["assertions"], [])

    def test_signed_assertion_without_its_signature_and_a_copy_with_the_same_id(self):
        """CVE-2026-63182, LightSAML (PHP): https://github.com/advisories/GHSA-w553-pwx6-3mg9
        CVE-2019-3465, xmlseclibs (PHP): https://github.com/advisories/GHSA-pqm6-cgwr-x6pf

        The signed assertion, without its signature, is in an extension. An assertion of
        the attacker has the same ID and a copy of the signature. The library found the
        first element with the ID for the digest, and read the second.
        """
        forged = assertion(
            "_a1", signature=signature_of(self.original), text="evil@example.org"
        )
        extensions = (
            "<samlp:Extensions>"
            + without_signature(self.original)
            + "</samlp:Extensions>"
        )
        document = (
            self.before.replace("<samlp:Status>", extensions + "<samlp:Status>")
            + forged
            + self.after
        )
        self.assertEqual(self.assert_no_evil(document), "duplicate_id")

    def test_signature_that_is_not_in_the_element_that_it_signs(self):
        """CVE-2020-5390, pysaml2 (Python): https://github.com/advisories/GHSA-qf7v-8hj3-4xw7

        The library did not check that a signature is in the element that it signs. The
        signature of the assertion is moved to the root, the signed assertion is in an
        extension, and the assertion of the attacker is in its place.
        """
        extensions = (
            "<samlp:Extensions>"
            + without_signature(self.original)
            + "</samlp:Extensions>"
        )
        document = (
            self.before.replace(
                "<samlp:Status>",
                signature_of(self.original) + extensions + "<samlp:Status>",
            )
            + self.evil
            + self.after
        )
        self.assertEqual(self.assert_no_evil(document), "wrong_reference")

    def test_changed_assertion_with_its_digest_in_a_different_place(self):
        """CVE-2024-45409, ruby-saml (Ruby): https://github.com/advisories/GHSA-jw9c-mfg7-9rx2

        The library read the digest value with an XPath expression for all the document.
        The attacker changes the assertion and puts the digest of the changed assertion in
        the status of the response, where the expression finds it first.
        """
        detail = f"<samlp:StatusDetail><ds:DigestValue>{self.digest_of_evil_content()}</ds:DigestValue></samlp:StatusDetail>"
        document = self.signed.replace("user@example.org", "evil@example.org")
        document = document.replace("</samlp:Status>", detail + "</samlp:Status>")
        self.assertEqual(self.assert_no_evil(document), "not_verified")

    def test_two_signed_info_elements(self):
        """CVE-2025-29774, xml-crypto (Node.js): https://github.com/advisories/GHSA-9p8x-f768-wp2g

        The signature has two ds:SignedInfo elements: the signed one, and one of the
        attacker with the digest of the changed assertion. The library verified the
        signature value with one and the digest with the other.
        """
        forged = (
            '<ds:SignedInfo><ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>'
            f'<ds:SignatureMethod Algorithm="{saml.RSA_SHA256}"/><ds:Reference URI="#_a1"><ds:Transforms>'
            f"{transform(saml.ENVELOPED)}{transform(saml.EXCLUSIVE)}</ds:Transforms>"
            f'<ds:DigestMethod Algorithm="{saml.SHA256}"/><ds:DigestValue>{self.digest_of_evil_content()}</ds:DigestValue>'
            "</ds:Reference></ds:SignedInfo>"
        )
        changed = self.signed.replace("user@example.org", "evil@example.org")
        for document in [
            changed.replace("<ds:SignedInfo>", forged + "<ds:SignedInfo>", 1),
            changed.replace("</ds:SignedInfo>", "</ds:SignedInfo>" + forged, 1),
            changed.replace(
                "<ds:SignedInfo>",
                "<ds:Object>" + forged + "</ds:Object><ds:SignedInfo>",
                1,
            ),
        ]:
            self.assertEqual(self.assert_no_evil(document), "not_permitted")

    def test_comment_in_the_digest_value(self):
        """CVE-2025-29775, xml-crypto (Node.js): https://github.com/advisories/GHSA-x3m8-899r-f7c3

        The digest value has a comment with the digest of the changed assertion, before
        the signed digest. Canonicalization removes the comment, so the signature value
        stays valid. The library read the first child node: the comment.
        """
        old = DIGEST.search(self.signed).group(1)
        changed = self.signed.replace("user@example.org", "evil@example.org")
        for value in [
            f"<!--{self.digest_of_evil_content()}-->{old}",
            f"{old}<!--{self.digest_of_evil_content()}-->",
        ]:
            document = changed.replace(
                f"<ds:DigestValue>{old}</ds:DigestValue>",
                f"<ds:DigestValue>{value}</ds:DigestValue>",
            )
            self.assertEqual(self.assert_no_evil(document), "not_verified")
        # The same comments in a message that was not changed: the signature is valid.
        document = self.signed.replace(old, f"<!--x-->{old}")
        self.assertEqual(
            [item["id"] for item in self.assert_no_evil(document)["assertions"]],
            ["_a1"],
        )

    def test_attribute_added_to_a_signed_assertion(self):
        """CVE-2025-46573, passport-wsfed-saml2 (Node.js): https://github.com/advisories/GHSA-8gqj-226h-gm8r

        The attacker adds an attribute to a signed assertion. The library read attributes
        that the signature did not cover.
        """
        more = '<saml:Attribute Name="role"><saml:AttributeValue>evil-admin</saml:AttributeValue></saml:Attribute>'
        document = self.signed.replace(
            "</saml:AttributeStatement>", more + "</saml:AttributeStatement>"
        )
        self.assertEqual(self.assert_no_evil(document), "not_verified")

    def test_comment_in_a_signed_value(self):
        """CVE-2017-11427, python-saml (Python): https://nvd.nist.gov/vuln/detail/CVE-2017-11427
        CVE-2017-11428 ruby-saml, CVE-2017-11429 saml2-js, CVE-2017-11430 omniauth-saml,
        CVE-2018-0489 Shibboleth XMLTooling (C++), CVE-2018-7340 Duo:
        https://duo.com/blog/duo-finds-saml-vulnerabilities-affecting-multiple-implementations

        A comment in a text value is not in the canonical form, so the signature stays
        valid with the comment. The library read only the text before the comment: a
        user "user@example.org.evil.example" became "user@example.org".
        """
        attributes = (
            '<saml:Attribute Name="mail"><saml:AttributeValue>'
            "user@example.org<!--x-->.evil.example"
            "</saml:AttributeValue></saml:Attribute>"
        )
        document = login_assertion(
            "_a1",
            signature=signature_template("_a1"),
            attributes=attributes,
        )
        result = self.result(sign(login_response(document), self.idp, "_a1"))
        self.assertEqual(
            result["assertions"][0]["attributes"][0]["values"],
            ["user@example.org.evil.example"],
        )


class ParserTest(WrappingCase):
    def test_two_root_elements(self):
        """CVE-2022-39353, xmldom (Node.js): https://github.com/advisories/GHSA-crh6-fp67-6883
        CVE-2022-39299, passport-saml (Node.js): https://github.com/advisories/GHSA-m974-647v-whv7

        The parser accepted a document with two root elements. The signature of one root
        was verified, and the other root was read.
        """
        evil = response(self.evil, response_id="_evil_r")
        for document in [evil + self.signed, self.signed + evil, self.signed + "<a/>"]:
            self.assert_refused(verify(document), -32002, "not_xml")

    def test_deeply_nested_xml(self):
        """GHSA-wcc6-7mjx-g6j5, Duende IdentityServer (.NET):
        https://github.com/advisories/GHSA-wcc6-7mjx-g6j5

        An incorrectly formatted message made the parser recurse until the process ran
        out of stack (CWE-674). The process limits the levels before the parser and also
        keeps the parser's own limits, so a deep message is refused in time.
        """
        self.assert_refused(
            verify(response("<a>" * 64 + "</a>" * 64)), -32001, "too_deep"
        )
        self.assert_refused(
            verify(response("<a>" * 300 + "</a>" * 300)), -32001, "parser_limit"
        )

    def test_document_type_declaration(self):
        """CVE-2025-25291, ruby-saml (Ruby): https://github.com/advisories/GHSA-4vc4-m8qh-g8jm
        CVE-2016-10127, pysaml2 (Python): https://github.com/advisories/GHSA-m269-wj6g-c459
        CVE-2017-1000061, xmlsec (C): https://nvd.nist.gov/vuln/detail/CVE-2017-1000061
        CVE-2013-6440, OpenSAML (Java): https://nvd.nist.gov/vuln/detail/CVE-2013-6440

        A document type declaration can read a file or a URL with an external entity, make
        much text from little (entities in entities), give an element a different ID
        attribute, and make two parsers read two different documents. The process refuses
        each document type declaration before the parser gets the message.
        """
        declarations = [
            '<!DOCTYPE samlp:Response [<!ENTITY x SYSTEM "file:///etc/passwd">]>',
            '<!DOCTYPE samlp:Response [<!ENTITY x SYSTEM "http://127.0.0.1:1/x">]>',
            '<!DOCTYPE samlp:Response SYSTEM "http://127.0.0.1:1/x.dtd">',
            '<!DOCTYPE a [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;"><!ENTITY x "&b;&b;&b;&b;&b;&b;&b;&b;">]>',
            "<!DOCTYPE samlp:Response [<!ATTLIST saml:Assertion Other ID #IMPLIED>]>",
            "<!DOCTYPE samlp:Response>",
        ]
        for declaration in declarations:
            document = declaration + self.signed.replace(
                "user@example.org", "user&x;@example.org"
            )
            self.assert_refused(verify(document), -32002, "doctype")
            # The same after an XML declaration and a comment.
            document = '<?xml version="1.0"?><!-- c -->' + declaration + self.signed
            self.assert_refused(verify(document), -32002, "doctype")
        # XML names are case-sensitive: this is not a document type declaration, and the
        # parser refuses it.
        self.assert_refused(
            verify("<!doctype samlp:Response>" + self.signed), -32002, "not_xml"
        )
        # An entity with no declaration is an error of the parser.
        document = self.signed.replace("user@example.org", "user&x;@example.org")
        self.assert_refused(verify(document), -32002, "not_xml")


class IncludeTest(ResponseTestCase):
    def test_include_of_a_file_is_not_processed(self):
        """XInclude is a second way to read a file or a URL from a message.

        CVE-2013-6440, OpenSAML (Java) and xmlsec (C), and the XInclude support of XML
        libraries: a parser that processes xi:include reads the file in href. The process
        asks libxml2 for no XInclude processing, so the element stays data with its
        attributes, and the text of /etc/passwd is not in the result.
        """
        include = (
            '<xi:include xmlns:xi="http://www.w3.org/2001/XInclude" '
            'href="file:///etc/passwd" parse="text"/>'
        )
        value = (
            '<saml:Attribute Name="a"><saml:AttributeValue>'
            + include
            + "</saml:AttributeValue></saml:Attribute>"
        )
        result = self.result(self.signed({"attributes": value}))
        self.assertNotIn("root:", json.dumps(result))
        element = result["assertions"][0]["attributes"][0]["values"][0]["element"]
        item = element["children"][0]
        self.assertEqual(
            (item["namespace"], item["name"]),
            ("http://www.w3.org/2001/XInclude", "include"),
        )
        self.assertIn(
            {"namespace": "", "name": "href", "value": "file:///etc/passwd"},
            item["attributes"],
        )


class CanonicalizationTest(WrappingCase):
    def test_canonicalization_method_that_is_not_known(self):
        """CVE-2013-2172, Apache Santuario (Java): https://github.com/advisories/GHSA-r237-w2w6-jq3p

        The library accepted each algorithm name as the canonicalization method of
        ds:SignedInfo, so the attacker could select the bytes that the signature is for.
        """
        for algorithm in [
            "http://www.w3.org/TR/1999/REC-xpath-19991116",
            "http://www.w3.org/2000/09/xmldsig#base64",
            "http://www.w3.org/TR/1999/REC-xslt-19991116",
            "urn:evil",
            "",
        ]:
            document = response(
                signature=fake_signature("_r1", canonicalization=algorithm)
            )
            self.assert_refused(verify(document), -32003, "not_permitted")

    def test_canonical_form_that_is_empty(self):
        """CVE-2025-66568, ruby-saml (Ruby): https://github.com/advisories/GHSA-x4h9-gwv3-r4m4
        CVE-2025-66578, xmlseclibs (PHP): https://github.com/advisories/GHSA-c4cc-x928-vjw9

        libxml2 cannot make the canonical form of an element with a relative namespace
        URI. The library did not examine the error and used empty text: the digest of
        empty text is a known value, so each content had a "correct" digest.
        """
        empty_digest = base64.b64encode(hashlib.sha256(b"").digest()).decode()
        # The signed element has a relative namespace URI, and the digest of empty text.
        signature = fake_signature("_r1").replace(
            "AAAA</ds:DigestValue>", empty_digest + "</ds:DigestValue>"
        )
        document = response(
            self.evil + '<x:a xmlns:x="relative/uri"/>', signature=signature
        )
        self.assertEqual(self.assert_no_evil(document), "not_verified")
        # The same in a message with a valid signature: the signature is then not valid.
        document = self.signed_response(login_assertion()).replace(
            "<samlp:Status>",
            '<samlp:Extensions><x:a xmlns:x="relative/uri"/></samlp:Extensions><samlp:Status>',
        )
        self.assert_refused(verify(document), -32003, "not_verified")
        # ds:SignedInfo has a relative namespace URI: it has no canonical form, and no
        # signature value is valid for it.
        signature = fake_signature("_r1").replace(
            "<ds:SignedInfo>", '<ds:SignedInfo xmlns:x="relative/uri">'
        )
        self.assertEqual(
            self.assert_no_evil(response(self.evil, signature=signature)),
            "not_verified",
        )


class KeyTest(WrappingCase):
    def test_key_of_the_attacker_in_the_message(self):
        """CVE-2021-21239, pysaml2 (Python): https://github.com/advisories/GHSA-5p3x-r448-pc62
        CVE-2023-48703, go-saml (Go): https://github.com/advisories/GHSA-6h53-q94j-348w
        CVE-2024-32962, xml-crypto (Node.js): https://github.com/advisories/GHSA-2xp3-57p7-qf4v

        The xmlsec1 command and other libraries used a key that the message carries in
        ds:KeyInfo. The attacker signs with a key of their own and sends the key with the
        message: as a certificate, or as a key value.
        """
        document = response(self.evil, signature=signature_template("_r1"))
        with_certificate = sign(document, self.other, "_r1", certificate=True)
        self.assertIn("<ds:X509Certificate>", with_certificate)
        self.assertEqual(self.assert_no_evil(with_certificate), "not_verified")
        with_key_value = sign(
            document.replace("<ds:X509Data/>", "<ds:KeyValue/>"), self.other, "_r1"
        )
        self.assertIn("<ds:RSAKeyValue>", with_key_value)
        self.assertEqual(self.assert_no_evil(with_key_value), "not_verified")

    def test_hmac_signature(self):
        """GHSA-c27r-x354-4m68, xml-crypto (Node.js): https://github.com/advisories/GHSA-c27r-x354-4m68
        CVE-2009-0217, XML Signature (many products): https://github.com/advisories/GHSA-8hfm-837h-hjg5

        The message selects an HMAC algorithm. The library used the public key of the
        identity provider as the HMAC secret, and the attacker knows the public key.
        The older defect: HMACOutputLength made the verifier compare only a few bits.
        """
        for name in ["hmac-sha1", "hmac-sha256"]:
            prefix = (
                "http://www.w3.org/2000/09/xmldsig#"
                if name == "hmac-sha1"
                else "http://www.w3.org/2001/04/xmldsig-more#"
            )
            signature = fake_signature("_r1", method=prefix + name)
            document = response(self.evil, signature=signature)
            self.assertEqual(self.assert_no_evil(document), "not_permitted")
            short = signature.replace(
                f'<ds:SignatureMethod Algorithm="{prefix + name}"/>',
                f'<ds:SignatureMethod Algorithm="{prefix + name}"><ds:HMACOutputLength>8</ds:HMACOutputLength></ds:SignatureMethod>',
            )
            self.assertIn("HMACOutputLength", short)
            self.assertEqual(
                self.assert_no_evil(response(self.evil, signature=short)),
                "not_permitted",
            )

    def test_key_info_that_names_a_url(self):
        """CVE-2023-36661, Shibboleth XMLTooling (C++): https://nvd.nist.gov/vuln/detail/CVE-2023-36661
        CVE-2021-40690, Apache Santuario (Java): https://github.com/advisories/GHSA-j8wc-gxx9-82hx

        ds:KeyInfo can name a place to get the key from (ds:RetrievalMethod,
        dsig11:KeyInfoReference). The library sent a request to a URL of the attacker.
        The test listens on a port and gives its URL: no connection must come.
        """
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(0.3)
        url = f"http://127.0.0.1:{listener.getsockname()[1]}/key"
        signed = self.signed_response(login_assertion())
        for content in [
            f'<ds:RetrievalMethod URI="{url}" Type="http://www.w3.org/2000/09/xmldsig#X509Data"/>',
            f'<ds:RetrievalMethod URI="{url}" Type="http://www.w3.org/2000/09/xmldsig#rawX509Certificate"/>',
            f'<dsig11:KeyInfoReference xmlns:dsig11="http://www.w3.org/2009/xmldsig11#" URI="{url}"/>',
            f'<ds:X509Data><ds:X509Certificate>AAAA</ds:X509Certificate></ds:X509Data><ds:RetrievalMethod URI="{url}"/>',
        ]:
            document = re.sub(
                r"<ds:KeyInfo>.*?</ds:KeyInfo>",
                f"<ds:KeyInfo>{content}</ds:KeyInfo>",
                signed,
                flags=re.S,
            )
            self.assertIn(url, document)
            answer = verify(document)
            self.assertIsNotNone(answer)
            # ds:KeyInfo is not in the signed bytes and the process does not use it.
            if "result" in answer:
                self.assertIn("signed_response", answer["result"])
            with self.assertRaises(socket.timeout):
                listener.accept()
        listener.close()

    def test_key_info_with_a_valid_wrong_certificate(self):
        """A certificate in ds:KeyInfo that did not make the signature is not used.

        ds:KeyInfo is outside ds:SignedInfo, so an attacker can replace it without
        breaking the signature. The process uses only the certificate of the issuer from
        the metadata. A valid certificate of a different key must not make the
        verification fail, and must not make the process use that key.
        """
        signed = self.signed_response(login_assertion())
        content = (
            "<ds:X509Data><ds:X509Certificate>"
            + self.other.certificate
            + "</ds:X509Certificate></ds:X509Data>"
        )
        document = re.sub(
            r"<ds:KeyInfo>.*?</ds:KeyInfo>",
            f'<ds:KeyInfo ID="_ki">{content}</ds:KeyInfo>',
            signed,
            flags=re.S,
        )
        self.assertIn(self.other.certificate, document)
        answer = verify(document)
        self.assertIsNotNone(answer)
        self.assertIn("result", answer, answer)
        self.assertIn("signed_response", answer["result"])


class TransformTest(WrappingCase):
    def test_xslt_transform(self):
        """CVE-2022-47966, Zoho ManageEngine with Apache Santuario (Java): https://nvd.nist.gov/vuln/detail/CVE-2022-47966
        CVE-2011-1425, xmlsec (C): https://nvd.nist.gov/vuln/detail/CVE-2011-1425

        A reference can have an XSLT transform. The library ran the stylesheet of the
        message before it knew that the signature is valid: the stylesheet ran code
        (Santuario) or wrote a file (xmlsec with libxslt).
        """
        stylesheet = (
            '<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"'
            ' xmlns:exsl="http://exslt.org/common" extension-element-prefixes="exsl">'
            '<xsl:template match="/"><exsl:document href="/tmp/saml-glovebox-xslt-test" method="text">x</exsl:document>'
            "</xsl:template></xsl:stylesheet>"
        )
        xslt = transform("http://www.w3.org/TR/1999/REC-xslt-19991116", stylesheet)
        for transforms in [xslt, transform(saml.ENVELOPED) + xslt]:
            document = response(
                self.evil, signature=fake_signature("_r1", transforms=transforms)
            )
            self.assertEqual(self.assert_no_evil(document), "not_permitted")

    def test_xpath_transform_and_many_transforms(self):
        """CVE-2026-49289, SimpleSAMLphp saml2 (PHP): https://github.com/advisories/GHSA-5cjr-mxj5-wmrx
        CVE-2021-39171, passport-saml (Node.js): https://github.com/advisories/GHSA-5379-r78w-42h2

        An XPath transform with an expensive expression, and a reference with very many
        transforms, made the library work for a long time on a message with no valid
        signature.
        """
        expression = (
            "count(//. | //@* | //namespace::*)"
            + " + count(//. | //@* | //namespace::*)" * 20
        )
        xpath = transform(
            "http://www.w3.org/TR/1999/REC-xpath-19991116",
            f"<ds:XPath>{expression} &gt; 0</ds:XPath>",
        )
        many = transform(saml.EXCLUSIVE) * 2000
        for transforms in [transform(saml.ENVELOPED) + xpath, many]:
            content = (
                self.evil + "<samlp:Extensions>" + "<a/>" * 5000 + "</samlp:Extensions>"
            )
            document = response(
                content, signature=fake_signature("_r1", transforms=transforms)
            )
            start = time.monotonic()
            self.assertEqual(self.assert_no_evil(document), "not_permitted")
            self.assertLess(time.monotonic() - start, QUICK_REFUSAL_SECONDS)

    def test_reference_with_an_xpointer_expression(self):
        """CVE-2013-2154, Apache Santuario (C++): https://nvd.nist.gov/vuln/detail/CVE-2013-2154

        A reference URI with an XPointer expression caused a stack overflow in the
        library, and an expression can be very expensive.
        """
        for uri in [
            "#xpointer(id('_r1'))",
            "#xpointer(/)",
            "#xpointer(" + "(" * 2000 + "/" + ")" * 2000 + ")",
            "#xmlns(a=urn:a) xpointer(//a:x)",
        ]:
            document = response(self.evil, signature=fake_signature("_r1", uri=uri))
            start = time.monotonic()
            self.assertEqual(self.assert_no_evil(document), "wrong_reference")
            self.assertLess(time.monotonic() - start, QUICK_REFUSAL_SECONDS)

    def test_prefix_list_that_is_very_long(self):
        """CVE-2013-2156, Apache Santuario (C++): https://nvd.nist.gov/vuln/detail/CVE-2013-2156

        A long PrefixList of exclusive canonicalization caused a heap overflow in the
        library.
        """
        for words in [
            "p" * 100000,
            " ".join(["p"] * 50000),
            " " * 100000,
            "#default " * 20000,
        ]:
            prefixes = f'<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="{words}"/>'
            transforms = transform(saml.ENVELOPED) + transform(saml.EXCLUSIVE, prefixes)
            document = response(
                self.evil, signature=fake_signature("_r1", transforms=transforms)
            )
            self.assertIn(
                self.assert_no_evil(document), ["not_permitted", "not_verified"]
            )


class AlgorithmTest(WrappingCase):
    def test_md5(self):
        """CVE-2021-21474, SAP HANA: https://nvd.nist.gov/vuln/detail/CVE-2021-21474

        The product accepted a signature with an MD5 digest. Two documents with one MD5
        digest can be made.
        """
        md5_digest = fake_signature(
            "_r1", digest="http://www.w3.org/2001/04/xmldsig-more#md5"
        )
        md5_signature = fake_signature(
            "_r1", method="http://www.w3.org/2001/04/xmldsig-more#rsa-md5"
        )
        for signature in [md5_digest, md5_signature]:
            self.assertEqual(
                self.assert_no_evil(response(self.evil, signature=signature)),
                "not_permitted",
            )


class MissingPartTest(WrappingCase):
    def test_signature_with_a_part_removed(self):
        """CVE-2020-7711, goxmldsig (Go): https://github.com/advisories/GHSA-mqqv-chpx-vq25

        A signature with a missing element made the library read through a nil pointer,
        and the service stopped.
        """
        signature = fake_signature("_r1")
        parts = [
            r"<ds:SignedInfo>.*?</ds:SignedInfo>",
            r"<ds:CanonicalizationMethod[^>]*/>",
            r"<ds:SignatureMethod[^>]*/>",
            r"<ds:Reference .*?</ds:Reference>",
            r"<ds:Transforms>.*?</ds:Transforms>",
            r"<ds:DigestMethod[^>]*/>",
            r"<ds:DigestValue>.*?</ds:DigestValue>",
            r"<ds:SignatureValue>.*?</ds:SignatureValue>",
            r"<ds:KeyInfo>.*?</ds:KeyInfo>",
            r"(?<=<ds:Signature>).*(?=</ds:Signature>)",
            r' Algorithm="[^"]*"',
            r' URI="[^"]*"',
        ]
        for part in parts:
            changed, count = re.subn(part, "", signature, count=1, flags=re.S)
            self.assertEqual(count, 1, part)
            with self.subTest(part):
                answer = verify(response(self.evil, signature=changed))
                self.assertIsNotNone(answer, "the process stopped")
                self.assertIn("error", answer)
                self.assertEqual(answer["error"]["code"], -32003)
        # A valid signature with ds:KeyInfo removed is valid: the key is from the metadata.
        signed = re.sub(
            r"<ds:KeyInfo>.*?</ds:KeyInfo>", "", self.signed_response(), flags=re.S
        )
        self.assertIn("signed_response", self.result(signed))

    def test_message_that_is_large_and_not_base64(self):
        """CVE-2025-54572, ruby-saml (Ruby): https://github.com/advisories/GHSA-rrqh-93c8-j966

        The library examined the size of a message after it decoded the base64 text, so a
        very large parameter used much memory.
        """
        params = {
            "message": {"binding": "post", "encoded": "A" * (3 * 1024 * 1024)},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": saml.ACS,
            },
        }
        with Process() as process:
            start = time.monotonic()
            answer = process.request("response.verify", params)
            self.assertLess(time.monotonic() - start, QUICK_REFUSAL_SECONDS)
            self.assertEqual(answer["error"]["code"], -32001, answer)
            params["message"]["encoded"] = "A" * (5 * 1024 * 1024)
            answer = process.request("response.verify", params)
            self.assertIn("error", answer)


class MetadataTest(WrappingCase):
    def test_metadata_with_no_valid_signature_when_a_signature_is_necessary(self):
        """CVE-2017-16852, Shibboleth Service Provider (C++): https://nvd.nist.gov/vuln/detail/CVE-2017-16852

        The dynamic metadata provider did not run the configured checks, so metadata with
        no valid signature was trusted. Here the setting metadata.trust_certificate makes
        a signature necessary: metadata with no signature is then refused.
        """
        federation = key("federation")
        trust = [
            "--metadata-trust-certificate",
            federation.path.replace(".key", ".crt"),
        ]
        saml.write_metadata([self.other])
        answer = verify(
            sign(
                response(self.evil, signature=signature_template("_r1")),
                self.other,
                "_r1",
            ),
            *trust,
        )
        self.assertEqual(answer["error"]["code"], -32004, answer)
        self.assertEqual(answer["error"]["data"]["cause"], "signature")

    def test_metadata_file_with_a_document_type_declaration(self):
        """CVE-2024-52596, SimpleSAMLphp xml-common (PHP): https://nvd.nist.gov/vuln/detail/CVE-2024-52596

        The library loaded the document type declaration of a document. A metadata file
        is a document from a different party too: it has the same rules as a message.
        """
        path = saml.write_metadata([self.idp])
        with open(path, "rb") as file:
            content = file.read()
        declaration = (
            b'<!DOCTYPE md:EntityDescriptor [<!ENTITY x SYSTEM "file:///etc/passwd">]>'
        )
        saml.write_metadata([], content=declaration + content)
        answer = verify(self.signed)
        self.assertEqual(answer["error"]["code"], -32004, answer)


def handmade_encrypted(recipient, plain_blocks, initialization_vector=b"\x01" * 16):
    """A saml:EncryptedAssertion with AES-128-CBC data that has exactly `plain_blocks` as its
    decrypted bytes, with no padding added: the caller selects each byte.

    The session key is encrypted for the certificate of `recipient`, as an attacker can do
    with the public key of a service provider.
    """
    session_key = bytes(range(16))
    cipher = b""
    if plain_blocks:
        cipher = subprocess.run(
            [
                "openssl",
                "enc",
                "-aes-128-cbc",
                "-nopad",
                "-K",
                session_key.hex(),
                "-iv",
                initialization_vector.hex(),
            ],
            input=plain_blocks,
            capture_output=True,
            check=True,
        ).stdout
    wrapped = subprocess.run(
        [
            "openssl",
            "pkeyutl",
            "-encrypt",
            "-certin",
            "-inkey",
            recipient.path.replace(".key", ".crt"),
            "-pkeyopt",
            "rsa_padding_mode:oaep",
        ],
        input=session_key,
        capture_output=True,
        check=True,
    ).stdout
    data = base64.b64encode(initialization_vector + cipher).decode()
    return encrypted(
        f'<xenc:EncryptedData {saml.XENC} Type="http://www.w3.org/2001/04/xmlenc#Element">'
        f'<xenc:EncryptionMethod Algorithm="{saml.AES128_CBC}"/><ds:KeyInfo><xenc:EncryptedKey>'
        f'<xenc:EncryptionMethod Algorithm="{saml.RSA_OAEP}"/>'
        f"<xenc:CipherData><xenc:CipherValue>{base64.b64encode(wrapped).decode()}</xenc:CipherValue></xenc:CipherData>"
        f"</xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>{data}</xenc:CipherValue></xenc:CipherData>"
        "</xenc:EncryptedData>"
    )


class EncryptionTest(AdvisorySignatureCase):
    def encrypted_response(
        self,
        recipient=None,
        assertion_id="_a1",
        signed=True,
        assertion_options=None,
        **options,
    ):
        signature = signature_template(assertion_id) if signed else ""
        child = encrypted(
            assertion(assertion_id, signature=signature, **(assertion_options or {}))
        )
        sibling = login_assertion(
            "_signed",
            signature=signature_template("_signed"),
            attributes="",
        )
        document = login_response(sibling + child)
        document = sign(document, self.idp, "_signed")
        if signed:
            document = sign(document, self.idp, assertion_id)
        return encrypt(document, recipient or self.main, assertion_id, **options)

    def handmade_response(
        self,
        recipient,
        plain_blocks,
        initialization_vector=b"\x01" * 16,
        signed_root=False,
    ):
        child = handmade_encrypted(
            recipient, plain_blocks, initialization_vector=initialization_vector
        )
        sibling = login_assertion(
            "_signed",
            signature=signature_template("_signed"),
            attributes="",
        )
        root_signature = signature_template("_r1") if signed_root else ""
        document = login_response(sibling + child, signature=root_signature)
        document = sign(document, self.idp, "_signed")
        return sign(document, self.idp, "_r1") if signed_root else document

    def outcome(self, document, *options):
        """The answer for a message, without the fields that are different for each message."""
        answer = verify(document, *options)
        self.assertIsNotNone(answer, "the process stopped")
        if "error" in answer:
            return json.dumps(answer["error"], sort_keys=True)
        result = answer["result"]
        return json.dumps(
            {
                "not_decrypted": result["not_decrypted"],
                "assertions": [
                    {
                        name: assertion.get(name)
                        for name in ("id", "covered_by", "encrypted")
                    }
                    for assertion in result["assertions"]
                ],
                "removed": result["removed"],
            },
            sort_keys=True,
        )

    def test_encrypted_assertion_of_the_attacker_with_no_signature(self):
        """CVE-2024-4985 and CVE-2024-9487, GitHub Enterprise Server: https://nvd.nist.gov/vuln/detail/CVE-2024-9487
        CVE-2026-2092, Keycloak (Java): https://github.com/advisories/GHSA-794g-x443-36f7

        Each person can encrypt for the public key of a service provider, so encryption
        tells nothing about the sender. The product accepted an encrypted assertion with
        no valid signature of the identity provider.
        """
        document = self.encrypted_response(
            signed=False, assertion_options={"text": "evil@example.org"}
        )
        self.assertNotIn("evil", document)
        result = self.result(document)
        self.assertEqual([item["id"] for item in result["assertions"]], ["_signed"])
        self.assertNotIn("evil", json.dumps(result))
        # The same with a signature of the attacker in the encrypted assertion.
        plain = assertion(
            "_a1", signature=signature_template("_a1"), text="evil@example.org"
        )
        sibling = login_assertion(
            "_signed",
            signature=signature_template("_signed"),
            attributes="",
        )
        document = login_response(sibling + encrypted(plain))
        document = sign(document, self.idp, "_signed")
        document = sign(document, self.other, "_a1", certificate=True)
        answer = verify(encrypt(document, self.main, "_a1"))
        if "result" in answer:
            self.assertEqual(
                [item["id"] for item in answer["result"]["assertions"]],
                ["_signed"],
            )
            self.assertNotIn("evil", json.dumps(answer["result"]))

    def test_unsigned_message_is_not_decrypted_with_the_setting(self):
        """CVE-2026-41694, Spring Security (Java): https://github.com/advisories/GHSA-ww38-37g9-m3q3

        The library decrypted data of a message with no signature, so each sender could
        use the service provider to learn about encrypted data (a decryption oracle).
        With the setting decryption.signed_only the process uses its private key only
        for data in an element with a verified signature.
        """
        document = self.encrypted_response(signed=False)
        result = self.result(document, "--decryption-signed-only", "true")
        self.assertEqual(result["not_decrypted"], 1)
        self.assertEqual([item["id"] for item in result["assertions"]], ["_signed"])

    def test_changed_encrypted_data_gives_one_answer(self):
        """CVE-2011-1096, XML Encryption with CBC (JBoss and others): https://nvd.nist.gov/vuln/detail/CVE-2011-1096
        CVE-2011-2487, Apache WSS4J (Java): https://github.com/advisories/GHSA-4qqf-hmv6-r6wh

        The attacker changes the encrypted data or the encrypted key and sends it many
        times. If the answers for "bad padding" and "bad content" are different, the
        attacker learns the plain text (2011, CBC) or the session key (Bleichenbacher,
        RSA PKCS#1 v1.5). Each changed message must give the answer of a message for a
        different recipient.
        """
        # CBC data with no signature around it is not decrypted, so each answer is the
        # same with no decryption. GCM data is decrypted, and the tag refuses a change.
        cases = [
            (transport, data)
            for transport in [saml.RSA_OAEP, saml.RSA_1_5]
            for data in [saml.AES128_GCM, saml.AES128_CBC]
        ]
        for transport, data in cases:
            document = self.encrypted_response(transport=transport, data=data)
            expected = self.outcome(
                self.encrypted_response(
                    recipient=self.other, transport=transport, data=data
                )
            )
            values = re.findall(
                r"<xenc:CipherValue>(.*?)</xenc:CipherValue>", document, flags=re.S
            )
            self.assertEqual(len(values), 2)
            for value in values:
                raw = bytearray(base64.b64decode(value))
                for position in [
                    0,
                    1,
                    15,
                    16,
                    17,
                    len(raw) // 2,
                    len(raw) - 17,
                    len(raw) - 2,
                    len(raw) - 1,
                ]:
                    changed = bytearray(raw)
                    changed[position] ^= 0x01
                    variant = document.replace(
                        value, base64.b64encode(bytes(changed)).decode()
                    )
                    self.assertEqual(
                        self.outcome(variant), expected, (transport, position)
                    )
                for length in [0, 1, 16, len(raw) - 1, len(raw) - 16]:
                    variant = document.replace(
                        value, base64.b64encode(bytes(raw[:length])).decode()
                    )
                    self.assertEqual(
                        self.outcome(variant), expected, (transport, length)
                    )

    def test_short_data_for_aes_gcm(self):
        """CVE-2026-32600, SimpleSAMLphp xml-security (PHP): https://github.com/advisories/GHSA-r353-4845-pr5p
        GHSA-5hj8-q7fv-qrj6, gosaml2 (Go): https://github.com/advisories/GHSA-5hj8-q7fv-qrj6

        The library did not examine the length of the AES-GCM authentication tag: with a
        tag of one byte the attacker can find valid data with 256 tries. A value shorter
        than the 12 bytes of the nonce made a second library stop.
        """
        document = self.encrypted_response(data=saml.AES256_GCM)
        expected = self.outcome(
            self.encrypted_response(recipient=self.other, data=saml.AES256_GCM)
        )
        value = re.findall(
            r"<xenc:CipherValue>(.*?)</xenc:CipherValue>", document, flags=re.S
        )[1]
        raw = base64.b64decode(value)
        lengths = [0, 1, 11, 12, 13, 27, 28, 29] + [
            len(raw) - cut for cut in range(1, 17)
        ]
        for length in lengths:
            variant = document.replace(value, base64.b64encode(raw[:length]).decode())
            self.assertEqual(self.outcome(variant), expected, length)

    def test_padding_of_aes_cbc_that_is_not_correct(self):
        """GHSA-hwqm-qvj9-4jr2, gosaml2 (Go): https://github.com/advisories/GHSA-hwqm-qvj9-4jr2

        The last byte of the decrypted data is the length of the padding. With the value
        0 the library used an index of -1 and stopped. The attacker needs only the
        public key of the service provider to make such data.
        """
        # The process decrypts CBC data only under a verified signature: the signature of
        # the root makes it read the padding. With no such signature it does not decrypt.
        for signed_root in [True, False]:
            self.padding_cases(signed_root)
        # The handmade data is correct: with correct padding, the process decrypts it
        # under a verified signature of the root.
        plain = assertion("_a1").encode()
        plain += b" " * (15 - len(plain) % 16)
        document = self.handmade_response(self.main, plain + b"\x01", signed_root=True)
        # The checks read the decrypted assertion: it has no audience.
        self.assertEqual(verify(document)["error"]["data"]["check"], "audience")

    def padding_cases(self, signed_root):
        expected = self.outcome(
            self.handmade_response(self.other, b"\x00" * 32, signed_root=signed_root)
        )
        block = b"<a/>" + b" " * 11
        cases = [
            b"\x00" * 32,
            b"\x00" * 16,
            block + b"\x00",
            block + b"\x11",
            block + b"\xff",
            b"\x10" * 16,
            b"\x20" * 32,
            b"",
        ]
        for plain in cases:
            self.assertEqual(
                self.outcome(
                    self.handmade_response(self.main, plain, signed_root=signed_root)
                ),
                expected,
                (plain, signed_root),
            )
        # An initialization vector that is too short, and no data after it.
        document = self.handmade_response(
            self.main,
            b"",
            initialization_vector=b"\x01" * 8,
            signed_root=signed_root,
        )
        self.assertEqual(self.outcome(document), expected)


class RedirectTest(RequestTestCase):
    def test_request_and_response_parameters_in_one_query(self):
        """CVE-2025-27773, SimpleSAMLphp saml2 (PHP): https://github.com/advisories/GHSA-46r4-f8gj-xg56

        The query string has a SAMLRequest of the attacker and a signed SAMLResponse. The
        library verified the signature for one parameter and read the message of the
        other.
        """
        evil = redirect_query(authn_request(request_id="_evil")).split("&")[0]
        signed = redirect_query(authn_request(), self.sp, relay_state="abc")
        as_response = signed.replace("SAMLRequest=", "SAMLResponse=", 1)
        for query in [
            evil + "&" + as_response,
            as_response + "&" + evil,
            evil + "&" + signed,
            signed + "&" + evil,
        ]:
            answer = self.redirect(query)
            self.assertIn("error", answer, query[:80])

    def test_parameter_name_with_percent_encoding(self):
        """CVE-2026-117691, Keycloak (Java): https://nvd.nist.gov/vuln/detail/CVE-2026-117691
        CVE-2025-31335, OpenSAML (C++): https://nvd.nist.gov/vuln/detail/CVE-2025-31335

        The code that verified the signature and the code that read the message did not
        agree about the parameters of the query string: a name with percent-encoding, or
        a parameter that is given two times. The attacker's message was read, and the
        signature of a different message was verified.
        """
        evil = redirect_query(authn_request(request_id="_evil")).split("&")[0]
        signed = redirect_query(authn_request(), self.sp, relay_state="abc")
        encoded_name = evil.replace("SAMLRequest=", "%53AMLRequest=", 1)
        self.write_sp_metadata(attributes=' AuthnRequestsSigned="true"')
        for query in [encoded_name + "&" + signed, signed + "&" + encoded_name]:
            answer = self.redirect(query)
            if "result" in answer:
                # The requester signs its requests: the request has the signed shape.
                self.assertEqual(answer["result"]["signed_request"]["id"], "_q1")
        # The name with percent-encoding is not the name of the binding.
        self.assertIn("error", self.redirect(encoded_name))
        parts = signed.split("&")
        for name in ["RelayState", "SigAlg", "Signature"]:
            part = [item for item in parts if item.startswith(name + "=")][0]
            for query in [
                signed + "&" + part,
                part + "&" + signed,
                signed + "&" + name + "=x",
                name + "=x&" + signed,
            ]:
                self.assertIn("error", self.redirect(query), query[-60:])

    def test_small_query_that_inflates_to_a_very_large_message(self):
        """CVE-2023-28119, crewjam/saml (Go): https://github.com/advisories/GHSA-5mqj-xc49-246p
        CVE-2023-26483, gosaml2 (Go): https://github.com/advisories/GHSA-6gc3-crp7-25w5
        CVE-2025-25293, ruby-saml (Ruby): https://github.com/advisories/GHSA-92rq-c8cf-prrq
        CVE-2026-40988, Spring Security (Java): https://github.com/advisories/GHSA-m69x-pw9p-7j3q

        The library inflated the DEFLATE data of the redirect binding with no limit: 1 MB
        of data becomes 1 GB of memory.
        """
        compressed = saml.deflate_large(b"<a>", 1024 * 1024 * 1024, b"</a>")
        bomb = "SAMLRequest=" + urllib.parse.quote(compressed, safe="")
        self.assertLess(len(bomb), 2 * 1024 * 1024)
        start = time.monotonic()
        check_error(self, self.redirect(bomb), -32001, "message_too_large", 1)
        self.assertLess(time.monotonic() - start, QUICK_REFUSAL_SECONDS)


class LogoutAdvisoryTest(unittest.TestCase):
    def setUp(self):
        self.idp = key("idp")
        saml.clear_metadata()
        saml.write_metadata([self.idp])

    def call(self, method, params):
        with Process() as process:
            return process.request(method, params)

    def test_logout_request_with_no_signature(self):
        """GHSA-pcgw-qcv5-h8ch, gosaml2 (Go): https://github.com/advisories/GHSA-pcgw-qcv5-h8ch

        The library read a logout request with no signature, so each person could end the
        session of a user.
        """
        answer = self.call(
            "logout_request.verify",
            {
                "message": {"binding": "post", "encoded": encode(logout_request())},
                "issuer": IDP,
            },
        )
        check_error(self, answer, -32003, "not_signed", 1)
        answer = self.call(
            "logout_request.verify",
            {
                "message": {
                    "binding": "redirect",
                    "query": redirect_query(logout_request()),
                },
                "issuer": IDP,
            },
        )
        check_error(self, answer, -32003, "not_signed", 1)

    def test_logout_request_that_is_too_old(self):
        """CVE-2023-40178, node-saml (Node.js): https://github.com/advisories/GHSA-vx8m-6fhw-pccw

        The library did not examine NotOnOrAfter of a logout request, so an old signed
        request could be sent again.
        """
        document = logout_request(
            attributes=f' NotOnOrAfter="{saml.utc(-600)}"',
            signature=signature_template("_l1"),
        )
        answer = self.call(
            "logout_request.verify",
            {
                "message": {
                    "binding": "post",
                    "encoded": encode(sign(document, self.idp, "_l1")),
                },
                "issuer": IDP,
            },
        )
        check_error(self, answer, -32005, "time", 1)


class ConditionTest(ResponseTestCase):
    def test_assertion_that_is_too_old(self):
        """CVE-2018-14637, Keycloak (Java): https://nvd.nist.gov/vuln/detail/CVE-2018-14637

        The product did not examine the time limits of an assertion, so an old assertion
        could be sent again.
        """
        old = {"not_before": -900, "not_on_or_after": -600}
        self.assertEqual(self.verify(self.signed(old))["error"]["code"], -32005)
        old = {"confirmation_not_on_or_after": -600}
        self.assertEqual(self.verify(self.signed(old))["error"]["code"], -32005)

    def test_assertion_for_a_different_service_provider(self):
        """CVE-2016-4464, Apache CXF Fediz (Java): https://nvd.nist.gov/vuln/detail/CVE-2016-4464

        The product did not compare the audience of an assertion with its own entity ID,
        so an assertion for one service provider was accepted by a different one.
        """
        other = {"audience": "https://other.example.org/sp"}
        self.assertEqual(self.verify(self.signed(other))["error"]["code"], -32005)
        other = {"recipient": "https://other.example.org/acs"}
        self.assertEqual(self.verify(self.signed(other))["error"]["code"], -32005)

    def test_subject_confirmation_that_is_not_bearer(self):
        """CVE-2020-5268, Sustainsys.Saml2 (.NET): https://github.com/advisories/GHSA-9475-xg6m-j7pw

        The library accepted an assertion with the holder-of-key confirmation method as
        a bearer assertion, with no proof of the key.
        """
        subject = (
            "<saml:Subject><saml:NameID>u7x2k</saml:NameID><saml:SubjectConfirmation"
            ' Method="urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"><saml:SubjectConfirmationData'
            f' Recipient="{saml.ACS}" NotOnOrAfter="{saml.utc(300)}" InResponseTo="_request1"/>'
            "</saml:SubjectConfirmation></saml:Subject>"
        )
        self.assertEqual(
            self.verify(self.signed({"subject": subject}))["error"]["code"], -32005
        )

    def test_comment_in_the_name_id(self):
        """CVE-2017-11427, python-saml (Python): https://nvd.nist.gov/vuln/detail/CVE-2017-11427

        The same comment as in SignatureWrappingTest.test_comment_in_a_signed_value, in
        the name ID of the subject, with the method response.verify.
        """
        document = self.signed({"name_id": "admin@example.org<!--x-->.evil.example"})
        result = self.result(document)
        self.assertEqual(
            result["assertions"][0]["subject"]["name_id"]["value"],
            "admin@example.org.evil.example",
        )


if __name__ == "__main__":
    unittest.main()
