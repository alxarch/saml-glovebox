"""Tests of the method response.verify: the SAML checks and the JSON of the content.

SPECIFICATION.md, sections 6.6 and 7.
"""

import hashlib
import json
import os
import time
import unittest

import saml
import schema
from harness import (
    Process,
    check_error,
    descriptor_file,
    entity_descriptor,
    idp_descriptor,
    idp_role,
    key,
    key_descriptor,
    key_directory,
    metadata_dir,
    signing_and_encryption_key,
    sp_descriptor,
    write_file,
)
from saml import (
    ACS,
    IDP,
    SP,
    encode,
    encrypt,
    encrypted,
    login_assertion,
    login_response,
    sign,
    signature_template,
    utc,
)

BASE_ID = (
    '<saml:BaseID xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
    ' xmlns:ex="urn:example" xsi:type="ex:SomeIDType" NameQualifier="q"/>'
)


def requirement(request_id, issuer, recipient=ACS):
    """The parameter `require`: the mode solicited, or unsolicited if `request_id` is None."""
    if request_id is None:
        return {"mode": "unsolicited", "recipient": recipient}
    return {
        "mode": "solicited",
        "request_id": request_id,
        "issuer": issuer,
        "recipient": recipient,
    }


def prefix_list_template(reference_id, words):
    """A signature template whose exclusive canonicalization has the PrefixList `words`."""
    prefixes = f'<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="{words}"/>'
    transforms = saml.transform(saml.ENVELOPED) + saml.transform(
        saml.EXCLUSIVE, prefixes
    )
    return signature_template(reference_id, transforms=transforms)


def enveloped_prefix_list_template(reference_id, words):
    """A signature template with the PrefixList `words` on the enveloped-signature
    transform, and none on the exclusive canonicalization transform."""
    prefixes = f'<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="{words}"/>'
    transforms = saml.transform(saml.ENVELOPED, prefixes) + saml.transform(
        saml.EXCLUSIVE
    )
    return signature_template(reference_id, transforms=transforms)


class ResponseTestCase(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.idp = key("idp")
        saml.clear_metadata()
        saml.write_metadata([self.idp])

    def signed(self, assertion_options=None, **response_options):
        """A response with one signed assertion, as text."""
        options = assertion_options or {}
        document = login_response(
            login_assertion(signature=signature_template("_a1"), **options),
            **response_options,
        )
        return sign(document, self.idp, "_a1")

    def verify(
        self,
        document,
        *options,
        request_id="_request1",
        issuer=IDP,
        recipient=ACS,
        **params,
    ):
        """`request_id` None is the mode unsolicited, with no issuer."""
        if "require" not in params:
            params["require"] = requirement(request_id, issuer, recipient)
        with Process(*options) as process:
            return process.request(
                "response.verify",
                {"message": {"binding": "post", "encoded": encode(document)}, **params},
            )

    def result(self, document, *options, **params):
        response = self.verify(document, *options, **params)
        self.assertIn("result", response, response)
        self.assertEqual(
            schema.problems(
                response["result"], schema.result_schema("response.verify")
            ),
            [],
        )
        return response["result"]

    def assert_condition(self, response, check):
        check_error(self, response, -32005, check, 1)
        self.assertEqual(response["error"]["data"]["check"], check)


class ContentTest(ResponseTestCase):
    def test_response_of_a_login(self):
        result = self.result(self.signed())
        # The root has no signature: its fields are not in the result. The signed
        # assertion is the content.
        self.assertNotIn("signed_response", result)
        self.assertNotIn("unsigned", result)
        self.assertEqual(result["removed"], [])
        self.assertEqual(result["not_decrypted"], 0)
        self.assertEqual(result["metadata"]["path"], saml.metadata_file_path())
        with open(saml.metadata_file_path(), "rb") as file:
            digest = hashlib.sha256(file.read()).hexdigest()
        self.assertEqual(result["metadata"]["sha256"], digest)
        self.assertEqual(
            [item["element"] for item in result["signatures"]],
            [saml.ASSERTION_NAME],
        )
        self.assertEqual(len(result["assertions"]), 1)
        assertion = result["assertions"][0]
        self.assertEqual(assertion["id"], "_a1")
        self.assertEqual(assertion["issuer"], IDP)
        self.assertEqual(assertion["covered_by"], "own_signature")
        self.assertNotIn("encrypted", assertion)
        self.assertEqual(
            assertion["subject"]["name_id"],
            {"value": "u7x2k", "format": saml.PERSISTENT, "sp_name_qualifier": SP},
        )
        confirmation = assertion["subject"]["confirmation"]
        self.assertEqual(confirmation["method"], saml.BEARER)
        self.assertEqual(confirmation["recipient"], ACS)
        self.assertEqual(confirmation["in_response_to"], "_request1")
        self.assertEqual(confirmation["address"], "192.0.2.1")
        self.assertEqual(assertion["conditions"]["audiences"], [[SP]])
        statement = assertion["authn_statements"][0]
        self.assertEqual(statement["session_index"], "_s1")
        self.assertEqual(statement["context"], {"class_ref": saml.PASSWORD})
        self.assertEqual(
            assertion["attributes"],
            [
                {
                    "name": "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
                    "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
                    "friendly_name": "eduPersonPrincipalName",
                    "values": ["alice@example.edu"],
                }
            ],
        )

    def test_result_has_the_replay_key_and_expiry(self):
        # The caller cannot make a replay decision without these fields: the key is
        # (issuer, assertion ID), and the TTL is the earliest of the conditions and the
        # accepted subject confirmation. SPECIFICATION.md, section 6.6.
        result = self.result(
            self.signed({"not_on_or_after": 300, "confirmation_not_on_or_after": 120})
        )
        assertion = result["assertions"][0]
        self.assertEqual(assertion["issuer"], IDP)
        self.assertEqual(assertion["id"], "_a1")
        self.assertRegex(
            assertion["conditions"]["not_on_or_after"],
            r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$",
        )
        self.assertRegex(
            assertion["subject"]["confirmation"]["not_on_or_after"],
            r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$",
        )

    def test_result_has_no_xml(self):
        import json

        text = json.dumps(self.result(self.signed()))
        self.assertNotIn("<saml", text)
        self.assertNotIn("<ds:", text)
        self.assertNotIn("SignatureValue", text)

    def test_assertion_covered_by_the_signature_of_the_response(self):
        document = sign(
            login_response(login_assertion(), signature=signature_template("_r1")),
            self.idp,
            "_r1",
        )
        result = self.result(document)
        self.assertEqual(result["assertions"][0]["covered_by"], "response_signature")

    def test_encrypted_assertion(self):
        document = login_response(
            encrypted(login_assertion(signature=signature_template("_a1")))
        )
        document = encrypt(sign(document, self.idp, "_a1"), self.main, "_a1")
        result = self.result(document)
        self.assertEqual(result["assertions"][0]["encrypted"], True)
        self.assertEqual(
            result["assertions"][0]["attributes"][0]["values"], ["alice@example.edu"]
        )

    def subject(self, identifier):
        """A subject with the identifier `identifier` and the bearer confirmation."""
        return (
            f"<saml:Subject>{identifier}"
            f'<saml:SubjectConfirmation Method="{saml.BEARER}"><saml:SubjectConfirmationData'
            f' Recipient="{saml.ACS}" NotOnOrAfter="{saml.utc(300)}" InResponseTo="_request1"/>'
            "</saml:SubjectConfirmation></saml:Subject>"
        )

    def test_only_the_checked_confirmation_is_given(self):
        def confirmation(method, recipient, address):
            return (
                f'<saml:SubjectConfirmation Method="{method}"><saml:SubjectConfirmationData'
                f' Recipient="{recipient}" NotOnOrAfter="{saml.utc(300)}"'
                f' InResponseTo="_request1" Address="{address}"/></saml:SubjectConfirmation>'
            )

        subject = (
            f'<saml:Subject><saml:NameID Format="{saml.PERSISTENT}">u7x2k</saml:NameID>'
            + confirmation(saml.BEARER, "https://evil.example.org/acs", "192.0.2.66")
            + confirmation(
                "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key", saml.ACS, "192.0.2.77"
            )
            + confirmation(saml.BEARER, saml.ACS, "192.0.2.1")
            + "</saml:Subject>"
        )
        (assertion,) = self.result(self.signed({"subject": subject}))["assertions"]
        self.assertNotIn("confirmations", assertion["subject"])
        self.assertEqual(assertion["subject"]["confirmation"]["address"], "192.0.2.1")

    def test_times_of_a_result_are_whole_seconds(self):
        # A caller can parse each time of a result with one format.
        statement = (
            '<saml:AuthnStatement AuthnInstant="2026-12-01T09:59:58.789Z" SessionIndex="_s1">'
            f"<saml:AuthnContext><saml:AuthnContextClassRef>{saml.PASSWORD}"
            "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
        )
        (assertion,) = self.result(self.signed({"statements": statement}))["assertions"]
        self.assertEqual(
            assertion["authn_statements"][0]["authn_instant"], "2026-12-01T09:59:58Z"
        )

    def test_encrypted_name_id(self):
        name_id = f'<saml:NameID Format="{saml.PERSISTENT}">u7x2k</saml:NameID>'
        data = saml.encrypt_bytes(name_id, self.main)
        subject = self.subject(f"<saml:EncryptedID>{data}</saml:EncryptedID>")
        result = self.result(self.signed({"subject": subject}))
        self.assertEqual(
            result["assertions"][0]["subject"]["name_id"],
            {"value": "u7x2k", "format": saml.PERSISTENT},
        )

    def test_encrypted_name_id_that_no_key_decrypts(self):
        # The assertion is for the local entity, so a name ID that no key decrypts is a
        # fault of the keys. A login with no subject would continue with a different
        # identity: the message is refused.
        name_id = f'<saml:NameID Format="{saml.PERSISTENT}">u7x2k</saml:NameID>'
        data = saml.encrypt_bytes(name_id, key("other"))
        subject = self.subject(f"<saml:EncryptedID>{data}</saml:EncryptedID>")
        check_error(
            self, self.verify(self.signed({"subject": subject})), -32002, "subject", 1
        )

    def test_base_id_subject_is_refused(self):
        subject = self.subject(BASE_ID)
        check_error(
            self, self.verify(self.signed({"subject": subject})), -32002, "subject", 1
        )
        # A BaseID and a NameID are two identifiers.
        two = self.subject(f"{BASE_ID}<saml:NameID>x</saml:NameID>")
        check_error(
            self, self.verify(self.signed({"subject": two})), -32002, "subject", 1
        )

    def test_bounds_of_a_name_id(self):
        # An empty optional attribute is absent in the result: logout_request.create takes
        # the name ID of a result, and refuses an empty text.
        empty = 'Format="" NameQualifier="" SPNameQualifier=" " SPProvidedID=""'
        subject = self.subject(f"<saml:NameID {empty}>{'a' * 2048}</saml:NameID>")
        result = self.result(self.signed({"subject": subject}))
        self.assertEqual(
            result["assertions"][0]["subject"]["name_id"], {"value": "a" * 2048}
        )
        long = "a" * 2049
        for name, name_id in [
            ("value", f"<saml:NameID>{long}</saml:NameID>"),
            ("format", f'<saml:NameID Format="{long}">x</saml:NameID>'),
            ("qualifier", f'<saml:NameID NameQualifier="{long}">x</saml:NameID>'),
        ]:
            with self.subTest(name=name):
                document = self.signed({"subject": self.subject(name_id)})
                check_error(self, self.verify(document), -32002, "name_id", 1)

    def test_bounds_of_an_attribute(self):
        attribute = '<saml:Attribute Name="{}" NameFormat="{}" FriendlyName=""/>'
        result = self.result(self.signed({"attributes": attribute.format("a", "")}))
        self.assertEqual(
            result["assertions"][0]["attributes"], [{"name": "a", "values": []}]
        )
        for name, values in [
            ("name", ("a" * 2049, "")),
            ("format", ("a", "b" * 2049)),
        ]:
            with self.subTest(name=name):
                document = self.signed({"attributes": attribute.format(*values)})
                check_error(self, self.verify(document), -32002, "attribute", 1)

    def test_attribute_values(self):
        attributes = (
            '<saml:Attribute Name="text"><saml:AttributeValue>a</saml:AttributeValue>'
            "<saml:AttributeValue>  b &amp; c  </saml:AttributeValue><saml:AttributeValue/></saml:Attribute>"
            '<saml:Attribute Name="typed"><saml:AttributeValue xsi:type="xs:string">s</saml:AttributeValue>'
            '<saml:AttributeValue xsi:type="xs:integer">42</saml:AttributeValue>'
            '<saml:AttributeValue xsi:nil="true"/></saml:Attribute>'
            '<saml:Attribute Name="urn:oid:1.3.6.1.4.1.5923.1.1.1.10"><saml:AttributeValue>'
            f'<saml:NameID Format="{saml.PERSISTENT}" NameQualifier="{IDP}">tid</saml:NameID>'
            "</saml:AttributeValue></saml:Attribute>"
            '<saml:Attribute Name="xml"><saml:AttributeValue><x:Item xmlns:x="urn:example" x:a="1" b="2">'
            "text<x:Inner/>more<!-- comment -->text</x:Item></saml:AttributeValue></saml:Attribute>"
            '<saml:Attribute Name="none"/>'
        )
        # The response has a signature too: the declarations of xsi and xs are on the root.
        # The PrefixList of the assertion signature has "xs": the type of a value is given.
        document = login_response(
            login_assertion(
                signature=prefix_list_template("_a1", "xs"), attributes=attributes
            ),
            signature=signature_template("_r1"),
        )
        result = self.result(sign(sign(document, self.idp, "_a1"), self.idp, "_r1"))
        values = {
            item["name"]: item["values"]
            for item in result["assertions"][0]["attributes"]
        }
        self.assertEqual(values["text"], ["a", "  b & c  ", ""])
        self.assertEqual(
            values["typed"],
            [
                "s",
                {
                    "type": {
                        "namespace": "http://www.w3.org/2001/XMLSchema",
                        "name": "integer",
                    },
                    "text": "42",
                },
                None,
            ],
        )
        self.assertEqual(
            values["urn:oid:1.3.6.1.4.1.5923.1.1.1.10"],
            [
                {
                    "name_id": {
                        "value": "tid",
                        "format": saml.PERSISTENT,
                        "name_qualifier": IDP,
                    }
                }
            ],
        )
        element = values["xml"][0]["element"]
        self.assertEqual(element["name"], "AttributeValue")
        item = element["children"][0]
        self.assertEqual((item["namespace"], item["name"]), ("urn:example", "Item"))
        self.assertEqual(
            item["attributes"],
            [
                {"namespace": "urn:example", "name": "a", "value": "1"},
                {"namespace": "", "name": "b", "value": "2"},
            ],
        )
        # The comment is not in the result, and the text around it is one text.
        self.assertEqual(
            item["children"],
            ["text", {"namespace": "urn:example", "name": "Inner"}, "moretext"],
        )
        self.assertEqual(values["none"], [])

    def test_invalid_xsi_nil_is_refused(self):
        attributes = (
            '<saml:Attribute Name="a"><saml:AttributeValue xsi:nil="yes"/>'
            "</saml:Attribute>"
        )
        check_error(
            self,
            self.verify(self.signed({"attributes": attributes})),
            -32002,
            "boolean",
            1,
        )

    def test_type_of_a_value_with_a_prefix_that_the_signature_does_not_cover(self):
        # Exclusive canonicalization does not write a declaration that only a value uses, if
        # the PrefixList does not have the prefix: this is so also for a declaration in the
        # signed assertion. An attacker can change it, and the signature stays valid. The
        # type is not given: the value is its text.
        value = '<saml:Attribute Name="a"><saml:AttributeValue xsi:type="xs:integer">42</saml:AttributeValue></saml:Attribute>'
        inside = value.replace(
            "<saml:AttributeValue ",
            '<saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema" ',
        )
        for attributes, declaration in [
            (value, 'xmlns:xs="http://www.w3.org/2001/XMLSchema"'),
            (
                inside,
                '<saml:AttributeValue xmlns:xs="http://www.w3.org/2001/XMLSchema"',
            ),
        ]:
            document = self.signed({"attributes": attributes})
            self.assertEqual(self.values(document), ["42"])
            changed = document.replace(
                declaration, declaration.replace(saml.NS_XS, "urn:evil"), 1
            )
            self.assertNotEqual(changed, document)
            result = self.result(changed)
            self.assertEqual(result["assertions"][0]["attributes"][0]["values"], ["42"])
            self.assertNotIn("urn:evil", json.dumps(result))

    def test_type_of_a_value_with_a_prefix_in_the_prefix_list(self):
        # With "xs" in the PrefixList, the signature covers the declaration that is in
        # scope, also a declaration on the response around the assertion.
        value = '<saml:Attribute Name="a"><saml:AttributeValue xsi:type="xs:integer">42</saml:AttributeValue></saml:Attribute>'
        document = login_response(
            login_assertion(
                signature=prefix_list_template("_a1", "xs"), attributes=value
            )
        )
        document = sign(document, self.idp, "_a1")
        typed = {"type": {"namespace": saml.NS_XS, "name": "integer"}, "text": "42"}
        self.assertEqual(self.values(document), [typed])
        changed = document.replace(f'xmlns:xs="{saml.NS_XS}"', 'xmlns:xs="urn:evil"', 1)
        self.assertNotEqual(changed, document)
        check_error(self, self.verify(changed), -32003, "not_verified", 1)
        # A different prefix in the list does not cover "xs".
        document = login_response(
            login_assertion(
                signature=prefix_list_template("_a1", "saml"), attributes=value
            )
        )
        self.assertEqual(self.values(sign(document, self.idp, "_a1")), ["42"])
        # An unqualified type is in the default namespace: "#default" covers it.
        unqualified = value.replace(
            'xsi:type="xs:integer"', 'xmlns="urn:types" xsi:type="n"'
        )
        for words, expected in [
            (
                "#default",
                [{"type": {"namespace": "urn:types", "name": "n"}, "text": "42"}],
            ),
            ("xs", ["42"]),
        ]:
            document = login_response(
                login_assertion(
                    signature=prefix_list_template("_a1", words), attributes=unqualified
                )
            )
            self.assertEqual(self.values(sign(document, self.idp, "_a1")), expected)

    def values(self, document):
        """The values of the first attribute of the first assertion."""
        return self.result(document)["assertions"][0]["attributes"][0]["values"]

    def test_prefix_list_on_the_enveloped_transform_is_refused(self):
        # The PrefixList is a parameter of exclusive canonicalization. A transform that does
        # not canonicalize has no such child.
        value = (
            '<saml:Attribute Name="a"><saml:AttributeValue xsi:type="xs:integer">42'
            "</saml:AttributeValue></saml:Attribute>"
        )
        document = login_response(
            login_assertion(
                signature=enveloped_prefix_list_template("_a1", "xs"),
                attributes=value,
            )
        )
        check_error(
            self,
            self.verify(sign(document, self.idp, "_a1")),
            -32003,
            "not_permitted",
            1,
        )

    def test_element_in_an_element_that_can_have_only_text(self):
        # A second reader could take "alice" and not "alice@evil" from such a name ID.
        document = login_response(
            login_assertion(name_id="alice<x>@evil</x>"),
            signature=signature_template("_r1"),
        )
        check_error(
            self, self.verify(sign(document, self.idp, "_r1")), -32002, "text", 1
        )
        document = login_response(
            login_assertion(audience=f"{SP}<x/>"), signature=signature_template("_r1")
        )
        check_error(
            self, self.verify(sign(document, self.idp, "_r1")), -32002, "text", 1
        )
        check_error(
            self,
            self.verify(login_response("", issuer=f"{IDP}<x>evil</x>")),
            -32002,
            "text",
            1,
        )

    def test_comment_in_a_name_id_does_not_cut_the_value(self):
        # A comment is not in the signed bytes (canonicalization removes it), so an attacker
        # can add one to a signed name ID. The value must be all the text.
        document = self.signed({"name_id": "user@example.org.evil.example"})
        changed = document.replace(
            "user@example.org.evil.example", "user@example.org<!-- x -->.evil.example"
        )
        result = self.result(changed)
        self.assertEqual(
            result["assertions"][0]["subject"]["name_id"]["value"],
            "user@example.org.evil.example",
        )

    def test_status_that_is_not_success_is_an_error_and_not_a_result(self):
        requester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
        denied = "urn:oasis:names:tc:SAML:2.0:status:RequestDenied"
        document = login_response(
            login_assertion(signature=signature_template("_a1")),
            status=requester,
            status_content=f'<samlp:StatusCode Value="{denied}"/>',
            signature=signature_template("_r1"),
        )
        document = document.replace(
            "</samlp:Status>",
            "<samlp:StatusMessage>no</samlp:StatusMessage><samlp:StatusDetail><d/></samlp:StatusDetail></samlp:Status>",
        )
        document = sign(sign(document, self.idp, "_a1"), self.idp, "_r1")
        # A result is a login. The assertion of this response is not in the answer.
        response = self.verify(document)
        check_error(self, response, -32008, "not_success", 1)
        self.assertEqual(
            response["error"]["data"],
            {
                "reason": "status",
                "detail": "not_success",
                "signed": True,
                "status": {"code": requester, "sub_codes": [denied], "message": "no"},
                "not_decrypted": 0,
            },
        )

    def test_status_of_a_root_with_no_signature_is_not_in_the_error(self):
        # An attacker can write the status of a root with no signature: the error says
        # that the response is not a success, and no more.
        requester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
        document = login_response(
            login_assertion(signature=signature_template("_a1")), status=requester
        ).replace(
            "</samlp:Status>",
            "<samlp:StatusMessage>evil</samlp:StatusMessage></samlp:Status>",
        )
        # A root with no signature is refused before, if no assertion has one.
        check_error(
            self,
            self.verify(login_response("", status=requester)),
            -32003,
            "not_signed",
            1,
        )
        response = self.verify(sign(document, self.idp, "_a1"))
        check_error(self, response, -32008, "not_success", 1)
        self.assertEqual(
            response["error"]["data"],
            {
                "reason": "status",
                "detail": "not_success",
                "signed": False,
                "not_decrypted": 0,
            },
        )
        self.assertNotIn("evil", json.dumps(response))

    def test_a_check_of_the_root_comes_before_the_status(self):
        # The error `status` says that the identity provider answered this request: a
        # response for a different request is refused for that, with each status.
        requester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
        document = login_response(
            "",
            status=requester,
            request_id="_other",
            signature=signature_template("_r1"),
        )
        response = self.verify(sign(document, self.idp, "_r1"))
        check_error(self, response, -32005, "in_response_to", 1)

    def test_nested_status_code_needs_a_value(self):
        requester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
        for status_content in [
            "<samlp:StatusCode/>",
            '<samlp:StatusCode Value=""/>',
        ]:
            with self.subTest(status_content=status_content):
                document = login_response(
                    "",
                    status=requester,
                    status_content=status_content,
                    signature=signature_template("_r1"),
                )
                document = sign(document, self.idp, "_r1")
                check_error(self, self.verify(document), -32002, "status", 1)

    def test_bounds_of_the_status_texts(self):
        requester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
        # The 2048th byte is the first byte of a character with two bytes: the cut is
        # before it. An empty message is absent.
        for name, message, expected in [
            ("long", "a" * 2047 + "\u00e9" * 20, {"message": "a" * 2047}),
            ("limit", "a" * 2048, {"message": "a" * 2048}),
            ("empty", "", {}),
        ]:
            with self.subTest(name=name):
                document = login_response(
                    "", status=requester, signature=signature_template("_r1")
                ).replace(
                    "</samlp:Status>",
                    f"<samlp:StatusMessage>{message}</samlp:StatusMessage></samlp:Status>",
                )
                response = self.verify(sign(document, self.idp, "_r1"))
                check_error(self, response, -32008, "not_success", 1)
                self.assertEqual(
                    response["error"]["data"]["status"],
                    {"code": requester, "sub_codes": [], **expected},
                )
        document = login_response(
            "", status="a" * 2049, signature=signature_template("_r1")
        )
        response = self.verify(sign(document, self.idp, "_r1"))
        check_error(self, response, -32002, "status", 1)

    def test_status_with_no_sub_code_and_no_message(self):
        requester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
        document = login_response(
            "",
            status=requester,
            status_content="<samlp:StatusDetail/>",
            signature=signature_template("_r1"),
        )
        response = self.verify(sign(document, self.idp, "_r1"))
        self.assertEqual(
            response["error"]["data"]["status"], {"code": requester, "sub_codes": []}
        )

    def test_success_with_no_assertion_is_refused(self):
        document = sign(
            login_response("", signature=signature_template("_r1")), self.idp, "_r1"
        )
        check_error(self, self.verify(document), -32003, "no_assertion", 1)
        # An assertion with no signature in a response with no signature is removed, and
        # the response has no verified signature.
        check_error(
            self,
            self.verify(login_response(login_assertion())),
            -32003,
            "not_signed",
            1,
        )

    def test_advice_extensions_and_conditions(self):
        advice = (
            "<saml:Advice><saml:AssertionIDRef>_ref</saml:AssertionIDRef>"
            + login_assertion(
                "_advice", issuer="https://other.example.org/idp", name_id="inner"
            )
            + '<x:Hint xmlns:x="urn:example"/>'
            + "</saml:Advice>"
        )
        conditions = (
            f'<saml:Conditions NotOnOrAfter="{utc(300)}"><saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience>'
            "<saml:Audience>https://other.example.org/sp</saml:Audience></saml:AudienceRestriction>"
            '<saml:OneTimeUse/><saml:ProxyRestriction Count="2"><saml:Audience>https://p.example.org</saml:Audience>'
            "</saml:ProxyRestriction></saml:Conditions>"
        )
        extensions = (
            "<samlp:Extensions>"
            '<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>'
            '<x:Thing xmlns:x="urn:example">t</x:Thing>'
            "</samlp:Extensions>"
        )
        content = login_assertion(
            signature=signature_template("_a1"), more=advice, conditions=conditions
        )
        document = login_response(
            content, extensions=extensions, signature=signature_template("_r1")
        )
        document = sign(sign(document, self.idp, "_a1"), self.idp, "_r1")
        result = self.result(document)
        assertion = result["assertions"][0]
        self.assertEqual(assertion["conditions"]["one_time_use"], True)
        self.assertEqual(
            assertion["conditions"]["proxy_restriction"],
            {"count": 2, "audiences": ["https://p.example.org"]},
        )
        self.assertEqual(
            assertion["conditions"]["audiences"], [[SP, "https://other.example.org/sp"]]
        )
        advice_json = assertion["advice"]
        self.assertEqual(advice_json["assertion_id_refs"], ["_ref"])
        self.assertEqual(
            advice_json["elements"], [{"namespace": "urn:example", "name": "Hint"}]
        )
        # An assertion in the advice can be of a different entity.
        inner = advice_json["assertions"][0]
        self.assertEqual(
            (inner["id"], inner["issuer"], inner["covered_by"]),
            ("_advice", "https://other.example.org/idp", "enclosing_assertion"),
        )
        self.assertEqual(
            result["signed_response"]["extensions"],
            [{"namespace": "urn:example", "name": "Thing", "children": ["t"]}],
        )
        self.assertNotIn("unsigned", result)

    def test_empty_entity_ids_are_refused(self):
        cases = [
            (
                {
                    "conditions": (
                        "<saml:Conditions><saml:AudienceRestriction>"
                        f"<saml:Audience>{SP}</saml:Audience><saml:Audience/>"
                        "</saml:AudienceRestriction></saml:Conditions>"
                    )
                },
                "conditions",
            ),
            (
                {
                    "conditions": (
                        f"<saml:Conditions><saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience>"
                        "</saml:AudienceRestriction><saml:ProxyRestriction>"
                        "<saml:Audience/></saml:ProxyRestriction></saml:Conditions>"
                    )
                },
                "proxy_restriction",
            ),
            (
                {
                    "statements": (
                        f'<saml:AuthnStatement AuthnInstant="{utc(-5)}" SessionIndex="_s1">'
                        f"<saml:AuthnContext><saml:AuthnContextClassRef>{saml.PASSWORD}</saml:AuthnContextClassRef>"
                        "<saml:AuthenticatingAuthority/></saml:AuthnContext></saml:AuthnStatement>"
                    )
                },
                "authn_context",
            ),
        ]
        for members, detail in cases:
            with self.subTest(detail=detail):
                document = login_response(
                    login_assertion(signature=signature_template("_a1"), **members),
                    signature=signature_template("_r1"),
                )
                document = sign(sign(document, self.idp, "_a1"), self.idp, "_r1")
                check_error(self, self.verify(document), -32002, detail, 1)

    def test_duplicate_singleton_conditions_are_refused(self):
        audience = (
            f"<saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience>"
            "</saml:AudienceRestriction>"
        )
        for extra in [
            "<saml:OneTimeUse/><saml:OneTimeUse/>",
            "<saml:ProxyRestriction/><saml:ProxyRestriction/>",
        ]:
            with self.subTest(extra=extra):
                document = login_response(
                    login_assertion(
                        signature=signature_template("_a1"),
                        conditions=f"<saml:Conditions>{audience}{extra}</saml:Conditions>",
                    ),
                    signature=signature_template("_r1"),
                )
                document = sign(sign(document, self.idp, "_a1"), self.idp, "_r1")
                check_error(self, self.verify(document), -32002, "conditions", 1)

    def test_two_extensions_are_refused(self):
        document = login_response(
            login_assertion(signature=signature_template("_a1")),
            extensions="<samlp:Extensions/><samlp:Extensions/>",
            signature=signature_template("_r1"),
        )
        document = sign(sign(document, self.idp, "_a1"), self.idp, "_r1")
        check_error(self, self.verify(document), -32002, "extensions", 1)

    def test_advice_with_an_unsupported_assertion_is_omitted(self):
        statement = (
            '<saml:AuthzDecisionStatement Resource="r" Decision="Permit">'
            '<saml:Action Namespace="n">a</saml:Action>'
            "</saml:AuthzDecisionStatement>"
        )
        advice = (
            "<saml:Advice>"
            + login_assertion("_advice", name_id="inner", more=statement)
            + "</saml:Advice>"
        )
        result = self.result(self.signed({"more": advice}))
        assertion = result["assertions"][0]
        self.assertNotIn("advice", assertion)
        self.assertEqual(assertion["subject"]["name_id"]["value"], "u7x2k")

    def test_advice_with_an_unrepresentable_element_is_omitted(self):
        advice = (
            "<saml:Advice>"
            '<xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>'
            "</saml:Advice>"
        )
        result = self.result(self.signed({"more": advice}))
        self.assertNotIn("advice", result["assertions"][0])

    def test_content_of_a_root_with_no_signature_is_not_returned(self):
        # An attacker puts a signed assertion of a different response in a response of its
        # own. The assertion is covered by its signature. The extensions, the status message
        # and the status detail of the unsigned root are not in the result.
        extensions = '<samlp:Extensions><x:Admin xmlns:x="urn:example">evil</x:Admin></samlp:Extensions>'
        document = self.signed(extensions=extensions)
        text = "<samlp:StatusMessage>evil</samlp:StatusMessage><samlp:StatusDetail><evil/></samlp:StatusDetail>"
        document = document.replace("</samlp:Status>", text + "</samlp:Status>")
        result = self.result(document)
        self.assertEqual(len(result["assertions"]), 1)
        self.assertNotIn("signed_response", result)
        self.assertNotIn("unsigned", result)
        import json

        self.assertNotIn("evil", json.dumps(result))

    def test_assertion_with_no_signature_is_not_returned(self):
        # The root has no signature: the policy removes an assertion with no signature.
        # The result has no content of it; `removed` records it. An assertion with a
        # signature in its advice is not given: the process did not verify that signature.
        advice = (
            "<saml:Advice>"
            + login_assertion("_inner", signature=signature_template("_inner"))
            + "</saml:Advice>"
        )
        document = login_response(
            login_assertion(signature=signature_template("_a1"))
            + login_assertion("_a2", name_id="mallory", more=advice)
        )
        result = self.result(sign(document, self.idp, "_a1"))
        self.assertEqual([item["id"] for item in result["assertions"]], ["_a1"])
        self.assertEqual(
            result["removed"],
            [{"name": saml.ASSERTION_NAME, "id": "_a2", "reason": "not_signed"}],
        )
        self.assertNotIn("unsigned", result)
        import json

        self.assertNotIn("mallory", json.dumps(result))

    def test_root_with_no_issuer_gives_no_issuer(self):
        # The issuer of the first assertion selects the metadata. The fields of the root
        # have no issuer, and the signed assertion has it.
        document = login_response(
            login_assertion(signature=signature_template("_a1")), issuer=None
        )
        result = self.result(sign(document, self.idp, "_a1"))
        self.assertNotIn("signed_response", result)
        self.assertEqual(result["assertions"][0]["issuer"], IDP)

    def test_error_response_with_no_signature_is_refused(self):
        requester = "urn:oasis:names:tc:SAML:2.0:status:Requester"
        check_error(
            self,
            self.verify(login_response("", status=requester)),
            -32003,
            "not_signed",
            1,
        )

    def test_two_subjects_or_two_name_ids_are_refused(self):
        subject = "<saml:Subject><saml:NameID>evil</saml:NameID></saml:Subject>"
        document = login_response(
            login_assertion(more=subject), signature=signature_template("_r1")
        )
        check_error(
            self, self.verify(sign(document, self.idp, "_r1")), -32002, "assertion", 1
        )
        document = login_response(
            login_assertion(), signature=signature_template("_r1")
        )
        document = document.replace(
            "<saml:Subject>", "<saml:Subject><saml:NameID>evil</saml:NameID>"
        )
        check_error(
            self, self.verify(sign(document, self.idp, "_r1")), -32002, "subject", 1
        )

    def test_assertion_with_an_authz_decision_statement_is_refused(self):
        more = (
            '<saml:AuthzDecisionStatement Resource="r" Decision="Permit">'
            '<saml:Action Namespace="n">a</saml:Action>'
            "</saml:AuthzDecisionStatement>"
        )
        check_error(
            self, self.verify(self.signed({"more": more})), -32007, "assertion", 1
        )

    def test_assertion_with_an_unknown_child_is_refused(self):
        more = '<x:Unknown xmlns:x="urn:example"/>'
        check_error(
            self, self.verify(self.signed({"more": more})), -32002, "assertion", 1
        )

    def test_subject_with_an_unknown_child_is_refused(self):
        subject = self.subject(
            '<saml:NameID>x</saml:NameID><x:Unknown xmlns:x="urn:example"/>'
        )
        check_error(
            self, self.verify(self.signed({"subject": subject})), -32002, "subject", 1
        )

    def test_assertion_with_an_unknown_attribute_is_refused(self):
        assertion = login_assertion(signature=signature_template("_a1")).replace(
            '<saml:Assertion ID="_a1"', '<saml:Assertion ID="_a1" extra="x"', 1
        )
        document = sign(login_response(assertion), self.idp, "_a1")
        check_error(self, self.verify(document), -32002, "assertion", 1)

    def test_attribute_with_an_unknown_attribute_is_refused(self):
        attributes = (
            '<saml:Attribute Name="a" extra="x">'
            "<saml:AttributeValue>v</saml:AttributeValue></saml:Attribute>"
        )
        check_error(
            self,
            self.verify(self.signed({"attributes": attributes})),
            -32002,
            "attribute",
            1,
        )

    def test_attribute_statement_with_an_unknown_child_is_refused(self):
        check_error(
            self,
            self.verify(
                self.signed({"attributes": '<x:Unknown xmlns:x="urn:example"/>'})
            ),
            -32002,
            "attribute_statement",
            1,
        )

    def test_authn_statement_with_an_unknown_child_is_refused(self):
        statement = (
            f'<saml:AuthnStatement AuthnInstant="{utc(-5)}">'
            '<x:Unknown xmlns:x="urn:example"/>'
            "<saml:AuthnContext><saml:AuthnContextClassRef>urn:x</saml:AuthnContextClassRef>"
            "</saml:AuthnContext></saml:AuthnStatement>"
        )
        check_error(
            self,
            self.verify(self.signed({"statements": statement, "attributes": ""})),
            -32002,
            "authn_statement",
            1,
        )

    def test_authn_context_decl_is_refused(self):
        statement = (
            f'<saml:AuthnStatement AuthnInstant="{utc(-5)}">'
            "<saml:AuthnContext><saml:AuthnContextDecl>x</saml:AuthnContextDecl>"
            "</saml:AuthnContext></saml:AuthnStatement>"
        )
        check_error(
            self,
            self.verify(self.signed({"statements": statement, "attributes": ""})),
            -32007,
            "authn_context",
            1,
        )

    def test_authn_context_with_a_class_and_a_declaration_is_refused(self):
        statement = (
            f'<saml:AuthnStatement AuthnInstant="{utc(-5)}">'
            "<saml:AuthnContext><saml:AuthnContextClassRef>urn:x</saml:AuthnContextClassRef>"
            "<saml:AuthnContextDeclRef>urn:y</saml:AuthnContextDeclRef>"
            "</saml:AuthnContext></saml:AuthnStatement>"
        )
        check_error(
            self,
            self.verify(self.signed({"statements": statement, "attributes": ""})),
            -32002,
            "authn_context",
            1,
        )

    def test_attribute_value_with_an_unknown_attribute_is_refused(self):
        attributes = (
            '<saml:Attribute Name="a">'
            '<saml:AttributeValue extra="x">v</saml:AttributeValue></saml:Attribute>'
        )
        check_error(
            self,
            self.verify(self.signed({"attributes": attributes})),
            -32002,
            "attribute_value",
            1,
        )


class CheckTest(ResponseTestCase):
    """SPECIFICATION.md, section 6.6: each check passes at its limit and fails over it."""

    def test_destination(self):
        self.assert_condition(
            self.verify(self.signed(destination="https://sp.example.org/other")),
            "destination",
        )
        self.assert_condition(
            self.verify(self.signed(destination="https://sp.example.org/slo")),
            "destination",
        )
        # With no Destination: accepted if the root has no signature.
        self.assertIn("result", self.verify(self.signed(destination=None)))

    def test_signed_response_needs_a_destination(self):
        document = sign(
            login_response(
                login_assertion(), destination=None, signature=signature_template("_r1")
            ),
            self.idp,
            "_r1",
        )
        self.assert_condition(self.verify(document), "destination")
        self.assertIn(
            "result",
            self.verify(document, "--checks-enforce-destination-when-signed", "false"),
        )

    def test_message_age(self):
        # The default maximum age is 300 seconds, plus the clock skew of 60.
        self.assertIn("result", self.verify(self.signed(issued=-350)))
        self.assert_condition(self.verify(self.signed(issued=-370)), "time")
        # The setting changes the age.
        response = self.verify(
            self.signed(issued=-370), "--checks-max-message-age-seconds", "600"
        )
        self.assertIn("result", response)

    def test_in_response_to(self):
        document = self.signed()
        self.assert_condition(
            self.verify(document, request_id="_other"), "in_response_to"
        )
        self.assert_condition(self.verify(document, request_id=None), "in_response_to")
        # The response has no InResponseTo, and the caller gave a request.
        unsolicited = self.signed({"request_id": None}, request_id=None)
        self.assert_condition(self.verify(unsolicited), "in_response_to")

    def test_response_with_no_request(self):
        unsolicited = self.signed({"request_id": None}, request_id=None)
        self.assert_condition(
            self.verify(unsolicited, request_id=None), "in_response_to"
        )
        result = self.result(
            unsolicited, "--checks-allow-unsolicited", "true", request_id=None
        )
        self.assertNotIn("in_response_to", result)
        # With the setting, a response that has an InResponseTo is still refused when the
        # caller gave no request.
        response = self.verify(
            self.signed(), "--checks-allow-unsolicited", "true", request_id=None
        )
        self.assert_condition(response, "in_response_to")

    def test_in_response_to_of_the_subject_confirmation(self):
        document = self.signed({"request_id": "_other"})
        self.assert_condition(self.verify(document), "subject_confirmation")
        document = self.signed({"request_id": None})
        self.assert_condition(self.verify(document), "subject_confirmation")

    def test_audience(self):
        self.assert_condition(
            self.verify(self.signed({"audience": "https://other.example.org/sp"})),
            "audience",
        )
        no_restriction = f'<saml:Conditions NotOnOrAfter="{utc(300)}"/>'
        self.assert_condition(
            self.verify(self.signed({"conditions": no_restriction})), "audience"
        )
        self.assert_condition(self.verify(self.signed({"conditions": ""})), "audience")
        self.assertIn(
            "result",
            self.verify(
                self.signed({"conditions": no_restriction}),
                "--checks-enforce-audience",
                "false",
            ),
        )
        # Each restriction must have the local entity.
        two = (
            f"<saml:Conditions><saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction>"
            "<saml:AudienceRestriction><saml:Audience>https://other.example.org/sp</saml:Audience></saml:AudienceRestriction>"
            "</saml:Conditions>"
        )
        self.assert_condition(self.verify(self.signed({"conditions": two})), "audience")

    def test_condition_that_is_not_known(self):
        conditions = (
            f"<saml:Conditions><saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction>"
            '<x:Other xmlns:x="urn:example"/></saml:Conditions>'
        )
        self.assert_condition(
            self.verify(self.signed({"conditions": conditions})), "unknown_condition"
        )

    def test_times_of_the_conditions_with_the_clock_skew(self):
        # The clock skew is 60 seconds by default.
        self.assertIn("result", self.verify(self.signed({"not_before": 50})))
        self.assert_condition(self.verify(self.signed({"not_before": 70})), "time")
        self.assertIn("result", self.verify(self.signed({"not_on_or_after": -50})))
        self.assert_condition(
            self.verify(self.signed({"not_on_or_after": -70})), "time"
        )
        self.assert_condition(
            self.verify(
                self.signed({"not_on_or_after": -10}),
                "--checks-clock-skew-seconds",
                "0",
            ),
            "time",
        )

    def test_issue_time_in_the_future(self):
        self.assertIn("result", self.verify(self.signed({"issued": 50}, issued=50)))
        self.assert_condition(self.verify(self.signed({"issued": 70})), "time")
        self.assert_condition(self.verify(self.signed(issued=70)), "time")

    def test_time_that_is_not_utc(self):
        for value in [
            "2030-01-01T00:00:00+01:00",
            "2030-01-01T00:00:00",
            "2030-01-01",
            "soon",
        ]:
            conditions = f'<saml:Conditions NotOnOrAfter="{value}"><saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction></saml:Conditions>'
            self.assert_condition(
                self.verify(self.signed({"conditions": conditions})), "time"
            )

    def test_time_with_a_day_that_the_month_does_not_have(self):
        # A time that is not a date is refused. It must not be normalized: 2099-02-30 is
        # 2099-03-02 in the calendar arithmetic, so a lenient reader would accept the
        # assertion for two more days than its issuer wrote.
        for value in [
            "2099-02-30T00:00:00Z",
            "2099-04-31T00:00:00Z",
            "2100-02-29T00:00:00Z",
        ]:
            conditions = (
                f'<saml:Conditions NotOnOrAfter="{value}">'
                f"<saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction>"
                "</saml:Conditions>"
            )
            self.assert_condition(
                self.verify(self.signed({"conditions": conditions})), "time"
            )

    def test_time_on_a_leap_day(self):
        # 2096 has a leap day; 2100 does not (it is a year of 100, not of 400).
        leap_day = "2096-02-29T00:00:00Z"
        conditions = (
            f'<saml:Conditions NotOnOrAfter="{leap_day}">'
            f"<saml:AudienceRestriction><saml:Audience>{SP}</saml:Audience></saml:AudienceRestriction>"
            "</saml:Conditions>"
        )
        self.assertIn("result", self.verify(self.signed({"conditions": conditions})))
        conditions = conditions.replace(leap_day, "2100-02-29T00:00:00Z")
        self.assert_condition(
            self.verify(self.signed({"conditions": conditions})), "time"
        )

    def test_time_of_the_subject_confirmation_that_is_not_a_date(self):
        subject = (
            f'<saml:Subject><saml:NameID Format="{saml.PERSISTENT}" SPNameQualifier="{SP}">u7x2k</saml:NameID>'
            f'<saml:SubjectConfirmation Method="{saml.BEARER}">'
            f'<saml:SubjectConfirmationData Recipient="{ACS}" NotOnOrAfter="2099-02-30T00:00:00Z" InResponseTo="_request1"/>'
            "</saml:SubjectConfirmation></saml:Subject>"
        )
        self.assert_condition(self.verify(self.signed({"subject": subject})), "time")

    def test_subject_confirmation(self):
        self.assert_condition(
            self.verify(self.signed({"recipient": "https://sp.example.org/other"})),
            "subject_confirmation",
        )
        self.assert_condition(
            self.verify(self.signed({"confirmation_not_on_or_after": -70})),
            "subject_confirmation",
        )
        self.assertIn(
            "result", self.verify(self.signed({"confirmation_not_on_or_after": -50}))
        )
        no_subject = "<saml:Subject><saml:NameID>x</saml:NameID></saml:Subject>"
        self.assert_condition(
            self.verify(self.signed({"subject": no_subject})), "subject_confirmation"
        )
        self.assert_condition(
            self.verify(self.signed({"subject": ""})), "subject_confirmation"
        )

        def subject(data):
            return f'<saml:Subject><saml:NameID>x</saml:NameID><saml:SubjectConfirmation Method="{saml.BEARER}">{data}</saml:SubjectConfirmation></saml:Subject>'

        good = f'Recipient="{ACS}" NotOnOrAfter="{utc(300)}" InResponseTo="_request1"'
        self.assertIn(
            "result",
            self.verify(
                self.signed(
                    {"subject": subject(f"<saml:SubjectConfirmationData {good}/>")}
                )
            ),
        )
        # No NotOnOrAfter, a NotBefore, and no data.
        no_end = f'Recipient="{ACS}" InResponseTo="_request1"'
        self.assert_condition(
            self.verify(
                self.signed(
                    {"subject": subject(f"<saml:SubjectConfirmationData {no_end}/>")}
                )
            ),
            "subject_confirmation",
        )
        before = good + f' NotBefore="{utc(-60)}"'
        self.assert_condition(
            self.verify(
                self.signed(
                    {"subject": subject(f"<saml:SubjectConfirmationData {before}/>")}
                )
            ),
            "subject_confirmation",
        )
        self.assert_condition(
            self.verify(self.signed({"subject": subject("")})), "subject_confirmation"
        )
        # A confirmation with a different method does not count.
        holder = subject(f"<saml:SubjectConfirmationData {good}/>").replace(
            saml.BEARER, "urn:oasis:names:tc:SAML:2.0:cm:holder-of-key"
        )
        self.assert_condition(
            self.verify(self.signed({"subject": holder})), "subject_confirmation"
        )

    def test_authn_statement(self):
        self.assert_condition(
            self.verify(self.signed({"statements": ""})), "authn_statement"
        )
        self.assertIn(
            "result",
            self.verify(
                self.signed({"statements": ""}),
                "--checks-enforce-authn-statement",
                "false",
            ),
        )
        over = f'<saml:AuthnStatement AuthnInstant="{utc(-5)}" SessionNotOnOrAfter="{utc(-70)}"/>'
        self.assert_condition(self.verify(self.signed({"statements": over})), "time")
        no_instant = "<saml:AuthnStatement/>"
        self.assert_condition(
            self.verify(self.signed({"statements": no_instant})), "time"
        )

    def test_version_of_an_assertion(self):
        document = login_response(
            login_assertion(), signature=signature_template("_r1")
        ).replace(
            '<saml:Assertion ID="_a1" Version="2.0"',
            '<saml:Assertion ID="_a1" Version="1.1"',
        )
        self.assert_condition(self.verify(sign(document, self.idp, "_r1")), "version")

    def test_id_of_an_assertion(self):
        document = login_response(
            login_assertion(), signature=signature_template("_r1")
        ).replace(
            '<saml:Assertion ID="_a1" Version="2.0"',
            '<saml:Assertion Version="2.0"',
        )
        self.assert_condition(self.verify(sign(document, self.idp, "_r1")), "id")

    def test_error_has_no_content_of_the_message(self):
        import json

        response = self.verify(
            self.signed(
                {"audience": "https://other.example.org/sp", "name_id": "SECRET-NAME"}
            )
        )
        self.assertNotIn("SECRET-NAME", json.dumps(response))
        self.assertNotIn("result", response)


class PolicyAndRoleTest(ResponseTestCase):
    def test_setting_signature_policy(self):
        signed_response = sign(
            login_response(login_assertion(), signature=signature_template("_r1")),
            self.idp,
            "_r1",
        )
        self.assertIn("result", self.verify(signed_response))
        check_error(
            self,
            self.verify(
                signed_response, "--verification-signature-policy", "assertions"
            ),
            -32003,
            "no_assertion",
            1,
        )
        self.assertIn(
            "result",
            self.verify(signed_response, "--verification-signature-policy", "response"),
        )
        check_error(
            self,
            self.verify(self.signed(), "--verification-signature-policy", "response"),
            -32003,
            "not_signed",
            1,
        )
        self.assertIn(
            "result",
            self.verify(self.signed(), "--verification-signature-policy", "assertions"),
        )

    def test_want_assertions_signed_of_the_descriptor(self):
        descriptor = descriptor_file(
            "want.json",
            sp_descriptor(
                [signing_and_encryption_key(self.main.certificate)],
                want_assertions_signed=True,
            ),
        )
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        signed_response = sign(
            login_response(login_assertion(), signature=signature_template("_r1")),
            self.idp,
            "_r1",
        )
        with Process(*options, entity=False) as process:
            params = {
                "message": {"binding": "post", "encoded": encode(signed_response)},
                "require": requirement("_request1", IDP),
            }
            check_error(
                self,
                process.request("response.verify", params),
                -32003,
                "no_assertion",
                1,
            )
            params = {
                "message": {"binding": "post", "encoded": encode(self.signed())},
                "require": requirement("_request1", IDP),
            }
            self.assertIn("result", process.request("response.verify", params))

    def test_required_issuer(self):
        self.assertIn("result", self.verify(self.signed(), issuer=IDP))
        check_error(
            self,
            self.verify(self.signed(), issuer="https://other.example.org/idp"),
            -32006,
            "not_expected",
            1,
        )
        # The mode unsolicited can name the issuer too.
        unsolicited = self.signed({"request_id": None}, request_id=None)
        other = {
            "mode": "unsolicited",
            "issuer": "https://other.example.org/idp",
            "recipient": ACS,
        }
        check_error(
            self,
            self.verify(
                unsolicited, "--checks-allow-unsolicited", "true", require=other
            ),
            -32006,
            "not_expected",
            1,
        )
        same = {"mode": "unsolicited", "issuer": IDP, "recipient": ACS}
        self.assertIn(
            "result",
            self.verify(
                unsolicited, "--checks-allow-unsolicited", "true", require=same
            ),
        )

    def test_parameters(self):
        solicited = {
            "mode": "solicited",
            "request_id": "_request1",
            "issuer": IDP,
            "recipient": ACS,
        }
        with Process() as process:

            def refused(params, detail):
                response = process.request("response.verify", params)
                check_error(self, response, -32602, detail, 1)

            refused({}, "missing_parameter")
            refused(
                {
                    "message": {"binding": "post", "encoded": "AAAA"},
                    "require": solicited,
                    "other": 1,
                },
                "unknown_parameter",
            )
            # No require: a missing value does not select a mode.
            refused(
                {"message": {"binding": "post", "encoded": "AAAA"}}, "missing_parameter"
            )
            refused(
                {
                    "message": {"binding": "post", "encoded": "AAAA"},
                    "require": "solicited",
                },
                "wrong_type",
            )
            for require, detail in [
                ({}, "missing_parameter"),
                ({"mode": "other"}, "mode"),
                ({"mode": 1}, "wrong_type"),
                # The mode solicited needs the two members.
                ({"mode": "solicited", "request_id": "_request1"}, "missing_parameter"),
                ({"mode": "solicited", "issuer": IDP}, "missing_parameter"),
                (
                    {"mode": "solicited", "request_id": "_request1", "issuer": IDP},
                    "missing_parameter",
                ),
                ({**solicited, "request_id": ""}, "out_of_range"),
                ({**solicited, "recipient": ""}, "out_of_range"),
                ({**solicited, "request_id": "x" * 257}, "out_of_range"),
                ({**solicited, "request_id": 5}, "wrong_type"),
                ({**solicited, "issuer": ""}, "out_of_range"),
                ({**solicited, "other": 1}, "unknown_parameter"),
                # Each mode has only its own members.
                (
                    {"mode": "unsolicited", "request_id": "_request1"},
                    "unknown_parameter",
                ),
                ({"mode": "unsolicited", "issuer": ""}, "out_of_range"),
                ({"mode": "unsolicited", "issuer": IDP}, "missing_parameter"),
            ]:
                refused(
                    {
                        "message": {"binding": "post", "encoded": "AAAA"},
                        "require": require,
                    },
                    detail,
                )
            # A response has only the binding post.
            for message, detail in [
                ({"binding": "redirect", "query": "SAMLResponse=x"}, "binding"),
                ({"binding": "post"}, "missing_parameter"),
                ({"binding": "post", "encoded": ""}, "out_of_range"),
                (
                    {"binding": "post", "encoded": "AAAA", "query": "x"},
                    "unknown_parameter",
                ),
                ({"encoded": "AAAA"}, "missing_parameter"),
                ("AAAA", "wrong_type"),
            ]:
                refused({"message": message, "require": solicited}, detail)

    def test_method_is_for_a_service_provider(self):
        content = idp_descriptor(
            [signing_and_encryption_key(self.main.certificate)],
            entity_id="https://idp2.example.org/idp",
        )
        descriptor = descriptor_file("idp.json", content)
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        with Process(*options, entity=False) as process:
            self.assertNotIn(
                "response.verify",
                process.request("process.describe")["result"]["methods"],
            )
            check_error(
                self,
                process.request(
                    "response.verify",
                    {
                        "message": {"binding": "post", "encoded": "AAAA"},
                        "require": requirement("_request1", IDP),
                    },
                ),
                -32601,
                "method_not_found",
                1,
            )
        with Process() as process:
            self.assertIn(
                "response.verify",
                process.request("process.describe")["result"]["methods"],
            )


LOA_LOW = "http://eidas.europa.eu/LoA/low"
LOA_SUBSTANTIAL = "http://eidas.europa.eu/LoA/substantial"
LOA_HIGH = "http://eidas.europa.eu/LoA/high"


class AuthnContextRequirementTest(ResponseTestCase):
    """`require.authn_context` outside a strict profile: optional, no rule ID."""

    def response_with(self, class_ref):
        statement = (
            f'<saml:AuthnStatement AuthnInstant="{utc(-5)}" SessionIndex="_s1">'
            f"<saml:AuthnContext><saml:AuthnContextClassRef>{class_ref}"
            "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
        )
        document = login_response(
            login_assertion(signature=signature_template("_a1"), statements=statement)
        )
        return sign(document, self.idp, "_a1")

    def require(self, comparison, class_refs):
        return {
            "mode": "solicited",
            "request_id": "_request1",
            "issuer": IDP,
            "recipient": ACS,
            "authn_context": {
                "comparison": comparison,
                "class_refs": class_refs,
            },
        }

    def test_absent_is_no_check(self):
        self.assertIn("result", self.verify(self.response_with(saml.PASSWORD)))

    def test_exact(self):
        result = self.verify(
            self.response_with(saml.PASSWORD),
            require=self.require("exact", [saml.PASSWORD]),
        )
        self.assertIn("result", result)
        response = self.verify(
            self.response_with(saml.PASSWORD),
            require=self.require(
                "exact", ["urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos"]
            ),
        )
        check_error(self, response, -32005, "authn_context", 1)
        self.assertNotIn("rule", response["error"]["data"])

    def test_comparison_of_a_request_only_is_refused(self):
        # `maximum` and `better` are words of `authn_request.create`. A requirement has
        # only `exact` and `minimum`: the process must not read the others as `exact`.
        for comparison in ("maximum", "better", "Exact"):
            with self.subTest(comparison=comparison):
                response = self.verify(
                    self.response_with(saml.PASSWORD),
                    require=self.require(comparison, [saml.PASSWORD]),
                )
                check_error(self, response, -32602, "authn_context", 1)
                self.assertNotIn("rule", response["error"]["data"])

    def test_minimum_with_eidas_loa(self):
        result = self.verify(
            self.response_with(LOA_SUBSTANTIAL),
            require=self.require("minimum", [LOA_LOW]),
        )
        self.assertIn("result", result)
        response = self.verify(
            self.response_with(LOA_SUBSTANTIAL),
            require=self.require("minimum", [LOA_HIGH]),
        )
        check_error(self, response, -32005, "authn_context", 1)
        self.assertNotIn("rule", response["error"]["data"])

    def test_minimum_with_another_class_is_refused(self):
        response = self.verify(
            self.response_with(saml.PASSWORD),
            require=self.require("minimum", [saml.PASSWORD]),
        )
        check_error(self, response, -32602, "authn_context", 1)
        self.assertNotIn("rule", response["error"]["data"])


class ForceAuthnSinceRequirementTest(ResponseTestCase):
    """`require.force_authn_since` outside a strict profile: checked, no rule ID."""

    def response_with(self, authn_instant):
        statement = (
            f'<saml:AuthnStatement AuthnInstant="{authn_instant}" SessionIndex="_s1">'
            f"<saml:AuthnContext><saml:AuthnContextClassRef>{saml.PASSWORD}"
            "</saml:AuthnContextClassRef></saml:AuthnContext></saml:AuthnStatement>"
        )
        document = login_response(
            login_assertion(signature=signature_template("_a1"), statements=statement)
        )
        return sign(document, self.idp, "_a1")

    def require(self, force_authn_since):
        return {
            "mode": "solicited",
            "request_id": "_request1",
            "issuer": IDP,
            "recipient": ACS,
            "force_authn_since": force_authn_since,
        }

    def test_absent_is_no_check(self):
        self.assertIn("result", self.verify(self.response_with(utc(-120))))

    def test_authn_instant_at_or_after_the_time(self):
        instant = utc(-120)
        for since in (utc(-180), instant):
            with self.subTest(since=since):
                result = self.verify(
                    self.response_with(instant), require=self.require(since)
                )
                self.assertIn("result", result)

    def test_authn_instant_before_the_time_is_refused(self):
        response = self.verify(
            self.response_with(utc(-120)), require=self.require(utc(-60))
        )
        check_error(self, response, -32005, "authn_statement", 1)
        self.assertEqual(response["error"]["data"]["check"], "authn_statement")
        self.assertNotIn("rule", response["error"]["data"])


class InputRulesTest(ResponseTestCase):
    """The message type, version and XML rules that response.verify applies."""

    def test_message_type_and_version_are_refused(self):
        document = login_response(login_assertion())
        logout = document.replace("<samlp:Response", "<samlp:LogoutResponse").replace(
            "</samlp:Response>", "</samlp:LogoutResponse>"
        )
        check_error(self, self.verify(logout), -32007, "message_type", 1)
        other_namespace = document.replace(
            "urn:oasis:names:tc:SAML:2.0:protocol", "urn:other"
        )
        check_error(self, self.verify(other_namespace), -32007, "message_type", 1)
        version = document.replace('Version="2.0"', 'Version="1.1"', 1)
        check_error(self, self.verify(version), -32007, "version", 1)
        no_version = document.replace(' Version="2.0"', "", 1)
        check_error(self, self.verify(no_version), -32007, "version", 1)

    def test_xml_rules_are_refused(self):
        deep = "<a>" * 70 + "</a>" * 70
        cases = [
            ("not XML", "not xml", -32002, "not_xml"),
            (
                "doctype",
                '<!DOCTYPE a [<!ENTITY e "x">]>' + login_response(login_assertion()),
                -32002,
                "doctype",
            ),
            (
                "too deep",
                login_response(login_assertion(), extensions=deep),
                -32001,
                "too_deep",
            ),
            (
                "undeclared element prefix",
                login_response(login_assertion(), extensions="<undeclared:a/>"),
                -32002,
                "not_xml",
            ),
            (
                "undeclared attribute prefix",
                login_response(login_assertion(), extensions='<a undeclared:b="c"/>'),
                -32002,
                "not_xml",
            ),
        ]
        for name, document, code, detail in cases:
            with self.subTest(name=name):
                check_error(self, self.verify(document), code, detail, 1)
        check_error(
            self,
            self.verify(login_response(login_assertion()).encode("utf-16")),
            -32002,
            "not_xml",
            1,
        )


class MetadataFileTest(ResponseTestCase):
    """The metadata file errors that response.verify reports."""

    def test_missing_metadata(self):
        saml.clear_metadata()
        check_error(self, self.verify(self.signed()), -32004, "missing", 1)

    def test_stale_metadata(self):
        path = saml.write_metadata([self.idp])
        old = time.time() - 3700
        os.utime(path, (old, old))
        check_error(self, self.verify(self.signed()), -32004, "stale", 1)

    def test_expired_valid_until(self):
        saml.write_metadata([self.idp], attributes=' validUntil="2020-01-01T00:00:00Z"')
        check_error(self, self.verify(self.signed()), -32004, "expired", 1)

    def test_require_valid_until(self):
        check_error(
            self,
            self.verify(self.signed(), "--metadata-require-valid-until", "true"),
            -32004,
            "invalid",
            1,
        )
        saml.write_metadata([self.idp], attributes=' validUntil="2099-01-01T00:00:00Z"')
        self.assertIn(
            "result",
            self.verify(self.signed(), "--metadata-require-valid-until", "true"),
        )

    def test_no_signing_certificate(self):
        saml.write_metadata(
            [],
            role=idp_role(key_descriptor(self.idp.certificate, "encryption")),
        )
        check_error(self, self.verify(self.signed()), -32004, "no_certificate", 1)


class SignatureRulesTest(ResponseTestCase):
    """The signature rules that are visible through response.verify."""

    def signed_root(self, signature, signer=None, certificate=False):
        document = login_response(login_assertion(), signature=signature)
        return sign(document, signer or self.idp, "_r1", certificate=certificate)

    def test_sha1_and_sha512_are_permitted(self):
        for method, digest in [
            (saml.RSA_SHA1, saml.SHA1),
            (
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512",
                "http://www.w3.org/2001/04/xmlenc#sha512",
            ),
        ]:
            with self.subTest(method=method):
                document = self.signed_root(
                    signature_template("_r1", method=method, digest=digest)
                )
                result = self.result(document)
                self.assertEqual(
                    (
                        result["signatures"][0]["algorithm"],
                        result["signatures"][0]["digest"],
                    ),
                    (method, digest),
                )

    def test_ecdsa_signature_is_permitted(self):
        signer = key("ec-response-signer", "ec:P-256")
        saml.write_metadata([signer])
        document = self.signed_root(
            signature_template("_r1", method=saml.ECDSA_SHA256), signer=signer
        )
        self.assertIn("signed_response", self.result(document))

    def test_rsa_pss_signature_is_permitted(self):
        signer = key("pss-response-signer", "rsa:3072")
        saml.write_metadata([signer])
        document = self.signed_root(signature_template("_r1"), signer=signer)
        document = saml.sign_pss(document, signer)
        result = self.result(document)
        self.assertEqual(result["signatures"][0]["algorithm"], saml.RSA_PSS_SHA256)

    def test_rsa_pss_parameters(self):
        signer = key("pss-parameter-signer", "rsa:3072")
        saml.write_metadata([signer])
        base = self.signed_root(signature_template("_r1"), signer=signer)
        minimal = (
            '<dsig11:RSAPSSParams xmlns:dsig11="http://www.w3.org/2007/05/xmldsig-more#">'
            f'<ds:DigestMethod Algorithm="{saml.SHA256}"/>'
            "</dsig11:RSAPSSParams>"
        )
        for name, params in [
            ("explicit default parameters", saml.pss_params()),
            ("minimal parameters", minimal),
        ]:
            with self.subTest(name=name):
                result = self.result(saml.sign_pss(base, signer, params=params))
                self.assertEqual(
                    result["signatures"][0]["algorithm"], saml.RSA_PSS_SHA256
                )
        invalid = [
            ("salt length", saml.pss_params(salt_length=20)),
            ("trailer field", saml.pss_params(trailer=2)),
            (
                "MGF1-SHA1",
                saml.pss_params(mgf="http://www.w3.org/2009/xmlenc11#mgf1sha1"),
            ),
            (
                "SHA-512 digest",
                saml.pss_params(digest="http://www.w3.org/2001/04/xmlenc#sha512"),
            ),
            (
                "explicit MGF1-SHA256",
                saml.pss_params(mgf="http://www.w3.org/2009/xmlenc11#mgf1sha256"),
            ),
            (
                "unknown mask generation function",
                '<dsig11:RSAPSSParams xmlns:dsig11="http://www.w3.org/2007/05/xmldsig-more#">'
                "<dsig11:MaskGenerationFunction><ds:Other/></dsig11:MaskGenerationFunction>"
                "</dsig11:RSAPSSParams>",
            ),
        ]
        for name, params in invalid:
            with self.subTest(name=name):
                document = saml.sign_pss(base, signer, params=params)
                check_error(self, self.verify(document), -32003, "not_permitted", 1)

    def test_signer_that_the_metadata_does_not_have(self):
        other = key("response-other-signer")
        document = self.signed_root(signature_template("_r1"), signer=other)
        check_error(self, self.verify(document), -32003, "not_verified", 1)

    def test_key_info_of_the_message_is_not_used(self):
        other = key("response-key-info-signer")
        document = self.signed_root(
            signature_template("_r1"), signer=other, certificate=True
        )
        self.assertIn("<ds:X509Certificate>", document)
        check_error(self, self.verify(document), -32003, "not_verified", 1)

    def test_empty_reference_uri_is_for_the_root_only(self):
        document = self.signed_root(signature_template("_r1", uri=""))
        self.assertIn("signed_response", self.result(document))

    def test_forbidden_signature_rules_are_refused(self):
        cases = [
            (
                "inclusive canonicalization",
                saml.fake_signature("_r1", canonicalization=saml.INCLUSIVE),
                "not_permitted",
            ),
            (
                "HMAC signature method",
                saml.fake_signature(
                    "_r1",
                    method="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
                ),
                "not_permitted",
            ),
            (
                "MD5 digest",
                saml.fake_signature(
                    "_r1",
                    digest="http://www.w3.org/2001/04/xmldsig-more#md5",
                ),
                "not_permitted",
            ),
            (
                "ds:Object in the signature",
                saml.fake_signature(
                    "_r1", more='<ds:Object><saml:Assertion ID="_evil"/></ds:Object>'
                ),
                "not_permitted",
            ),
        ]
        for name, signature, detail in cases:
            with self.subTest(name=name):
                document = login_response(login_assertion(), signature=signature)
                check_error(self, self.verify(document), -32003, detail, 1)

    def test_canonicalization_of_signed_info(self):
        prefixes = (
            '<ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" '
            'PrefixList="saml x #default"/>'
        )
        for method in [saml.EXCLUSIVE, saml.EXCLUSIVE + "WithComments"]:
            for content in ["", prefixes]:
                with self.subTest(method=method, prefixes=bool(content)):
                    template = signature_template("_r1", canonicalization=method)
                    template = template.replace(
                        f'<ds:CanonicalizationMethod Algorithm="{method}"/>',
                        f'<ds:CanonicalizationMethod Algorithm="{method}">'
                        f"{content}</ds:CanonicalizationMethod>",
                    ).replace(
                        "<ds:SignatureMethod",
                        "<!-- a comment --><ds:SignatureMethod",
                    )
                    document = login_response(
                        login_assertion(), signature=template
                    ).replace(
                        "<samlp:Response ",
                        '<samlp:Response xmlns:x="urn:x" ',
                    )
                    signed = sign(document, self.idp, "_r1")
                    self.assertIn("result", self.verify(signed))
                    changed = signed.replace(
                        "<!-- a comment -->", "<!-- a  comment -->"
                    )
                    if method == saml.EXCLUSIVE:
                        self.assertIn("result", self.verify(changed))
                    else:
                        check_error(
                            self, self.verify(changed), -32003, "not_verified", 1
                        )

    def test_signature_and_certificate_limits(self):
        extension = (
            '<samlp:Extensions><Signed ID="_s1">'
            + saml.fake_signature("_s1")
            + "</Signed></samlp:Extensions>"
        )
        document = login_response(
            login_assertion(),
            signature=signature_template("_r1"),
            extensions=extension,
        )
        document = sign(document, self.idp, "_r1")
        self.assertIn("result", self.verify(document))
        check_error(
            self,
            self.verify(document, "--limits-signatures", "1"),
            -32001,
            "too_many_signatures",
            1,
        )

        other = key("response-certificate-limit")
        saml.write_metadata([other, self.idp])
        document = self.signed_root(signature_template("_r1"))
        check_error(
            self,
            self.verify(document, "--limits-certificates", "1"),
            -32003,
            "not_verified",
            1,
        )


class WrappingRulesTest(ResponseTestCase):
    """Signature wrapping forms as response.verify reports them."""

    def test_evil_assertion_before_and_after_the_signed_assertion(self):
        document = self.signed()
        evil = login_assertion("_evil", name_id="evil@example.org")
        for name, wrapped in [
            (
                "before",
                document.replace("<saml:Assertion", evil + "<saml:Assertion", 1),
            ),
            (
                "after",
                document.replace("</samlp:Response>", evil + "</samlp:Response>", 1),
            ),
        ]:
            with self.subTest(name=name):
                result = self.result(wrapped)
                self.assertEqual([item["id"] for item in result["assertions"]], ["_a1"])
                self.assertNotIn("evil@example.org", json.dumps(result))

    def test_evil_assertion_with_the_id_of_the_signed_assertion(self):
        document = self.signed()
        evil = login_assertion("_a1", name_id="evil@example.org")
        wrapped = document.replace("<saml:Assertion", evil + "<saml:Assertion", 1)
        check_error(self, self.verify(wrapped), -32002, "duplicate_id", 1)

    def test_evil_assertion_inserted_into_a_signed_assertion(self):
        document = self.signed()
        evil = login_assertion("_evil", name_id="evil@example.org")
        changed = document.replace(
            "</saml:Assertion>",
            "<saml:Advice>" + evil + "</saml:Advice></saml:Assertion>",
            1,
        )
        check_error(self, self.verify(changed), -32003, "not_verified", 1)


class IssuerRulesTest(ResponseTestCase):
    def test_assertion_with_a_different_issuer(self):
        document = login_response(
            login_assertion(
                issuer="https://other.example.org/idp",
                signature=signature_template("_a1"),
            )
        )
        document = sign(document, self.idp, "_a1")
        check_error(self, self.verify(document), -32006, "assertion_issuer", 1)


class SignedMetadataTest(ResponseTestCase):
    """Signed metadata trust through response.verify."""

    def setUp(self):
        super().setUp()
        self.federation = key("response-federation")
        self.other = key("response-federation-other")

    def signed_metadata(self, signer, with_id=True):
        content = entity_descriptor(
            idp_role(key_descriptor(self.idp.certificate, "signing")), IDP
        ).decode()
        if with_id:
            content = content.replace(" entityID=", ' ID="_md1" entityID=', 1)
            content = content.replace(
                "<md:Extensions>",
                signature_template("_md1") + "<md:Extensions>",
                1,
            )
            return sign(content, signer, "_md1").encode()
        content = content.replace(
            "<md:Extensions>",
            signature_template("_md1", uri="") + "<md:Extensions>",
            1,
        )
        return saml.sign_node(
            content,
            signer,
            "urn:oasis:names:tc:SAML:2.0:metadata:EntityDescriptor",
        ).encode()

    def trust(self, *certificates):
        options = ["--metadata-trust", "signed"]
        for certificate in certificates:
            options += [
                "--metadata-trust-certificate",
                certificate.certificate_path,
            ]
        return options

    def write_metadata(self, content):
        saml.write_metadata([], content=content)

    def test_signed_metadata_is_trusted(self):
        self.write_metadata(self.signed_metadata(self.federation))
        self.assertIn(
            "result",
            self.verify(self.signed(), *self.trust(self.federation)),
        )

    def test_signed_metadata_without_id_is_trusted(self):
        self.write_metadata(self.signed_metadata(self.federation, with_id=False))
        self.assertIn(
            "result",
            self.verify(self.signed(), *self.trust(self.federation)),
        )

    def test_unsigned_metadata_is_refused_with_a_trust_certificate(self):
        check_error(
            self,
            self.verify(self.signed(), *self.trust(self.federation)),
            -32004,
            "signature",
            1,
        )

    def test_metadata_of_a_different_signer_is_refused(self):
        self.write_metadata(self.signed_metadata(self.other))
        check_error(
            self,
            self.verify(self.signed(), *self.trust(self.federation)),
            -32004,
            "signature",
            1,
        )

    def test_metadata_changed_after_the_signature_is_refused(self):
        content = self.signed_metadata(self.federation).replace(
            self.idp.certificate.encode(), self.other.certificate.encode()
        )
        self.write_metadata(content)
        check_error(
            self,
            self.verify(self.signed(), *self.trust(self.federation)),
            -32004,
            "signature",
            1,
        )

    def test_one_of_two_trust_certificates(self):
        self.write_metadata(self.signed_metadata(self.federation))
        self.assertIn(
            "result",
            self.verify(self.signed(), *self.trust(self.other, self.federation)),
        )


if __name__ == "__main__":
    unittest.main()
