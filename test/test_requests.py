"""Tests of the methods that verify an AuthnRequest and a logout message.

SPECIFICATION.md, sections 6.1, 6.6 and 6.8. The local entity of the AuthnRequest tests is an
identity provider with the key "main", and the requester is a service provider.
"""

import base64
import time
import unittest
import urllib.parse
import zlib

import saml
import schema
from harness import (
    BINDING_POST,
    BINDING_REDIRECT,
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
    sp_role,
    write_file,
)
from saml import (
    IDP,
    SP,
    authn_request,
    encode,
    logout_request,
    logout_response,
    redirect_query,
    sign,
    signature_template,
)

# This is the regression bound for the timings of this module: it finds work that grows
# much faster than the message. A request on a busy shared CI runner can take more than 4
# times as long as on a development machine. The product target remains the 500 ms
# request limit.
SECONDS = 4.0

ACS_ENDPOINTS = (
    f'<md:AssertionConsumerService Binding="{BINDING_POST}" Location="https://sp.example.org/acs" index="0"/>'
    f'<md:AssertionConsumerService Binding="{BINDING_POST}" Location="https://sp.example.org/acs2" index="1" isDefault="true"/>'
    f'<md:AssertionConsumerService Binding="{BINDING_REDIRECT}" Location="https://sp.example.org/acs-redirect" index="2"/>'
)

BASE_ID = (
    '<saml:BaseID xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"'
    ' xmlns:ex="urn:example" xsi:type="ex:SomeIDType" NameQualifier="q"/>'
)


class RequestTestCase(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.sp = key("sp")
        self.other = key("other")
        saml.clear_metadata()
        self.write_sp_metadata()
        content = idp_descriptor(
            [signing_and_encryption_key(self.main.certificate)], entity_id=IDP
        )
        descriptor = descriptor_file("local-idp.json", content)
        self.options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--metadata-dir",
            metadata_dir(),
        ]

    def write_sp_metadata(self, keys=None, attributes="", endpoints=ACS_ENDPOINTS):
        if keys is None:
            keys = key_descriptor(self.sp.certificate, "signing")
        saml.write_metadata([], entity_id=SP, role=sp_role(keys, attributes, endpoints))

    def call(self, method, params, *options):
        with Process(*self.options, *options, entity=False) as process:
            return process.request(method, params)

    def post(self, document, *options):
        return self.call(
            "authn_request.decode",
            {"message": {"binding": "post", "encoded": encode(document)}},
            *options,
        )

    def redirect(self, query, *options):
        return self.call(
            "authn_request.decode",
            {"message": {"binding": "redirect", "query": query}},
            *options,
        )

    def result(self, response, method):
        self.assertIn("result", response, response)
        self.assertEqual(
            schema.problems(response["result"], schema.result_schema(method)), []
        )
        return response["result"]


class AuthnRequestPostTest(RequestTestCase):
    def test_requested_context_with_no_comparison_is_exact(self):
        content = (
            "<samlp:RequestedAuthnContext>"
            "<saml:AuthnContextClassRef>urn:x</saml:AuthnContextClassRef>"
            "</samlp:RequestedAuthnContext>"
        )
        result = self.result(
            self.post(authn_request(content=content)), "authn_request.decode"
        )
        self.assertEqual(
            result["unsigned_request"]["requested_authn_context"],
            {"comparison": "exact", "class_refs": ["urn:x"], "decl_refs": []},
        )

    def test_two_name_id_policies_are_refused(self):
        content = "<samlp:NameIDPolicy/><samlp:NameIDPolicy/>"
        check_error(
            self,
            self.post(authn_request(content=content)),
            -32002,
            "name_id_policy",
            1,
        )

    def test_old_request_is_refused(self):
        self.write_sp_metadata()
        self.assertIn("result", self.post(authn_request(issued=-350)))
        check_error(self, self.post(authn_request(issued=-370)), -32005, "time", 1)

    def test_logout_request_of_the_sp_needs_a_session_index(self):
        content = "<saml:NameID>u7x2k</saml:NameID>"
        document = sign(
            logout_request(
                content=content,
                issuer=SP,
                destination="https://idp.example.org/slo",
                signature=signature_template("_l1"),
            ),
            self.sp,
            "_l1",
        )
        check_error(
            self,
            self.call(
                "logout_request.verify",
                {"message": {"binding": "post", "encoded": encode(document)}},
            ),
            -32005,
            "session_index",
            1,
        )

    def test_bounds_of_the_texts_of_a_request(self):
        policy = "<samlp:NameIDPolicy {}/>"
        context = "<samlp:RequestedAuthnContext><saml:AuthnContextClassRef>{}</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>"
        entry = '<samlp:Scoping ProxyCount="999999999"><samlp:IDPList><samlp:IDPEntry ProviderID="https://up.example.org" Name="{}"/></samlp:IDPList></samlp:Scoping>'
        # An empty optional attribute is absent in the result.
        content = policy.format('Format=""')
        result = self.result(
            self.post(authn_request(content=content)), "authn_request.decode"
        )
        self.assertEqual(result["unsigned_request"]["name_id_policy"], {})
        result = self.result(
            self.post(authn_request(content=entry.format(""))), "authn_request.decode"
        )
        self.assertEqual(
            result["unsigned_request"]["scoping"],
            {
                "proxy_count": 999999999,
                "idp_list": [{"provider_id": "https://up.example.org"}],
                "requester_ids": [],
            },
        )
        for name, content, detail in [
            ("format", policy.format(f'Format="{"a" * 2049}"'), "name_id_policy"),
            ("empty class", context.format(""), "requested_authn_context"),
            ("long class", context.format("a" * 2049), "requested_authn_context"),
            ("entry name", entry.format("a" * 2049), "idp_entry"),
        ]:
            with self.subTest(name=name):
                response = self.post(authn_request(content=content))
                check_error(self, response, -32002, detail, 1)

    def test_request_with_no_signature(self):
        attributes = ' ForceAuthn="true" IsPassive="0" ProviderName="Example"'
        content = (
            '<samlp:NameIDPolicy Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent" AllowCreate="true"/>'
            '<samlp:RequestedAuthnContext Comparison="minimum"><saml:AuthnContextClassRef>urn:x</saml:AuthnContextClassRef></samlp:RequestedAuthnContext>'
            '<samlp:Scoping ProxyCount="1"><samlp:IDPList><samlp:IDPEntry ProviderID="https://up.example.org" Name="Up"/></samlp:IDPList>'
            "<samlp:RequesterID>https://first.example.org/sp</samlp:RequesterID></samlp:Scoping>"
        )
        result = self.result(
            self.post(authn_request(attributes=attributes, content=content)),
            "authn_request.decode",
        )
        # A request with no signature has the unsigned shape.
        self.assertNotIn("signed_request", result)
        request = result["unsigned_request"]
        self.assertEqual(
            (request["id"], request["issuer"], request["destination"]),
            ("_q1", SP, saml.SSO),
        )
        self.assertEqual(result["signatures"], [])
        self.assertEqual(
            (request["force_authn"], request["is_passive"], request["provider_name"]),
            (True, False, "Example"),
        )
        self.assertEqual(
            request["name_id_policy"], {"format": saml.PERSISTENT, "allow_create": True}
        )
        self.assertEqual(
            request["requested_authn_context"],
            {"comparison": "minimum", "class_refs": ["urn:x"], "decl_refs": []},
        )
        self.assertEqual(request["scoping"]["proxy_count"], 1)
        self.assertEqual(
            request["scoping"]["idp_list"],
            [{"provider_id": "https://up.example.org", "name": "Up"}],
        )
        self.assertEqual(
            request["scoping"]["requester_ids"], ["https://first.example.org/sp"]
        )
        # With no URL and no index in the request: the default endpoint of the metadata.
        self.assertEqual(
            result["response_endpoint"]["location"], "https://sp.example.org/acs2"
        )
        self.assertNotIn("relay_state", result)

    def test_empty_entity_ids_are_refused(self):
        for content, detail in [
            (
                "<samlp:Scoping><samlp:RequesterID/></samlp:Scoping>",
                "scoping",
            ),
            (
                '<samlp:Scoping><samlp:IDPList><samlp:IDPEntry ProviderID=""/>'
                "</samlp:IDPList></samlp:Scoping>",
                "idp_entry",
            ),
            (
                '<samlp:Scoping><samlp:IDPList><samlp:IDPEntry ProviderID="https://up.example.org" Loc=""/>'
                "</samlp:IDPList></samlp:Scoping>",
                "idp_entry",
            ),
        ]:
            with self.subTest(detail=detail):
                check_error(
                    self,
                    self.post(authn_request(content=content)),
                    -32002,
                    detail,
                    1,
                )

    def test_duplicate_idp_lists_are_refused(self):
        content = "<samlp:Scoping><samlp:IDPList/><samlp:IDPList/></samlp:Scoping>"
        check_error(
            self,
            self.post(authn_request(content=content)),
            -32002,
            "scoping",
            1,
        )

    def test_invalid_boolean_attributes_are_refused(self):
        cases = [
            (' ForceAuthn="yes"', ""),
            (' IsPassive="TRUE"', ""),
            ("", '<samlp:NameIDPolicy AllowCreate="yes"/>'),
        ]
        for attributes, content in cases:
            with self.subTest(attributes=attributes):
                check_error(
                    self,
                    self.post(authn_request(attributes=attributes, content=content)),
                    -32002,
                    "boolean",
                    1,
                )

    def test_false_boolean_forms_are_accepted(self):
        attributes = ' ForceAuthn="0" IsPassive="false"'
        result = self.result(
            self.post(authn_request(attributes=attributes)), "authn_request.decode"
        )
        request = result["unsigned_request"]
        self.assertEqual(
            (request["force_authn"], request["is_passive"]), (False, False)
        )

    def test_signed_request(self):
        document = sign(
            authn_request(signature=signature_template("_q1")), self.sp, "_q1"
        )
        result = self.result(self.post(document), "authn_request.decode")
        self.assertEqual(
            [item["element"] for item in result["signatures"]],
            [saml.AUTHN_REQUEST_NAME],
        )
        # A signed request has the signed shape.
        self.assertEqual(result["signed_request"]["issuer"], SP)
        self.assertNotIn("unsigned_request", result)
        check_error(
            self, self.post(document.replace("_q1", "_q2")), -32003, "not_verified", 1
        )
        other = sign(
            authn_request(signature=signature_template("_q1")), self.other, "_q1"
        )
        check_error(self, self.post(other), -32003, "not_verified", 1)

    def test_signed_request_has_the_subject_identity(self):
        subject = (
            '<saml:Subject><saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">'
            "alice</saml:NameID></saml:Subject>"
        )
        document = sign(
            authn_request(content=subject, signature=signature_template("_q1")),
            self.sp,
            "_q1",
        )
        result = self.result(self.post(document), "authn_request.decode")
        self.assertEqual(result["signed_request"]["subject_name_id"]["value"], "alice")
        self.assertNotIn("unsigned_request", result)

    def test_unsigned_request_with_plaintext_subject_is_accepted(self):
        subject = "<saml:Subject><saml:NameID>alice</saml:NameID></saml:Subject>"
        result = self.result(
            self.post(authn_request(content=subject)), "authn_request.decode"
        )
        self.assertIn("unsigned_request", result)
        self.assertNotIn("signed_request", result)

    def test_unsigned_encrypted_subject_is_refused(self):
        encrypted = saml.encrypt_bytes("<saml:NameID>alice</saml:NameID>", self.main)
        subject = f"<saml:Subject><saml:EncryptedID>{encrypted}</saml:EncryptedID></saml:Subject>"
        check_error(
            self,
            self.post(authn_request(content=subject)),
            -32003,
            "not_signed",
            1,
        )

    def test_unsigned_encrypted_element_outside_subject_is_refused(self):
        encrypted = saml.encrypt_bytes("<saml:NameID>alice</saml:NameID>", self.main)
        extensions = (
            f"<samlp:Extensions><saml:EncryptedID>{encrypted}</saml:EncryptedID>"
            "</samlp:Extensions>"
        )
        check_error(
            self,
            self.post(authn_request(content=extensions)),
            -32003,
            "not_signed",
            1,
        )

    def test_signed_encrypted_subject_has_the_identity(self):
        encrypted = saml.encrypt_bytes("<saml:NameID>alice</saml:NameID>", self.main)
        subject = f"<saml:Subject><saml:EncryptedID>{encrypted}</saml:EncryptedID></saml:Subject>"
        document = sign(
            authn_request(content=subject, signature=signature_template("_q1")),
            self.sp,
            "_q1",
        )
        result = self.result(self.post(document), "authn_request.decode")
        self.assertEqual(result["signed_request"]["subject_name_id"]["value"], "alice")

    def test_signed_encrypted_subject_that_no_key_decrypts_is_refused(self):
        encrypted = saml.encrypt_bytes("<saml:NameID>alice</saml:NameID>", key("other"))
        subject = f"<saml:Subject><saml:EncryptedID>{encrypted}</saml:EncryptedID></saml:Subject>"
        document = sign(
            authn_request(content=subject, signature=signature_template("_q1")),
            self.sp,
            "_q1",
        )
        check_error(self, self.post(document), -32002, "subject", 1)

    def test_subject_with_a_base_id_is_refused(self):
        subject = f"<saml:Subject>{BASE_ID}</saml:Subject>"
        document = sign(
            authn_request(content=subject, signature=signature_template("_q1")),
            self.sp,
            "_q1",
        )
        check_error(self, self.post(document), -32002, "subject", 1)
        # An unsigned request with a BaseID subject is also malformed.
        check_error(
            self,
            self.post(authn_request(content=subject)),
            -32002,
            "subject",
            1,
        )

    def test_subject_without_identifier_or_confirmation_is_refused(self):
        check_error(
            self,
            self.post(authn_request(content="<saml:Subject/>")),
            -32002,
            "subject",
            1,
        )

    def test_subject_with_an_unknown_attribute_is_refused(self):
        subject = (
            '<saml:Subject extra="x"><saml:NameID>alice</saml:NameID></saml:Subject>'
        )
        check_error(
            self, self.post(authn_request(content=subject)), -32002, "subject", 1
        )

    def test_authn_request_with_an_unknown_attribute_is_refused(self):
        check_error(
            self,
            self.post(authn_request(attributes=' extra="x"')),
            -32002,
            "authn_request",
            1,
        )

    def test_authn_request_with_conditions_is_refused(self):
        check_error(
            self,
            self.post(authn_request(content="<saml:Conditions/>")),
            -32007,
            "conditions",
            1,
        )

    def test_signed_subject_with_two_identifiers_is_refused(self):
        encrypted = saml.encrypt_bytes("<saml:NameID>alice</saml:NameID>", self.main)
        for second in (
            BASE_ID,
            f"<saml:EncryptedID>{encrypted}</saml:EncryptedID>",
        ):
            subject = (
                "<saml:Subject><saml:NameID>alice</saml:NameID>"
                f"{second}</saml:Subject>"
            )
            document = sign(
                authn_request(content=subject, signature=signature_template("_q1")),
                self.sp,
                "_q1",
            )
            with self.subTest(second=second):
                check_error(self, self.post(document), -32002, "subject", 1)

    def test_subject_confirmation_is_not_permitted(self):
        subject = (
            "<saml:Subject><saml:NameID>alice</saml:NameID>"
            '<saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer"/>'
            "</saml:Subject>"
        )
        document = authn_request(content=subject)
        check_error(self, self.post(document), -32002, "subject_confirmation", 1)

    def test_sp_name_qualifier_must_be_the_requester(self):
        # Also in a signed request: a signature shows who sent the request, and not that
        # it can ask for a name ID of a different entity.
        def policy(qualifier):
            return f'<samlp:NameIDPolicy SPNameQualifier="{qualifier}"/>'

        result = self.result(
            self.post(authn_request(content=policy(SP))), "authn_request.decode"
        )
        self.assertEqual(
            result["unsigned_request"]["name_id_policy"]["sp_name_qualifier"], SP
        )
        other = authn_request(
            content=policy("https://other.example.org/sp"),
            signature=signature_template("_q1"),
        )
        check_error(
            self, self.post(sign(other, self.sp, "_q1")), -32005, "name_id_policy", 1
        )

    def test_signed_extension_does_not_sign_the_request(self):
        # `signatures` records each verified signature. A signed element in the extensions
        # of a request with no signature is in it, and the request is not signed.
        extensions = (
            '<samlp:Extensions><Signed ID="_h1">'
            + signature_template("_h1")
            + "</Signed></samlp:Extensions>"
        )
        document = sign(authn_request(content=extensions), self.sp, "_h1")
        result = self.result(self.post(document), "authn_request.decode")
        self.assertEqual([item["element"] for item in result["signatures"]], ["Signed"])
        self.assertNotIn("signed_request", result)
        self.assertIn("unsigned_request", result)

    def test_signed_element_of_a_different_namespace_has_its_namespace(self):
        # The local name is that of saml:Assertion. The name in the result tells that the
        # element is a different one.
        for declaration, prefix, name in [
            (' xmlns:e="urn:example:other"', "e:", "{urn:example:other}Assertion"),
            # The prefix of a document has no meaning in the result.
            (
                ' xmlns:saml="urn:example:other"',
                "saml:",
                "{urn:example:other}Assertion",
            ),
            ("", "", "Assertion"),
        ]:
            with self.subTest(declaration=declaration):
                extensions = (
                    f'<samlp:Extensions><{prefix}Assertion{declaration} ID="_h1">'
                    + signature_template("_h1")
                    + f"</{prefix}Assertion></samlp:Extensions>"
                )
                document = sign(authn_request(content=extensions), self.sp, "_h1")
                result = self.result(self.post(document), "authn_request.decode")
                self.assertEqual(
                    [item["element"] for item in result["signatures"]], [name]
                )

    def test_default_assertion_consumer_service(self):
        # SAML Metadata 2.2.3: the first endpoint with isDefault="true"; else the first one
        # with no isDefault; else the first one.
        def acs(index, mark):
            return (
                f'<md:AssertionConsumerService Binding="{BINDING_POST}"'
                f' Location="https://sp.example.org/acs{index}" index="{index}"{mark}/>'
            )

        def default_location(*marks):
            endpoints = "".join(acs(index, mark) for index, mark in enumerate(marks))
            self.write_sp_metadata(endpoints=endpoints)
            result = self.result(self.post(authn_request()), "authn_request.decode")
            return result["response_endpoint"]["location"]

        cases = [
            ((' isDefault="false"', ""), "https://sp.example.org/acs1"),
            ((' isDefault="false"', ' isDefault="0"'), "https://sp.example.org/acs0"),
            (("", ' isDefault="true"'), "https://sp.example.org/acs1"),
            ((' isDefault="1"', ' isDefault="true"'), "https://sp.example.org/acs0"),
            (("", ""), "https://sp.example.org/acs0"),
        ]
        for marks, expected in cases:
            with self.subTest(marks=marks):
                self.assertEqual(default_location(*marks), expected)

    def test_peer_boolean_attribute_that_is_not_an_xs_boolean(self):
        # The metadata of a peer with WantAssertionsSigned="yes" is invalid, not false.
        self.write_sp_metadata(attributes=' WantAssertionsSigned="yes"')
        response = self.post(authn_request())
        self.assertIn("error", response, response)
        self.assertEqual(response["error"]["data"]["cause"], "invalid", response)

    def test_assertion_consumer_service_of_the_request(self):
        def endpoint(attributes):
            response = self.post(authn_request(attributes=attributes))
            if "error" in response:
                self.assertEqual(
                    response["error"]["data"]["check"], "assertion_consumer_service"
                )
                return None
            return response["result"]["response_endpoint"]["location"]

        self.assertEqual(
            endpoint(' AssertionConsumerServiceURL="https://sp.example.org/acs"'),
            "https://sp.example.org/acs",
        )
        self.assertEqual(
            endpoint(' AssertionConsumerServiceIndex="0"'), "https://sp.example.org/acs"
        )
        self.assertEqual(
            endpoint(' AssertionConsumerServiceIndex="1"'),
            "https://sp.example.org/acs2",
        )
        self.assertEqual(
            endpoint(
                f' AssertionConsumerServiceURL="https://sp.example.org/acs" ProtocolBinding="{BINDING_POST}"'
            ),
            "https://sp.example.org/acs",
        )
        # A URL that the metadata of the requester does not have: the response must not go
        # there.
        self.assertIsNone(
            endpoint(' AssertionConsumerServiceURL="https://evil.example.org/acs"')
        )
        self.assertIsNone(
            endpoint(' AssertionConsumerServiceURL="https://sp.example.org/acs/"')
        )
        self.assertIsNone(endpoint(' AssertionConsumerServiceIndex="9"'))
        # An endpoint with the redirect binding is not an endpoint for a response.
        self.assertIsNone(
            endpoint(
                ' AssertionConsumerServiceURL="https://sp.example.org/acs-redirect"'
            )
        )
        self.assertIsNone(endpoint(' AssertionConsumerServiceIndex="2"'))
        self.assertIsNone(endpoint(f' ProtocolBinding="{BINDING_REDIRECT}"'))
        self.assertIsNone(
            endpoint(
                ' AssertionConsumerServiceURL="https://sp.example.org/acs" AssertionConsumerServiceIndex="0"'
            )
        )

    def test_metadata_with_no_usable_endpoint(self):
        self.write_sp_metadata(
            endpoints=f'<md:AssertionConsumerService Binding="{BINDING_REDIRECT}" Location="https://sp.example.org/r" index="0"/>'
        )
        check_error(
            self, self.post(authn_request()), -32005, "assertion_consumer_service", 1
        )

    def test_requester_that_signs_its_requests(self):
        self.write_sp_metadata(attributes=' AuthnRequestsSigned="true"')
        check_error(self, self.post(authn_request()), -32003, "not_signed", 1)
        document = sign(
            authn_request(signature=signature_template("_q1")), self.sp, "_q1"
        )
        self.assertIn("result", self.post(document))

    def test_local_entity_that_wants_signed_requests(self):
        content = idp_descriptor(
            [signing_and_encryption_key(self.main.certificate)],
            entity_id=IDP,
            want_authn_requests_signed=True,
        )
        self.options[1] = descriptor_file("local-idp-signed.json", content)
        check_error(self, self.post(authn_request()), -32003, "not_signed", 1)
        document = sign(
            authn_request(signature=signature_template("_q1")), self.sp, "_q1"
        )
        self.assertIn("result", self.post(document))

    def test_requester_with_no_certificate(self):
        self.write_sp_metadata(keys="")
        self.assertIn("result", self.post(authn_request()))
        document = sign(
            authn_request(signature=signature_template("_q1")), self.sp, "_q1"
        )
        response = self.post(document)
        self.assertEqual(response["error"]["data"]["cause"], "no_certificate")

    def test_requester_with_no_service_provider_role(self):
        # The issuer of an unsigned request names an identity provider: the file is
        # correct, but it has no role for the method.
        saml.write_metadata([], entity_id=SP, role=idp_role(""))
        response = self.post(authn_request())
        self.assertEqual(response["error"]["data"]["cause"], "no_role")

    def test_requester_that_is_not_known(self):
        saml.clear_metadata()
        response = self.post(authn_request())
        self.assertEqual(
            (response["error"]["code"], response["error"]["data"]["cause"]),
            (-32004, "missing"),
        )
        self.assertEqual(response["error"]["data"]["path"], saml.metadata_file_path(SP))

    def test_destination(self):
        check_error(
            self,
            self.post(authn_request(destination="https://idp.example.org/other")),
            -32005,
            "destination",
            1,
        )
        self.assertIn("result", self.post(authn_request(destination=None)))
        signed = sign(
            authn_request(destination=None, signature=signature_template("_q1")),
            self.sp,
            "_q1",
        )
        check_error(self, self.post(signed), -32005, "destination", 1)

    def test_message_of_a_different_type(self):
        check_error(self, self.post(saml.login_response("")), -32007, "message_type", 1)
        check_error(
            self, self.post(logout_request(issuer=SP)), -32007, "message_type", 1
        )

    def test_message_text_is_not_empty(self):
        check_error(self, self.post(""), -32602, "out_of_range", 1)
        check_error(self, self.redirect(""), -32602, "out_of_range", 1)

    def test_issue_time_in_the_future(self):
        check_error(self, self.post(authn_request(issued=70)), -32005, "time", 1)

    def test_methods_are_for_an_identity_provider(self):
        with Process() as process:
            methods = process.request("process.describe")["result"]["methods"]
            self.assertNotIn("authn_request.decode", methods)
            self.assertIn("logout_request.verify", methods)
            self.assertIn("logout_response.verify", methods)
            check_error(
                self,
                process.request(
                    "authn_request.decode",
                    {"message": {"binding": "post", "encoded": "AAAA"}},
                ),
                -32601,
                "method_not_found",
                1,
            )
            check_error(
                self,
                process.request(
                    "authn_request.decode",
                    {"message": {"binding": "redirect", "query": "x"}},
                ),
                -32601,
                "method_not_found",
                1,
            )


class AuthnRequestRedirectTest(RequestTestCase):
    def test_logout_request_of_the_sp_needs_a_session_index(self):
        content = "<saml:NameID>u7x2k</saml:NameID>"
        document = sign(
            logout_request(
                content=content,
                issuer=SP,
                destination="https://idp.example.org/slo",
                signature=signature_template("_l1"),
            ),
            self.sp,
            "_l1",
        )
        check_error(
            self,
            self.call(
                "logout_request.verify",
                {"message": {"binding": "post", "encoded": encode(document)}},
            ),
            -32005,
            "session_index",
            1,
        )

    def test_request_with_no_signature(self):
        result = self.result(
            self.redirect(redirect_query(authn_request(), relay_state="state/1 &=é")),
            "authn_request.decode",
        )
        self.assertNotIn("signed_request", result)
        request = result["unsigned_request"]
        self.assertEqual(request["relay_state"], "state/1 &=é")
        self.assertEqual(result["signatures"], [])
        self.assertEqual(request["id"], "_q1")

    def test_signed_query(self):
        query = redirect_query(authn_request(), self.sp, relay_state="abc")
        result = self.result(self.redirect(query), "authn_request.decode")
        self.assertEqual(len(result["signatures"]), 1)
        signature = result["signatures"][0]
        self.assertEqual(
            (signature["element"], signature["algorithm"]), ("query", saml.RSA_SHA256)
        )
        self.assertNotIn("id", signature)
        self.assertEqual(result["signed_request"]["relay_state"], "abc")
        self.assertNotIn("unsigned_request", result)

    def test_signed_query_satisfies_a_requester_that_signs(self):
        self.write_sp_metadata(attributes=' AuthnRequestsSigned="true"')
        self.assertIn("result", self.redirect(redirect_query(authn_request(), self.sp)))
        check_error(
            self,
            self.redirect(redirect_query(authn_request())),
            -32003,
            "not_signed",
            1,
        )

    def test_changed_query(self):
        query = redirect_query(authn_request(), self.sp, relay_state="abc")
        check_error(
            self,
            self.redirect(query.replace("RelayState=abc", "RelayState=abd")),
            -32003,
            "not_verified",
            1,
        )
        other = redirect_query(
            authn_request(request_id="_q2"), relay_state="abc"
        ).split("&")[0]
        changed = "&".join([other] + query.split("&")[1:])
        check_error(self, self.redirect(changed), -32003, "not_verified", 1)
        check_error(
            self,
            self.redirect(redirect_query(authn_request(), self.other)),
            -32003,
            "not_verified",
            1,
        )
        # The relay state was removed: the signature was for a text with it.
        without = "&".join(
            part for part in query.split("&") if not part.startswith("RelayState=")
        )
        check_error(self, self.redirect(without), -32003, "not_verified", 1)

    def test_signature_is_for_the_bytes_as_they_were_sent(self):
        # Two senders can percent-encode one value in two ways. The signature is for the bytes
        # of the sender, so the process must not decode and encode again.
        def lowercase(value):
            encoded = urllib.parse.quote(value, safe="")
            return "".join(
                part.lower() if part.startswith("%") else part
                for part in __import__("re").split(r"(%[0-9A-F]{2})", encoded)
            )

        query = redirect_query(
            authn_request(), self.sp, relay_state="a b/c", quote=lowercase
        )
        self.assertIn("%2f", query)
        self.assertIn("result", self.redirect(query))
        # The same values with a different encoding of the same bytes are a different text.
        check_error(
            self,
            self.redirect(query.replace("%2f", "%2F", 1)),
            -32003,
            "not_verified",
            1,
        )

    def test_order_of_the_parameters_in_the_url(self):
        query = redirect_query(authn_request(), self.sp, relay_state="abc")
        parts = query.split("&")
        reordered = "&".join([parts[3], parts[1], "other=1", parts[2], parts[0]])
        self.assertIn("result", self.redirect(reordered))

    def test_ecdsa_signature(self):
        ec = key("ec", "ec:P-256")
        self.write_sp_metadata(keys=key_descriptor(ec.certificate, "signing"))
        query = redirect_query(authn_request(), ec, algorithm=saml.ECDSA_SHA256)
        result = self.result(self.redirect(query), "authn_request.decode")
        self.assertEqual(result["signatures"][0]["algorithm"], saml.ECDSA_SHA256)
        # An RSA algorithm with an EC key is not valid.
        check_error(
            self,
            self.redirect(query.replace("ecdsa-sha256", "rsa-sha256")),
            -32003,
            "not_verified",
            1,
        )

    def test_algorithm_that_is_not_permitted(self):
        query = redirect_query(authn_request(), self.sp)
        for algorithm in [
            "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
            "http://www.w3.org/2001/04/xmldsig-more#rsa-md5",
            "other",
        ]:
            changed = query.replace(
                urllib.parse.quote(saml.RSA_SHA256, safe=""),
                urllib.parse.quote(algorithm, safe=""),
            )
            check_error(self, self.redirect(changed), -32003, "not_verified", 1)

    def test_query_that_is_not_correct(self):
        query = redirect_query(authn_request(), self.sp, relay_state="abc")
        message = query.split("&")[0]
        check_error(self, self.redirect("RelayState=abc"), -32002, "query", 1)
        check_error(self, self.redirect(""), -32602, "out_of_range", 1)
        check_error(self, self.redirect(message + "&" + message), -32002, "query", 1)
        check_error(
            self, self.redirect(query + "&RelayState=other"), -32002, "query", 1
        )
        check_error(self, self.redirect(query + "&Signature=AAAA"), -32002, "query", 1)
        check_error(
            self, self.redirect(message + "&Signature=AAAA"), -32002, "query", 1
        )
        check_error(
            self, self.redirect(message + "&RelayState=%zz"), -32002, "query", 1
        )
        check_error(self, self.redirect(message + "&RelayState=%4"), -32002, "query", 1)
        check_error(self, self.redirect("SAMLRequest=!!!!"), -32002, "base64", 1)
        check_error(
            self,
            self.redirect(
                "SAMLRequest="
                + urllib.parse.quote(base64.b64encode(b"not deflate data").decode())
            ),
            -32002,
            "deflate",
            1,
        )
        check_error(
            self,
            self.redirect(message + "&RelayState=%ff%fe"),
            -32002,
            "relay_state",
            1,
        )
        check_error(
            self, self.redirect(message + "&SAMLEncoding=other"), -32007, "encoding", 1
        )
        deflate_urn = urllib.parse.quote(
            "urn:oasis:names:tc:SAML:2.0:bindings:URL-Encoding:DEFLATE", safe=""
        )
        self.assertIn("result", self.redirect(message + "&SAMLEncoding=" + deflate_urn))

    def test_cut_deflate_data(self):
        deflated = base64.b64decode(saml.deflate(authn_request()))
        cut = urllib.parse.quote(
            base64.b64encode(deflated[: len(deflated) // 2]).decode(), safe=""
        )
        check_error(self, self.redirect("SAMLRequest=" + cut), -32002, "deflate", 1)

    def test_data_after_the_deflate_data_is_ignored(self):
        # zlib data with no header: the checksum stays at the end.
        data = zlib.compress(authn_request().encode())[2:]
        message = urllib.parse.quote(base64.b64encode(data).decode(), safe="")
        self.assertIn("result", self.redirect("SAMLRequest=" + message))

    def test_message_that_inflates_to_a_very_large_one(self):
        # 100 MB of one character are 100 KB of DEFLATE data.
        bomb = redirect_query(b"<a>" + b"x" * (100 * 1024 * 1024) + b"</a>")
        self.assertLess(len(bomb), 200000)
        start = time.monotonic()
        check_error(self, self.redirect(bomb), -32001, "message_too_large", 1)
        self.assertLess(time.monotonic() - start, SECONDS)

    def test_response_parameter_is_not_a_request(self):
        query = redirect_query(authn_request(), field="SAMLResponse")
        check_error(self, self.redirect(query), -32007, "message_type", 1)


class LogoutTest(unittest.TestCase):
    """A local service provider gets logout messages of an identity provider."""

    def setUp(self):
        self.idp = key("idp")
        saml.clear_metadata()
        saml.write_metadata([self.idp])

    def call(self, message, request_id=None, issuer=None):
        """logout_request.verify, or logout_response.verify with `request_id`."""
        if request_id is None:
            params = {"message": message}
            method = "logout_request.verify"
        else:
            params = {
                "message": message,
                "request_id": request_id,
                "issuer": issuer or IDP,
            }
            method = "logout_response.verify"
        with Process() as process:
            return process.request(method, params)

    def post(self, document, request_id=None, issuer=None):
        message = {"binding": "post", "encoded": encode(document)}
        return self.call(message, request_id, issuer)

    def redirect(self, query, request_id=None, issuer=None):
        return self.call({"binding": "redirect", "query": query}, request_id, issuer)

    def result(self, response, method):
        self.assertIn("result", response, response)
        self.assertEqual(
            schema.problems(response["result"], schema.result_schema(method)), []
        )
        return response["result"]

    def test_logout_request_from_the_idp_without_session_index(self):
        # A session authority may omit the index; the local SP accepts it.
        content = '<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">u7x2k</saml:NameID>'
        document = sign(
            logout_request(content=content, signature=signature_template("_l1")),
            self.idp,
            "_l1",
        )
        result = self.result(self.post(document), "logout_request.verify")
        self.assertEqual(result["session_indexes"], [])

    def test_logout_request_from_a_form(self):
        document = sign(
            logout_request(signature=signature_template("_l1")), self.idp, "_l1"
        )
        result = self.result(self.post(document), "logout_request.verify")
        self.assertEqual((result["id"], result["issuer"]), ("_l1", IDP))
        self.assertEqual(
            result["name_id"], {"value": "u7x2k", "format": saml.PERSISTENT}
        )
        self.assertEqual(result["session_indexes"], ["_s1"])
        self.assertEqual(
            [item["element"] for item in result["signatures"]],
            [saml.LOGOUT_REQUEST_NAME],
        )

    def test_old_logout_messages_are_refused(self):
        # The default maximum age is 300 seconds, plus the clock skew of 60.
        for issued, refused in [(-350, False), (-370, True)]:
            document = sign(
                logout_request(signature=signature_template("_l1"), issued=issued),
                self.idp,
                "_l1",
            )
            answer = self.post(document)
            if refused:
                check_error(self, answer, -32005, "time", 1)
            else:
                self.result(answer, "logout_request.verify")
            query = redirect_query(
                logout_response(issued=issued), self.idp, field="SAMLResponse"
            )
            answer = self.redirect(query, request_id="_out1")
            if refused:
                check_error(self, answer, -32005, "time", 1)
            else:
                self.result(answer, "logout_response.verify")

    def test_each_method_accepts_only_its_message(self):
        # A logout request to logout_response.verify, and a logout response to
        # logout_request.verify.
        request = sign(
            logout_request(signature=signature_template("_l1")), self.idp, "_l1"
        )
        check_error(
            self, self.post(request, request_id="_out1"), -32007, "message_type", 1
        )
        response = sign(
            logout_response(signature=signature_template("_l2")), self.idp, "_l2"
        )
        check_error(self, self.post(response), -32007, "message_type", 1)

    def test_logout_request_takes_no_issuer(self):
        # The caller expects no issuer: the result gives the verified one, and the caller
        # matches it to its session. A parameter that the process does not check is
        # refused, so that no caller relies on it.
        document = sign(
            logout_request(signature=signature_template("_l1")), self.idp, "_l1"
        )
        message = {"binding": "post", "encoded": encode(document)}
        for issuer in (IDP, "https://other.example.org/idp"):
            with self.subTest(issuer=issuer), Process() as process:
                answer = process.request(
                    "logout_request.verify", {"message": message, "issuer": issuer}
                )
                check_error(self, answer, -32602, "unknown_parameter", 1)

    def test_logout_request_gives_the_issuer_of_each_trusted_peer(self):
        other = key("other")
        other_id = "https://other.example.org/idp"
        saml.write_metadata([self.idp])
        saml.write_metadata([other], entity_id=other_id)
        for issuer, signer in ((IDP, self.idp), (other_id, other)):
            with self.subTest(issuer=issuer):
                document = sign(
                    logout_request(issuer=issuer, signature=signature_template("_l1")),
                    signer,
                    "_l1",
                )
                result = self.result(self.post(document), "logout_request.verify")
                self.assertEqual(result["issuer"], issuer)

    def test_logout_request_of_a_peer_with_no_metadata(self):
        # The issuer names a peer that the metadata folder does not have.
        document = sign(
            logout_request(
                issuer="https://unknown.example.org/idp",
                signature=signature_template("_l1"),
            ),
            self.idp,
            "_l1",
        )
        check_error(self, self.post(document), -32004, "missing", 1)

    def test_logout_request_with_the_key_of_a_different_peer(self):
        # The request names one trusted peer and has the signature of a different one.
        other = key("other")
        saml.write_metadata([other], entity_id="https://other.example.org/idp")
        document = sign(
            logout_request(signature=signature_template("_l1")), other, "_l1"
        )
        answer = self.post(document)
        self.assertIn("error", answer, answer)
        self.assertEqual(answer["error"]["code"], -32003, answer)

    def test_logout_request_from_a_url(self):
        query = redirect_query(logout_request(), self.idp, relay_state="s")
        result = self.result(self.redirect(query), "logout_request.verify")
        self.assertEqual(result["relay_state"], "s")
        self.assertEqual(result["signatures"][0]["element"], "query")

    def test_signed_query_covers_decryption(self):
        # The query signature covers the whole XML of the message, so with
        # decryption.signed_only the encrypted name ID of the message is decrypted.
        name_id = (
            '<saml:NameID Format="urn:oasis:names:tc:SAML:2.0:nameid-format:persistent">'
            "u7x2k</saml:NameID>"
        )
        content = (
            "<saml:EncryptedID>"
            + saml.encrypt_bytes(name_id, key("main"))
            + "</saml:EncryptedID>"
        )
        query = redirect_query(logout_request(content=content), self.idp)
        with Process("--decryption-signed-only", "true") as process:
            answer = process.request(
                "logout_request.verify",
                {"message": {"binding": "redirect", "query": query}},
            )
        result = self.result(answer, "logout_request.verify")
        self.assertEqual(result["name_id"]["value"], "u7x2k")

    def test_logout_message_needs_a_signature(self):
        check_error(self, self.post(logout_request()), -32003, "not_signed", 1)
        check_error(
            self,
            self.redirect(redirect_query(logout_request())),
            -32003,
            "not_signed",
            1,
        )
        check_error(
            self,
            self.post(logout_response(), request_id="_out1"),
            -32003,
            "not_signed",
            1,
        )

    def test_logout_response(self):
        document = sign(
            logout_response(signature=signature_template("_l2")), self.idp, "_l2"
        )
        result = self.result(
            self.post(document, request_id="_out1"), "logout_response.verify"
        )
        self.assertEqual(result["in_response_to"], "_out1")
        self.assertEqual(result["status"], {"code": saml.SUCCESS})
        check_error(
            self, self.post(document, request_id="_other"), -32005, "in_response_to", 1
        )
        check_error(
            self,
            self.post(
                document, request_id="_out1", issuer="https://other.example.org/idp"
            ),
            -32006,
            "not_expected",
            1,
        )
        query = redirect_query(logout_response(), self.idp, field="SAMLResponse")
        result = self.result(
            self.redirect(query, request_id="_out1"), "logout_response.verify"
        )
        self.assertEqual(result["in_response_to"], "_out1")

    def test_message_in_the_wrong_parameter(self):
        query = redirect_query(logout_response(), self.idp, field="SAMLRequest")
        check_error(
            self, self.redirect(query, request_id="_out1"), -32007, "message_type", 1
        )
        query = redirect_query(logout_request(), self.idp, field="SAMLResponse")
        check_error(self, self.redirect(query), -32007, "message_type", 1)

    def test_destination(self):
        document = sign(
            logout_request(
                destination="https://sp.example.org/acs",
                signature=signature_template("_l1"),
            ),
            self.idp,
            "_l1",
        )
        check_error(self, self.post(document), -32005, "destination", 1)
        document = sign(
            logout_request(destination=None, signature=signature_template("_l1")),
            self.idp,
            "_l1",
        )
        check_error(self, self.post(document), -32005, "destination", 1)

    def test_request_cannot_target_the_response_location(self):
        main = key("main")
        descriptor = descriptor_file(
            "local-sp-response-location.json",
            sp_descriptor(
                [signing_and_encryption_key(main.certificate)],
                single_logout_services=[
                    {
                        "binding": "redirect",
                        "location": "https://sp.example.org/slo",
                        "response_location": "https://sp.example.org/slo-response",
                    }
                ],
            ),
        )
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(main.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        request = sign(
            logout_request(
                destination="https://sp.example.org/slo-response",
                signature=signature_template("_l1"),
            ),
            self.idp,
            "_l1",
        )
        with Process(*options, entity=False) as process:
            answer = process.request(
                "logout_request.verify",
                {
                    "message": {"binding": "post", "encoded": encode(request)},
                },
            )
        check_error(self, answer, -32005, "destination", 1)
        response_document = sign(
            logout_response(
                destination="https://sp.example.org/slo-response",
                signature=signature_template("_l2"),
            ),
            self.idp,
            "_l2",
        )
        with Process(*options, entity=False) as process:
            answer = process.request(
                "logout_response.verify",
                {
                    "message": {
                        "binding": "post",
                        "encoded": encode(response_document),
                    },
                    "issuer": IDP,
                    "request_id": "_out1",
                },
            )
        self.assertIn("result", answer, answer)

    def test_logout_request_that_is_too_old(self):
        document = logout_request(
            attributes=f' NotOnOrAfter="{saml.utc(-70)}"',
            signature=signature_template("_l1"),
        )
        check_error(self, self.post(sign(document, self.idp, "_l1")), -32005, "time", 1)
        document = logout_request(
            attributes=f' NotOnOrAfter="{saml.utc(300)}"',
            signature=signature_template("_l1"),
        )
        self.assertIn("result", self.post(sign(document, self.idp, "_l1")))

    def test_logout_request_that_is_not_a_date(self):
        # A day that the month does not have is not a time. It must not be normalized to a
        # later day, which would keep the request valid for longer.
        document = logout_request(
            attributes=' NotOnOrAfter="2099-02-30T00:00:00Z"',
            signature=signature_template("_l1"),
        )
        check_error(self, self.post(sign(document, self.idp, "_l1")), -32005, "time", 1)

    def test_logout_request_with_no_name_id(self):
        document = sign(
            logout_request(content="", signature=signature_template("_l1")),
            self.idp,
            "_l1",
        )
        check_error(self, self.post(document), -32002, "name_id", 1)

    def test_logout_request_with_a_base_id_is_refused(self):
        document = sign(
            logout_request(
                content=BASE_ID,
                signature=signature_template("_l1"),
            ),
            self.idp,
            "_l1",
        )
        check_error(self, self.post(document), -32002, "name_id", 1)

    def test_message_of_a_different_type(self):
        check_error(self, self.post(saml.login_response("")), -32007, "message_type", 1)


if __name__ == "__main__":
    unittest.main()


class RequestNamespaceCostTest(RequestTestCase):
    """The JSON of a request with no signature: SPECIFICATION.md, section 6.3."""

    def test_json_of_many_elements_that_have_one_namespace(self):
        # One namespace declaration, and 9000 elements that have it. Each element of the
        # JSON has the namespace URI, so the result is 9000 times the URI.
        # With a namespace URI of 512 bytes the result is 4.6 MB: less than the limit of a
        # response. With the longest URI the result is too large. A longer URI is refused
        # before the JSON is made.
        for length in [512, 2048, 100000]:
            uri = "urn:" + "u" * (length - 4)
            extensions = (
                f'<samlp:Extensions><a xmlns="{uri}">'
                + "<b/>" * 9000
                + "</a></samlp:Extensions>"
            )
            start = time.monotonic()
            response = self.post(authn_request(content=extensions))
            self.assertLess(time.monotonic() - start, SECONDS, length)
            if length == 512:
                self.assertEqual(
                    len(
                        response["result"]["unsigned_request"]["extensions"][0][
                            "children"
                        ]
                    ),
                    9000,
                )
            elif length == 2048:
                self.assertEqual(response["error"]["code"], -32001, response["error"])
            else:
                check_error(self, response, -32001, "namespace_too_long", 1)
        extensions = (
            '<samlp:Extensions><a xmlns="urn:x">'
            + "<b/>" * 9000
            + "</a></samlp:Extensions>"
        )
        result = self.result(
            self.post(authn_request(content=extensions)), "authn_request.decode"
        )
        extensions = result["unsigned_request"]["extensions"]
        self.assertEqual(len(extensions[0]["children"]), 9000)
