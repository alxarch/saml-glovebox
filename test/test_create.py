"""Tests of the methods that build a message: SPECIFICATION.md, section 8.

A message that the process makes is examined in three ways: the tests read its XML, the
openssl and xmlsec1 commands of Debian verify its signature, and a second saml-glovebox
process with the other role verifies it as an incoming message.
"""

import base64
import copy
import json
import os
import re
import subprocess
import unittest
import urllib.parse
import xml.etree.ElementTree as ElementTree
import zlib

import saml
import schema
from harness import (
    BINDING_POST,
    BINDING_REDIRECT,
    DIRECTORY,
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
from saml import ACS, IDP, SP

NAMESPACES = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "ds": "http://www.w3.org/2000/09/xmldsig#",
}
SSO_ENDPOINTS = (
    f'<md:SingleSignOnService Binding="{BINDING_REDIRECT}" Location="https://idp.example.org/sso"/>'
    f'<md:SingleSignOnService Binding="{BINDING_POST}" Location="https://idp.example.org/sso-post"/>'
)


def idp_metadata_role(keys, attributes="", endpoints=SSO_ENDPOINTS):
    return (
        '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"'
        f"{attributes}>{keys}{endpoints}</md:IDPSSODescriptor>"
    )


def local_idp(name, certificate):
    """The descriptor file of a local identity provider with the two endpoints of
    SSO_ENDPOINTS and one key for the two uses."""
    value = idp_descriptor(
        [signing_and_encryption_key(certificate)],
        entity_id=IDP,
        single_sign_on_services=[
            {"binding": "redirect", "location": "https://idp.example.org/sso"},
            {"binding": "post", "location": "https://idp.example.org/sso-post"},
        ],
        single_logout_services=None,
    )
    return descriptor_file(name, value)


def local_sp(name, certificate, **members):
    """The descriptor file of a local service provider with one key for the two uses."""
    return descriptor_file(
        name, sp_descriptor([signing_and_encryption_key(certificate)], **members)
    )


def inflate(query):
    """The XML of the message in a redirect query string, and its parameters."""
    parameters = dict(part.split("=", 1) for part in query.split("&"))
    field = "SAMLRequest" if "SAMLRequest" in parameters else "SAMLResponse"
    deflated = base64.b64decode(urllib.parse.unquote(parameters[field]))
    return zlib.decompress(deflated, -15), parameters


def openssl_verifies(key_item, signed_text, signature):
    """True if the openssl command verifies an RSA SHA-256 signature with the certificate."""
    public = os.path.join(DIRECTORY, "public.pem")
    with open(public, "wb") as file:
        file.write(
            subprocess.run(
                [
                    "openssl",
                    "x509",
                    "-in",
                    key_item.path.replace(".key", ".crt"),
                    "-pubkey",
                    "-noout",
                ],
                capture_output=True,
                check=True,
            ).stdout
        )
    signature_file = os.path.join(DIRECTORY, "signature.bin")
    with open(signature_file, "wb") as file:
        file.write(signature)
    result = subprocess.run(
        ["openssl", "dgst", "-sha256", "-verify", public, "-signature", signature_file],
        input=signed_text,
        capture_output=True,
        check=False,
    )
    return result.returncode == 0


def xmlsec1_verifies(key_item, document, name):
    """True if the xmlsec1 command of Debian verifies the signature of the root element."""
    path = os.path.join(DIRECTORY, "verify.xml")
    with open(path, "wb") as file:
        file.write(document)
    root_id = ElementTree.fromstring(document).get("ID")
    command = [
        "xmlsec1",
        "--verify",
        "--pubkey-cert-pem",
        key_item.path.replace(".key", ".crt"),
    ]
    command += [
        "--id-attr:ID",
        f"urn:oasis:names:tc:SAML:2.0:protocol:{name}",
        "--node-id",
        root_id,
        path,
    ]
    return subprocess.run(command, capture_output=True, check=False).returncode == 0


class AuthnRequestCreateTest(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.idp = key("idp")
        saml.clear_metadata()
        self.write_idp_metadata()
        # The local service provider signs its requests.
        self.unsigned = local_sp("sp-unsigned.json", self.main.certificate)
        self.signed = local_sp(
            "sp-signed.json", self.main.certificate, authn_requests_signed=True
        )

    def write_idp_metadata(self, attributes="", endpoints=SSO_ENDPOINTS):
        role = idp_metadata_role(
            key_descriptor(self.idp.certificate, "signing"), attributes, endpoints
        )
        saml.write_metadata([], role=role)

    def create(self, params, descriptor=None):
        options = [
            "--descriptor",
            descriptor or self.unsigned,
            "--active-keys",
            key_directory(self.main.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        with Process(*options, entity=False) as process:
            return process.request("authn_request.create", {"idp": IDP, **params})

    def result(self, params, descriptor=None):
        response = self.create(params, descriptor)
        self.assertIn("result", response, response)
        self.assertEqual(
            schema.problems(
                response["result"], schema.result_schema("authn_request.create")
            ),
            [],
        )
        return response["result"]

    def verify_as_idp(self, method, params):
        """Sends the message to a process with the role idp, which has the metadata of the SP."""
        saml.write_metadata(
            [],
            entity_id=SP,
            role=sp_role(key_descriptor(self.main.certificate, "signing")),
        )
        descriptor = local_idp("peer-idp.json", self.idp.certificate)
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.idp.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        with Process(*options, entity=False) as process:
            return process.request(method, params)

    def test_redirect_with_no_signature(self):
        result = self.result({"relay_state": "state 1&2"})
        self.assertEqual(
            (result["binding"], result["destination"], result["form_field"]),
            ("redirect", "https://idp.example.org/sso", "SAMLRequest"),
        )
        self.assertRegex(result["id"], "^_[0-9a-f]{40}$")
        self.assertNotIn("encoded", result)
        document, parameters = inflate(result["query"])
        self.assertEqual(sorted(parameters), ["RelayState", "SAMLRequest"])
        self.assertEqual(urllib.parse.unquote(parameters["RelayState"]), "state 1&2")
        root = ElementTree.fromstring(document)
        self.assertEqual(root.tag, "{urn:oasis:names:tc:SAML:2.0:protocol}AuthnRequest")
        self.assertEqual(root.get("ID"), result["id"])
        self.assertEqual(root.get("Version"), "2.0")
        self.assertEqual(root.get("IssueInstant"), result["issue_instant"])
        self.assertEqual(root.get("Destination"), "https://idp.example.org/sso")
        self.assertEqual(
            root.get("AssertionConsumerServiceURL"), "https://sp.example.org/acs"
        )
        self.assertEqual(root.get("ProtocolBinding"), BINDING_POST)
        self.assertEqual(root.find("saml:Issuer", NAMESPACES).text, SP)
        self.assertIsNone(root.find("ds:Signature", NAMESPACES))

    def test_each_request_has_a_new_id(self):
        with Process() as process:
            ids = {
                process.request("authn_request.create", {"idp": IDP})["result"]["id"]
                for _ in range(20)
            }
        self.assertEqual(len(ids), 20)

    def test_signed_redirect(self):
        result = self.result({"relay_state": "abc"}, self.signed)
        document, parameters = inflate(result["query"])
        self.assertEqual(
            list(parameters), ["SAMLRequest", "RelayState", "SigAlg", "Signature"]
        )
        self.assertEqual(urllib.parse.unquote(parameters["SigAlg"]), saml.RSA_SHA256)
        # The XML of a redirect message has no signature.
        self.assertNotIn(b"Signature", document)
        signed_text = result["query"].rsplit("&Signature=", 1)[0].encode()
        signature = base64.b64decode(urllib.parse.unquote(parameters["Signature"]))
        self.assertTrue(openssl_verifies(self.main, signed_text, signature))
        self.assertFalse(openssl_verifies(self.main, signed_text + b"x", signature))
        # A process with the role idp verifies the query string.
        verified = self.verify_as_idp(
            "authn_request.decode",
            {"message": {"binding": "redirect", "query": result["query"]}},
        )
        self.assertEqual(verified["result"]["signed_request"]["id"], result["id"])
        self.assertEqual(verified["result"]["signed_request"]["relay_state"], "abc")
        self.assertNotIn("unsigned_request", verified["result"])
        self.assertEqual(verified["result"]["signatures"][0]["element"], "query")

    def test_signed_post(self):
        result = self.result({"binding": "post"}, self.signed)
        self.assertEqual(
            (result["binding"], result["destination"]),
            ("post", "https://idp.example.org/sso-post"),
        )
        self.assertNotIn("query", result)
        document = base64.b64decode(result["encoded"])
        root = ElementTree.fromstring(document)
        children = [child.tag.split("}")[1] for child in root]
        # The signature is after the issuer.
        self.assertEqual(children[:2], ["Issuer", "Signature"])
        certificate = root.find(
            "ds:Signature/ds:KeyInfo/ds:X509Data/ds:X509Certificate", NAMESPACES
        ).text
        self.assertEqual("".join(certificate.split()), self.main.certificate)
        # The xmlsec1 command of Debian verifies the signature, and not after a change.
        self.assertTrue(xmlsec1_verifies(self.main, document, "AuthnRequest"))
        self.assertFalse(
            xmlsec1_verifies(
                self.main, document.replace(b"sso-post", b"sso-evil"), "AuthnRequest"
            )
        )
        verified = self.verify_as_idp(
            "authn_request.decode",
            {"message": {"binding": "post", "encoded": result["encoded"]}},
        )
        self.assertEqual(verified["result"]["signed_request"]["id"], result["id"])
        self.assertEqual(
            [item["element"] for item in verified["result"]["signatures"]],
            [saml.AUTHN_REQUEST_NAME],
        )

    def test_ec_key(self):
        ec = key("ec", "ec:P-256")
        descriptor = local_sp("sp-ec.json", ec.certificate, authn_requests_signed=True)
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(ec.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        saml.write_metadata(
            [], entity_id=SP, role=sp_role(key_descriptor(ec.certificate, "signing"))
        )
        idp_file = local_idp("peer-idp.json", self.idp.certificate)
        idp_options = [
            "--descriptor",
            idp_file,
            "--active-keys",
            key_directory(self.idp.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        for binding, member in [("redirect", "query"), ("post", "encoded")]:
            with Process(*options, entity=False) as process:
                result = process.request(
                    "authn_request.create", {"idp": IDP, "binding": binding}
                )["result"]
            value = result["query"] if binding == "redirect" else result["encoded"]
            with Process(*idp_options, entity=False) as process:
                verified = process.request(
                    "authn_request.decode",
                    {"message": {"binding": binding, member: value}},
                )
            self.assertEqual(len(verified["result"]["signatures"]), 1, verified)
            self.assertIn(
                "ecdsa-sha256", verified["result"]["signatures"][0]["algorithm"]
            )

    def test_rsa_pss_signature(self):
        # The identity provider signs with RSA-PSS and its own rules verify both bindings.
        # The eIDAS cryptographic profile needs an RSA key of 3072 bits at least.
        self.write_idp_metadata(attributes=' WantAuthnRequestsSigned="true"')
        pss = key("pss", "rsa:3072")
        idp_file = local_idp("peer-idp.json", self.idp.certificate)
        idp_options = [
            "--descriptor",
            idp_file,
            "--active-keys",
            key_directory(self.idp.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        saml.write_metadata(
            [], entity_id=SP, role=sp_role(key_descriptor(pss.certificate, "signing"))
        )
        pss_descriptor = local_sp(
            "sp-pss.json", pss.certificate, authn_requests_signed=True
        )
        options = [
            "--descriptor",
            pss_descriptor,
            "--active-keys",
            key_directory(pss.path),
            "--metadata-dir",
            metadata_dir(),
            "--signature-rsa-padding",
            "pss",
        ]
        for binding, member in [("redirect", "query"), ("post", "encoded")]:
            with Process(*options, entity=False) as process:
                result = process.request(
                    "authn_request.create", {"idp": IDP, "binding": binding}
                )["result"]
            value = result["query"] if binding == "redirect" else result["encoded"]
            with Process(*idp_options, entity=False) as process:
                verified = process.request(
                    "authn_request.decode",
                    {"message": {"binding": binding, member: value}},
                )
            self.assertEqual(len(verified["result"]["signatures"]), 1, verified)
            self.assertEqual(
                verified["result"]["signatures"][0]["algorithm"],
                saml.RSA_PSS_SHA256,
            )
            if binding == "post":
                document = base64.b64decode(value).decode()
                self.assertTrue(saml.verify_pss(document, pss))

    def test_identity_provider_that_wants_signed_requests(self):
        self.write_idp_metadata(attributes=' WantAuthnRequestsSigned="true"')
        self.assertIn("&Signature=", self.result({})["query"])

    def test_binding_and_endpoint(self):
        only_post = f'<md:SingleSignOnService Binding="{BINDING_POST}" Location="https://idp.example.org/sso-post"/>'
        self.write_idp_metadata(endpoints=only_post)
        self.assertEqual(self.result({})["binding"], "post")
        response = self.create({"binding": "redirect"})
        self.assertEqual(
            (response["error"]["code"], response["error"]["data"]["cause"]),
            (-32004, "no_endpoint"),
        )
        check_error(self, self.create({"binding": "soap"}), -32602, "binding", 1)

    def test_endpoint_with_a_location_that_is_not_a_web_url(self):
        # The caller puts `destination` in a redirect or in the action of a form: metadata
        # with a different scheme there is invalid, also with a second endpoint that is
        # good. The process does not choose a different endpoint in its place.
        post = f'<md:SingleSignOnService Binding="{BINDING_POST}" Location="https://idp.example.org/sso-post"/>'
        for location in [
            "javascript:alert(1)",
            "data:text/html,x",
            "/sso",
            "ftp://idp.example.org/sso",
            "https://idp.example.org/s so",
            "https://idp.example.org/" + "a" * 2048,
        ]:
            with self.subTest(location=location):
                bad = f'<md:SingleSignOnService Binding="{BINDING_REDIRECT}" Location="{location}"/>'
                for endpoints in (bad, bad + post):
                    self.write_idp_metadata(endpoints=endpoints)
                    response = self.create({})
                    self.assertEqual(
                        (response["error"]["code"], response["error"]["data"]["cause"]),
                        (-32004, "invalid"),
                        response,
                    )
                    self.assertIn("Location", response["error"]["message"])

    def test_identity_provider_that_is_not_known(self):
        saml.clear_metadata()
        response = self.create({})
        self.assertEqual(
            (response["error"]["code"], response["error"]["data"]["cause"]),
            (-32004, "missing"),
        )
        self.assertEqual(
            response["error"]["data"]["path"], saml.metadata_file_path(IDP)
        )

    def test_comparison_that_a_response_has_no_check_for_is_refused(self):
        # SAML also has `maximum` and `better`. response.verify has no check of a
        # response for them, so the process does not ask an identity provider for them.
        for word in ("maximum", "better", "Exact"):
            with self.subTest(word=word):
                context = {"comparison": word, "class_refs": ["urn:a"]}
                response = self.create(
                    {"options": {"requested_authn_context": context}}
                )
                check_error(self, response, -32602, "comparison", 1)
        for word in ("exact", "minimum"):
            with self.subTest(word=word):
                context = {"comparison": word, "class_refs": ["urn:a"]}
                self.result({"options": {"requested_authn_context": context}})

    def test_options(self):
        options = {
            "force_authn": True,
            "is_passive": False,
            "provider_name": "Example",
            "attribute_consuming_service_index": 3,
            "name_id_policy": {"format": saml.PERSISTENT, "allow_create": True},
            "requested_authn_context": {
                "comparison": "minimum",
                "class_refs": ["urn:a", "urn:b"],
            },
            "scoping": {
                "proxy_count": 2,
                "idp_list": [{"provider_id": "https://up.example.org", "name": "Up"}],
                "requester_ids": ["https://first.example.org/sp"],
            },
            "subject_name_id": {"value": "alice", "format": saml.PERSISTENT},
            "extensions": [
                {
                    "namespace": "urn:example",
                    "name": "Hint",
                    "attributes": [
                        {"namespace": "", "name": "a", "value": "1"},
                        {"namespace": "urn:other", "name": "b", "value": "2"},
                    ],
                    "children": ["text", {"namespace": "", "name": "plain"}],
                }
            ],
        }
        result = self.result({"binding": "post", "options": options})
        document = base64.b64decode(result["encoded"])
        root = ElementTree.fromstring(document)
        self.assertEqual(
            (root.get("ForceAuthn"), root.get("IsPassive"), root.get("ProviderName")),
            ("true", "false", "Example"),
        )
        self.assertEqual(root.get("AttributeConsumingServiceIndex"), "3")
        # The order of the children is that of the SAML schema.
        self.assertEqual(
            [child.tag.split("}")[1] for child in root],
            [
                "Issuer",
                "Extensions",
                "Subject",
                "NameIDPolicy",
                "RequestedAuthnContext",
                "Scoping",
            ],
        )
        hint = root.find("samlp:Extensions/{urn:example}Hint", NAMESPACES)
        self.assertEqual(
            (hint.get("a"), hint.get("{urn:other}b"), hint.text), ("1", "2", "text")
        )
        self.assertIsNotNone(hint.find("plain"))
        # A process with the role idp reads the same values.
        verified = self.verify_as_idp(
            "authn_request.decode",
            {"message": {"binding": "post", "encoded": result["encoded"]}},
        )["result"]
        # The request has no signature: it has the unsigned shape.
        self.assertNotIn("signed_request", verified)
        request = verified["unsigned_request"]
        self.assertEqual(request["name_id_policy"], options["name_id_policy"])
        self.assertEqual(
            request["requested_authn_context"],
            {
                "comparison": "minimum",
                "class_refs": ["urn:a", "urn:b"],
                "decl_refs": [],
            },
        )
        self.assertEqual(request["scoping"], options["scoping"])
        # The unsigned shape has no identity field. The Subject is in the XML, and a
        # signed request would give it in `signed_request`.
        self.assertNotIn("subject_name_id", request)
        subject = root.find("saml:Subject/saml:NameID", NAMESPACES)
        self.assertEqual(subject.text, options["subject_name_id"]["value"])
        self.assertEqual(
            (request["force_authn"], request["is_passive"], request["provider_name"]),
            (True, False, "Example"),
        )
        self.assertEqual(request["extensions"][0]["name"], "Hint")

    def test_a_value_of_the_caller_cannot_become_markup(self):
        evil = '"><evil xmlns="urn:evil"/><x a="'
        result = self.result(
            {
                "binding": "post",
                "options": {
                    "provider_name": evil,
                    "subject_name_id": {"value": "</saml:NameID><evil/>&amp;"},
                },
            }
        )
        document = base64.b64decode(result["encoded"])
        root = ElementTree.fromstring(document)
        self.assertEqual(root.get("ProviderName"), evil)
        self.assertEqual(
            root.find("saml:Subject/saml:NameID", NAMESPACES).text,
            "</saml:NameID><evil/>&amp;",
        )
        self.assertEqual(
            [child.tag.split("}")[1] for child in root], ["Issuer", "Subject"]
        )

    def test_values_that_are_refused(self):
        check_error(
            self, self.create({"relay_state": "x" * 81}), -32602, "out_of_range", 1
        )
        self.assertIn("result", self.create({"relay_state": "x" * 80}))
        check_error(
            self,
            self.create({"options": {"provider_name": "a\u0001b"}}),
            -32602,
            "xml_character",
            1,
        )
        check_error(
            self, self.create({"options": {"other": 1}}), -32602, "unknown_parameter", 1
        )
        check_error(
            self,
            self.create({"options": {"attribute_consuming_service_index": 65536}}),
            -32602,
            "out_of_range",
            1,
        )
        check_error(
            self,
            self.create({"options": {"provider_name": "x" * 2049}}),
            -32602,
            "out_of_range",
            1,
        )
        check_error(
            self,
            self.create({"options": {"force_authn": "yes"}}),
            -32602,
            "wrong_type",
            1,
        )
        check_error(
            self,
            self.create({"options": {"assertion_consumer_service_index": 9}}),
            -32602,
            "assertion_consumer_service",
            1,
        )
        check_error(
            self,
            self.create({"options": {"requested_authn_context": {}}}),
            -32602,
            "requested_authn_context",
            1,
        )
        check_error(
            self,
            self.create({"options": {"name_id_policy": {"other": 1}}}),
            -32602,
            "unknown_parameter",
            1,
        )
        for element in [
            {"namespace": "http://www.w3.org/2000/09/xmldsig#", "name": "Signature"},
            {"namespace": "http://www.w3.org/2001/04/xmlenc#", "name": "EncryptedData"},
            {"namespace": "urn:x", "name": "a b"},
            {"namespace": "urn:x", "name": "1a"},
            {"namespace": "urn:x", "name": "a:b"},
            {
                "namespace": "urn:x",
                "name": "a",
                "attributes": [{"namespace": "", "name": "xmlns", "value": "urn:evil"}],
            },
            {"namespace": "http://www.w3.org/2000/xmlns/", "name": "a"},
            {"namespace": "urn:" + "u" * 3000, "name": "a"},
            {
                "namespace": "urn:x",
                "name": "a",
                "attributes": [
                    {
                        "namespace": "http://www.w3.org/2000/xmlns/",
                        "name": "p",
                        "value": "urn:evil",
                    }
                ],
            },
            {
                "namespace": "urn:x",
                "name": "a",
                "children": [
                    {
                        "namespace": "http://www.w3.org/2000/09/xmldsig#",
                        "name": "Signature",
                    }
                ],
            },
            "text",
        ]:
            check_error(
                self,
                self.create({"options": {"extensions": [element]}}),
                -32602,
                "element",
                1,
            )
        # An attribute needs its namespace, "" for none, as a result gives it.
        element = {
            "namespace": "urn:x",
            "name": "a",
            "attributes": [{"name": "b", "value": "1"}],
        }
        check_error(
            self,
            self.create({"options": {"extensions": [element]}}),
            -32602,
            "missing_parameter",
            1,
        )

    def test_element_members(self):
        for element, detail in [
            ({"name": "a"}, "missing_parameter"),
            ({"namespace": "urn:x"}, "missing_parameter"),
            (
                {
                    "namespace": "urn:x",
                    "name": "a",
                    "attributes": [{"name": "b", "value": "1"}],
                },
                "missing_parameter",
            ),
            (
                {
                    "namespace": "urn:x",
                    "name": "a",
                    "attributes": [{"namespace": "", "value": "1"}],
                },
                "missing_parameter",
            ),
            (
                {
                    "namespace": "urn:x",
                    "name": "a",
                    "attributes": [{"namespace": "", "name": "b"}],
                },
                "missing_parameter",
            ),
            (
                {
                    "namespace": "urn:x",
                    "name": "a",
                    "children": [{"namespace": "urn:x"}],
                },
                "missing_parameter",
            ),
            ({"namespace": "urn:x", "name": "a", "other": 1}, "unknown_parameter"),
            (
                {
                    "namespace": "urn:x",
                    "name": "a",
                    "attributes": [
                        {"namespace": "", "name": "b", "value": "1", "other": 1}
                    ],
                },
                "unknown_parameter",
            ),
            (
                {
                    "namespace": "urn:x",
                    "name": "a",
                    "children": [{"namespace": "urn:x", "name": "b", "other": 1}],
                },
                "unknown_parameter",
            ),
            ({"namespace": "urn:x", "name": ""}, "out_of_range"),
            (
                {
                    "namespace": "urn:x",
                    "name": "a",
                    "attributes": [{"namespace": "", "name": "", "value": "1"}],
                },
                "out_of_range",
            ),
        ]:
            with self.subTest(element=element):
                check_error(
                    self,
                    self.create({"options": {"extensions": [element]}}),
                    -32602,
                    detail,
                    1,
                )

    def test_duplicate_element_members(self):
        # A JSON object can name a member two times. Python dictionaries cannot, so the
        # request is sent as text.
        options = [
            "--descriptor",
            self.unsigned,
            "--active-keys",
            key_directory(self.main.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        cases = [
            (
                {"extensions": [{"namespace": "urn:x", "name": "a"}]},
                '"name": "a"',
                '"name": "a", "name": "b"',
            ),
            (
                {"extensions": [{"namespace": "urn:x", "name": "a"}]},
                '"namespace": "urn:x"',
                '"namespace": "urn:x", "namespace": "urn:y"',
            ),
            (
                {
                    "extensions": [
                        {
                            "namespace": "urn:x",
                            "name": "a",
                            "attributes": [
                                {"namespace": "", "name": "b", "value": "1"}
                            ],
                        }
                    ]
                },
                '"name": "b"',
                '"name": "b", "name": "c"',
            ),
            (
                {
                    "extensions": [
                        {
                            "namespace": "urn:x",
                            "name": "a",
                            "attributes": [
                                {"namespace": "", "name": "b", "value": "1"}
                            ],
                        }
                    ]
                },
                '"namespace": ""',
                '"namespace": "", "namespace": "urn:y"',
            ),
            (
                {
                    "extensions": [
                        {
                            "namespace": "urn:x",
                            "name": "a",
                            "attributes": [
                                {"namespace": "", "name": "b", "value": "1"}
                            ],
                        }
                    ]
                },
                '"value": "1"',
                '"value": "1", "value": "2"',
            ),
            (
                {
                    "extensions": [
                        {
                            "namespace": "urn:x",
                            "name": "a",
                            "children": [{"namespace": "urn:x", "name": "b"}],
                        }
                    ]
                },
                '"name": "b"',
                '"name": "b", "name": "c"',
            ),
        ]
        with Process(*options, entity=False) as process:
            for options_value, old, new in cases:
                with self.subTest(options=options_value):
                    line = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "authn_request.create",
                            "params": {"idp": IDP, "options": options_value},
                        }
                    )
                    self.assertIn(old, line)
                    line = line.replace(old, new, 1).encode()
                    check_error(
                        self, process.exchange(line), -32602, "unknown_parameter", 1
                    )

    def test_method_is_for_a_service_provider(self):
        descriptor = descriptor_file(
            "idp-local.json",
            idp_descriptor(
                [signing_and_encryption_key(self.main.certificate)],
                entity_id="https://idp2.example.org/idp",
            ),
        )
        with Process(
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--metadata-dir",
            metadata_dir(),
            entity=False,
        ) as process:
            check_error(
                self,
                process.request("authn_request.create", {"idp": IDP}),
                -32601,
                "method_not_found",
                1,
            )

    def eidas_member(self, **changes):
        value = {
            "sp_type": "public",
            "requested_attributes": [
                {
                    "name": (
                        "http://eidas.europa.eu/attributes/naturalperson/"
                        "PersonIdentifier"
                    ),
                    "is_required": True,
                }
            ],
        }
        value.update(changes)
        return {"options": {"eidas": value}}

    def test_eidas_member_is_decoded(self):
        # The decode accepts the shape. The XML builder is the next step and refuses it
        # for now, so a caller never gets a message without its requested attributes.
        check_error(self, self.create(self.eidas_member()), -32602, "eidas", 1)

    def test_eidas_member_shape_is_refused(self):
        cases = [
            (
                {
                    "options": {
                        "eidas": {
                            "requested_attributes": [
                                {"name": "x", "is_required": True}
                            ],
                            "other": 1,
                        }
                    }
                },
                "unknown_parameter",
            ),
            (self.eidas_member(sp_type="other"), "sp_type"),
            ({"options": {"eidas": {}}}, "requested_attributes"),
            (self.eidas_member(requested_attributes=[]), "requested_attributes"),
            (self.eidas_member(requested_attributes=["x"]), "requested_attributes"),
            (
                self.eidas_member(requested_attributes=[{"is_required": True}]),
                "missing_parameter",
            ),
            (
                self.eidas_member(requested_attributes=[{"name": "x"}]),
                "is_required",
            ),
            (
                self.eidas_member(
                    requested_attributes=[
                        {"name": "x", "is_required": True},
                        {"name": "x", "is_required": True},
                    ]
                ),
                "requested_attributes",
            ),
        ]
        for params, detail in cases:
            check_error(self, self.create(params), -32602, detail, 1)


if __name__ == "__main__":
    unittest.main()


class IdpTestCase(unittest.TestCase):
    """A local identity provider with the key "main", and a service provider with the key "sp"."""

    def setUp(self):
        self.main = key("main")
        self.sp = key("sp")
        saml.clear_metadata()
        self.write_sp_metadata()
        # The metadata of the identity provider, for the process with the role sp.
        saml.write_metadata([self.main])
        idp = idp_descriptor(
            [signing_and_encryption_key(self.main.certificate)],
            entity_id=IDP,
            single_logout_services=[
                {"binding": "redirect", "location": "https://idp.example.org/slo"},
                {"binding": "post", "location": "https://idp.example.org/slo-post"},
            ],
        )
        descriptor = descriptor_file("create-idp.json", idp)
        self.idp_options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        self.sp_options = [
            "--descriptor",
            local_sp("create-sp.json", self.sp.certificate),
            "--active-keys",
            key_directory(self.sp.path),
            "--metadata-dir",
            metadata_dir(),
        ]

    def write_sp_metadata(self, keys=None, attributes=""):
        if keys is None:
            keys = key_descriptor(self.sp.certificate)
        endpoints = (
            f'<md:SingleLogoutService Binding="{BINDING_REDIRECT}" Location="https://sp.example.org/slo"/>'
            f'<md:AssertionConsumerService Binding="{BINDING_POST}" Location="https://sp.example.org/acs" index="0" isDefault="true"/>'
            f'<md:AssertionConsumerService Binding="{BINDING_POST}" Location="https://sp.example.org/acs2" index="1"/>'
        )
        saml.write_metadata([], entity_id=SP, role=sp_role(keys, attributes, endpoints))

    def as_idp(self, method, params, *options):
        with Process(*self.idp_options, *options, entity=False) as process:
            return process.request(method, params)

    def as_sp(self, method, params, *options):
        with Process(*self.sp_options, *options, entity=False) as process:
            return process.request(method, params)


ASSERTION = {
    "subject": {
        "name_id": {
            "value": "u7x2k",
            "format": saml.PERSISTENT,
            "sp_name_qualifier": SP,
        }
    },
    "authn_statements": [
        {
            "authn_instant": "2026-12-01T09:59:58Z",
            "context": {
                "class_ref": saml.PASSWORD,
                "authenticating_authorities": ["https://up.example.org/idp"],
            },
        }
    ],
    "attributes": [
        {
            "name": "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "friendly_name": "eduPersonPrincipalName",
            "values": ["alice@example.edu"],
        },
        {
            "name": "typed",
            "values": [
                {
                    "type": {
                        "namespace": "http://www.w3.org/2001/XMLSchema",
                        "name": "integer",
                    },
                    "text": "42",
                },
                None,
                "a < b & c",
            ],
        },
        {
            "name": "urn:oid:1.3.6.1.4.1.5923.1.1.1.10",
            "values": [{"name_id": {"value": "tid", "format": saml.PERSISTENT}}],
        },
    ],
}


class ResponseCreateTest(IdpTestCase):
    def create(self, params, *options):
        return self.as_idp(
            "response.create",
            {"sp": SP, "in_response_to": "_request1", **params},
            *options,
        )

    def result(self, params, *options):
        response = self.create(params, *options)
        self.assertIn("result", response, response)
        self.assertEqual(
            schema.problems(
                response["result"], schema.result_schema("response.create")
            ),
            [],
        )
        return response["result"]

    def verify(self, result, *options, request_id="_request1"):
        """A process with the role sp verifies the response that the identity provider made."""
        return self.as_sp(
            "response.verify",
            {
                "message": {"binding": "post", "encoded": result["encoded"]},
                "require": (
                    {"mode": "unsolicited", "recipient": ACS}
                    if request_id is None
                    else {
                        "mode": "solicited",
                        "request_id": request_id,
                        "issuer": IDP,
                        "recipient": ACS,
                    }
                ),
            },
            *options,
        )

    def test_encrypted_assertion_decrypts_out_of_the_message(self):
        # A service provider can decrypt the xenc:EncryptedData with no ancestor: the
        # plaintext declares each prefix that it uses, and the signature of the assertion
        # verifies in the decrypted document.
        result = self.result({"assertions": [ASSERTION]})
        root = ElementTree.fromstring(base64.b64decode(result["encoded"]))
        data = root.find(
            "{urn:oasis:names:tc:SAML:2.0:assertion}EncryptedAssertion/"
            "{http://www.w3.org/2001/04/xmlenc#}EncryptedData"
        )
        self.assertIsNotNone(data)
        path = os.path.join(DIRECTORY, "encrypted-data.xml")
        with open(path, "wb") as file:
            file.write(ElementTree.tostring(data))
        decrypted = subprocess.run(
            ["xmlsec1", "--decrypt", "--privkey-pem", self.sp.path, path],
            capture_output=True,
            check=False,
        )
        self.assertEqual(decrypted.returncode, 0, decrypted.stderr)
        assertion = ElementTree.fromstring(decrypted.stdout)
        self.assertEqual(
            assertion.tag, "{urn:oasis:names:tc:SAML:2.0:assertion}Assertion"
        )
        path = os.path.join(DIRECTORY, "decrypted-assertion.xml")
        with open(path, "wb") as file:
            file.write(decrypted.stdout)
        command = [
            "xmlsec1",
            "--verify",
            "--pubkey-cert-pem",
            self.main.path.replace(".key", ".crt"),
            "--id-attr:ID",
            "urn:oasis:names:tc:SAML:2.0:assertion:Assertion",
            "--node-id",
            assertion.get("ID"),
            path,
        ]
        verified = subprocess.run(command, capture_output=True, check=False)
        self.assertEqual(verified.returncode, 0, verified.stderr)

    def test_signed_and_encrypted_response(self):
        result = self.result({"assertions": [ASSERTION]})
        self.assertEqual(
            (result["binding"], result["destination"], result["form_field"]),
            ("post", "https://sp.example.org/acs", "SAMLResponse"),
        )
        self.assertEqual(len(result["assertion_ids"]), 1)
        self.assertTrue(result["encrypted"])
        document = base64.b64decode(result["encoded"])
        # The metadata of the service provider has an encryption certificate: the assertion
        # is encrypted, and its content is not in the message.
        self.assertNotIn(b"alice@example.edu", document)
        self.assertNotIn(b"u7x2k", document)
        root = ElementTree.fromstring(document)
        self.assertEqual(
            [child.tag.split("}")[1] for child in root],
            ["Issuer", "Signature", "Status", "EncryptedAssertion"],
        )
        self.assertTrue(xmlsec1_verifies(self.main, document, "Response"))

        verified = self.verify(result)
        self.assertIn("result", verified, verified)
        self.assertEqual(
            schema.problems(
                verified["result"], schema.result_schema("response.verify")
            ),
            [],
        )
        content = verified["result"]
        self.assertEqual(
            (
                content["signed_response"]["id"],
                content["signed_response"]["issuer"],
                content["signed_response"]["in_response_to"],
            ),
            (result["id"], IDP, "_request1"),
        )
        self.assertNotIn("unsigned", content)
        self.assertEqual(
            sorted(item["element"] for item in content["signatures"]),
            [saml.ASSERTION_NAME, saml.RESPONSE_NAME],
        )
        assertion = content["assertions"][0]
        self.assertEqual(
            (assertion["id"], assertion["covered_by"], assertion["encrypted"]),
            (result["assertion_ids"][0], "own_signature", True),
        )
        self.assertEqual(
            assertion["subject"]["name_id"], ASSERTION["subject"]["name_id"]
        )
        self.assertEqual(assertion["conditions"]["audiences"], [[SP]])
        self.assertEqual(
            assertion["subject"]["confirmation"]["recipient"],
            "https://sp.example.org/acs",
        )
        self.assertEqual(
            assertion["authn_statements"][0]["context"],
            ASSERTION["authn_statements"][0]["context"],
        )
        # The attributes that the service provider reads are those of the request.
        self.assertEqual(assertion["attributes"], ASSERTION["attributes"])

    def test_response_with_no_encryption(self):
        result = self.result(
            {"assertions": [ASSERTION]}, "--response-encryption", "never"
        )
        self.assertFalse(result["encrypted"])
        document = base64.b64decode(result["encoded"])
        self.assertIn(b"alice@example.edu", document)
        root = ElementTree.fromstring(document)
        self.assertEqual(
            [child.tag.split("}")[1] for child in root],
            ["Issuer", "Signature", "Status", "Assertion"],
        )
        assertion = root.find("saml:Assertion", NAMESPACES)
        self.assertEqual(
            [child.tag.split("}")[1] for child in assertion],
            [
                "Issuer",
                "Signature",
                "Subject",
                "Conditions",
                "AuthnStatement",
                "AttributeStatement",
            ],
        )
        self.assertIn("result", self.verify(result))

    def test_typed_value_uses_the_prefix_xs(self):
        # pysaml2 keeps xsi:type when it writes an attribute value again, but it declares
        # only the prefix "xs" for the namespace of XML Schema.
        result = self.result(
            {"assertions": [ASSERTION]}, "--response-encryption", "never"
        )
        document = base64.b64decode(result["encoded"])
        self.assertIn(b'xmlns:xs="http://www.w3.org/2001/XMLSchema"', document)
        self.assertIn(b'xsi:type="xs:integer"', document)
        # The signature covers the declaration of "xs", which only the value uses.
        self.assertIn(b'PrefixList="xs"', document)

    def test_what_is_signed(self):
        for setting, names in [
            ("both", [saml.ASSERTION_NAME, saml.RESPONSE_NAME]),
            ("assertions", [saml.ASSERTION_NAME]),
        ]:
            result = self.result(
                {"assertions": [ASSERTION]},
                "--response-signing",
                setting,
                "--response-encryption",
                "never",
            )
            verified = self.verify(result)
            self.assertEqual(
                sorted(item["element"] for item in verified["result"]["signatures"]),
                names,
            )

    def test_success_response_needs_an_authn_statement(self):
        without = {**ASSERTION, "authn_statements": []}
        response = self.create(
            {"assertions": [without]}, "--response-encryption", "never"
        )
        check_error(self, response, -32602, "authn_statement", 1)
        # One AuthnStatement in the set is enough; another assertion can omit it.
        result = self.result(
            {"assertions": [ASSERTION, without]}, "--response-encryption", "never"
        )
        self.assertIn("encoded", result)

    def test_encryption_settings(self):
        for algorithm in ["aes256-gcm", "aes128-gcm", "aes256-cbc", "aes128-cbc"]:
            result = self.result(
                {"assertions": [ASSERTION]},
                "--response-encryption-algorithm",
                algorithm,
            )
            self.assertIn(algorithm.encode(), base64.b64decode(result["encoded"]))
            verified = self.verify(result)
            self.assertEqual(
                verified["result"]["assertions"][0]["encrypted"], True, algorithm
            )
        # A service provider with no encryption certificate.
        self.write_sp_metadata(keys=key_descriptor(self.sp.certificate, "signing"))
        result = self.result({"assertions": [ASSERTION]})
        self.assertFalse(result["encrypted"])
        self.assertIn(b"alice@example.edu", base64.b64decode(result["encoded"]))
        response = self.create(
            {"assertions": [ASSERTION]}, "--response-encryption", "required"
        )
        self.assertEqual(response["error"]["data"]["cause"], "no_certificate")

    def test_rsa_pss_signing(self):
        # The eIDAS cryptographic profile needs an RSA key of 3072 bits at least.
        pss = key("pss", "rsa:3072")
        descriptor = local_idp("create-idp-pss.json", pss.certificate)
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(pss.path),
            "--metadata-dir",
            metadata_dir(),
            "--signature-rsa-padding",
            "pss",
            "--response-encryption",
            "never",
        ]
        saml.write_metadata([pss])
        with Process(*options, entity=False) as process:
            result = process.request(
                "response.create",
                {"sp": SP, "in_response_to": "_request1", "assertions": [ASSERTION]},
            )["result"]
        document = base64.b64decode(result["encoded"]).decode()
        self.assertIn(saml.RSA_PSS_SHA256, document)
        self.assertTrue(saml.verify_pss(document, pss))
        verified = self.verify(result)
        self.assertEqual(
            verified["result"]["signatures"][0]["algorithm"], saml.RSA_PSS_SHA256
        )

    def test_rsa_oaep_sha256_key_transport(self):
        # The eIDAS key transport needs an RSA encryption key of 3072 bits at least.
        encryption = key("sp-encryption-3072", "rsa:3072")
        self.write_sp_metadata(
            keys=key_descriptor(encryption.certificate, "encryption")
        )
        result = self.result(
            {"assertions": [ASSERTION]},
            "--response-key-transport",
            "rsa-oaep-sha256",
            "--response-encryption-algorithm",
            "aes128-gcm",
            "--response-signing",
            "assertions",
        )
        document = base64.b64decode(result["encoded"]).decode()
        self.assertIn(saml.RSA_OAEP_SHA256, document)
        self.assertIn(saml.SHA256, document)
        self.assertIn(saml.MGF1_SHA256, document)
        # The openssl command unwraps the session key, independently of xmlsec. The content
        # is AES-GCM and the process verifies it.
        self.assertEqual(len(saml.oaep_sha256_unwrap(document, encryption)), 16)
        # A process with the encryption key verifies the response as the service provider.
        descriptor = local_sp("create-sp-encryption.json", encryption.certificate)
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(encryption.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        with Process(*options, entity=False) as process:
            verified = process.request(
                "response.verify",
                {
                    "message": {"binding": "post", "encoded": result["encoded"]},
                    "require": {
                        "mode": "solicited",
                        "request_id": "_request1",
                        "issuer": IDP,
                        "recipient": ACS,
                    },
                },
            )
        self.assertIn("result", verified, verified)
        self.assertEqual(verified["result"]["assertions"][0]["encrypted"], True)

        # Incoming eIDAS RSA-OAEP also requires AES-GCM content. The response is unsigned
        # at the root, so a changed content algorithm leaves no verified assertion.
        changed = document.replace(
            "http://www.w3.org/2009/xmlenc11#aes128-gcm", saml.AES128_CBC
        )
        self.assertNotEqual(changed, document)
        request = {
            "message": {
                "binding": "post",
                "encoded": base64.b64encode(changed.encode()).decode(),
            },
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with Process(*options, entity=False) as process:
            out = process.request("response.verify", request)
        check_error(self, out, -32003, "not_signed", 1)

    def test_rsa_oaep_sha256_needs_a_3072_bit_certificate(self):
        # The default service provider has a 2048-bit encryption certificate. The process
        # refuses to send the assertion unencrypted with the eIDAS key transport.
        response = self.create(
            {"assertions": [ASSERTION]}, "--response-key-transport", "rsa-oaep-sha256"
        )
        self.assertEqual(response["error"]["data"]["cause"], "no_certificate")

    def test_ecdh_es_key_transport(self):
        # The eIDAS key agreement: ECDH-ES with ConcatKDF-SHA256 and AES-GCM content, for
        # an elliptic curve certificate of 256 bits at least.
        encryption = key("sp-ecdh-p256", "ec:P-256")
        self.write_sp_metadata(
            keys=key_descriptor(encryption.certificate, "encryption")
        )
        result = self.result(
            {"assertions": [ASSERTION]},
            "--response-key-transport",
            "ecdh-es",
            "--response-encryption-algorithm",
            "aes128-gcm",
            "--response-signing",
            "assertions",
        )
        document = base64.b64decode(result["encoded"]).decode()
        for text in [saml.ECDH_ES, saml.CONCAT_KDF, saml.KW_AES128, saml.SHA256]:
            self.assertIn(text, document)
        # The openssl command agrees the key and unwraps the session key, independently of
        # the libraries of saml-glovebox.
        self.assertEqual(len(saml.ecdh_unwrap(document, encryption)), 16)

        descriptor = local_sp("create-sp-ecdh.json", encryption.certificate)
        options = [
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(encryption.path),
            "--metadata-dir",
            metadata_dir(),
        ]
        request = {
            "message": {"binding": "post", "encoded": result["encoded"]},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with Process(*options, entity=False) as process:
            verified = process.request("response.verify", request)
        self.assertIn("result", verified, verified)
        self.assertEqual(verified["result"]["assertions"][0]["encrypted"], True)

        # A changed agreement is refused: the process does not derive a key for it.
        kdf_digest = re.compile(
            r'(<[^>]*ConcatKDFParams[^>]*>.*?<[^>]*DigestMethod[^>]*Algorithm=")[^"]*(")',
            re.S,
        )
        nonce = '<KA-Nonce xmlns="http://www.w3.org/2001/04/xmlenc#">AAAA</KA-Nonce>'
        changed = [
            kdf_digest.sub(r"\1http://www.w3.org/2000/09/xmldsig#sha1\2", document),
            document.replace(saml.KW_AES128, saml.KW_AES256),
            document.replace(
                "http://www.w3.org/2009/xmlenc11#aes128-gcm", saml.AES128_CBC
            ),
            document.replace(
                'Algorithm="' + saml.ECDH_ES + '"',
                'Algorithm="http://www.w3.org/2009/xmlenc11#ECDH-XX"',
            ),
            document.replace(
                'URI="urn:oid:1.2.840.10045.3.1.7"', 'URI="urn:oid:1.2.3.4"'
            ),
            document.replace(
                'Algorithm="' + saml.ECDH_ES + '"',
                'Algorithm="' + saml.ECDH_ES + '">' + nonce,
                1,
            ),
        ]
        for changed_document in changed:
            self.assertNotEqual(changed_document, document)
            request["message"]["encoded"] = base64.b64encode(
                changed_document.encode()
            ).decode()
            with Process(*options, entity=False) as process:
                answer = process.request("response.verify", request)
            check_error(self, answer, -32003, "not_signed", 1)

    def test_ecdh_es_curves_and_aes256(self):
        # Each NIST curve of the eIDAS profile, with AES-256-GCM content and KW-AES-256.
        for index, curve in enumerate(["P-256", "P-384", "P-521"]):
            encryption = key(f"sp-ecdh-{index}", f"ec:{curve}")
            self.write_sp_metadata(
                keys=key_descriptor(encryption.certificate, "encryption")
            )
            result = self.result(
                {"assertions": [ASSERTION]},
                "--response-key-transport",
                "ecdh-es",
                "--response-encryption-algorithm",
                "aes256-gcm",
                "--response-signing",
                "assertions",
            )
            document = base64.b64decode(result["encoded"]).decode()
            self.assertIn(saml.KW_AES256, document)
            self.assertEqual(len(saml.ecdh_unwrap(document, encryption)), 32)
            descriptor = local_sp(
                f"create-sp-ecdh-{index}.json", encryption.certificate
            )
            options = [
                "--descriptor",
                descriptor,
                "--active-keys",
                key_directory(encryption.path),
                "--metadata-dir",
                metadata_dir(),
            ]
            with Process(*options, entity=False) as process:
                verified = process.request(
                    "response.verify",
                    {
                        "message": {
                            "binding": "post",
                            "encoded": result["encoded"],
                        },
                        "require": {
                            "mode": "solicited",
                            "request_id": "_request1",
                            "issuer": IDP,
                            "recipient": ACS,
                        },
                    },
                )
            self.assertIn("result", verified, (curve, verified))

    def test_ecdh_es_needs_an_ec_certificate(self):
        # The default service provider has an RSA encryption certificate.
        response = self.create(
            {"assertions": [ASSERTION]},
            "--response-key-transport",
            "ecdh-es",
            "--response-encryption-algorithm",
            "aes128-gcm",
        )
        self.assertEqual(response["error"]["data"]["cause"], "no_certificate")

    def test_encryption_certificates_over_the_limit_are_ignored(self):
        # Only the second encryption certificate has an EC key. With the limit 1 the process
        # does not use it.
        encryption = key("sp-ecdh-limit", "ec:P-256")
        self.write_sp_metadata(
            keys=key_descriptor(self.sp.certificate, "encryption")
            + key_descriptor(encryption.certificate, "encryption")
        )
        options = [
            "--response-key-transport",
            "ecdh-es",
            "--response-encryption-algorithm",
            "aes128-gcm",
        ]
        for limit, ignored in [("2", []), ("1", [1])]:
            with self.subTest(limit=limit):
                process = Process(
                    *self.idp_options,
                    *options,
                    "--limits-certificates",
                    limit,
                    entity=False,
                )
                response = process.request(
                    "response.create",
                    {"sp": SP, "in_response_to": "_r1", "assertions": [ASSERTION]},
                )
                if ignored:
                    self.assertEqual(
                        response["error"]["data"]["cause"], "no_certificate"
                    )
                else:
                    self.assertTrue(response["result"]["encrypted"])
                lines = [
                    line
                    for line in process.log_lines()
                    if line["event"] == "certificates_ignored"
                ]
                self.assertEqual([line["certificates"] for line in lines], ignored)
                self.assertEqual({line["entity"] for line in lines} - {SP}, set())

    def test_a_certificate_can_lose_one_of_its_two_uses(self):
        # The second certificate is over the limit for signing, and not for encryption.
        self.write_sp_metadata(
            keys=key_descriptor(self.main.certificate, "signing")
            + key_descriptor(self.sp.certificate)
        )
        result = self.result({"assertions": [ASSERTION]}, "--limits-certificates", "1")
        self.assertTrue(result["encrypted"])
        self.assertIn("result", self.verify(result))

    def test_destination_must_be_in_the_metadata(self):
        self.assertEqual(
            self.result(
                {
                    "destination": "https://sp.example.org/acs2",
                    "assertions": [ASSERTION],
                }
            )["destination"],
            "https://sp.example.org/acs2",
        )
        for destination in [
            "https://evil.example.org/acs",
            "https://sp.example.org/slo",
            "https://sp.example.org/acs/",
        ]:
            response = self.create(
                {"destination": destination, "assertions": [ASSERTION]}
            )
            self.assertEqual(
                (response["error"]["code"], response["error"]["data"]["cause"]),
                (-32004, "no_endpoint"),
            )

    def test_assertion_is_for_the_service_provider(self):
        other = "https://other.example.org/sp"
        acs2 = "https://sp.example.org/acs2"

        def addressed(audiences=None, recipient=None):
            assertion = copy.deepcopy(ASSERTION)
            if audiences is not None:
                assertion.setdefault("conditions", {})["audiences"] = audiences
            if recipient is not None:
                confirmation = assertion["subject"].setdefault("confirmation", {})
                confirmation["recipient"] = recipient
            return assertion

        for name, assertion, detail in [
            ("a different audience", addressed(audiences=[[other]]), "audiences"),
            (
                "a second restriction without the service provider",
                addressed(audiences=[[SP, other], [other]]),
                "audiences",
            ),
            (
                "a recipient of a different entity",
                addressed(recipient="https://other.example.org/acs"),
                "recipient",
            ),
            (
                "an endpoint that is not an assertion consumer service",
                addressed(recipient="https://sp.example.org/slo"),
                "recipient",
            ),
        ]:
            with self.subTest(name=name):
                response = self.create({"assertions": [assertion]})
                check_error(self, response, -32602, detail, 1)
        # The rule is for each assertion, and not only for the first one.
        response = self.create(
            {"assertions": [ASSERTION, addressed(audiences=[[other]])]}
        )
        check_error(self, response, -32602, "audiences", 1)
        result = self.result(
            {"assertions": [addressed([[SP, other], [SP]], acs2)]},
            "--response-encryption",
            "never",
        )
        document = base64.b64decode(result["encoded"])
        self.assertIn(f'Recipient="{acs2}"'.encode(), document)

    def test_error_response_is_signed_with_the_assertions_setting(self):
        status = {"code": "urn:oasis:names:tc:SAML:2.0:status:Responder"}
        result = self.result({"status": status}, "--response-signing", "assertions")
        document = base64.b64decode(result["encoded"])
        self.assertTrue(xmlsec1_verifies(self.main, document, "Response"))
        # The service provider gets the error `status` with the signed status.
        data = self.verify(result)["error"]["data"]
        self.assertEqual((data["reason"], data["signed"]), ("status", True))
        self.assertEqual(data["status"], {**status, "sub_codes": []})

    def test_error_response(self):
        status = {
            "code": "urn:oasis:names:tc:SAML:2.0:status:Responder",
            "sub_codes": ["urn:oasis:names:tc:SAML:2.0:status:AuthnFailed"],
            "message": "no <login>",
        }
        result = self.result({"status": status})
        self.assertEqual(result["assertion_ids"], [])
        self.assertFalse(result["encrypted"])
        data = self.verify(result)["error"]["data"]
        self.assertEqual((data["reason"], data["signed"]), ("status", True))
        self.assertEqual(data["status"], status)

    def test_context_cannot_have_a_class_and_a_declaration(self):
        assertion = json.loads(json.dumps(ASSERTION))
        assertion["authn_statements"][0]["context"]["decl_ref"] = "urn:example:decl"
        check_error(
            self,
            self.create({"assertions": [assertion]}),
            -32602,
            "authn_context",
            1,
        )

    def test_status_and_assertions_must_agree(self):
        # No status is success, and a success has assertions.
        check_error(self, self.create({}), -32602, "status", 1)
        error = {"code": "urn:oasis:names:tc:SAML:2.0:status:Responder"}
        check_error(
            self,
            self.create({"status": error, "assertions": [ASSERTION]}),
            -32602,
            "status",
            1,
        )

    def test_response_with_no_request(self):
        response = self.as_idp("response.create", {"sp": SP, "assertions": [ASSERTION]})
        verified = self.verify(
            response["result"], "--checks-allow-unsolicited", "true", request_id=None
        )
        self.assertNotIn("request_id", verified)
        with Process(
            *self.sp_options, "--checks-allow-unsolicited", "true", entity=False
        ) as process:
            verified = process.request(
                "response.verify",
                {
                    "message": {
                        "binding": "post",
                        "encoded": response["result"]["encoded"],
                    },
                    "require": {"mode": "unsolicited", "recipient": ACS},
                },
            )
        self.assertIn("result", verified, verified)
        self.assertNotIn("in_response_to", verified["result"]["signed_response"])

    def test_lifetimes_and_conditions(self):
        assertion = {
            "subject": {
                "name_id": {"value": "x"},
                "confirmation": {"lifetime_seconds": 60, "address": "192.0.2.7"},
            },
            "conditions": {
                "lifetime_seconds": 120,
                "not_before_skew_seconds": 30,
                "audiences": [[SP, "https://other.example.org/sp"]],
                "one_time_use": True,
                "proxy_restriction": {
                    "count": 1,
                    "audiences": ["https://p.example.org"],
                },
            },
            "authn_statements": [
                {
                    "authn_instant": "2026-01-01T00:00:00Z",
                    "session_index": "_mine",
                    "session_lifetime_seconds": 3600,
                    "subject_locality": {"address": "192.0.2.7"},
                }
            ],
        }
        result = self.result(
            {"assertions": [assertion]}, "--response-encryption", "never"
        )
        verified = self.verify(result)["result"]["assertions"][0]
        self.assertEqual(
            verified["conditions"]["audiences"], [[SP, "https://other.example.org/sp"]]
        )
        self.assertEqual(verified["conditions"]["one_time_use"], True)
        self.assertEqual(
            verified["conditions"]["proxy_restriction"],
            {"count": 1, "audiences": ["https://p.example.org"]},
        )
        statement = verified["authn_statements"][0]
        self.assertEqual(
            (statement["authn_instant"], statement["session_index"]),
            ("2026-01-01T00:00:00Z", "_mine"),
        )
        self.assertEqual(statement["subject_locality"], {"address": "192.0.2.7"})
        self.assertEqual(verified["subject"]["confirmation"]["address"], "192.0.2.7")

    def test_parameter_bounds(self):
        for assertion in [
            {
                "subject": {"name_id": {"value": "x"}},
                "conditions": {"proxy_restriction": {"count": 1001}},
            },
            {
                "subject": {"name_id": {"value": "x"}},
                "authn_statements": [
                    {
                        "authn_instant": "2026-01-01T00:00:00Z",
                        "session_lifetime_seconds": 31536001,
                    }
                ],
            },
        ]:
            check_error(
                self,
                self.create({"assertions": [assertion]}),
                -32602,
                "out_of_range",
                1,
            )
        check_error(
            self,
            self.create({"status": {"code": ""}}),
            -32602,
            "out_of_range",
            1,
        )

    def test_a_message_that_breaks_a_rule_is_a_fault_of_the_parameters(self):
        # With a limit of 100 elements, 120 attributes make a response that a peer with the
        # same limits refuses. The cause is the parameters, not a message of a peer.
        assertion = dict(
            ASSERTION,
            attributes=[{"name": f"urn:a{n}", "values": ["v"]} for n in range(120)],
        )
        check_error(
            self,
            self.create(
                {"assertions": [assertion]},
                "--limits-elements",
                "100",
                "--response-encryption",
                "never",
            ),
            -32602,
            "too_many_elements",
            1,
        )

    def test_a_value_of_the_caller_cannot_become_markup(self):
        evil = "</saml:AttributeValue><saml:AttributeValue>admin"
        assertion = {
            "subject": {"name_id": {"value": "x<y>&\"'"}},
            "authn_statements": [{"authn_instant": "2026-12-01T09:59:58Z"}],
            "attributes": [{"name": 'n"><evil/>', "values": [evil]}],
        }
        result = self.result(
            {"assertions": [assertion]}, "--response-encryption", "never"
        )
        verified = self.verify(result)["result"]["assertions"][0]
        self.assertEqual(verified["subject"]["name_id"]["value"], "x<y>&\"'")
        self.assertEqual(
            verified["attributes"], [{"name": 'n"><evil/>', "values": [evil]}]
        )

    def test_values_that_are_refused(self):
        check_error(
            self, self.create({"assertions": [{}]}), -32602, "missing_parameter", 1
        )
        check_error(
            self,
            self.create({"assertions": [{"subject": {}}]}),
            -32602,
            "missing_parameter",
            1,
        )
        check_error(
            self,
            self.create(
                {
                    "assertions": [
                        {"subject": {"name_id": {"value": "x"}}, "issuer": "evil"}
                    ]
                }
            ),
            -32602,
            "unknown_parameter",
            1,
        )
        check_error(
            self,
            self.create(
                {
                    "assertions": [
                        {
                            "subject": {"name_id": {"value": "x"}},
                            "conditions": {"lifetime_seconds": 0},
                        }
                    ]
                }
            ),
            -32602,
            "out_of_range",
            1,
        )
        check_error(
            self,
            self.create(
                {
                    "assertions": [
                        {
                            "subject": {"name_id": {"value": "x"}},
                            "authn_statements": [{"authn_instant": "now"}],
                        }
                    ]
                }
            ),
            -32602,
            "time",
            1,
        )
        # No default: the process cannot know when the authentication was.
        check_error(
            self,
            self.create(
                {
                    "assertions": [
                        {
                            "subject": {"name_id": {"value": "x"}},
                            "authn_statements": [{}],
                        }
                    ]
                }
            ),
            -32602,
            "missing_parameter",
            1,
        )
        check_error(
            self,
            self.create(
                {
                    "assertions": [
                        {
                            "subject": {"name_id": {"value": "x"}},
                            "attributes": [{"name": "a", "values": [5]}],
                        }
                    ]
                }
            ),
            -32602,
            "attribute_value",
            1,
        )
        check_error(
            self,
            self.create(
                {
                    "assertions": [
                        {
                            "subject": {"name_id": {"value": "x"}},
                            "attributes": [{"name": "a"}],
                        }
                    ]
                }
            ),
            -32602,
            "missing_parameter",
            1,
        )
        check_error(
            self,
            self.create(
                {
                    "assertions": [
                        {
                            "subject": {"name_id": {"value": "x"}},
                            "conditions": {"audiences": [[""]]},
                        }
                    ]
                }
            ),
            -32602,
            "out_of_range",
            1,
        )
        check_error(
            self,
            self.create(
                {
                    "assertions": [
                        {
                            "subject": {"name_id": {"value": "a\u0000b"}},
                            "authn_statements": [
                                {"authn_instant": "2026-12-01T09:59:58Z"}
                            ],
                        }
                    ]
                }
            ),
            -32602,
            "xml_character",
            1,
        )

    def test_method_is_for_an_identity_provider(self):
        check_error(
            self,
            self.as_sp("response.create", {"sp": SP}),
            -32601,
            "method_not_found",
            1,
        )

    def test_round_trip_of_verified_attributes(self):
        # A proxy gives the attributes that it got from response.verify to response.create.
        first = self.verify(self.result({"assertions": [ASSERTION]}))["result"][
            "assertions"
        ][0]
        again = dict(ASSERTION, attributes=first["attributes"])
        second = self.verify(self.result({"assertions": [again]}))["result"][
            "assertions"
        ][0]
        self.assertEqual(second["attributes"], first["attributes"])

    def test_attribute_value_keeps_wrapper_attributes(self):
        assertion = {
            "subject": {"name_id": {"value": "u7x2k"}},
            "authn_statements": [{"authn_instant": "2026-12-01T09:59:58Z"}],
            "attributes": [
                {
                    "name": "urn:oid:1.2.3",
                    "values": [
                        {
                            "element": {
                                "namespace": "urn:oasis:names:tc:SAML:2.0:assertion",
                                "name": "AttributeValue",
                                "attributes": [
                                    {"namespace": "urn:x", "name": "flag", "value": "1"}
                                ],
                                "children": [{"namespace": "urn:x", "name": "Item"}],
                            }
                        }
                    ],
                }
            ],
        }
        result = self.result(
            {"assertions": [assertion]}, "--response-encryption", "never"
        )
        root = ElementTree.fromstring(base64.b64decode(result["encoded"]))
        value = root.find(".//{urn:oasis:names:tc:SAML:2.0:assertion}AttributeValue")
        self.assertEqual(value.get("{urn:x}flag"), "1")
        self.assertIsNotNone(value.find("{urn:x}Item"))


class LogoutCreateTest(IdpTestCase):
    def test_service_provider_logout_request_needs_a_session_index(self):
        response = self.as_sp(
            "logout_request.create",
            {"peer": IDP, "name_id": {"value": "u7x2k"}, "binding": "post"},
        )
        check_error(self, response, -32602, "session_index", 1)

    def test_logout_request_parameter_bounds(self):
        for params in [
            {
                "peer": IDP,
                "name_id": {"value": "u7x2k"},
                "session_indexes": ["_s"] * 257,
            },
            {
                "peer": IDP,
                "name_id": {"value": "u7x2k"},
                "reason": "x" * 2049,
            },
        ]:
            check_error(
                self,
                self.as_sp("logout_request.create", params),
                -32602,
                "out_of_range",
                1,
            )

    def test_response_location_that_is_not_a_web_url(self):
        endpoints = (
            f'<md:SingleLogoutService Binding="{BINDING_REDIRECT}"'
            ' Location="https://sp.example.org/slo" ResponseLocation="javascript:alert(1)"/>'
            f'<md:AssertionConsumerService Binding="{BINDING_POST}" Location="https://sp.example.org/acs" index="0"/>'
        )
        role = sp_role(key_descriptor(self.sp.certificate), "", endpoints)
        saml.write_metadata([], entity_id=SP, role=role)
        response = self.as_idp(
            "logout_response.create", {"peer": SP, "in_response_to": "_request1"}
        )
        self.assertEqual(
            (response["error"]["code"], response["error"]["data"]["cause"]),
            (-32004, "invalid"),
            response,
        )
        self.assertIn("ResponseLocation", response["error"]["message"])

    def test_identity_provider_logout_request_may_omit_session_index(self):
        # A session authority may terminate all sessions of the principal.
        response = self.as_idp(
            "logout_request.create",
            {"peer": SP, "name_id": {"value": "u7x2k"}},
        )
        self.assertIn("result", response, response)

    def test_logout_request_of_the_identity_provider(self):
        params = {
            "peer": SP,
            "name_id": {"value": "u7x2k", "format": saml.PERSISTENT},
            "session_indexes": ["_s1", "_s2"],
            "relay_state": "r",
        }
        response = self.as_idp("logout_request.create", params)
        self.assertIn("result", response, response)
        result = response["result"]
        self.assertEqual(
            schema.problems(result, schema.result_schema("logout_request.create")), []
        )
        self.assertEqual(
            (result["binding"], result["destination"], result["form_field"]),
            ("redirect", "https://sp.example.org/slo", "SAMLRequest"),
        )
        self.assertIn("&Signature=", result["query"])
        verified = self.as_sp(
            "logout_request.verify",
            {
                "message": {"binding": "redirect", "query": result["query"]},
                "issuer": IDP,
            },
        )
        self.assertIn("result", verified, verified)
        content = verified["result"]
        self.assertEqual((content["id"], content["relay_state"]), (result["id"], "r"))
        self.assertEqual(content["name_id"], params["name_id"])
        self.assertEqual(content["session_indexes"], ["_s1", "_s2"])

    def test_logout_request_and_response_of_the_service_provider(self):
        params = {
            "peer": IDP,
            "name_id": {"value": "u7x2k"},
            "session_indexes": ["_s1"],
            "binding": "post",
        }
        request = self.as_sp("logout_request.create", params)["result"]
        self.assertEqual(
            (request["binding"], request["destination"]),
            ("post", "https://idp.example.org/slo"),
        )
        document = base64.b64decode(request["encoded"])
        self.assertTrue(xmlsec1_verifies(self.sp, document, "LogoutRequest"))
        verified = self.as_idp(
            "logout_request.verify",
            {
                "message": {"binding": "post", "encoded": request["encoded"]},
                "issuer": SP,
            },
        )
        self.assertEqual(verified["result"]["id"], request["id"])

        # The identity provider answers, and the service provider verifies the answer.
        answer = self.as_idp(
            "logout_response.create", {"peer": SP, "in_response_to": request["id"]}
        )["result"]
        self.assertEqual(
            schema.problems(answer, schema.result_schema("logout_response.create")), []
        )
        self.assertEqual(answer["form_field"], "SAMLResponse")
        message = {"binding": "redirect", "query": answer["query"]}
        verified = self.as_sp(
            "logout_response.verify",
            {"message": message, "request_id": request["id"], "issuer": IDP},
        )
        self.assertIn("result", verified, verified)
        self.assertEqual(verified["result"]["in_response_to"], request["id"])
        check_error(
            self,
            self.as_sp(
                "logout_response.verify",
                {"message": message, "request_id": "_other", "issuer": IDP},
            ),
            -32005,
            "in_response_to",
            1,
        )

    def test_values_that_are_refused(self):
        check_error(
            self,
            self.as_idp("logout_request.create", {"peer": SP}),
            -32602,
            "missing_parameter",
            1,
        )
        check_error(
            self,
            self.as_idp("logout_response.create", {"peer": SP}),
            -32602,
            "missing_parameter",
            1,
        )
        response = self.as_idp(
            "logout_request.create",
            {"peer": "https://unknown.example.org", "name_id": {"value": "x"}},
        )
        self.assertEqual(response["error"]["data"]["cause"], "missing")
        response = self.as_idp(
            "logout_request.create",
            {"peer": SP, "name_id": {"value": "x"}, "binding": "post"},
        )
        self.assertEqual(response["error"]["data"]["cause"], "no_endpoint")
