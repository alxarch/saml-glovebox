"""Tests of the method metadata.describe: SPECIFICATION.md, section 9.8."""

import json
import unittest

import harness
import saml
import schema
from harness import (
    BINDING_POST,
    BINDING_REDIRECT,
    Process,
    check_error,
    descriptor_file,
    entity_descriptor,
    idp_role,
    key,
    key_descriptor,
    metadata_dir,
    signing_and_encryption_key,
    write_file,
)
from saml import IDP, SP

PEER_SP = "https://peer-sp.example.org/sp"
MD = "urn:oasis:names:tc:SAML:2.0:metadata"
MDUI = "urn:oasis:names:tc:SAML:metadata:ui"
MDATTR = "urn:oasis:names:tc:SAML:metadata:attribute"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
XML = "http://www.w3.org/XML/1998/namespace"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
URI = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
PAOS = "urn:oasis:names:tc:SAML:2.0:bindings:PAOS"
CATEGORY = "http://macedir.org/entity-category"
RESEARCH = "http://refeds.org/category/research-and-scholarship"
PROTOCOL = 'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"'

UI_NAMES = [
    {"namespace": MDUI, "name": "UIInfo"},
    {"namespace": MDUI, "name": "DisplayName"},
]
CATEGORY_NAMES = [
    {"namespace": MDATTR, "name": "EntityAttributes"},
    {"namespace": SAML, "name": "Attribute"},
    {"namespace": SAML, "name": "AttributeValue"},
]

ENTITY_EXTENSIONS = (
    "<md:Extensions>"
    "<mdattr:EntityAttributes>"
    f'<saml:Attribute Name="{CATEGORY}" NameFormat="{URI}">'
    f"<saml:AttributeValue>{RESEARCH}</saml:AttributeValue>"
    "</saml:Attribute>"
    "</mdattr:EntityAttributes>"
    '<x:Other xmlns:x="urn:example">not selected</x:Other>'
    "</md:Extensions>"
)
ORGANIZATION = (
    "<md:Organization>"
    '<md:OrganizationName xml:lang="en">Example</md:OrganizationName>'
    '<md:OrganizationDisplayName xml:lang="en">Example University</md:OrganizationDisplayName>'
    '<md:OrganizationDisplayName xml:lang="fi">Esimerkkiyliopisto</md:OrganizationDisplayName>'
    "<md:OrganizationURL> https://www.example.org/ </md:OrganizationURL>"
    "</md:Organization>"
)
CONTACTS = (
    '<md:ContactPerson contactType="technical">'
    "<md:Company>Example Ltd</md:Company><md:GivenName>Alex</md:GivenName>"
    "<md:SurName>Example</md:SurName>"
    "<md:EmailAddress>mailto:tech@example.org</md:EmailAddress>"
    "<md:EmailAddress>mailto:noc@example.org</md:EmailAddress>"
    "<md:TelephoneNumber>+358 1 234</md:TelephoneNumber>"
    "</md:ContactPerson>"
    "<md:ContactPerson><md:EmailAddress>mailto:help@example.org</md:EmailAddress>"
    "</md:ContactPerson>"
)


def ui_extensions(logo="https://sp.example.org/logo.png"):
    """The md:Extensions of a role descriptor with an mdui:UIInfo."""
    return (
        "<md:Extensions><mdui:UIInfo>"
        '<mdui:DisplayName xml:lang="en">Example service</mdui:DisplayName>'
        '<mdui:DisplayName xml:lang="fi">Esimerkkipalvelu</mdui:DisplayName>'
        f'<mdui:Logo height="16" width="16">{logo}</mdui:Logo>'
        "</mdui:UIInfo></md:Extensions>"
    )


def sp_descriptor(certificate, extensions=None, services=None):
    """An md:SPSSODescriptor with the content of the tests."""
    if extensions is None:
        extensions = ui_extensions()
    if services is None:
        services = (
            '<md:AttributeConsumingService index="1" isDefault="true">'
            '<md:ServiceName xml:lang="en">Example service</md:ServiceName>'
            f'<md:RequestedAttribute Name="urn:oid:0.9.2342.19200300.100.1.3" NameFormat="{URI}"'
            ' FriendlyName="mail" isRequired="true"/>'
            '<md:RequestedAttribute Name="urn:oid:2.16.840.1.113730.3.1.241"/>'
            "</md:AttributeConsumingService>"
        )
    return (
        f'<md:SPSSODescriptor {PROTOCOL} AuthnRequestsSigned="true" WantAssertionsSigned="1">'
        f"{extensions}{key_descriptor(certificate)}"
        f"<md:NameIDFormat> {PERSISTENT} </md:NameIDFormat>"
        f"<md:NameIDFormat>{TRANSIENT}</md:NameIDFormat>"
        f'<md:AssertionConsumerService Binding="{BINDING_POST}" Location="https://peer-sp.example.org/acs"'
        ' index="0" isDefault="true"/>'
        f'<md:AssertionConsumerService Binding="{PAOS}" Location="https://peer-sp.example.org/ecp"'
        ' index="1"/>'
        f"{services}"
        "</md:SPSSODescriptor>"
    )


def idp_descriptor(certificate):
    """An md:IDPSSODescriptor with the content of the tests."""
    return (
        f'<md:IDPSSODescriptor {PROTOCOL} WantAuthnRequestsSigned="true">'
        f"{key_descriptor(certificate, 'signing')}"
        f"<md:NameIDFormat>{TRANSIENT}</md:NameIDFormat>"
        f'<md:SingleSignOnService Binding="{BINDING_REDIRECT}" Location="https://idp.example.org/sso"/>'
        "</md:IDPSSODescriptor>"
    )


def document(entity_id, roles, extensions=ENTITY_EXTENSIONS, organization=ORGANIZATION):
    """An md:EntityDescriptor with the namespaces of the tests, as bytes."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<md:EntityDescriptor xmlns:md="{MD}" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"'
        f' xmlns:mdui="{MDUI}" xmlns:mdattr="{MDATTR}" xmlns:saml="{SAML}"'
        f' entityID="{entity_id}">{extensions}{roles}{organization}{CONTACTS}'
        "</md:EntityDescriptor>\n"
    ).encode()


class DescribeTestCase(unittest.TestCase):
    """A local service provider (the default process) and a local identity provider."""

    def setUp(self):
        self.main = key("main")
        self.peer = key("peer")
        saml.clear_metadata()
        idp = descriptor_file(
            "describe-idp.json",
            harness.idp_descriptor(
                [signing_and_encryption_key(self.main.certificate)], entity_id=IDP
            ),
        )
        self.idp_options = [
            "--descriptor",
            idp,
            "--key",
            self.main.path,
            "--metadata-dir",
            metadata_dir(),
        ]

    def write(self, entity_id, content):
        saml.write_metadata([], entity_id=entity_id, content=content)

    def write_peer_sp(self, **options):
        self.write(
            PEER_SP, document(PEER_SP, sp_descriptor(self.peer.certificate, **options))
        )

    def write_peer_idp(self, **options):
        self.write(IDP, document(IDP, idp_descriptor(self.peer.certificate), **options))

    def as_sp(self, params):
        with Process() as process:
            return process.request("metadata.describe", params)

    def as_idp(self, params):
        with Process(*self.idp_options, entity=False) as process:
            return process.request("metadata.describe", params)

    def result(self, response):
        self.assertIn("result", response, response)
        self.assertEqual(
            schema.problems(
                response["result"], schema.result_schema("metadata.describe")
            ),
            [],
        )
        return response["result"]

    def assert_metadata_error(self, response, cause, entity):
        check_error(self, response, -32004, cause, 1)
        self.assertEqual(response["error"]["data"]["cause"], cause)
        self.assertEqual(response["error"]["data"]["entity"], entity)
        self.assertEqual(
            response["error"]["data"]["path"], saml.metadata_file_path(entity)
        )


class FieldsTest(DescribeTestCase):
    def test_service_provider(self):
        self.write_peer_sp()
        result = self.result(self.as_idp({"entity": PEER_SP}))
        self.assertEqual(result["entity_id"], PEER_SP)
        self.assertEqual(result["role"], "sp")
        self.assertEqual(result["metadata"]["path"], saml.metadata_file_path(PEER_SP))
        self.assertNotIn("valid_until", result["metadata"])
        # The endpoint with the PAOS binding is not in the list.
        self.assertEqual(
            result["endpoints"],
            [
                {
                    "kind": "assertion_consumer_service",
                    "binding": BINDING_POST,
                    "location": "https://peer-sp.example.org/acs",
                    "index": 0,
                    "is_default": True,
                }
            ],
        )
        self.assertEqual(result["name_id_formats"], [PERSISTENT, TRANSIENT])
        self.assertIs(result["authn_requests_signed"], True)
        self.assertIs(result["want_assertions_signed"], True)
        self.assertNotIn("want_authn_requests_signed", result)
        self.assertEqual(
            result["attribute_consuming_services"],
            [
                {
                    "index": 1,
                    "is_default": True,
                    "names": [{"lang": "en", "text": "Example service"}],
                    "requested_attributes": [
                        {
                            "name": "urn:oid:0.9.2342.19200300.100.1.3",
                            "name_format": URI,
                            "friendly_name": "mail",
                            "is_required": True,
                        },
                        {
                            "name": "urn:oid:2.16.840.1.113730.3.1.241",
                            "is_required": False,
                        },
                    ],
                }
            ],
        )
        self.assertEqual(
            result["organization"],
            {
                "names": [{"lang": "en", "text": "Example"}],
                "display_names": [
                    {"lang": "en", "text": "Example University"},
                    {"lang": "fi", "text": "Esimerkkiyliopisto"},
                ],
                "urls": [{"lang": "", "text": "https://www.example.org/"}],
            },
        )
        self.assertEqual(
            result["contacts"],
            [
                {
                    "type": "technical",
                    "company": "Example Ltd",
                    "given_name": "Alex",
                    "sur_name": "Example",
                    "email_addresses": [
                        "mailto:tech@example.org",
                        "mailto:noc@example.org",
                    ],
                    "telephone_numbers": ["+358 1 234"],
                },
                {
                    "email_addresses": ["mailto:help@example.org"],
                    "telephone_numbers": [],
                },
            ],
        )
        self.assertEqual(result["entity_extensions"], [])
        self.assertEqual(result["role_extensions"], [])

    def test_identity_provider(self):
        self.write_peer_idp(organization="")
        result = self.result(self.as_sp({"entity": IDP}))
        self.assertEqual(result["entity_id"], IDP)
        self.assertEqual(result["role"], "idp")
        self.assertEqual(
            result["endpoints"],
            [
                {
                    "kind": "single_sign_on_service",
                    "binding": BINDING_REDIRECT,
                    "location": "https://idp.example.org/sso",
                }
            ],
        )
        self.assertEqual(result["name_id_formats"], [TRANSIENT])
        self.assertIs(result["want_authn_requests_signed"], True)
        self.assertNotIn("authn_requests_signed", result)
        self.assertNotIn("want_assertions_signed", result)
        self.assertEqual(result["attribute_consuming_services"], [])
        self.assertNotIn("organization", result)
        self.assertEqual(len(result["contacts"]), 2)

    def test_flags_that_the_document_does_not_have_are_false(self):
        self.write(
            IDP,
            document(
                IDP,
                f"<md:IDPSSODescriptor {PROTOCOL}>"
                f'<md:SingleSignOnService Binding="{BINDING_POST}" Location="https://idp.example.org/sso"/>'
                "</md:IDPSSODescriptor>",
            ),
        )
        result = self.result(self.as_sp({"entity": IDP}))
        self.assertIs(result["want_authn_requests_signed"], False)
        self.assertEqual(result["name_id_formats"], [])

    def test_valid_until(self):
        content = document(IDP, idp_descriptor(self.peer.certificate)).replace(
            b" entityID=", b' validUntil="2999-01-01T00:00:00Z" entityID=', 1
        )
        self.write(IDP, content)
        result = self.result(self.as_sp({"entity": IDP}))
        self.assertEqual(result["metadata"]["valid_until"], "2999-01-01T00:00:00Z")

    def test_each_role_has_the_method(self):
        self.write_peer_sp()
        self.write_peer_idp()
        with Process() as process:
            methods = process.request("process.info")["result"]["methods"]
            self.assertIn("metadata.describe", methods)
            response = process.request("metadata.describe", {"entity": IDP})
            self.assertEqual(self.result(response)["role"], "idp")
        with Process(*self.idp_options, entity=False) as process:
            methods = process.request("process.info")["result"]["methods"]
            self.assertIn("metadata.describe", methods)
            response = process.request("metadata.describe", {"entity": PEER_SP})
            self.assertEqual(self.result(response)["role"], "sp")


class RoleTest(DescribeTestCase):
    def setUp(self):
        super().setUp()
        # One document with the two roles.
        roles = sp_descriptor(self.peer.certificate) + idp_descriptor(
            self.peer.certificate
        )
        self.write(PEER_SP, document(PEER_SP, roles))

    def test_default_is_the_role_that_the_local_entity_does_not_have(self):
        self.assertEqual(self.result(self.as_sp({"entity": PEER_SP}))["role"], "idp")
        self.assertEqual(self.result(self.as_idp({"entity": PEER_SP}))["role"], "sp")

    def test_role_parameter(self):
        result = self.result(self.as_sp({"entity": PEER_SP, "role": "sp"}))
        self.assertEqual(result["role"], "sp")
        self.assertEqual(result["name_id_formats"], [PERSISTENT, TRANSIENT])
        self.assertEqual(len(result["attribute_consuming_services"]), 1)
        result = self.result(self.as_idp({"entity": PEER_SP, "role": "idp"}))
        self.assertEqual(result["role"], "idp")
        self.assertEqual(result["endpoints"][0]["kind"], "single_sign_on_service")

    def test_role_extensions_are_those_of_the_selected_role(self):
        names = {"extension_names": UI_NAMES}
        sp = self.result(self.as_sp({"entity": PEER_SP, "role": "sp", **names}))
        idp = self.result(self.as_sp({"entity": PEER_SP, "role": "idp", **names}))
        self.assertEqual(len(sp["role_extensions"]), 1)
        self.assertEqual(idp["role_extensions"], [])
        self.assertEqual(sp["entity_extensions"], idp["entity_extensions"])

    def test_document_without_the_role(self):
        self.write_peer_idp()
        self.assert_metadata_error(
            self.as_sp({"entity": IDP, "role": "sp"}), "no_role", IDP
        )
        self.write_peer_sp()
        self.assert_metadata_error(self.as_sp({"entity": PEER_SP}), "no_role", PEER_SP)


class ExtensionsTest(DescribeTestCase):
    def describe(self, names, **options):
        self.write_peer_sp(**options)
        return self.result(self.as_idp({"entity": PEER_SP, "extension_names": names}))

    def test_display_names_without_the_logo(self):
        result = self.describe(UI_NAMES)
        self.assertEqual(
            result["role_extensions"],
            [
                {
                    "namespace": MDUI,
                    "name": "UIInfo",
                    "children": [
                        {
                            "namespace": MDUI,
                            "name": "DisplayName",
                            "attributes": [
                                {"namespace": XML, "name": "lang", "value": "en"}
                            ],
                            "children": ["Example service"],
                        },
                        {
                            "namespace": MDUI,
                            "name": "DisplayName",
                            "attributes": [
                                {"namespace": XML, "name": "lang", "value": "fi"}
                            ],
                            "children": ["Esimerkkipalvelu"],
                        },
                    ],
                }
            ],
        )
        # No name of the list is in md:Extensions of the entity descriptor.
        self.assertEqual(result["entity_extensions"], [])

    def test_large_logo_is_not_in_the_result(self):
        logo = "data:image/png;base64," + "QUJD" * 100000
        self.write_peer_sp(extensions=ui_extensions(logo))
        with Process(*self.idp_options, entity=False) as process:
            process.send(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "metadata.describe",
                        "params": {"entity": PEER_SP, "extension_names": UI_NAMES},
                    }
                ).encode()
                + b"\n"
            )
            line = process.process.stdout.readline()
        self.assertLess(len(line), 10000)
        response = json.loads(line)
        children = self.result(response)["role_extensions"][0]["children"]
        self.assertEqual(
            [(child["name"], child["children"]) for child in children],
            [
                ("DisplayName", ["Example service"]),
                ("DisplayName", ["Esimerkkipalvelu"]),
            ],
        )
        self.assertNotIn("Logo", line.decode())
        self.assertNotIn("QUJD", line.decode())

    def test_logo_is_in_the_result_if_it_is_named(self):
        names = UI_NAMES + [{"namespace": MDUI, "name": "Logo"}]
        children = self.describe(names)["role_extensions"][0]["children"]
        self.assertEqual(
            [child["name"] for child in children],
            ["DisplayName", "DisplayName", "Logo"],
        )
        self.assertEqual(
            children[2]["attributes"],
            [
                {"namespace": "", "name": "height", "value": "16"},
                {"namespace": "", "name": "width", "value": "16"},
            ],
        )
        self.assertEqual(children[2]["children"], ["https://sp.example.org/logo.png"])

    def test_nested_elements(self):
        result = self.describe(CATEGORY_NAMES)
        self.assertEqual(
            result["entity_extensions"],
            [
                {
                    "namespace": MDATTR,
                    "name": "EntityAttributes",
                    "children": [
                        {
                            "namespace": SAML,
                            "name": "Attribute",
                            "attributes": [
                                {"namespace": "", "name": "Name", "value": CATEGORY},
                                {"namespace": "", "name": "NameFormat", "value": URI},
                            ],
                            "children": [
                                {
                                    "namespace": SAML,
                                    "name": "AttributeValue",
                                    "children": [RESEARCH],
                                }
                            ],
                        }
                    ],
                }
            ],
        )
        self.assertEqual(result["role_extensions"], [])

    def test_child_that_is_not_named_is_dropped_with_its_content(self):
        result = self.describe(CATEGORY_NAMES[:1])
        self.assertEqual(
            result["entity_extensions"],
            [{"namespace": MDATTR, "name": "EntityAttributes"}],
        )
        result = self.describe(CATEGORY_NAMES[:2])
        attribute = result["entity_extensions"][0]["children"][0]
        self.assertEqual(attribute["name"], "Attribute")
        self.assertNotIn("children", attribute)

    def test_text_of_a_kept_element_is_kept(self):
        extensions = (
            "<md:Extensions><mdui:UIInfo>\n  "
            '<mdui:Description xml:lang="en">one <x:b xmlns:x="urn:example">two</x:b> three'
            "</mdui:Description>\n</mdui:UIInfo></md:Extensions>"
        )
        names = [
            {"namespace": MDUI, "name": "UIInfo"},
            {"namespace": MDUI, "name": "Description"},
        ]
        info = self.describe(names, extensions=extensions)["role_extensions"][0]
        self.assertEqual(info["children"][0], "\n  ")
        self.assertEqual(info["children"][2], "\n")
        # The text before and after the element that is not named is one text.
        self.assertEqual(info["children"][1]["children"], ["one  three"])

    def test_name_needs_its_namespace(self):
        names = [
            {"namespace": "urn:other", "name": "UIInfo"},
            {"namespace": MDUI, "name": "DisplayName"},
        ]
        self.assertEqual(self.describe(names)["role_extensions"], [])

    def test_element_with_no_namespace(self):
        extensions = "<md:Extensions><Plain>text</Plain></md:Extensions>"
        result = self.describe(
            [{"namespace": "", "name": "Plain"}], extensions=extensions
        )
        self.assertEqual(
            result["role_extensions"],
            [{"namespace": "", "name": "Plain", "children": ["text"]}],
        )

    def test_empty_list(self):
        result = self.describe([])
        self.assertEqual(result["entity_extensions"], [])
        self.assertEqual(result["role_extensions"], [])

    def test_text_directly_in_extensions_is_not_in_the_result(self):
        extensions = (
            "<md:Extensions>text before<mdui:UIInfo>"
            '<mdui:DisplayName xml:lang="en">Example service</mdui:DisplayName>'
            "</mdui:UIInfo>text after</md:Extensions>"
        )
        result = self.describe(UI_NAMES, extensions=extensions)
        self.assertEqual(
            [element["name"] for element in result["role_extensions"]], ["UIInfo"]
        )
        self.assertNotIn("text", json.dumps(result["role_extensions"]))

    def test_first_extensions_only(self):
        extensions = ui_extensions() + (
            "<md:Extensions><mdui:UIInfo>"
            '<mdui:DisplayName xml:lang="en">Second</mdui:DisplayName>'
            "</mdui:UIInfo></md:Extensions>"
        )
        result = self.describe(UI_NAMES, extensions=extensions)
        self.assertEqual(len(result["role_extensions"]), 1)
        self.assertNotIn("Second", json.dumps(result))

    def test_result_over_the_response_limit(self):
        # 5000 elements that each have a namespace URI of 2000 bytes: the JSON of the
        # result is about 10 MB, and the file is less than 1 MiB.
        uri = "urn:x:" + "a" * 1994
        extensions = (
            f'<md:Extensions><x:Wrap xmlns:x="{uri}">'
            + "<x:E/>" * 5000
            + "</x:Wrap></md:Extensions>"
        )
        content = document(
            PEER_SP, sp_descriptor(self.peer.certificate, extensions=extensions)
        )
        self.assertLess(len(content), 1024 * 1024)
        self.write(PEER_SP, content)
        names = [{"namespace": uri, "name": "Wrap"}, {"namespace": uri, "name": "E"}]
        options = [*self.idp_options, "--limits-request-ms", "5000"]
        with Process(*options, entity=False) as process:
            response = process.request(
                "metadata.describe", {"entity": PEER_SP, "extension_names": names}
            )
        check_error(self, response, -32001, "response_too_large", 1)

    def test_document_with_no_extensions(self):
        self.write(
            PEER_SP,
            document(
                PEER_SP,
                sp_descriptor(self.peer.certificate, extensions=""),
                extensions="",
            ),
        )
        result = self.result(
            self.as_idp({"entity": PEER_SP, "extension_names": UI_NAMES})
        )
        self.assertEqual(result["entity_extensions"], [])
        self.assertEqual(result["role_extensions"], [])


class LenientTest(DescribeTestCase):
    """A value of the description that does not have its form is not in the result."""

    def test_text_element_with_a_child_element(self):
        organization = (
            "<md:Organization><md:OrganizationName xml:lang='en'>Exam<x:b xmlns:x='urn:example'>"
            "dropped</x:b>ple</md:OrganizationName></md:Organization>"
        )
        self.write_peer_idp(organization=organization)
        result = self.result(self.as_sp({"entity": IDP}))
        self.assertEqual(
            result["organization"]["names"], [{"lang": "en", "text": "Example"}]
        )

    def test_requested_attribute_with_no_name(self):
        services = (
            '<md:AttributeConsumingService index="0">'
            '<md:RequestedAttribute FriendlyName="mail"/>'
            '<md:RequestedAttribute Name="urn:oid:2.5.4.42"/>'
            "</md:AttributeConsumingService>"
        )
        self.write_peer_sp(services=services)
        result = self.result(self.as_idp({"entity": PEER_SP}))
        self.assertEqual(
            result["attribute_consuming_services"],
            [
                {
                    "index": 0,
                    "is_default": False,
                    "names": [],
                    "requested_attributes": [
                        {"name": "urn:oid:2.5.4.42", "is_required": False}
                    ],
                }
            ],
        )

    def test_attribute_consuming_service_with_no_index(self):
        services = (
            "<md:AttributeConsumingService/>"
            '<md:AttributeConsumingService index="x1"/>'
            '<md:AttributeConsumingService index="2"/>'
        )
        self.write_peer_sp(services=services)
        result = self.result(self.as_idp({"entity": PEER_SP}))
        self.assertEqual(
            [service["index"] for service in result["attribute_consuming_services"]],
            [2],
        )

    def test_first_organization_only(self):
        organization = ORGANIZATION + (
            "<md:Organization><md:OrganizationName>Second</md:OrganizationName>"
            "</md:Organization>"
        )
        self.write_peer_idp(organization=organization)
        result = self.result(self.as_sp({"entity": IDP}))
        self.assertEqual(
            result["organization"]["names"], [{"lang": "en", "text": "Example"}]
        )

    def test_file_that_the_other_methods_accept(self):
        # A file with each form that the description does not take. response.create
        # uses it, and metadata.describe accepts it too.
        services = (
            "<md:AttributeConsumingService>"
            '<md:RequestedAttribute FriendlyName="mail"/>'
            "</md:AttributeConsumingService>"
        )
        organization = (
            "<md:Organization><md:OrganizationName>Exam<x:b xmlns:x='urn:example'/>ple"
            "</md:OrganizationName></md:Organization>"
        )
        content = document(
            PEER_SP,
            sp_descriptor(self.peer.certificate, services=services),
            organization=organization,
        ).replace(
            b"<md:EmailAddress>mailto:help@example.org</md:EmailAddress>",
            b"<md:EmailAddress>mailto:help@example.org<x:b xmlns:x='urn:example'/>"
            b"</md:EmailAddress>",
        )
        self.write(PEER_SP, content)
        assertion = {
            "subject": {"name_id": {"value": "u7x2k"}},
            "authn_statements": [{"authn_instant": "2026-12-01T09:59:58Z"}],
        }
        with Process(*self.idp_options, entity=False) as process:
            created = process.request(
                "response.create", {"sp": PEER_SP, "assertions": [assertion]}
            )
            self.assertIn("result", created, created)
            response = process.request("metadata.describe", {"entity": PEER_SP})
        result = self.result(response)
        self.assertEqual(result["attribute_consuming_services"], [])
        self.assertEqual(
            result["organization"]["names"], [{"lang": "", "text": "Example"}]
        )
        self.assertEqual(
            result["contacts"][1]["email_addresses"], ["mailto:help@example.org"]
        )


class ErrorTest(DescribeTestCase):
    def test_missing_metadata_file(self):
        self.assert_metadata_error(self.as_sp({"entity": IDP}), "missing", IDP)
        self.assert_metadata_error(self.as_idp({"entity": SP}), "missing", SP)

    def test_file_of_a_different_entity(self):
        content = document(PEER_SP, sp_descriptor(self.peer.certificate))
        saml.write_metadata([], entity_id=IDP, content=content)
        self.assert_metadata_error(
            self.as_sp({"entity": IDP, "role": "sp"}), "invalid", IDP
        )

    def test_invalid_boolean_attributes(self):
        cases = [
            (
                '<md:AttributeConsumingService index="1" isDefault="yes">'
                '<md:ServiceName xml:lang="en">Example</md:ServiceName>'
                "</md:AttributeConsumingService>"
            ),
            (
                '<md:AttributeConsumingService index="1">'
                '<md:RequestedAttribute Name="urn:oid:0.9.2342.19200300.100.1.3"'
                ' isRequired="TRUE"/>'
                "</md:AttributeConsumingService>"
            ),
        ]
        for services in cases:
            with self.subTest(services=services):
                content = document(
                    PEER_SP, sp_descriptor(self.peer.certificate, services=services)
                )
                self.write(PEER_SP, content)
                self.assert_metadata_error(
                    self.as_idp({"entity": PEER_SP}), "invalid", PEER_SP
                )

    def test_too_many_names(self):
        self.write_peer_sp()
        names = [{"namespace": MDUI, "name": f"Name{i}"} for i in range(64)]
        self.result(self.as_idp({"entity": PEER_SP, "extension_names": names}))
        names.append({"namespace": MDUI, "name": "Name64"})
        check_error(
            self,
            self.as_idp({"entity": PEER_SP, "extension_names": names}),
            -32602,
            "out_of_range",
            1,
        )

    def test_parameters(self):
        self.write_peer_sp()
        cases = [
            ({}, "missing_parameter"),
            ({"entity": ""}, "out_of_range"),
            ({"entity": "x" * 1025}, "out_of_range"),
            ({"entity": PEER_SP, "role": "proxy"}, "role"),
            ({"entity": PEER_SP, "role": ""}, "out_of_range"),
            ({"entity": PEER_SP, "other": 1}, "unknown_parameter"),
            ({"entity": PEER_SP, "extension_names": {}}, "wrong_type"),
            ({"entity": PEER_SP, "extension_names": ["UIInfo"]}, "wrong_type"),
            (
                {"entity": PEER_SP, "extension_names": [{"name": "UIInfo"}]},
                "missing_parameter",
            ),
            (
                {"entity": PEER_SP, "extension_names": [{"namespace": MDUI}]},
                "missing_parameter",
            ),
            (
                {
                    "entity": PEER_SP,
                    "extension_names": [{"namespace": MDUI, "name": ""}],
                },
                "out_of_range",
            ),
            (
                {
                    "entity": PEER_SP,
                    "extension_names": [{"namespace": "x" * 2049, "name": "a"}],
                },
                "out_of_range",
            ),
            (
                {
                    "entity": PEER_SP,
                    "extension_names": [
                        {"namespace": MDUI, "name": "UIInfo", "other": "x"}
                    ],
                },
                "unknown_parameter",
            ),
        ]
        with Process(*self.idp_options, entity=False) as process:
            for params, detail in cases:
                with self.subTest(params=params):
                    check_error(
                        self,
                        process.request("metadata.describe", params),
                        -32602,
                        detail,
                        1,
                    )


if __name__ == "__main__":
    unittest.main()
