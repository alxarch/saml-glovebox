"""Tests of the method metadata.describe: SPECIFICATION.md, section 9.8."""

import hashlib
import json
import os
import shutil
import tempfile
import time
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
    key_directory,
    metadata_dir,
    signing_and_encryption_key,
    write_file,
)
from saml import IDP, SP

PEER_SP = "https://peer-sp.example.org/sp"
MD = "urn:oasis:names:tc:SAML:2.0:metadata"
MDUI = "urn:oasis:names:tc:SAML:metadata:ui"
MDATTR = "urn:oasis:names:tc:SAML:metadata:attribute"
MDRPI = "urn:oasis:names:tc:SAML:metadata:rpi"
ALG = "urn:oasis:names:tc:SAML:metadata:algsupport"
SHIBMD = "urn:mace:shibboleth:metadata:1.0"
IDPDISC = "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol"
SAML = "urn:oasis:names:tc:SAML:2.0:assertion"
XSI = "http://www.w3.org/2001/XMLSchema-instance"
XS = "http://www.w3.org/2001/XMLSchema"
XML = "http://www.w3.org/XML/1998/namespace"
EXAMPLE = "urn:example:federation"
PERSISTENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
TRANSIENT = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
URI = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
PAOS = "urn:oasis:names:tc:SAML:2.0:bindings:PAOS"
CATEGORY = "http://macedir.org/entity-category"
RESEARCH = "http://refeds.org/category/research-and-scholarship"
PROTOCOL = 'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"'
NOBODY = 65534

# Names of elements that the descriptor has a type for: they are never extension elements.
TYPED_NAMES = [
    {"namespace": MDUI, "name": "UIInfo"},
    {"namespace": MDUI, "name": "DisplayName"},
    {"namespace": MDATTR, "name": "EntityAttributes"},
    {"namespace": SAML, "name": "Attribute"},
    {"namespace": SAML, "name": "AttributeValue"},
]
EXAMPLE_NAMES = [
    {"namespace": EXAMPLE, "name": "Wrap"},
    {"namespace": EXAMPLE, "name": "Level"},
    {"namespace": EXAMPLE, "name": "Note"},
]

ENTITY_EXTENSIONS = (
    "<md:Extensions>"
    "<mdattr:EntityAttributes>"
    f'<saml:Attribute Name="{CATEGORY}" NameFormat="{URI}">'
    f"<saml:AttributeValue>{RESEARCH}</saml:AttributeValue>"
    "</saml:Attribute>"
    "</mdattr:EntityAttributes>"
    f'<x:Wrap xmlns:x="{EXAMPLE}" tier="gold" xml:lang="en">'
    "<x:Level>1</x:Level><x:Other>not selected</x:Other><x:Note/>"
    "</x:Wrap>"
    "</md:Extensions>"
)
ORGANIZATION = (
    "<md:Organization>"
    '<md:OrganizationName xml:lang="en">Example</md:OrganizationName>'
    '<md:OrganizationDisplayName xml:lang="en">Example University</md:OrganizationDisplayName>'
    '<md:OrganizationDisplayName xml:lang="fi">Esimerkkiyliopisto</md:OrganizationDisplayName>'
    '<md:OrganizationURL xml:lang="en"> https://www.example.org/ </md:OrganizationURL>'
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
    '<md:ContactPerson contactType="support">'
    "<md:EmailAddress>mailto:help@example.org</md:EmailAddress>"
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
        f'<md:SingleLogoutService Binding="{BINDING_REDIRECT}"'
        ' Location="https://peer-sp.example.org/slo"'
        ' ResponseLocation="https://peer-sp.example.org/slo-response"/>'
        f"<md:NameIDFormat> {PERSISTENT} </md:NameIDFormat>"
        f"<md:NameIDFormat>{TRANSIENT}</md:NameIDFormat>"
        f'<md:AssertionConsumerService Binding="{BINDING_POST}" Location="https://peer-sp.example.org/acs"'
        ' index="0" isDefault="true"/>'
        f'<md:AssertionConsumerService Binding="{PAOS}" Location="https://peer-sp.example.org/ecp"'
        ' index="1"/>'
        f"{services}"
        "</md:SPSSODescriptor>"
    )


def idp_descriptor(certificate, extensions="", attributes=""):
    """An md:IDPSSODescriptor with the content of the tests."""
    return (
        f'<md:IDPSSODescriptor {PROTOCOL} WantAuthnRequestsSigned="true">'
        f"{extensions}{key_descriptor(certificate, 'signing')}"
        f"<md:NameIDFormat>{TRANSIENT}</md:NameIDFormat>"
        f'<md:SingleSignOnService Binding="{BINDING_REDIRECT}" Location="https://idp.example.org/sso"/>'
        f"{attributes}"
        "</md:IDPSSODescriptor>"
    )


def document(
    entity_id,
    roles,
    extensions=ENTITY_EXTENSIONS,
    organization=ORGANIZATION,
    contacts=CONTACTS,
):
    """An md:EntityDescriptor with the namespaces of the tests, as bytes."""
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<md:EntityDescriptor xmlns:md="{MD}" xmlns:ds="http://www.w3.org/2000/09/xmldsig#"'
        f' xmlns:mdui="{MDUI}" xmlns:mdattr="{MDATTR}" xmlns:saml="{SAML}"'
        f' xmlns:mdrpi="{MDRPI}" xmlns:alg="{ALG}" xmlns:shibmd="{SHIBMD}"'
        f' xmlns:idpdisc="{IDPDISC}" xmlns:xsi="{XSI}" xmlns:xs="{XS}"'
        f' entityID="{entity_id}">{extensions}{roles}{organization}{contacts}'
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
            "--active-keys",
            key_directory(self.main.path),
            "--metadata-dir",
            metadata_dir(),
        ]

    def write(self, entity_id, content):
        saml.write_metadata([], entity_id=entity_id, content=content)

    def write_peer_sp(self, extensions=None, services=None, **options):
        role = sp_descriptor(
            self.peer.certificate, extensions=extensions, services=services
        )
        self.write(PEER_SP, document(PEER_SP, role, **options))

    def write_peer_idp(self, extensions="", attributes="", **options):
        """`extensions` is md:Extensions of the role; `entity_extensions` is the one of
        the entity."""
        role = idp_descriptor(
            self.peer.certificate, extensions=extensions, attributes=attributes
        )
        if "entity_extensions" in options:
            options["extensions"] = options.pop("entity_extensions")
        self.write(IDP, document(IDP, role, **options))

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

    def describe_sp(self, **options):
        self.write_peer_sp(**options)
        return self.result(self.as_idp({"entity": PEER_SP}))

    def describe_idp(self, **options):
        self.write_peer_idp(**options)
        return self.result(self.as_sp({"entity": IDP}))

    def assert_metadata_error(self, response, cause, entity):
        check_error(self, response, -32004, cause, 1)
        self.assertEqual(response["error"]["data"]["cause"], cause)
        self.assertEqual(response["error"]["data"]["entity"], entity)
        self.assertEqual(
            response["error"]["data"]["path"], saml.metadata_file_path(entity)
        )


class FieldsTest(DescribeTestCase):
    def test_service_provider(self):
        result = self.describe_sp()
        self.assertEqual(result["entity_id"], PEER_SP)
        self.assertEqual(result["role"], "sp")
        self.assertEqual(result["metadata"]["path"], saml.metadata_file_path(PEER_SP))
        self.assertNotIn("valid_until", result["metadata"])
        # The endpoint with the PAOS binding is not in the list.
        self.assertEqual(
            result["assertion_consumer_services"],
            {
                "default_index": 0,
                "endpoints": [
                    {
                        "index": 0,
                        "binding": "post",
                        "location": "https://peer-sp.example.org/acs",
                    }
                ],
            },
        )
        self.assertEqual(
            result["single_logout_services"],
            [
                {
                    "binding": "redirect",
                    "location": "https://peer-sp.example.org/slo",
                    "response_location": "https://peer-sp.example.org/slo-response",
                }
            ],
        )
        self.assertEqual(result["name_id_formats"], [PERSISTENT, TRANSIENT])
        self.assertIs(result["authn_requests_signed"], True)
        self.assertIs(result["want_assertions_signed"], True)
        self.assertNotIn("want_authn_requests_signed", result)
        self.assertEqual(
            result["attribute_consuming_services"],
            {
                "default_index": 1,
                "services": [
                    {
                        "index": 1,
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
            },
        )
        self.assertEqual(
            result["ui_info"],
            {
                "display_names": [
                    {"lang": "en", "text": "Example service"},
                    {"lang": "fi", "text": "Esimerkkipalvelu"},
                ],
                "logos": [
                    {
                        "url": "https://sp.example.org/logo.png",
                        "width_pixels": 16,
                        "height_pixels": 16,
                    }
                ],
            },
        )
        self.assertEqual(
            result["organization"],
            {
                "names": [{"lang": "en", "text": "Example"}],
                "display_names": [
                    {"lang": "en", "text": "Example University"},
                    {"lang": "fi", "text": "Esimerkkiyliopisto"},
                ],
                "urls": [{"lang": "en", "url": "https://www.example.org/"}],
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
                {"type": "support", "email_addresses": ["mailto:help@example.org"]},
            ],
        )
        self.assertEqual(
            result["entity_attributes"],
            [
                {
                    "name": CATEGORY,
                    "name_format": URI,
                    "values": [{"type": "text", "text": RESEARCH}],
                }
            ],
        )
        # The result has no keys, and the conformance list is computed by the process.
        # An extension element that the caller does not name is not in it.
        self.assertEqual(result["conforms_to"], ["web_sso"])
        for member in [
            "keys",
            "endpoints",
            "entity_extensions",
            "role_extensions",
        ]:
            self.assertNotIn(member, result)

    def test_identity_provider(self):
        extensions = (
            "<md:Extensions>"
            '<shibmd:Scope regexp="false">example.org</shibmd:Scope>'
            '<shibmd:Scope regexp="true">^.+\\.example\\.org$</shibmd:Scope>'
            "<mdui:DiscoHints><mdui:IPHint>192.0.2.0/24</mdui:IPHint>"
            "<mdui:DomainHint>example.org</mdui:DomainHint>"
            "<mdui:GeolocationHint>geo:60.17,24.94</mdui:GeolocationHint>"
            "</mdui:DiscoHints>"
            "</md:Extensions>"
        )
        attributes = (
            f'<saml:Attribute Name="urn:oid:1.3.6.1.4.1.5923.1.1.1.6" NameFormat="{URI}"'
            ' FriendlyName="eduPersonPrincipalName"/>'
        )
        result = self.describe_idp(
            extensions=extensions, attributes=attributes, organization=""
        )
        self.assertEqual(result["entity_id"], IDP)
        self.assertEqual(result["role"], "idp")
        self.assertEqual(
            result["single_sign_on_services"],
            [{"binding": "redirect", "location": "https://idp.example.org/sso"}],
        )
        self.assertEqual(result["name_id_formats"], [TRANSIENT])
        self.assertIs(result["want_authn_requests_signed"], True)
        self.assertEqual(
            result["scopes"],
            [
                {"match": "literal", "value": "example.org"},
                {"match": "regexp", "pattern": "^.+\\.example\\.org$"},
            ],
        )
        self.assertEqual(
            result["disco_hints"],
            {
                "ip_hints": ["192.0.2.0/24"],
                "domain_hints": ["example.org"],
                "geolocation_hints": ["geo:60.17,24.94"],
            },
        )
        self.assertEqual(
            result["attributes"],
            [
                {
                    "name": "urn:oid:1.3.6.1.4.1.5923.1.1.1.6",
                    "name_format": URI,
                    "friendly_name": "eduPersonPrincipalName",
                }
            ],
        )
        for member in [
            "authn_requests_signed",
            "want_assertions_signed",
            "assertion_consumer_services",
            "attribute_consuming_services",
            "organization",
            "single_logout_services",
        ]:
            self.assertNotIn(member, result)
        self.assertEqual(len(result["contacts"]), 2)

    def test_registration_and_algorithms(self):
        extensions = (
            "<md:Extensions>"
            '<mdrpi:RegistrationInfo registrationAuthority="https://federation.example.org/"'
            ' registrationInstant="2026-01-02T03:04:05Z">'
            '<mdrpi:RegistrationPolicy xml:lang="en">https://federation.example.org/policy'
            "</mdrpi:RegistrationPolicy></mdrpi:RegistrationInfo>"
            '<alg:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>'
            '<alg:DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#md5"/>'
            '<alg:SigningMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"'
            ' MinKeySize="2048"/>'
            '<alg:SigningMethod Algorithm="http://www.w3.org/2000/09/xmldsig#hmac-sha1"/>'
            "</md:Extensions>"
        )
        result = self.describe_idp(entity_extensions=extensions)
        self.assertEqual(
            result["registration"],
            {
                "authority": "https://federation.example.org/",
                "instant": "2026-01-02T03:04:05Z",
                "policies": [
                    {"lang": "en", "url": "https://federation.example.org/policy"}
                ],
            },
        )
        # An algorithm that the process does not permit is not in the result.
        self.assertEqual(
            result["algorithm_support"],
            {
                "digest_methods": ["sha256"],
                "signing_methods": [{"method": "rsa-sha256", "min_key_bits": 2048}],
            },
        )
        self.assertNotIn("entity_attributes", result)

    def test_discovery_responses(self):
        extensions = (
            "<md:Extensions>"
            f'<idpdisc:DiscoveryResponse Binding="{IDPDISC}" index="1"'
            ' Location="https://peer-sp.example.org/ds/1"/>'
            f'<idpdisc:DiscoveryResponse Binding="{IDPDISC}" index="2" isDefault="true"'
            ' Location="https://peer-sp.example.org/ds/2"/>'
            f'<idpdisc:DiscoveryResponse Binding="{BINDING_POST}" index="3"'
            ' Location="https://peer-sp.example.org/ds/3"/>'
            "</md:Extensions>"
        )
        result = self.describe_sp(extensions=extensions)
        self.assertEqual(
            result["discovery_responses"],
            {
                "default_index": 2,
                "endpoints": [
                    {"index": 1, "location": "https://peer-sp.example.org/ds/1"},
                    {"index": 2, "location": "https://peer-sp.example.org/ds/2"},
                ],
            },
        )
        self.assertNotIn("ui_info", result)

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
        self.assertNotIn("name_id_formats", result)

    def test_valid_until(self):
        content = document(IDP, idp_descriptor(self.peer.certificate)).replace(
            b" entityID=", b' validUntil="2999-01-01T00:00:00Z" entityID=', 1
        )
        self.write(IDP, content)
        result = self.result(self.as_sp({"entity": IDP}))
        self.assertEqual(result["metadata"]["valid_until"], "2999-01-01T00:00:00Z")

    def test_entity_id_with_surrounding_white_space(self):
        content = document(f" {PEER_SP} ", sp_descriptor(self.peer.certificate))
        self.write(PEER_SP, content)
        result = self.result(self.as_idp({"entity": PEER_SP}))
        self.assertEqual(result["entity_id"], PEER_SP)

    def test_each_role_has_the_method(self):
        self.write_peer_sp()
        self.write_peer_idp()
        with Process() as process:
            methods = process.request("process.describe")["result"]["methods"]
            self.assertIn("metadata.describe", methods)
            response = process.request("metadata.describe", {"entity": IDP})
            self.assertEqual(self.result(response)["role"], "idp")
        with Process(*self.idp_options, entity=False) as process:
            methods = process.request("process.describe")["result"]["methods"]
            self.assertIn("metadata.describe", methods)
            response = process.request("metadata.describe", {"entity": PEER_SP})
            self.assertEqual(self.result(response)["role"], "sp")


class DefaultIndexTest(DescribeTestCase):
    """default_index has the rule of SAML Metadata 2.2.3 that the process uses."""

    def services(self, flags):
        return "".join(
            f'<md:AttributeConsumingService index="{index}"{flag}>'
            '<md:ServiceName xml:lang="en">Example service</md:ServiceName>'
            '<md:RequestedAttribute Name="urn:oid:2.5.4.42"/>'
            "</md:AttributeConsumingService>"
            for index, flag in flags
        )

    def default_index(self, flags):
        result = self.describe_sp(services=self.services(flags))
        return result["attribute_consuming_services"]["default_index"]

    def test_first_with_is_default_true(self):
        flags = [(4, ""), (5, ' isDefault="true"'), (6, ' isDefault="true"')]
        self.assertEqual(self.default_index(flags), 5)

    def test_first_with_no_is_default(self):
        flags = [(4, ' isDefault="false"'), (5, ""), (6, "")]
        self.assertEqual(self.default_index(flags), 5)

    def test_first_if_each_one_is_false(self):
        flags = [(4, ' isDefault="0"'), (5, ' isDefault="false"')]
        self.assertEqual(self.default_index(flags), 4)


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
        self.assertEqual(len(result["attribute_consuming_services"]["services"]), 1)
        result = self.result(self.as_idp({"entity": PEER_SP, "role": "idp"}))
        self.assertEqual(result["role"], "idp")
        self.assertEqual(result["single_sign_on_services"][0]["binding"], "redirect")

    def test_role_members_are_those_of_the_selected_role(self):
        sp = self.result(self.as_sp({"entity": PEER_SP, "role": "sp"}))
        idp = self.result(self.as_sp({"entity": PEER_SP, "role": "idp"}))
        self.assertIn("ui_info", sp)
        self.assertNotIn("ui_info", idp)
        self.assertEqual(sp["entity_attributes"], idp["entity_attributes"])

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

    def role_extensions(self, content, names=EXAMPLE_NAMES):
        """role_extensions for an md:Extensions of the role with this content."""
        extensions = f"<md:Extensions>{content}</md:Extensions>"
        return self.describe(names, extensions=extensions).get("role_extensions")

    def test_extension_elements(self):
        result = self.describe(EXAMPLE_NAMES)
        self.assertEqual(
            result["entity_extensions"],
            [
                {
                    "content": "elements",
                    "namespace": EXAMPLE,
                    "name": "Wrap",
                    "attributes": {"tier": "gold", f"{{{XML}}}lang": "en"},
                    "elements": [
                        {
                            "content": "text",
                            "namespace": EXAMPLE,
                            "name": "Level",
                            "text": "1",
                        },
                        {"content": "empty", "namespace": EXAMPLE, "name": "Note"},
                    ],
                }
            ],
        )
        self.assertNotIn("role_extensions", result)

    def test_elements_with_a_type_are_not_extension_elements(self):
        result = self.describe(TYPED_NAMES)
        self.assertNotIn("entity_extensions", result)
        self.assertNotIn("role_extensions", result)
        self.assertIn("ui_info", result)
        self.assertIn("entity_attributes", result)

    def test_child_that_is_not_named_is_dropped_with_its_content(self):
        result = self.describe(EXAMPLE_NAMES[:1])
        self.assertEqual(
            result["entity_extensions"],
            [
                {
                    "content": "empty",
                    "namespace": EXAMPLE,
                    "name": "Wrap",
                    "attributes": {"tier": "gold", f"{{{XML}}}lang": "en"},
                }
            ],
        )

    def test_name_needs_its_namespace(self):
        names = [{"namespace": "urn:other", "name": "Wrap"}]
        self.assertNotIn("entity_extensions", self.describe(names))

    def test_element_with_no_namespace(self):
        names = [{"namespace": "", "name": "Plain"}]
        self.assertIsNone(self.role_extensions("<Plain>text</Plain>", names))

    def test_text_is_kept_as_the_xml_has_it(self):
        content = f'<x:Note xmlns:x="{EXAMPLE}"> one two </x:Note>'
        self.assertEqual(self.role_extensions(content)[0]["text"], " one two ")

    def test_text_and_elements_together(self):
        content = (
            f'<x:Wrap xmlns:x="{EXAMPLE}">text<x:Note/></x:Wrap>'
            f'<x:Note xmlns:x="{EXAMPLE}"/>'
        )
        self.assertEqual(
            self.role_extensions(content),
            [{"content": "empty", "namespace": EXAMPLE, "name": "Note"}],
        )

    def test_attribute_that_does_not_have_its_form(self):
        content = (
            f'<x:Note xmlns:x="{EXAMPLE}" a="md:Value" b="plain"'
            ' xsi:schemaLocation="urn:x https://example.org/x.xsd"/>'
        )
        self.assertEqual(self.role_extensions(content)[0]["attributes"], {"b": "plain"})

    def test_child_in_a_namespace_with_a_type(self):
        content = (
            f'<x:Wrap xmlns:x="{EXAMPLE}"><mdui:DisplayName xml:lang="en">Name'
            "</mdui:DisplayName><x:Note/></x:Wrap>"
        )
        names = EXAMPLE_NAMES + [{"namespace": MDUI, "name": "DisplayName"}]
        wrap = self.role_extensions(content, names)[0]
        self.assertEqual([element["name"] for element in wrap["elements"]], ["Note"])

    def test_four_levels(self):
        names = [{"namespace": EXAMPLE, "name": f"L{level}"} for level in range(1, 6)]
        content = (
            f'<x:L1 xmlns:x="{EXAMPLE}"><x:L2><x:L3><x:L4><x:L5/></x:L4></x:L3></x:L2>'
            "</x:L1>"
        )
        level = self.role_extensions(content, names)[0]
        for name in ["L1", "L2", "L3"]:
            self.assertEqual(level["name"], name)
            level = level["elements"][0]
        self.assertEqual(
            level, {"content": "empty", "namespace": EXAMPLE, "name": "L4"}
        )

    def test_32_elements_in_a_list(self):
        content = f'<x:Wrap xmlns:x="{EXAMPLE}">' + "<x:Note/>" * 40 + "</x:Wrap>"
        self.assertEqual(len(self.role_extensions(content)[0]["elements"]), 32)

    def test_text_directly_in_extensions_is_not_in_the_result(self):
        content = f'text before<x:Note xmlns:x="{EXAMPLE}"/>text after'
        self.assertEqual(
            self.role_extensions(content),
            [{"content": "empty", "namespace": EXAMPLE, "name": "Note"}],
        )

    def test_first_extensions_only(self):
        extensions = ui_extensions() + (
            "<md:Extensions><mdui:UIInfo>"
            '<mdui:DisplayName xml:lang="en">Second</mdui:DisplayName>'
            "</mdui:UIInfo></md:Extensions>"
        )
        result = self.describe([], extensions=extensions)
        self.assertEqual(len(result["ui_info"]["display_names"]), 2)
        self.assertNotIn("Second", json.dumps(result))

    def test_large_logo_is_not_in_the_result(self):
        # A logo URL of more than 65536 characters does not have its form.
        logo = "data:image/png;base64," + "QUJD" * 100000
        self.write_peer_sp(extensions=ui_extensions(logo))
        with Process(*self.idp_options, entity=False) as process:
            process.send(
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "metadata.describe",
                        "params": {"entity": PEER_SP},
                    }
                ).encode()
                + b"\n"
            )
            line = process.process.stdout.readline()
        self.assertLess(len(line), 10000)
        info = self.result(json.loads(line))["ui_info"]
        self.assertEqual(len(info["display_names"]), 2)
        self.assertNotIn("logos", info)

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
            self.as_idp({"entity": PEER_SP, "extension_names": EXAMPLE_NAMES})
        )
        for member in [
            "entity_extensions",
            "role_extensions",
            "ui_info",
            "entity_attributes",
        ]:
            self.assertNotIn(member, result)


class LenientTest(DescribeTestCase):
    """A value that does not have its form in the descriptor is not in the result."""

    def test_text_element_with_a_child_element(self):
        organization = ORGANIZATION.replace(
            ">Example</md:OrganizationName>",
            ">Exam<x:b xmlns:x='urn:example'>dropped</x:b>ple</md:OrganizationName>",
        )
        result = self.describe_idp(organization=organization)
        self.assertEqual(
            result["organization"]["names"], [{"lang": "en", "text": "Example"}]
        )

    def test_text_with_no_language(self):
        extensions = (
            "<md:Extensions><mdui:UIInfo>"
            "<mdui:DisplayName>No language</mdui:DisplayName>"
            '<mdui:DisplayName xml:lang="">Empty language</mdui:DisplayName>'
            '<mdui:DisplayName xml:lang="en">Example</mdui:DisplayName>'
            "</mdui:UIInfo></md:Extensions>"
        )
        result = self.describe_sp(extensions=extensions)
        self.assertEqual(
            result["ui_info"], {"display_names": [{"lang": "en", "text": "Example"}]}
        )

    def test_object_with_no_necessary_member(self):
        # The organization URL has no xml:lang: the list of URLs has no item, and
        # md:Organization needs it.
        organization = ORGANIZATION.replace(' xml:lang="en"> https', "> https")
        self.assertNotIn("organization", self.describe_idp(organization=organization))

    def test_requested_attribute_that_does_not_have_its_form(self):
        services = (
            '<md:AttributeConsumingService index="0">'
            '<md:ServiceName xml:lang="en">Example service</md:ServiceName>'
            '<md:RequestedAttribute FriendlyName="mail"/>'
            '<md:RequestedAttribute Name="urn:oid:2.5.4.42" isRequired="yes"/>'
            '<md:RequestedAttribute Name="urn:oid:2.5.4.4"/>'
            "</md:AttributeConsumingService>"
        )
        result = self.describe_sp(services=services)
        self.assertEqual(
            result["attribute_consuming_services"],
            {
                "default_index": 0,
                "services": [
                    {
                        "index": 0,
                        "names": [{"lang": "en", "text": "Example service"}],
                        "requested_attributes": [
                            {"name": "urn:oid:2.5.4.4", "is_required": False}
                        ],
                    }
                ],
            },
        )

    def test_attribute_consuming_service_that_does_not_have_its_form(self):
        name = '<md:ServiceName xml:lang="en">Example service</md:ServiceName>'
        attribute = '<md:RequestedAttribute Name="urn:oid:2.5.4.42"/>'
        services = "".join(
            f"<md:AttributeConsumingService{attributes}>{content}"
            "</md:AttributeConsumingService>"
            for attributes, content in [
                ("", name + attribute),
                (' index="x1"', name + attribute),
                (' index="70000"', name + attribute),
                (' index="3" isDefault="yes"', name + attribute),
                (' index="4"', attribute),
                (' index="5"', name),
                (' index="2"', name + attribute),
            ]
        )
        result = self.describe_sp(services=services)
        self.assertEqual(
            [
                service["index"]
                for service in result["attribute_consuming_services"]["services"]
            ],
            [2],
        )

    def test_no_attribute_consuming_service_that_has_its_form(self):
        result = self.describe_sp(services="<md:AttributeConsumingService/>")
        self.assertNotIn("attribute_consuming_services", result)

    def test_contact_values(self):
        contacts = (
            '<md:ContactPerson contactType="technical">'
            "<md:EmailAddress>tech@example.org</md:EmailAddress>"
            "<md:EmailAddress>mailto:noc@example.org</md:EmailAddress>"
            "<md:EmailAddress>mailto:noc@example.org</md:EmailAddress>"
            "</md:ContactPerson>"
            '<md:ContactPerson contactType="other">'
            "<md:GivenName> </md:GivenName></md:ContactPerson>"
            "<md:ContactPerson><md:GivenName>No type</md:GivenName></md:ContactPerson>"
            '<md:ContactPerson contactType="security">'
            "<md:GivenName>Unknown type</md:GivenName></md:ContactPerson>"
        )
        result = self.describe_idp(contacts=contacts)
        self.assertEqual(
            result["contacts"],
            [
                {"type": "technical", "email_addresses": ["mailto:noc@example.org"]},
                {"type": "other"},
            ],
        )

    def test_endpoints_that_do_not_have_their_form(self):
        # The process uses an assertion consumer service with no index; the model needs
        # one.
        role = (
            f"<md:SPSSODescriptor {PROTOCOL}>"
            f'<md:SingleLogoutService Binding="{BINDING_POST}"'
            ' Location="https://peer-sp.example.org/slo"/>'
            f'<md:AssertionConsumerService Binding="{BINDING_POST}"'
            ' Location="https://peer-sp.example.org/acs"/>'
            "</md:SPSSODescriptor>"
        )
        self.write(PEER_SP, document(PEER_SP, role))
        result = self.result(self.as_idp({"entity": PEER_SP}))
        self.assertNotIn("assertion_consumer_services", result)
        self.assertEqual(
            result["single_logout_services"],
            [{"binding": "post", "location": "https://peer-sp.example.org/slo"}],
        )

    def test_attribute_values(self):
        extensions = (
            "<md:Extensions><mdattr:EntityAttributes>"
            f'<saml:Attribute Name="{CATEGORY}" NameFormat="{URI}">'
            f"<saml:AttributeValue> {RESEARCH} </saml:AttributeValue>"
            f'<saml:AttributeValue xsi:type="xs:anyURI">{RESEARCH}</saml:AttributeValue>'
            '<saml:AttributeValue xsi:type="xs:integer">1</saml:AttributeValue>'
            '<saml:AttributeValue xsi:nil="true"/>'
            "<saml:AttributeValue><x:b xmlns:x='urn:example'/></saml:AttributeValue>"
            "</saml:Attribute>"
            '<saml:Attribute Name="urn:example:no-value"/>'
            "</mdattr:EntityAttributes></md:Extensions>"
        )
        result = self.describe_idp(entity_extensions=extensions)
        self.assertEqual(
            result["entity_attributes"],
            [
                {
                    "name": CATEGORY,
                    "name_format": URI,
                    "values": [
                        {"type": "text", "text": RESEARCH},
                        {
                            "type": "typed_text",
                            "xsi_type": {"namespace": XS, "name": "anyURI"},
                            "text": RESEARCH,
                        },
                    ],
                }
            ],
        )

    def test_scopes_and_hints(self):
        extensions = (
            "<md:Extensions>"
            "<shibmd:Scope>example.org</shibmd:Scope>"
            "<shibmd:Scope>example.org</shibmd:Scope>"
            "<shibmd:Scope>two words</shibmd:Scope>"
            "<mdui:DiscoHints><mdui:GeolocationHint>no scheme</mdui:GeolocationHint>"
            "</mdui:DiscoHints>"
            "</md:Extensions>"
        )
        result = self.describe_idp(extensions=extensions)
        self.assertEqual(
            result["scopes"], [{"match": "literal", "value": "example.org"}]
        )
        self.assertNotIn("disco_hints", result)

    def test_first_organization_only(self):
        organization = ORGANIZATION + ORGANIZATION.replace(">Example<", ">Second<")
        result = self.describe_idp(organization=organization)
        self.assertEqual(
            result["organization"]["names"], [{"lang": "en", "text": "Example"}]
        )

    def test_file_that_the_other_methods_accept(self):
        # A file with forms that the description does not take. response.create uses it,
        # and metadata.describe accepts it too.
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
        self.assertNotIn("attribute_consuming_services", result)
        self.assertNotIn("organization", result)
        self.assertEqual(
            result["contacts"][1]["email_addresses"], ["mailto:help@example.org"]
        )


class SignedMetadataTypeTest(DescribeTestCase):
    """The xsi:type of a signed metadata file: the root signature covers the whole document,
    and only its effective PrefixList covers a namespace prefix of a value (6.3.1)."""

    def setUp(self):
        super().setUp()
        self.federation = key("describe-federation")
        self.extensions = (
            "<md:Extensions><mdattr:EntityAttributes>"
            f'<saml:Attribute Name="{CATEGORY}" NameFormat="{URI}">'
            f'<saml:AttributeValue xsi:type="xs:anyURI">{RESEARCH}</saml:AttributeValue>'
            "</saml:Attribute></mdattr:EntityAttributes></md:Extensions>"
        )

    def sign_root(self, content, prefixes=None, transforms=None):
        """The metadata `content` with a root signature that has no ID and a reference URI
        of "". The exclusive canonicalization has the PrefixList `prefixes`, or the
        transforms `transforms` when given."""
        if transforms is None:
            exclusive = saml.transform(saml.EXCLUSIVE)
            if prefixes is not None:
                inclusive = (
                    f'<ec:InclusiveNamespaces xmlns:ec="{saml.EXCLUSIVE}"'
                    f' PrefixList="{prefixes}"/>'
                )
                exclusive = saml.transform(saml.EXCLUSIVE, inclusive)
            transforms = saml.transform(saml.ENVELOPED) + exclusive
        template = saml.signature_template("_md1", uri="", transforms=transforms)
        text = content.decode().replace(
            "<md:Extensions>", template + "<md:Extensions>", 1
        )
        signed = saml.sign_node(
            text,
            self.federation,
            "urn:oasis:names:tc:SAML:2.0:metadata:EntityDescriptor",
        )
        return signed.encode()

    def signed_peer(self, extensions=None, prefixes=None, transforms=None):
        role = idp_descriptor(self.peer.certificate)
        content = document(
            IDP,
            role,
            extensions=self.extensions if extensions is None else extensions,
        )
        return self.sign_root(content, prefixes=prefixes, transforms=transforms)

    def describe_signed(self, content):
        self.write(IDP, content)
        with Process(
            "--metadata-trust",
            "signed",
            "--metadata-trust-certificate",
            self.federation.certificate_path,
        ) as process:
            return process.request("metadata.describe", {"entity": IDP})

    def test_type_of_a_value_with_a_prefix_that_the_signature_does_not_cover(self):
        signed = self.signed_peer(prefixes="md")
        result = self.result(self.describe_signed(signed))
        self.assertEqual(
            result["entity_attributes"][0]["values"],
            [{"type": "text", "text": RESEARCH}],
        )
        changed = signed.replace(
            f'xmlns:xs="{XS}"'.encode(), b'xmlns:xs="urn:evil"', 1
        )
        self.assertNotEqual(changed, signed)
        result = self.result(self.describe_signed(changed))
        self.assertEqual(
            result["entity_attributes"][0]["values"],
            [{"type": "text", "text": RESEARCH}],
        )
        self.assertNotIn("urn:evil", json.dumps(result))

    def test_type_of_a_value_with_a_prefix_in_the_prefix_list(self):
        signed = self.signed_peer(prefixes="xs")
        result = self.result(self.describe_signed(signed))
        self.assertEqual(
            result["entity_attributes"][0]["values"],
            [
                {
                    "type": "typed_text",
                    "xsi_type": {"namespace": XS, "name": "anyURI"},
                    "text": RESEARCH,
                }
            ],
        )
        changed = signed.replace(
            f'xmlns:xs="{XS}"'.encode(), b'xmlns:xs="urn:evil"', 1
        )
        self.assertNotEqual(changed, signed)
        self.assert_metadata_error(self.describe_signed(changed), "signature", IDP)

    def test_inclusive_namespaces_on_the_enveloped_transform_is_refused(self):
        prefixes = (
            f'<ec:InclusiveNamespaces xmlns:ec="{saml.EXCLUSIVE}" PrefixList="xs"/>'
        )
        transforms = saml.transform(saml.ENVELOPED, prefixes) + saml.transform(
            saml.EXCLUSIVE
        )
        signed = self.signed_peer(transforms=transforms)
        self.assert_metadata_error(self.describe_signed(signed), "signature", IDP)

    def test_unqualified_type_uses_the_default_prefix_word(self):
        extensions = (
            "<md:Extensions><mdattr:EntityAttributes>"
            f'<saml:Attribute Name="{CATEGORY}" NameFormat="{URI}">'
            f'<saml:AttributeValue xmlns="{XS}" xsi:type="anyURI">{RESEARCH}'
            "</saml:AttributeValue>"
            "</saml:Attribute></mdattr:EntityAttributes></md:Extensions>"
        )
        typed = {
            "type": "typed_text",
            "xsi_type": {"namespace": XS, "name": "anyURI"},
            "text": RESEARCH,
        }
        text = {"type": "text", "text": RESEARCH}
        for prefixes, expected in [("#default", [typed]), ("xs", [text])]:
            with self.subTest(prefixes=prefixes):
                signed = self.signed_peer(extensions=extensions, prefixes=prefixes)
                result = self.result(self.describe_signed(signed))
                self.assertEqual(
                    result["entity_attributes"][0]["values"], expected
                )


class MetadataFileTest(DescribeTestCase):
    """SPECIFICATION.md, section 9.2: type, age and bytes come from one open file."""

    def remove_entry(self, path):
        if os.path.isdir(path) and not os.path.islink(path):
            shutil.rmtree(path)
        elif os.path.lexists(path):
            os.unlink(path)

    def write_kubernetes_version(self, entity_id, content, version):
        """Puts `content` in the version directory of a Kubernetes volume layout and makes
        the file of the entity a link through `..data` to it."""
        directory = metadata_dir()
        path = saml.metadata_file_path(entity_id)
        version_path = os.path.join(directory, version)
        os.makedirs(version_path, exist_ok=True)
        with open(os.path.join(version_path, os.path.basename(path)), "wb") as file:
            file.write(content)
        data_link = os.path.join(directory, "..data")
        if os.path.lexists(data_link):
            os.unlink(data_link)
        os.symlink(version, data_link)
        if os.path.lexists(path):
            os.unlink(path)
        os.symlink("..data/" + os.path.basename(path), path)
        self.addCleanup(self.remove_entry, version_path)
        self.addCleanup(self.remove_entry, data_link)
        self.addCleanup(self.remove_entry, path)
        return os.path.join(version_path, os.path.basename(path))

    def test_file_of_a_kubernetes_configmap_volume(self):
        self.write_peer_sp()
        path = saml.metadata_file_path(PEER_SP)
        with open(path, "rb") as file:
            content = file.read()
        self.write_kubernetes_version(PEER_SP, content, "..2026_12_16_000000")
        result = self.result(self.as_idp({"entity": PEER_SP}))
        self.assertEqual(result["entity_id"], PEER_SP)

    def test_symbolic_link_that_leaves_the_directory_is_refused(self):
        self.write_peer_sp()
        path = saml.metadata_file_path(PEER_SP)
        with open(path, "rb") as file:
            content = file.read()
        outside = write_file("outside-metadata.xml", content)
        self.addCleanup(self.remove_entry, outside)
        os.remove(path)
        os.symlink(outside, path)
        self.addCleanup(self.remove_entry, path)
        self.assert_metadata_error(
            self.as_idp({"entity": PEER_SP}), "invalid", PEER_SP
        )

    def test_kubernetes_data_link_that_leaves_the_directory_is_refused(self):
        self.write_peer_sp()
        path = saml.metadata_file_path(PEER_SP)
        with open(path, "rb") as file:
            content = file.read()
        outside_version = tempfile.mkdtemp(
            prefix="metadata-outside-", dir=harness.DIRECTORY
        )
        self.addCleanup(shutil.rmtree, outside_version, True)
        with open(
            os.path.join(outside_version, os.path.basename(path)), "wb"
        ) as file:
            file.write(content)
        data_link = os.path.join(metadata_dir(), "..data")
        if os.path.lexists(data_link):
            os.unlink(data_link)
        os.symlink(outside_version, data_link)
        self.addCleanup(self.remove_entry, data_link)
        os.remove(path)
        os.symlink("..data/" + os.path.basename(path), path)
        self.addCleanup(self.remove_entry, path)
        self.assert_metadata_error(
            self.as_idp({"entity": PEER_SP}), "invalid", PEER_SP
        )

    def test_file_larger_than_a_read_buffer(self):
        self.write_peer_sp()
        path = saml.metadata_file_path(PEER_SP)
        with open(path, "ab") as file:
            file.write(b"<!--" + b"x" * (256 * 1024) + b"-->")
        result = self.result(self.as_idp({"entity": PEER_SP}))
        self.assertEqual(result["entity_id"], PEER_SP)

    def test_file_that_is_too_large(self):
        self.write_peer_sp()
        path = saml.metadata_file_path(PEER_SP)
        with open(path, "ab") as file:
            file.write(b" " * (1024 * 1024))
        response = self.as_idp({"entity": PEER_SP})
        self.assert_metadata_error(response, "invalid", PEER_SP)
        self.assertIn("too large", response["error"]["message"])

    def test_file_that_is_not_a_regular_file(self):
        path = saml.metadata_file_path(PEER_SP)
        os.mkfifo(path, 0o600)
        self.addCleanup(self.remove_entry, path)
        self.assert_metadata_error(
            self.as_idp({"entity": PEER_SP}), "invalid", PEER_SP
        )

    def test_replaced_file_uses_the_age_of_the_new_file(self):
        self.write_peer_sp()
        path = saml.metadata_file_path(PEER_SP)
        with open(path, "rb") as file:
            content = file.read()
        old = self.write_kubernetes_version(
            PEER_SP, content, "..2026_12_16_000000"
        )
        old_time = time.time() - 7200
        os.utime(old, (old_time, old_time))
        self.assert_metadata_error(
            self.as_idp({"entity": PEER_SP}), "stale", PEER_SP
        )
        self.write_kubernetes_version(PEER_SP, content, "..2026_12_16_010000")
        result = self.result(self.as_idp({"entity": PEER_SP}))
        self.assertLess(result["metadata"]["age_seconds"], 60)
        self.assertEqual(
            result["metadata"]["sha256"], hashlib.sha256(content).hexdigest()
        )
        changed = content + b"\n"
        self.write_kubernetes_version(PEER_SP, changed, "..2026_12_16_020000")
        result = self.result(self.as_idp({"entity": PEER_SP}))
        self.assertEqual(
            result["metadata"]["sha256"], hashlib.sha256(changed).hexdigest()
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

    def test_endpoint_url_that_is_not_a_web_url(self):
        # An endpoint with a binding that the process uses: the file is invalid, and the
        # result does not leave the endpoint out.
        for attributes in (
            ' Location="javascript:alert(1)"',
            ' Location="https://peer-sp.example.org/slo"'
            ' ResponseLocation="ftp://peer-sp.example.org/slo"',
        ):
            with self.subTest(attributes=attributes):
                role = (
                    f"<md:SPSSODescriptor {PROTOCOL}>"
                    f'<md:SingleLogoutService Binding="{BINDING_POST}"{attributes}/>'
                    f'<md:AssertionConsumerService Binding="{BINDING_POST}"'
                    ' Location="https://peer-sp.example.org/acs" index="0"/>'
                    "</md:SPSSODescriptor>"
                )
                self.write(PEER_SP, document(PEER_SP, role))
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


class MetadataFilePermissionTest(unittest.TestCase):
    @unittest.skipUnless(os.geteuid() == 0, "starts a process of a different user")
    def test_file_that_the_process_cannot_read_is_invalid(self):
        main = key("main")
        peer = key("peer")
        with tempfile.TemporaryDirectory(prefix="saml-glovebox-permission-") as directory:
            os.chmod(directory, 0o755)
            descriptor = os.path.join(directory, "sp.json")
            shutil.copy(
                descriptor_file(
                    "permission.json",
                    harness.sp_descriptor(
                        [signing_and_encryption_key(main.certificate)]
                    ),
                ),
                descriptor,
            )
            os.chmod(descriptor, 0o644)
            # The process runs as NOBODY: its keys are in a directory that it owns.
            keys = os.path.join(directory, "keys")
            shutil.copytree(key_directory(main.path), keys)
            for item in (keys, *(entry.path for entry in os.scandir(keys))):
                os.chown(item, NOBODY, NOBODY)
            metadata_directory = os.path.join(directory, "metadata")
            os.mkdir(metadata_directory, 0o755)
            os.chmod(metadata_directory, 0o755)
            path = os.path.join(
                metadata_directory, os.path.basename(saml.metadata_file_path(IDP))
            )
            with open(path, "wb") as file:
                file.write(
                    entity_descriptor(
                        idp_role(key_descriptor(peer.certificate, "signing")), IDP
                    )
                )
            os.chmod(path, 0o600)
            options = [
                "--descriptor",
                descriptor,
                "--active-keys",
                keys,
                "--metadata-dir",
                metadata_directory,
                "--metadata-trust",
                "source",
            ]
            with Process(*options, entity=False, user=NOBODY) as process:
                response = process.request("metadata.describe", {"entity": IDP})
            check_error(self, response, -32004, "invalid", 1)
            self.assertEqual(response["error"]["data"]["cause"], "invalid")
            self.assertEqual(response["error"]["data"]["entity"], IDP)
            self.assertEqual(response["error"]["data"]["path"], path)


if __name__ == "__main__":
    unittest.main()
