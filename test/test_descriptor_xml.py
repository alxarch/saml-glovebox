"""Tests of the XML of the descriptor: write, resolve and the strict reader.

SPECIFICATION.md, section 13.1.5.

- Law 1: read(write(d), d.conforms_to) is resolve(d), for each valid example and for two
  descriptors with each member. A change of one value of d changes the XML: write ignores
  no member.
- Law 2: for XML that the reader accepts, write(read(X)) is X after the changes that the
  specification permits (prefixes, attribute order, white space, comments, the form of a
  boolean, absent flags, isDefault, the order of different kinds in md:Extensions, the
  white space of mdui:Keywords, CDATA and character references).
- Law 3: the reader refuses what the descriptor cannot hold, with a code of
  descriptor-XML-01 to -16. Each code has a fixture.
"""

import base64
import copy
import json
import os
import re
import ssl
import unittest

import descriptor_reference as reference
from harness import TEST_EXECUTABLE, Process

VALID_UNTIL = "2030-01-01T00:00:00Z"
CERTIFICATES = os.path.join(reference.EXAMPLES, "certs")


def read_example(path):
    with open(os.path.join(reference.EXAMPLES, path), encoding="utf-8") as file:
        return json.load(file)


def resolve(value):
    """The descriptor with each certificate of a file as an inline certificate."""
    resolved = copy.deepcopy(value)
    for key in resolved["keys"]:
        certificate = key["certificate"]
        if certificate["source"] != "file":
            continue
        with open(
            os.path.join(reference.EXAMPLES, certificate["path"]), encoding="ascii"
        ) as file:
            der = ssl.PEM_cert_to_DER_cert(file.read())
        key["certificate"] = {
            "source": "inline",
            "der_base64": base64.b64encode(der).decode("ascii"),
        }
    return resolved


def certificate(name):
    """An inline certificate of a file of the examples."""
    return resolve({"keys": [{"certificate": {"source": "file", "path": name}}]})[
        "keys"
    ][0]["certificate"]


EXTENSIONS = [
    {
        "content": "elements",
        "namespace": "urn:example:federation",
        "name": "Service",
        "attributes": {
            "level": "gold",
            "{http://www.w3.org/XML/1998/namespace}lang": "en",
            "{urn:example:other}flag": "on",
        },
        "elements": [
            {
                "content": "text",
                "namespace": "urn:example:federation",
                "name": "Note",
                "text": "  kept as it is  ",
            },
            {"content": "empty", "namespace": "urn:example:inner", "name": "Empty"},
            {
                "content": "elements",
                "namespace": "urn:example:federation",
                "name": "Level2",
                "elements": [
                    {
                        "content": "elements",
                        "namespace": "urn:example:federation",
                        "name": "Level3",
                        "elements": [
                            {
                                "content": "text",
                                "namespace": "urn:example:federation",
                                "name": "Level4",
                                "text": "deep",
                            }
                        ],
                    }
                ],
            },
        ],
    },
    {
        "content": "text",
        "namespace": "urn:example:second",
        "name": "Value",
        "text": "https://example.org/value",
    },
]


def rich_sp():
    """A service provider with each member that the form can have."""
    value = read_example("valid/web_sso/sp.json")
    value["keys"] = [
        {"use": "signing", "certificate": certificate("certs/sp-signing-2026.pem")},
        {
            "use": "encryption",
            "certificate": certificate("certs/sp-encryption-2026.pem"),
            "content_encryption_methods": ["aes256-gcm", "aes128-gcm", "aes128-cbc"],
            "key_transport_methods": ["rsa-oaep-sha256", "rsa-oaep-mgf1p"],
        },
        {
            "use": "signing_and_encryption",
            "certificate": certificate("certs/sp-2026.pem"),
            "content_encryption_methods": ["aes256-gcm"],
        },
    ]
    value["assertion_consumer_services"] = {
        "default_index": 2,
        "endpoints": [
            {"index": 1, "binding": "post", "location": "https://sp.example.org/acs/1"},
            {"index": 2, "binding": "post", "location": "https://sp.example.org/acs/2"},
        ],
    }
    value["single_logout_services"] = [
        {
            "binding": "redirect",
            "location": "https://sp.example.org/slo",
            "response_location": "https://sp.example.org/slo/response",
        },
        {"binding": "post", "location": "https://sp.example.org/slo"},
    ]
    value["name_id_formats"] = ["urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"]
    value["ui_info"] = {
        "display_names": [
            {"lang": "en", "text": "Example"},
            {"lang": "el", "text": "Παράδειγμα"},
        ],
        "descriptions": [{"lang": "en", "text": "A service & more <here>"}],
        "keywords": [{"lang": "en", "words": ["research", "open science", "data"]}],
        "information_urls": [{"lang": "en", "url": "https://sp.example.org/info"}],
        "privacy_statement_urls": [
            {"lang": "en", "url": "https://sp.example.org/privacy"}
        ],
        "logos": [
            {
                "url": "https://sp.example.org/logo.png",
                "width_pixels": 80,
                "height_pixels": 60,
            },
            {
                "url": "data:image/png;base64,iVBORw0KGgo=",
                "width_pixels": 16,
                "height_pixels": 16,
                "lang": "en",
            },
        ],
    }
    value["attribute_consuming_services"] = {
        "default_index": 0,
        "services": [
            {
                "index": 0,
                "names": [{"lang": "en", "text": "Login"}],
                "descriptions": [{"lang": "en", "text": "The attributes of a login"}],
                "requested_attributes": [
                    {
                        "name": "urn:oid:0.9.2342.19200300.100.1.3",
                        "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
                        "friendly_name": "mail",
                        "is_required": True,
                    },
                    {
                        "name": "urn:oid:1.3.6.1.4.1.5923.1.1.1.7",
                        "is_required": False,
                        "values": [{"type": "text", "text": "urn:example:entitlement"}],
                    },
                ],
            }
        ],
    }
    value["discovery_responses"] = {
        "default_index": 0,
        "endpoints": [{"index": 0, "location": "https://sp.example.org/discovery"}],
    }
    value["role_extensions"] = copy.deepcopy(EXTENSIONS)
    value["contacts"] = [
        {
            "type": "support",
            "company": "Example",
            "given_name": "Ada",
            "sur_name": "Lovelace",
            "email_addresses": ["mailto:support@example.org"],
            "telephone_numbers": ["+30 210 0000000"],
        }
    ]
    value["registration"] = {
        "authority": "https://federation.example.net/",
        "instant": "2024-03-01T09:00:00Z",
        "policies": [{"lang": "en", "url": "https://federation.example.net/policy"}],
    }
    value["entity_attributes"] = [
        {
            "name": "http://macedir.org/entity-category",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "values": [
                {
                    "type": "text",
                    "text": "http://refeds.org/category/research-and-scholarship",
                },
                {
                    "type": "typed_text",
                    "xsi_type": {
                        "namespace": "http://www.w3.org/2001/XMLSchema",
                        "name": "anyURI",
                    },
                    "text": "https://example.org/category",
                },
                {"type": "text", "text": ""},
            ],
        },
    ]
    value["algorithm_support"] = {
        "digest_methods": ["sha256", "sha512"],
        "signing_methods": [
            {"method": "rsa-sha256", "min_key_bits": 2048, "max_key_bits": 4096},
            {"method": "ecdsa-sha256"},
        ],
    }
    value["entity_extensions"] = copy.deepcopy(EXTENSIONS)
    return value


def rich_idp():
    """An identity provider with each member that the form can have."""
    value = read_example("valid/eidas/idp.json")
    value["attributes"] = [
        {"name": "urn:oid:2.5.4.42", "friendly_name": "givenName"},
        {
            "name": "urn:oid:2.5.4.4",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "values": [
                {
                    "type": "typed_text",
                    "xsi_type": {
                        "namespace": "http://www.w3.org/2001/XMLSchema",
                        "name": "string",
                    },
                    "text": "a value",
                }
            ],
        },
    ]
    value["scopes"] = [
        {"match": "literal", "value": "example.eu"},
        {"match": "regexp", "pattern": "^.+\\.example\\.eu$"},
    ]
    value["disco_hints"] = {
        "ip_hints": ["192.0.2.0/24"],
        "domain_hints": ["example.eu"],
        "geolocation_hints": ["geo:59.33,18.06"],
    }
    value["role_extensions"] = copy.deepcopy(EXTENSIONS)
    value["single_sign_on_services"].append(
        {"binding": "redirect", "location": "https://idp.example.eu/sso/redirect"}
    )
    return value


class DescriptorXmlTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.process = Process(executable=TEST_EXECUTABLE)

    @classmethod
    def tearDownClass(cls):
        cls.process.close()

    def result(self, method, params):
        response = self.process.request(method, params)
        self.assertIn("result", response, response)
        return response["result"]

    def write(self, value, valid_until=VALID_UNTIL):
        params = {"text": json.dumps(value), "directory": reference.EXAMPLES}
        if valid_until is not None:
            params["valid_until"] = valid_until
        result = self.result("test.descriptor_xml", params)
        self.assertIn("xml", result, result)
        return result["xml"]

    def read(self, xml, conforms_to):
        return self.result(
            "test.descriptor_read", {"xml": xml, "conforms_to": conforms_to}
        )

    def read_code(self, xml, conforms_to=("web_sso",)):
        result = self.read(xml, list(conforms_to))
        self.assertIn("problems", result, result.get("json"))
        return result["problems"][0]["code"]

    def assert_law_1(self, value):
        xml = self.write(value)
        result = self.read(xml, value["conforms_to"])
        self.assertIn("json", result, result.get("problems"))
        self.assertEqual(json.loads(result["json"]), resolve(value))
        self.assertEqual(result["issuance"]["valid_until"], VALID_UNTIL)
        self.assertFalse(result["issuance"]["signed_root"])
        return xml

    def test_law_1_for_the_valid_examples(self):
        for path in reference.example_files("valid"):
            with self.subTest(path=path):
                self.assert_law_1(read_example(path))

    def test_law_1_for_each_member(self):
        for value in (rich_sp(), rich_idp()):
            with self.subTest(role=value["role"]):
                self.assert_law_1(value)

    def test_the_xml_is_fixed(self):
        value = rich_sp()
        first = self.write(value)
        self.assertEqual(self.write(value), first)
        self.assertNotIn("\n<md:", first.split("\n", 1)[1])
        self.assertNotIn("conforms_to", first)
        self.assertNotIn("saml2int", first)

    def test_write_ignores_no_member(self):
        """A change of one text of the descriptor changes the XML."""
        for value in (rich_sp(), rich_idp()):
            base = self.write(value)
            for path in text_paths(value):
                if path[-1] in (
                    "document",
                    "protocol",
                    "role",
                    "source",
                    "use",
                    "type",
                    "content",
                    "match",
                    "der_base64",
                    "binding",
                    "namespace",
                    "lang",
                    "sp_type",
                    "node_country",
                ):
                    continue
                if path[0] == "conforms_to":
                    continue
                changed = copy.deepcopy(value)
                set_path(changed, path, change_text(get_path(changed, path)))
                # A word of a list or a file name changes to a value that the descriptor
                # cannot have: such a change is not a test of write.
                checked = self.result("test.descriptor", {"text": json.dumps(changed)})
                if checked["problems"] or path[-1] == "path":
                    continue
                with self.subTest(role=value["role"], path=path):
                    self.assertNotEqual(self.write(changed), base)

    def test_law_2(self):
        """XML that is equal to the written XML after the permitted changes is read to the
        same descriptor, and written again to the same bytes."""
        value = rich_sp()
        base = self.write(value)
        variants = law_2_variants(base)
        self.assertEqual(len(variants), 10)
        for name, variant in variants.items():
            with self.subTest(change=name):
                self.assertNotEqual(variant, base)
                result = self.read(variant, value["conforms_to"])
                self.assertIn("json", result, result.get("problems"))
                self.assertEqual(json.loads(result["json"]), resolve(value))
                again = self.write(json.loads(result["json"]))
                self.assertEqual(again, base)

    def test_issuance_data(self):
        base = self.write(rich_sp())
        signed = base.replace(
            "><md:Extensions>",
            ' ID="_a1" cacheDuration="PT1H"><ds:Signature><ds:SignedInfo/></ds:Signature>'
            "<md:Extensions>",
            1,
        )
        result = self.read(signed, ["web_sso"])
        self.assertIn("json", result, result.get("problems"))
        self.assertEqual(
            result["issuance"],
            {
                "valid_until": VALID_UNTIL,
                "cache_duration": "PT1H",
                "id": "_a1",
                "signed_root": True,
            },
        )
        unsigned = self.read(self.write(rich_sp(), valid_until=None), ["web_sso"])
        self.assertEqual(unsigned["issuance"], {"signed_root": False})

    def test_codes_of_the_reader(self):
        sp = self.write(rich_sp())
        idp = self.write(rich_idp())
        cases = law_3_cases(sp, idp)
        self.assertEqual(
            sorted({code for code, _, _ in cases}),
            [f"descriptor-XML-{number:02d}" for number in range(1, 17)],
        )
        for code, name, xml in cases:
            with self.subTest(code=code, case=name):
                self.assertNotIn(xml, (sp, idp))
                conforms_to = ["eidas"] if "IDPSSODescriptor" in xml else ["web_sso"]
                self.assertEqual(self.read_code(xml, conforms_to), code)


def text_paths(value, path=()):
    """The path of each text of a JSON value."""
    found = []
    if isinstance(value, dict):
        for name, item in value.items():
            found.extend(text_paths(item, (*path, name)))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(text_paths(item, (*path, index)))
    elif isinstance(value, str):
        found.append(path)
    return found


def get_path(value, path):
    for part in path:
        value = value[part]
    return value


def set_path(value, path, item):
    for part in path[:-1]:
        value = value[part]
    value[path[-1]] = item


def change_text(text):
    """A different text of the same form."""
    if text == "":
        return "x"
    if re.fullmatch(r"[0-9]{4}-.*Z", text):
        return text.replace("2024", "2025")
    if text.startswith("data:"):
        return text + "A"
    return text[:-1] + ("y" if text[-1] != "y" else "z")


def law_2_variants(base):
    """Documents that the specification makes equal to `base` (section 13.1.5, rule 2)."""
    variants = {}
    # N1: other prefixes, and a declaration on an inner element.
    variants["prefixes"] = (
        base.replace("md:", "m:")
        .replace("xmlns:md=", "xmlns:m=")
        .replace(
            "<m:SPSSODescriptor ",
            '<m:SPSSODescriptor xmlns:other="urn:oasis:names:tc:SAML:2.0:metadata" ',
            1,
        )
    )
    # N2: the order of attributes.
    variants["attribute order"] = base.replace(
        'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" '
        'AuthnRequestsSigned="true" WantAssertionsSigned="true"',
        'WantAssertionsSigned="true" AuthnRequestsSigned="true" '
        'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"',
    )
    # N3: white space between elements, and comments.
    variants["white space and comments"] = base.replace("><md:", ">\n  <md:").replace(
        "</md:Organization>", "<!-- a comment --></md:Organization>"
    )
    # N5: the forms of a boolean, and white space around a URI and a number.
    variants["value forms"] = (
        base.replace('AuthnRequestsSigned="true"', 'AuthnRequestsSigned=" 1 "')
        .replace('index="1"', 'index=" 1 "')
        .replace(
            'Location="https://sp.example.org/acs/1"',
            'Location=" https://sp.example.org/acs/1 "',
        )
    )
    # N7: the default by the rule of SAML Metadata 2.2.3, with isDefault="false" on others.
    variants["isDefault"] = base.replace(
        'Location="https://sp.example.org/acs/1" index="1"',
        'Location="https://sp.example.org/acs/1" index="1" isDefault="false"',
    )
    # N8: the order of different kinds in md:Extensions, and of the methods of a key.
    sp_type = re.search(r"<mdrpi:RegistrationInfo.*?</mdrpi:RegistrationInfo>", base)
    variants["order in md:Extensions"] = base.replace(sp_type.group(0), "").replace(
        "</md:Extensions><md:SPSSODescriptor",
        sp_type.group(0) + "</md:Extensions>" "<md:SPSSODescriptor",
        1,
    )
    methods = re.search(
        r'(<md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>'
        r'<md:EncryptionMethod Algorithm="[^"]*"/><md:EncryptionMethod Algorithm="[^"]*"/>)'
        r'(<md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep">.*?'
        r"</md:EncryptionMethod>)",
        base,
    )
    variants["order of the methods of a key"] = base.replace(
        methods.group(0), methods.group(2) + methods.group(1)
    )
    # N9: white space between keywords.
    variants["keywords"] = base.replace(
        "research open+science data", " research\n\topen+science  data "
    )
    # N10: an empty element, CDATA, and character references.
    variants["empty element"] = re.sub(
        r"<(x[0-9]+):Empty( [^>]*)?/>", r"<\1:Empty\2></\1:Empty>", base, count=1
    )
    variants["CDATA and references"] = base.replace(
        ">Login<", "><![CDATA[Log]]>&#105;n<"
    )
    return {name: variant for name, variant in variants.items() if variant != base}


def law_3_cases(sp, idp):
    """(code, name, document) for each code of the reader."""
    cases = []

    def add(code, name, document):
        cases.append((code, name, document))

    add(
        "descriptor-XML-01",
        "an unknown element",
        sp.replace(
            "<md:NameIDFormat>",
            '<md:ManageNameIDService Binding="urn:oasis:names:tc:SAML:2.0:bindings:'
            'HTTP-POST" Location="https://sp.example.org/m"/><md:NameIDFormat>',
            1,
        ),
    )
    add(
        "descriptor-XML-01",
        "an unknown attribute",
        sp.replace(
            "<md:SPSSODescriptor ", '<md:SPSSODescriptor errorURL="https://e/" ', 1
        ),
    )
    add(
        "descriptor-XML-01",
        "text in element content",
        sp.replace("</md:Organization>", "text</md:Organization>", 1),
    )
    add(
        "descriptor-XML-01",
        "an element out of its order",
        re.sub(
            r"(<md:NameIDFormat>.*?</md:NameIDFormat>)(.*?)(</md:SPSSODescriptor>)",
            r"\2\1\3",
            sp,
            count=1,
        ),
    )
    add(
        "descriptor-XML-02",
        "another root",
        sp.replace("md:EntityDescriptor", "md:EntitiesDescriptor"),
    )
    add(
        "descriptor-XML-03",
        "two roles",
        sp.replace(
            "</md:SPSSODescriptor>",
            "</md:SPSSODescriptor>"
            + re.search(r"<md:SPSSODescriptor.*?</md:SPSSODescriptor>", sp).group(0),
            1,
        ),
    )
    add(
        "descriptor-XML-03",
        "another role descriptor",
        sp.replace(
            "</md:SPSSODescriptor>",
            "</md:SPSSODescriptor><md:AttributeAuthorityDescriptor "
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"/>',
            1,
        ),
    )
    add(
        "descriptor-XML-03",
        "another protocol",
        sp.replace(
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"',
            'protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol '
            'urn:oasis:names:tc:SAML:1.1:protocol"',
            1,
        ),
    )
    add(
        "descriptor-XML-04",
        "a SOAP endpoint",
        sp.replace(
            "urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect",
            "urn:oasis:names:tc:SAML:2.0:bindings:SOAP",
            1,
        ),
    )
    add(
        "descriptor-XML-05",
        "a key name",
        sp.replace("<ds:KeyInfo>", "<ds:KeyInfo><ds:KeyName>a</ds:KeyName>", 1),
    )
    add(
        "descriptor-XML-06",
        "white space around a name",
        sp.replace(">Login<", "> Login<", 1),
    )
    add(
        "descriptor-XML-07",
        "a boolean that is not one",
        sp.replace('AuthnRequestsSigned="true"', 'AuthnRequestsSigned="yes"', 1),
    )
    add(
        "descriptor-XML-07",
        "a number with a sign",
        sp.replace('index="1"', 'index="+1"', 1),
    )
    add(
        "descriptor-XML-07",
        "a time with a fraction",
        sp.replace(VALID_UNTIL, "2030-01-01T00:00:00.5Z", 1),
    )
    add(
        "descriptor-XML-08",
        "no xml:lang",
        sp.replace('<md:ServiceName xml:lang="en">', "<md:ServiceName>", 1),
    )
    add(
        "descriptor-XML-08",
        "xml:space",
        sp.replace("<md:Organization>", '<md:Organization xml:space="preserve">', 1),
    )
    add(
        "descriptor-XML-09",
        "two defaults",
        sp.replace(
            'Location="https://sp.example.org/acs/1" index="1"',
            'Location="https://sp.example.org/acs/1" index="1" isDefault="true"',
            1,
        ),
    )
    add(
        "descriptor-XML-10",
        "a typed namespace with no type",
        sp.replace(
            "<md:Extensions><mdrpi:RegistrationInfo",
            '<md:Extensions><mdrpi:PublicationInfo publisher="https://p/"/>'
            "<mdrpi:RegistrationInfo",
            1,
        ),
    )
    add(
        "descriptor-XML-10",
        "eidas:SPType in the role",
        sp.replace("<md:SPSSODescriptor", "<md:SPSSODescriptor", 1).replace(
            "<mdui:UIInfo>", "<eidas:SPType>public</eidas:SPType><mdui:UIInfo>", 1
        ),
    )
    add(
        "descriptor-XML-11",
        "mixed content",
        re.sub(r"(<(x[0-9]+):Value [^>]*>)", r"\1<\2:Inner/>", sp, count=1),
    )
    add("descriptor-XML-12", "a QName in a value", sp.replace(">deep<", ">md:Name<", 1))
    add(
        "descriptor-XML-13",
        "five levels",
        re.sub(r">deep</(x[0-9]+):Level4>", r"><\1:Level5/></\1:Level4>", sp, count=1),
    )
    add(
        "descriptor-XML-14",
        "a processing instruction",
        sp.replace("<md:Organization>", "<md:Organization><?target data?>", 1),
    )
    add(
        "descriptor-XML-15",
        "xsi:nil",
        sp.replace(
            "<saml:AttributeValue></saml:AttributeValue>",
            '<saml:AttributeValue xsi:nil="true"></saml:AttributeValue>',
            1,
        ).replace("<saml:AttributeValue/>", '<saml:AttributeValue xsi:nil="true"/>', 1),
    )
    add(
        "descriptor-XML-15",
        "an unknown xsi:type",
        idp.replace('xsi:type="xs:string"', 'xsi:type="xs:int"', 1),
    )
    add(
        "descriptor-XML-16",
        "a rule with a code",
        sp.replace('index="2"', 'index="1"', 1),
    )
    add(
        "descriptor-XML-16",
        "a profile rule",
        idp.replace('entityID="https://', 'entityID="http://', 1),
    )
    return cases


if __name__ == "__main__":
    unittest.main()
