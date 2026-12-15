"""Tests of the XML of a descriptor.

The internal writer and strict reader are tested in src/testing/descriptor_xml_tests.cpp:
the round trip, the ignored members, the accepted XML variants and the refusal codes. This
module keeps the externally visible part and the rich descriptors that test_start.py
uses: the production `metadata sign` command writes a fixed XML document and reads it back
with its own strict reader before it writes the file.
"""

import base64
import copy
import json
import os
import ssl
import unittest

import descriptor_reference as reference
from test_metadata_sign import EXAMPLE_KEYS, Signed, check, example, until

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
    def test_valid_examples_sign_and_the_reader_accepts_them(self):
        for (directory, role), (algorithms, _) in EXAMPLE_KEYS.items():
            with self.subTest(directory=directory, role=role):
                signed = Signed(example(directory, role), algorithms)
                result = signed.sign(valid_until=until(7))
                self.assertEqual(result.returncode, 0, result.stderr)
                checked = check(signed)
                self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_the_xml_is_fixed(self):
        signed = Signed(example("web_sso", "sp"), ["rsa:2048"])
        valid_until = until(7)
        first = signed.sign(valid_until=valid_until)
        self.assertEqual(first.returncode, 0, first.stderr)
        first_xml = signed.xml()
        second = signed.sign(valid_until=valid_until, existing="replace")
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(signed.xml(), first_xml)
        self.assertNotIn("\n<md:", first_xml.split("\n", 1)[1])
        self.assertNotIn("conforms_to", first_xml)
        self.assertNotIn("saml2int", first_xml)


if __name__ == "__main__":
    unittest.main()
