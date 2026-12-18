"""The proof of the eidas profile at the JSON-RPC boundary.

Each test names the rule IDs that it proves. `CoverageTest` compares those IDs with the
rule table of the profile in `process.describe`.
"""

import base64
import itertools
import json
import unittest
import urllib.parse
import xml.etree.ElementTree as ElementTree
import zlib

import harness
import saml
import schema
from harness import (
    EIDAS_ALGORITHM_SUPPORT,
    EXECUTABLE,
    Process,
    descriptor_file,
    eidas_encryption_key,
    idp_role,
    key,
    key_descriptor,
    key_directory,
    metadata_dir,
    mode_word,
    signing_and_encryption_key,
    signing_key,
    sp_role,
    write_file,
)

_ids = itertools.count()
IDP_EIDAS = "https://idp.example.org/idp"
LOA_LOW = "http://eidas.europa.eu/LoA/low"
LOA_SUBSTANTIAL = "http://eidas.europa.eu/LoA/substantial"
LOA_HIGH = "http://eidas.europa.eu/LoA/high"


def rule(*ids):
    def mark(test):
        test.rule_ids = ids
        return test

    return mark


def settings(**changes):
    value = {
        "mode": "sp",
        "profile": {"default": {"name": "eidas"}},
        "signature": {"rsa_padding": "pss"},
        "metadata": {"require_valid_until": True},
    }
    value.update(changes)
    return write_file(f"eidas-{next(_ids)}.json", json.dumps(value))


def idp_settings(**changes):
    value = {
        "mode": "idp",
        "profile": {"default": {"name": "eidas"}},
        "signature": {"rsa_padding": "pss"},
        "response": {
            "signing": "both",
            "encryption": "required",
            "encryption_algorithm": "aes256-gcm",
            "key_transport": "rsa-oaep-sha256",
        },
        "metadata": {"require_valid_until": True},
    }
    value.update(changes)
    return write_file(f"eidas-{next(_ids)}.json", json.dumps(value))


def start(*options):
    import subprocess

    result = subprocess.run(
        [EXECUTABLE, *options],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    return result.returncode, result.stderr, result.stdout


def check(*options):
    return start(
        mode_word(*options),
        "check",
        "--metadata-dir",
        metadata_dir(),
        "--metadata-trust",
        "source",
        *options,
    )


def info(*options):
    with Process("--metadata-dir", metadata_dir(), *options, entity=False) as process:
        return process.request("process.describe")["result"]


def eidas_sp():
    return key("eidas-sp", "ec:P-384")


def eidas_idp():
    return key("eidas-idp", "rsa:3072")


def eidas_sp_encryption():
    return key("eidas-sp-encryption", "rsa:3072")


def sp_descriptor(
    key_item=None,
    keys=None,
    sp_type="public",
    encryption=None,
    node_country="SE",
    **members,
):
    """The file of a local eIDAS service provider. `keys` replaces the signing key of
    `key_item` and the encryption key of `encryption`."""
    key_item = key_item or eidas_sp()
    encryption = encryption or eidas_sp_encryption()
    if keys is None:
        keys = [
            signing_key(key_item.certificate),
            eidas_encryption_key(encryption.certificate),
        ]
    eidas = {}
    if node_country is not None:
        eidas["node_country"] = node_country
    if sp_type is not None:
        eidas["sp_type"] = sp_type
    value = harness.sp_descriptor(
        keys,
        entity_id="https://sp.example.org/sp",
        conforms_to=["eidas"],
        authn_requests_signed=True,
        eidas=eidas,
        algorithm_support=EIDAS_ALGORITHM_SUPPORT,
    )
    value.update(members)
    return descriptor_file(f"eidas-sp-{next(_ids)}.json", value)


def idp_descriptor(key_item=None, keys=None, node_country="SE"):
    """The file of a local eIDAS identity provider with the signing key of `key_item`."""
    key_item = key_item or eidas_idp()
    if keys is None:
        keys = [signing_key(key_item.certificate)]
    value = harness.idp_descriptor(
        keys,
        entity_id=IDP_EIDAS,
        conforms_to=["eidas"],
        want_authn_requests_signed=True,
        eidas={"node_country": node_country},
        algorithm_support=EIDAS_ALGORITHM_SUPPORT,
    )
    return descriptor_file(f"eidas-idp-{next(_ids)}.json", value)


def valid_metadata(keys, role=None):
    return saml.write_metadata(
        keys,
        entity_id=IDP_EIDAS,
        attributes=' validUntil="2099-01-01T00:00:00Z"',
        role=role,
    )


def assert_error(test, response, code, rule_id=None, detail=None):
    test.assertIn("error", response, response)
    test.assertEqual(response["error"]["code"], code, response)
    if detail is not None:
        test.assertEqual(response["error"]["data"]["detail"], detail, response)
    if rule_id is not None:
        test.assertEqual(response["error"]["data"].get("rule"), rule_id, response)
    return response["error"]


class StartRulesTest(unittest.TestCase):
    def setUp(self):
        self.sp_key = eidas_sp()
        self.sp_encryption = eidas_sp_encryption()
        self.idp_key = eidas_idp()

    def check(self, descriptor, key_item, encryption_key=None, **changes):
        paths = [key_item.path]
        if encryption_key is not None:
            paths.append(encryption_key.path)
        options = ["--descriptor", descriptor, "--active-keys", key_directory(*paths)]
        with open(descriptor) as file:
            role = json.load(file)["role"]
        make_settings = idp_settings if role == "idp" else settings
        options += ["--settings", make_settings(**changes)]
        return check(*options)

    @rule("eidas-MD-01")
    def test_md01_valid_until(self):
        descriptor = sp_descriptor(self.sp_key)
        status, error, _ = self.check(
            descriptor,
            self.sp_key,
            encryption_key=self.sp_encryption,
            metadata={},
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-MD-01", error)

    @rule("eidas-MD-02")
    def test_md02_key_descriptor_use(self):
        keys = [signing_and_encryption_key(self.sp_key.certificate)]
        descriptor = sp_descriptor(self.sp_key, keys)
        status, error, _ = self.check(descriptor, self.sp_key)
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-MD-02", error)

    @rule("eidas-MD-03")
    def test_md03_different_keys(self):
        keys = [
            signing_key(self.sp_key.certificate),
            eidas_encryption_key(self.sp_key.certificate),
        ]
        descriptor = sp_descriptor(self.sp_key, keys)
        status, error, _ = self.check(descriptor, self.sp_key)
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-MD-03", error)

    @rule("eidas-MD-04")
    def test_md04_https_entity_id(self):
        descriptor = sp_descriptor(self.sp_key, entity_id="http://sp.example.org/sp")
        status, error, _ = self.check(
            descriptor, self.sp_key, encryption_key=self.sp_encryption
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-MD-04", error)

    @rule("eidas-MD-05")
    def test_md05_node_country(self):
        descriptor = sp_descriptor(self.sp_key, node_country=None)
        status, error, _ = self.check(
            descriptor, self.sp_key, encryption_key=self.sp_encryption
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-MD-05", error)

    @rule("eidas-KEY-04")
    def test_key04_local_p256_is_refused(self):
        p256 = key("eidas-p256-local", "ec:P-256")
        descriptor = sp_descriptor(p256)
        status, error, _ = self.check(
            descriptor, p256, encryption_key=self.sp_encryption
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-KEY-04", error)

    @rule("eidas-REQ-01")
    def test_req01_signed_request(self):
        descriptor = sp_descriptor(self.sp_key, authn_requests_signed=False)
        status, error, _ = check(
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.sp_key.path),
            "--settings",
            settings(signature={}),
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-REQ-01", error)

    @rule("eidas-SIG-01")
    def test_sig01_response_signing(self):
        descriptor = idp_descriptor(self.idp_key)
        value = {
            "response": {
                "signing": "assertions",
                "encryption": "required",
                "encryption_algorithm": "aes256-gcm",
                "key_transport": "rsa-oaep-sha256",
            }
        }
        status, error, _ = self.check(descriptor, self.idp_key, **value)
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-SIG-01", error)

    @rule("eidas-SIG-02")
    def test_sig02_rsa_pss_and_size(self):
        descriptor = idp_descriptor(self.idp_key)
        status, error, _ = self.check(descriptor, self.idp_key)
        self.assertEqual(status, 0, error)
        status, error, _ = self.check(
            descriptor, self.idp_key, signature={"rsa_padding": "pkcs1"}
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-SIG-02", error)
        small = key("eidas-idp-2048", "rsa:2048")
        descriptor = idp_descriptor(small)
        status, error, _ = self.check(descriptor, small)
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-SIG-02", error)

    @rule("eidas-SIG-03")
    def test_sig03_idp_needs_signing_key(self):
        # The schema refuses a descriptor with no key that signs.
        keys = [eidas_encryption_key(self.idp_key.certificate)]
        descriptor = idp_descriptor(self.idp_key, keys=keys)
        status, error, _ = self.check(descriptor, self.idp_key)
        self.assertEqual(status, 2, error)

    @rule("eidas-ENC-01")
    def test_enc01_response_encryption(self):
        descriptor = idp_descriptor(self.idp_key)
        status, error, _ = self.check(
            descriptor,
            self.idp_key,
            response={
                "signing": "both",
                "encryption": "never",
                "encryption_algorithm": "aes256-gcm",
                "key_transport": "rsa-oaep-sha256",
            },
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-ENC-01", error)

    @rule("eidas-ENC-02")
    def test_enc02_aes_gcm(self):
        descriptor = idp_descriptor(self.idp_key)
        status, error, _ = self.check(
            descriptor,
            self.idp_key,
            response={
                "signing": "both",
                "encryption": "required",
                "encryption_algorithm": "aes128-cbc",
                "key_transport": "rsa-oaep-mgf1p",
            },
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-ENC-02", error)

    @rule("eidas-KEY-01")
    def test_key01_rsa_size(self):
        small = key("eidas-sp-2048", "rsa:2048")
        keys = [
            signing_key(self.sp_key.certificate),
            signing_key(small.certificate),
            eidas_encryption_key(self.sp_encryption.certificate),
        ]
        descriptor = sp_descriptor(self.sp_key, keys)
        status, error, _ = self.check(
            descriptor, self.sp_key, encryption_key=self.sp_encryption
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-KEY-01", error)

    @rule("eidas-KEY-02")
    def test_key02_ec_size_and_encryption_certificate(self):
        tiny = key("eidas-ec224", "ec:secp224r1")
        keys = [
            signing_key(self.sp_key.certificate),
            signing_key(tiny.certificate),
            eidas_encryption_key(self.sp_encryption.certificate),
        ]
        descriptor = sp_descriptor(self.sp_key, keys)
        status, error, _ = self.check(
            descriptor, self.sp_key, encryption_key=self.sp_encryption
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-KEY-02", error)
        signing_only = [signing_key(self.sp_key.certificate)]
        descriptor = sp_descriptor(self.sp_key, signing_only)
        status, error, _ = self.check(descriptor, self.sp_key)
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-KEY-02", error)

    @rule("eidas-KEY-03")
    def test_key03_key_transport(self):
        descriptor = idp_descriptor(self.idp_key)
        status, error, _ = self.check(
            descriptor,
            self.idp_key,
            response={
                "signing": "both",
                "encryption": "required",
                "encryption_algorithm": "aes256-gcm",
                "key_transport": "rsa-oaep-mgf1p",
            },
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-KEY-03", error)


class ResponseRulesTest(unittest.TestCase):
    def setUp(self):
        # The eIDAS key transport RSA-OAEP-SHA256 needs a 3072-bit RSA key of the SP.
        self.sp_key = key("eidas-sp-rsa", "rsa:3072")
        self.sp_encryption = eidas_sp_encryption()
        self.idp_key = eidas_idp()
        saml.clear_metadata()
        valid_metadata([self.idp_key])
        saml.write_metadata(
            [],
            entity_id=saml.SP,
            attributes=' validUntil="2099-01-01T00:00:00Z"',
            role=sp_role(
                key_descriptor(self.sp_key.certificate, "signing")
                + key_descriptor(self.sp_encryption.certificate, "encryption")
            ),
        )
        self.settings = settings()
        self.sp_descriptor = sp_descriptor(self.sp_key)
        self.idp_descriptor = idp_descriptor(self.idp_key)

    def verify(
        self,
        document,
        authn_context=None,
        include_authn_context=True,
        required_attributes=None,
        force_authn_since=None,
    ):
        requirement = {
            "mode": "solicited",
            "request_id": "_request1",
            "issuer": IDP_EIDAS,
            "recipient": saml.ACS,
        }
        if include_authn_context:
            requirement["authn_context"] = authn_context or {
                "comparison": "exact",
                "class_refs": [LOA_SUBSTANTIAL],
            }
        if required_attributes is not None:
            requirement["required_attributes"] = required_attributes
        if force_authn_since is not None:
            requirement["force_authn_since"] = force_authn_since
        params = {
            "message": {
                "binding": "post",
                "encoded": base64.b64encode(document.encode()).decode(),
            },
            "require": requirement,
        }
        with Process(
            "--descriptor",
            self.sp_descriptor,
            "--active-keys",
            key_directory(self.sp_key.path, self.sp_encryption.path),
            "--settings",
            self.settings,
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
            "--limits-request-ms",
            "5000",
            entity=False,
        ) as process:
            return process.request("response.verify", params)

    def create_response(
        self,
        class_ref=LOA_SUBSTANTIAL,
        attributes=None,
        settings_override=None,
        authn_instant="2026-12-01T09:59:58Z",
    ):
        assertion = {
            "subject": {"name_id": {"value": "u7x2k", "format": saml.PERSISTENT}},
            "authn_statements": [
                {
                    "authn_instant": authn_instant,
                    "context": {"class_ref": class_ref},
                }
            ],
            "attributes": attributes or [],
        }
        params = {
            "sp": saml.SP,
            "in_response_to": "_request1",
            "assertions": [assertion],
        }
        with Process(
            "--descriptor",
            self.idp_descriptor,
            "--active-keys",
            key_directory(self.idp_key.path),
            "--settings",
            settings_override or idp_settings(),
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
            "--limits-request-ms",
            "5000",
            entity=False,
        ) as process:
            response = process.request("response.create", params)
        self.assertIn("result", response, response)
        return base64.b64decode(response["result"]["encoded"]).decode()

    def pss_response(self, content):
        document = saml.login_response(
            content,
            signature=saml.signature_template("_r1", method=saml.RSA_SHA256),
            issuer=IDP_EIDAS,
            destination=saml.ACS,
        )
        document = saml.sign(document, self.idp_key, "_r1")
        return saml.sign_pss(document, self.idp_key, saml.pss_params())

    def response_without_name_id(self):
        subject = (
            "<saml:Subject>"
            f'<saml:SubjectConfirmation Method="{saml.BEARER}">'
            f'<saml:SubjectConfirmationData Recipient="{saml.ACS}"'
            f' NotOnOrAfter="{saml.utc(300)}" InResponseTo="_request1"/>'
            "</saml:SubjectConfirmation></saml:Subject>"
        )
        return self.pss_response(saml.login_assertion(subject=subject, attributes=""))

    def assert_ok(self, response):
        self.assertIn("result", response, response)
        self.assertEqual(
            schema.problems(
                response["result"], schema.result_schema("response.verify")
            ),
            [],
        )
        return response["result"]

    @rule("eidas-SIG-01")
    def test_sig01_success_response_needs_root_signature(self):
        self.assert_ok(self.verify(self.create_response()))
        document = saml.login_response(
            saml.login_assertion(
                signature=saml.signature_template("_a1"), attributes=""
            ),
            issuer=IDP_EIDAS,
            destination=saml.ACS,
        )
        document = saml.sign(document, self.idp_key, "_a1")
        document = saml.sign_pss(document, self.idp_key, saml.pss_params())
        assert_error(self, self.verify(document), -32003, "eidas-SIG-01", "not_signed")

    @rule("eidas-ENC-01")
    def test_enc01_assertion_is_encrypted(self):
        self.assert_ok(self.verify(self.create_response()))
        plain = self.pss_response(saml.login_assertion(attributes=""))
        assert_error(self, self.verify(plain), -32005, "eidas-ENC-01", "profile")

    @rule("eidas-RESP-02")
    def test_resp02_response_needs_name_id(self):
        error = assert_error(
            self,
            self.verify(self.response_without_name_id()),
            -32005,
            "eidas-RESP-02",
            "profile",
        )
        self.assertEqual(error["data"]["reason"], "condition")

    @rule("eidas-ALG-01")
    def test_alg01_signature_method(self):
        self.assert_ok(self.verify(self.create_response()))
        document = saml.login_response(
            saml.login_assertion(attributes=""),
            signature=saml.signature_template("_r1", method=saml.RSA_SHA256),
            issuer=IDP_EIDAS,
            destination=saml.ACS,
        )
        document = saml.sign(document, self.idp_key, "_r1")
        error = assert_error(
            self, self.verify(document), -32003, "eidas-ALG-01", "not_permitted"
        )
        self.assertEqual(error["data"]["reason"], "signature")

    @rule("eidas-KEY-01")
    def test_key01_peer_rsa_size(self):
        small = key("eidas-peer-2048", "rsa:2048")
        valid_metadata([], role=idp_role(key_descriptor(small.certificate, "signing")))
        assert_error(self, self.verify(self.create_response()), -32004, "eidas-KEY-01")

    @rule("eidas-KEY-02")
    def test_key02_peer_ec_size(self):
        tiny = key("eidas-peer-ec224", "ec:secp224r1")
        valid_metadata([], role=idp_role(key_descriptor(tiny.certificate, "signing")))
        assert_error(self, self.verify(self.create_response()), -32004, "eidas-KEY-02")

    @rule("eidas-LOA-03")
    def test_loa03_requirement_is_necessary(self):
        error = assert_error(
            self,
            self.verify(self.create_response(), include_authn_context=False),
            -32602,
            "eidas-LOA-03",
            "authn_context",
        )
        self.assertEqual(error["data"]["reason"], "invalid_params")

    @rule("eidas-LOA-01")
    def test_loa01_response_class_is_an_eidas_loa(self):
        document = self.create_response(
            class_ref=saml.PASSWORD,
            settings_override=idp_settings(profile={"default": {"name": "web_sso"}}),
        )
        error = assert_error(
            self, self.verify(document), -32005, "eidas-LOA-01", "authn_context"
        )
        self.assertEqual(error["data"]["reason"], "condition")

    @rule("eidas-LOA-02")
    def test_loa02_requirement(self):
        document = self.create_response()
        self.assert_ok(self.verify(document))
        self.assert_ok(
            self.verify(
                document,
                authn_context={"comparison": "minimum", "class_refs": [LOA_LOW]},
            )
        )
        for requirement in (
            {"comparison": "exact", "class_refs": [LOA_HIGH]},
            {"comparison": "minimum", "class_refs": [LOA_HIGH]},
        ):
            error = assert_error(
                self,
                self.verify(document, authn_context=requirement),
                -32005,
                "eidas-LOA-02",
                "authn_context",
            )
            self.assertEqual(error["data"]["reason"], "condition")
        error = assert_error(
            self,
            self.verify(
                document,
                authn_context={"comparison": "minimum", "class_refs": [saml.PASSWORD]},
            ),
            -32602,
            "eidas-LOA-02",
            "authn_context",
        )
        self.assertEqual(error["data"]["reason"], "invalid_params")

    @rule("eidas-IDP-07")
    def test_idp07_force_authn_since(self):
        old = self.create_response(authn_instant=saml.utc(-120))
        self.assert_ok(self.verify(old, force_authn_since=saml.utc(-180)))
        error = assert_error(
            self,
            self.verify(old, force_authn_since=saml.utc(-60)),
            -32005,
            "eidas-IDP-07",
            "profile",
        )
        self.assertEqual(error["data"]["reason"], "condition")

    def test_p256_peer_is_accepted_inbound(self):
        p256 = key("eidas-inbound-p256", "ec:P-256")
        saml.clear_metadata()
        saml.write_metadata(
            [],
            entity_id=IDP_EIDAS,
            attributes=' validUntil="2099-01-01T00:00:00Z"',
            role=idp_role(key_descriptor(p256.certificate, "signing")),
        )
        with Process(
            "--descriptor",
            self.sp_descriptor,
            "--active-keys",
            key_directory(self.sp_key.path, self.sp_encryption.path),
            "--settings",
            self.settings,
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
            entity=False,
        ) as process:
            response = process.request(
                "metadata.describe", {"entity": IDP_EIDAS, "role": "idp"}
            )
        self.assertIn("result", response, response)

    @rule("eidas-2.4.2-required-attribute")
    def test_required_attributes(self):
        document = self.create_response(attributes=eidas_attributes())
        self.assert_ok(
            self.verify(document, required_attributes=[EIDAS_PERSON_IDENTIFIER])
        )
        error = assert_error(
            self,
            self.verify(
                document,
                required_attributes=[
                    "http://eidas.europa.eu/attributes/naturalperson/Gender"
                ],
            ),
            -32005,
            "eidas-2.4.2-required-attribute",
            "required_attribute",
        )
        self.assertEqual(error["data"]["reason"], "condition")


NS = {
    "samlp": "urn:oasis:names:tc:SAML:2.0:protocol",
    "saml": "urn:oasis:names:tc:SAML:2.0:assertion",
    "eidas": "http://eidas.europa.eu/saml-extensions",
}


def inflate(query):
    parameters = dict(part.split("=", 1) for part in query.split("&"))
    document = base64.b64decode(urllib.parse.unquote(parameters["SAMLRequest"]))
    return zlib.decompress(document, -15), parameters


XSD_NAMESPACE = "http://www.w3.org/2001/XMLSchema"
ATTRNAME_URI = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri"
EIDAS_PERSON_IDENTIFIER = (
    "http://eidas.europa.eu/attributes/naturalperson/PersonIdentifier"
)
EIDAS_CURRENT_FAMILY_NAME = (
    "http://eidas.europa.eu/attributes/naturalperson/CurrentFamilyName"
)
EIDAS_CURRENT_GIVEN_NAME = (
    "http://eidas.europa.eu/attributes/naturalperson/CurrentGivenName"
)
EIDAS_DATE_OF_BIRTH = "http://eidas.europa.eu/attributes/naturalperson/DateOfBirth"


def eidas_attributes():
    return [
        {
            "name": EIDAS_PERSON_IDENTIFIER,
            "name_format": ATTRNAME_URI,
            "values": ["u7x2k"],
        },
        {
            "name": EIDAS_CURRENT_FAMILY_NAME,
            "name_format": ATTRNAME_URI,
            "values": ["Doe"],
        },
        {
            "name": EIDAS_CURRENT_GIVEN_NAME,
            "name_format": ATTRNAME_URI,
            "values": ["Jane"],
        },
        {
            "name": EIDAS_DATE_OF_BIRTH,
            "name_format": ATTRNAME_URI,
            "values": [
                {
                    "type": {"namespace": XSD_NAMESPACE, "name": "date"},
                    "text": "1970-01-01",
                }
            ],
        },
    ]


def mandatory_attributes():
    return [
        {
            "name": (
                "http://eidas.europa.eu/attributes/naturalperson/PersonIdentifier"
            ),
            "is_required": True,
        },
        {
            "name": (
                "http://eidas.europa.eu/attributes/naturalperson/CurrentFamilyName"
            ),
            "is_required": True,
        },
        {
            "name": (
                "http://eidas.europa.eu/attributes/naturalperson/CurrentGivenName"
            ),
            "is_required": True,
        },
        {
            "name": "http://eidas.europa.eu/attributes/naturalperson/DateOfBirth",
            "is_required": True,
        },
    ]


class CreateRequestRulesTest(unittest.TestCase):
    def setUp(self):
        self.sp_key = eidas_sp()
        self.sp_encryption = eidas_sp_encryption()
        self.idp_key = eidas_idp()
        saml.clear_metadata()
        valid_metadata([self.idp_key])
        self.settings = settings(signature={})
        self.sp_descriptor = sp_descriptor(self.sp_key)

    def options(self):
        return {
            "requested_authn_context": {
                "comparison": "minimum",
                "class_refs": [LOA_HIGH],
            },
            "name_id_policy": {
                "format": "urn:oasis:names:tc:SAML:2.0:nameid-format:unspecified"
            },
            "eidas": {"requested_attributes": mandatory_attributes()},
        }

    def create(self, options, descriptor=None):
        with Process(
            "--descriptor",
            descriptor or self.sp_descriptor,
            "--active-keys",
            key_directory(self.sp_key.path, self.sp_encryption.path),
            "--settings",
            self.settings,
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
            entity=False,
        ) as process:
            return process.request(
                "authn_request.create",
                {"idp": IDP_EIDAS, "relay_state": "rs", "options": options},
            )

    def sp_type_of_request(self, descriptor):
        response = self.create(self.options(), descriptor)
        self.assertIn("result", response, response)
        document, _ = inflate(response["result"]["query"])
        extensions = ElementTree.fromstring(document).find("samlp:Extensions", NS)
        return extensions.find("eidas:SPType", NS).text

    def test_sp_type_of_the_descriptor(self):
        # The descriptor writes eidas:SPType in the entity descriptor, as the example of
        # eIDAS SAML Message Format 4.1 has it.
        descriptor = sp_descriptor(self.sp_key, sp_type="private")
        self.assertEqual(self.sp_type_of_request(descriptor), "private")

    @rule("eidas-REQ-04")
    def test_valid_request(self):
        response = self.create(self.options())
        self.assertIn("result", response, response)
        result = response["result"]
        self.assertEqual(result["binding"], "redirect")
        document, parameters = inflate(result["query"])
        self.assertIn("Signature", parameters)
        root = ElementTree.fromstring(document)
        self.assertEqual(root.get("ForceAuthn"), "true")
        self.assertEqual(root.get("IsPassive"), "false")
        self.assertIsNone(root.get("ProtocolBinding"))
        self.assertIsNone(root.get("AssertionConsumerServiceURL"))
        extensions = root.find("samlp:Extensions", NS)
        self.assertEqual(extensions.find("eidas:SPType", NS).text, "public")
        attributes = extensions.findall(
            "eidas:RequestedAttributes/eidas:RequestedAttribute", NS
        )
        self.assertEqual(len(attributes), 4)
        for attribute in attributes:
            self.assertEqual(
                attribute.get("NameFormat"),
                "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            )
            self.assertEqual(attribute.get("isRequired"), "true")

    @rule("eidas-REQ-02")
    def test_req02_force_authn(self):
        options = self.options()
        options["force_authn"] = False
        assert_error(self, self.create(options), -32602, "eidas-REQ-02", "force_authn")

    @rule("eidas-REQ-03")
    def test_req03_is_passive(self):
        options = self.options()
        options["is_passive"] = True
        assert_error(self, self.create(options), -32602, "eidas-REQ-03", "is_passive")

    @rule("eidas-REQ-05")
    def test_req05_requested_authn_context(self):
        options = self.options()
        del options["requested_authn_context"]
        assert_error(
            self,
            self.create(options),
            -32602,
            "eidas-REQ-05",
            "requested_authn_context",
        )
        options = self.options()
        options["requested_authn_context"] = {
            "comparison": "minimum",
            "class_refs": [saml.PASSWORD],
        }
        assert_error(
            self,
            self.create(options),
            -32602,
            "eidas-REQ-05",
            "requested_authn_context",
        )
        options = self.options()
        options["requested_authn_context"] = {
            "comparison": "exact",
            "class_refs": [LOA_HIGH],
        }
        assert_error(
            self,
            self.create(options),
            -32602,
            "eidas-REQ-05",
            "requested_authn_context",
        )

    @rule("eidas-REQ-06")
    def test_req06_name_id_policy(self):
        options = self.options()
        del options["name_id_policy"]
        assert_error(
            self, self.create(options), -32602, "eidas-REQ-06", "name_id_policy"
        )

    @rule("eidas-REQ-07")
    def test_req07_typed_member_and_sp_type(self):
        options = self.options()
        del options["eidas"]
        assert_error(self, self.create(options), -32602, "eidas-REQ-07", "eidas")
        options = self.options()
        options["eidas"]["sp_type"] = "public"
        assert_error(self, self.create(options), -32602, "eidas-REQ-07", "sp_type")
        # A descriptor with no sp_type is refused at the start: an eIDAS service provider
        # has it in its metadata.
        status, error, _ = check(
            "--descriptor",
            sp_descriptor(self.sp_key, sp_type=None),
            "--active-keys",
            key_directory(self.sp_key.path, self.sp_encryption.path),
            "--settings",
            self.settings,
        )
        self.assertEqual(status, 2, error)
        self.assertIn("eidas-REQ-07", error)

    @rule("eidas-REQ-08")
    def test_req08_requested_attributes(self):
        options = self.options()
        options["eidas"]["requested_attributes"][0]["name"] = "urn:example:attr"
        assert_error(
            self,
            self.create(options),
            -32602,
            "eidas-REQ-08",
            "requested_attributes",
        )
        options = self.options()
        options["eidas"]["requested_attributes"] = mandatory_attributes()[:1]
        assert_error(
            self,
            self.create(options),
            -32602,
            "eidas-REQ-08",
            "requested_attributes",
        )

    @rule("eidas-REQ-09")
    def test_req09_caller_eidas_extension(self):
        options = self.options()
        options["extensions"] = [
            {
                "namespace": "http://eidas.europa.eu/saml-extensions",
                "name": "SPType",
                "children": ["public"],
            }
        ]
        assert_error(self, self.create(options), -32602, "eidas-REQ-09", "extensions")

    @rule("eidas-ATTR-01")
    def test_attr01_natural_and_legal(self):
        options = self.options()
        options["eidas"]["requested_attributes"].append(
            {
                "name": (
                    "http://eidas.europa.eu/attributes/legalperson/"
                    "LegalPersonIdentifier"
                ),
                "is_required": True,
            }
        )
        assert_error(
            self,
            self.create(options),
            -32602,
            "eidas-ATTR-01",
            "requested_attributes",
        )


class ResponseCreateRulesTest(unittest.TestCase):
    def setUp(self):
        self.sp_key = key("eidas-sp-rsa", "rsa:3072")
        self.idp_key = eidas_idp()
        saml.clear_metadata()
        saml.write_metadata(
            [],
            entity_id=saml.SP,
            attributes=' validUntil="2099-01-01T00:00:00Z"',
            role=sp_role(key_descriptor(self.sp_key.certificate)),
        )
        self.settings = idp_settings()
        self.idp_descriptor = idp_descriptor(self.idp_key)

    def assertion(self, **changes):
        value = {
            "subject": {"name_id": {"value": "u7x2k", "format": saml.PERSISTENT}},
            "authn_statements": [
                {
                    "authn_instant": "2026-12-01T09:59:58Z",
                    "context": {"class_ref": LOA_SUBSTANTIAL},
                }
            ],
            "attributes": eidas_attributes(),
        }
        value.update(changes)
        return value

    def create(self, assertions):
        with Process(
            "--descriptor",
            self.idp_descriptor,
            "--active-keys",
            key_directory(self.idp_key.path),
            "--settings",
            self.settings,
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
            entity=False,
        ) as process:
            return process.request(
                "response.create",
                {
                    "sp": saml.SP,
                    "in_response_to": "_request1",
                    "assertions": assertions,
                },
            )

    @rule("eidas-RESP-02")
    def test_valid_response(self):
        response = self.create([self.assertion()])
        self.assertIn("result", response, response)
        self.assertTrue(response["result"]["encrypted"])

    @rule("eidas-RESP-03")
    def test_resp03_authn_context(self):
        assertion = self.assertion()
        assertion["authn_statements"][0]["context"]["class_ref"] = saml.PASSWORD
        assert_error(
            self,
            self.create([assertion]),
            -32602,
            "eidas-RESP-03",
            "authn_context",
        )

    @rule("eidas-ATTR-02")
    def test_attr02_attribute_shape(self):
        assertion = self.assertion()
        assertion["attributes"][0][
            "name_format"
        ] = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
        assert_error(
            self, self.create([assertion]), -32602, "eidas-ATTR-02", "attribute"
        )
        assertion = self.assertion()
        assertion["attributes"][0]["values"] = [""]
        assert_error(
            self, self.create([assertion]), -32602, "eidas-ATTR-02", "attribute"
        )
        assertion = self.assertion()
        assertion["attributes"][0]["name"] = "urn:example:attr"
        assert_error(
            self, self.create([assertion]), -32602, "eidas-ATTR-02", "attribute"
        )

    @rule("eidas-ATTR-03")
    def test_attr03_mandatory_attributes(self):
        assertion = self.assertion()
        assertion["attributes"] = eidas_attributes()[1:]
        assert_error(
            self, self.create([assertion]), -32602, "eidas-ATTR-03", "attribute"
        )
        assertion = self.assertion()
        assertion["attributes"][3]["values"] = ["1970-01-01"]
        assert_error(
            self, self.create([assertion]), -32602, "eidas-ATTR-03", "attribute"
        )
        assertion = self.assertion()
        assertion["attributes"][0]["values"] = ["u7 x2k"]
        assert_error(
            self, self.create([assertion]), -32602, "eidas-ATTR-03", "attribute"
        )


class CoverageTest(unittest.TestCase):
    def test_every_rule_has_a_test(self):
        result = info(
            "--descriptor",
            sp_descriptor(),
            "--active-keys",
            key_directory(eidas_sp().path, eidas_sp_encryption().path),
            "--settings",
            settings(signature={}),
        )
        listed = set(result["profile"]["rules"]["eidas"])
        covered = set()
        for name, value in list(globals().items()):
            if not isinstance(value, type) or not issubclass(value, unittest.TestCase):
                continue
            for method_name in dir(value):
                for rule_id in getattr(getattr(value, method_name), "rule_ids", []):
                    covered.add(rule_id)
        self.assertEqual(listed, covered)
