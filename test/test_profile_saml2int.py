"""The proof of the saml2int profile at the JSON-RPC boundary.

Each test names the rule IDs that it proves. `CoverageTest` compares those IDs with the
rule table of the profile in `process.describe`: a rule with no test fails the suite, and a
test of a rule that the process does not list fails it too.
"""

import base64
import itertools
import json
import subprocess
import unittest
import xml.etree.ElementTree as ElementTree

import harness
import saml
import schema
from harness import (
    BINDING_POST,
    BINDING_REDIRECT,
    EXECUTABLE,
    Process,
    descriptor_file,
    entity_descriptor,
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
from saml import (
    ACS,
    IDP,
    SP,
    encode,
    encrypt,
    login_assertion,
    login_response,
    sign,
    signature_template,
    utc,
)

_ids = itertools.count()


def rule(*ids):
    """Marks a test with the rule IDs that it proves."""

    def mark(test):
        test.rule_ids = ids
        return test

    return mark


def settings(**changes):
    """A saml2int settings file for the sp mode."""
    value = {
        "mode": "sp",
        "profile": {"default": {"name": "saml2int"}},
        "checks": {"clock_skew_seconds": 180},
        "metadata": {"require_valid_until": True},
        "signature": {"rsa_padding": "pkcs1"},
    }
    value.update(changes)
    return write_file(f"saml2int-{next(_ids)}.json", json.dumps(value))


def idp_settings(**changes):
    """A saml2int settings file for the idp mode."""
    value = {
        "mode": "idp",
        "profile": {"default": {"name": "saml2int"}},
        "checks": {"clock_skew_seconds": 180},
        "metadata": {"require_valid_until": True},
        "signature": {"rsa_padding": "pkcs1"},
        "response": {
            "signing": "both",
            "encryption": "required",
            "encryption_algorithm": "aes256-gcm",
            "key_transport": "rsa-oaep-mgf1p",
        },
    }
    value.update(changes)
    return write_file(f"saml2int-{next(_ids)}.json", json.dumps(value))


def start(*options):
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


def sp_descriptor(main, entity_id=SP, keys=None):
    """The file of a local service provider that names saml2int in conforms_to."""
    if keys is None:
        keys = [signing_and_encryption_key(main.certificate)]
    value = harness.sp_descriptor(keys, entity_id=entity_id, conforms_to=["saml2int"])
    return descriptor_file(f"saml2int-sp-{next(_ids)}.json", value)


def idp_descriptor(main, scope=True, entity_id=IDP, keys=None, scopes=None):
    """The file of a local identity provider that names saml2int in conforms_to. It has the
    literal scope example.org, or `scopes`, or no scope."""
    if keys is None:
        keys = [signing_and_encryption_key(main.certificate)]
    if scopes is None and scope:
        scopes = [{"match": "literal", "value": "example.org"}]
    value = harness.idp_descriptor(
        keys, entity_id=entity_id, conforms_to=["saml2int"], scopes=scopes
    )
    return descriptor_file(f"saml2int-idp-{next(_ids)}.json", value)


def saml2int_process(*options):
    """The default process of the tests, with a descriptor that names saml2int in
    conforms_to: the settings of the test name that profile."""
    main = key("main")
    return Process(
        "--descriptor",
        sp_descriptor(main),
        "--active-keys",
        key_directory(main.path),
        "--metadata-dir",
        metadata_dir(),
        *options,
        entity=False,
    )


def valid_metadata(keys, entity_id=IDP, role=None):
    """A metadata file with a validUntil in the future."""
    return saml.write_metadata(
        keys,
        entity_id=entity_id,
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
        self.main = key("main")
        self.idp = key("idp")
        self.sp_descriptor = sp_descriptor(self.main)
        self.base = ["--descriptor", self.sp_descriptor, "--active-keys", key_directory(self.main.path)]

    @rule("saml2int-SDP-G01")
    def test_g01_clock_skew(self):
        for skew in (180, 300):
            status, error, _ = check(
                *self.base, "--settings", settings(checks={"clock_skew_seconds": skew})
            )
            self.assertEqual(status, 0, error)
        for skew in (179, 301):
            status, error, _ = check(
                *self.base, "--settings", settings(checks={"clock_skew_seconds": skew})
            )
            self.assertEqual(status, 2, error)
            self.assertIn("saml2int-SDP-G01", error)

    @rule("saml2int-SDP-G04")
    def test_g04_entity_id(self):
        for entity_id in ("urn:example:sp", "https://sp.example.org/sp"):
            descriptor = sp_descriptor(self.main, entity_id=entity_id)
            status, error, _ = check(
                "--descriptor",
                descriptor,
                "--active-keys",
                key_directory(self.main.path),
                "--settings",
                settings(),
            )
            self.assertEqual(status, 0, error)
        # An entity ID that is not an absolute URI does not have the form of the schema
        # (descriptor-JSON-02); the test of the length is the test of the profile rule.
        for entity_id in ("https://sp.example.org/" + "a" * 240,):
            descriptor = sp_descriptor(self.main, entity_id=entity_id)
            status, error, _ = check(
                "--descriptor",
                descriptor,
                "--active-keys",
                key_directory(self.main.path),
                "--settings",
                settings(),
            )
            self.assertEqual(status, 2, error)
            self.assertIn("saml2int-SDP-G04", error)

    @rule("saml2int-SDP-MD03")
    def test_md03_start(self):
        value = json.loads(open(settings()).read())
        del value["metadata"]
        path = write_file("saml2int-md03.json", json.dumps(value))
        status, error, _ = check(*self.base, "--settings", path)
        self.assertEqual(status, 2, error)
        self.assertIn("saml2int-SDP-MD03", error)

    @rule("saml2int-SDP-MD05")
    def test_md05_local_key_needs_a_certificate(self):
        # The schema of the descriptor refuses the key before the profile rule.
        local_key = signing_and_encryption_key(self.main.certificate)
        del local_key["certificate"]
        status, error, _ = check(
            "--descriptor",
            sp_descriptor(self.main, keys=[local_key]),
            "--active-keys",
            key_directory(self.main.path),
            "--settings",
            settings(),
        )
        self.assertEqual(status, 2, error)
        self.assertIn("descriptor-JSON-02: at /keys/0/certificate", error)

    @rule("saml2int-SDP-MD06")
    def test_md06_start(self):
        weak = key("saml2int-weak", "rsa:1024")
        keys = [
            signing_and_encryption_key(self.main.certificate),
            signing_key(weak.certificate),
        ]
        descriptor = sp_descriptor(self.main, keys=keys)
        status, error, _ = check(
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--settings",
            settings(),
        )
        self.assertEqual(status, 2, error)
        self.assertIn("saml2int-SDP-MD06", error)

    @rule("saml2int-SDP-MD07")
    def test_md07_start(self):
        small = key("saml2int-ec224", "ec:secp224r1")
        keys = [
            signing_and_encryption_key(self.main.certificate),
            signing_key(small.certificate),
        ]
        descriptor = sp_descriptor(self.main, keys=keys)
        status, error, _ = check(
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--settings",
            settings(),
        )
        self.assertEqual(status, 2, error)
        self.assertIn("saml2int-SDP-MD07", error)

    @rule("saml2int-SDP-MD08")
    def test_md08_start(self):
        # A local SP with a signing-only key has no encryption certificate.
        descriptor = sp_descriptor(self.main, keys=[signing_key(self.main.certificate)])
        status, error, _ = check(
            "--descriptor",
            descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--settings",
            settings(),
        )
        self.assertEqual(status, 2, error)
        self.assertIn("saml2int-SDP-MD08", error)

    @rule("saml2int-SDP-IDP14")
    def test_idp14_start(self):
        for scope, expected in ((True, 0), (False, 2)):
            descriptor = idp_descriptor(self.idp, scope=scope)
            status, error, _ = check(
                "--descriptor",
                descriptor,
                "--active-keys",
                key_directory(self.idp.path),
                "--settings",
                idp_settings(),
            )
            self.assertEqual(status, expected, error)
            if expected:
                self.assertIn("saml2int-SDP-IDP14", error)
        descriptor = idp_descriptor(
            self.idp, scopes=[{"match": "regexp", "pattern": "^example\\.org$"}]
        )
        status, error, _ = check(
            "--descriptor", descriptor, "--active-keys", key_directory(self.idp.path), "--settings", idp_settings()
        )
        self.assertEqual(status, 2, error)
        self.assertIn("saml2int-SDP-IDP14", error)

    @rule("saml2int-SDP-ALG01")
    def test_alg01_start(self):
        for changes in (
            {"signature": {"rsa_padding": "pss"}},
            {
                "response": {
                    "signing": "both",
                    "encryption": "required",
                    "encryption_algorithm": "aes128-cbc",
                    "key_transport": "rsa-oaep-mgf1p",
                }
            },
            {
                "response": {
                    "signing": "both",
                    "encryption": "required",
                    "encryption_algorithm": "aes256-gcm",
                    "key_transport": "rsa-oaep-sha256",
                }
            },
        ):
            descriptor = idp_descriptor(self.idp)
            status, error, _ = check(
                "--descriptor",
                descriptor,
                "--active-keys",
                key_directory(self.idp.path),
                "--settings",
                idp_settings(**changes),
            )
            self.assertEqual(status, 2, error)
            self.assertIn("saml2int-SDP-ALG01", error)

    @rule("saml2int-SDP-IDP09")
    def test_idp09_start(self):
        descriptor = idp_descriptor(self.idp)
        value = json.loads(open(idp_settings()).read())
        value["response"]["signing"] = "assertions"
        path = write_file("saml2int-idp09.json", json.dumps(value))
        status, error, _ = check(
            "--descriptor", descriptor, "--active-keys", key_directory(self.idp.path), "--settings", path
        )
        self.assertEqual(status, 2, error)
        self.assertIn("saml2int-SDP-IDP09: response.signing must be both", error)

    @rule("saml2int-SDP-IDP11")
    def test_idp11_start(self):
        descriptor = idp_descriptor(self.idp)
        value = json.loads(open(idp_settings()).read())
        value["response"]["encryption"] = "never"
        path = write_file("saml2int-idp11.json", json.dumps(value))
        status, error, _ = check(
            "--descriptor", descriptor, "--active-keys", key_directory(self.idp.path), "--settings", path
        )
        self.assertEqual(status, 2, error)
        self.assertIn("saml2int-SDP-IDP11", error)


class ResponseRulesTest(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.idp = key("idp")
        saml.clear_metadata()
        valid_metadata([self.idp])
        self.settings = settings()

    def verify(self, document, **require):
        params = {
            "message": {"binding": "post", "encoded": encode(document)},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
                **require,
            },
        }
        with saml2int_process("--settings", self.settings) as process:
            return process.request("response.verify", params)

    def valid(
        self,
        assertion_id="_a1",
        statements=None,
        attributes="",
        encrypt_assertion=True,
        root_method=saml.RSA_SHA256,
        root_digest=saml.SHA256,
        more="",
    ):
        assertion = login_assertion(
            assertion_id=assertion_id,
            statements=statements,
            attributes=attributes,
        )
        content = saml.encrypted(assertion) if encrypt_assertion else assertion
        document = login_response(
            content + more,
            signature=signature_template("_r1", method=root_method, digest=root_digest),
        )
        if encrypt_assertion:
            document = encrypt(
                document,
                self.main,
                assertion_id,
                data=saml.AES256_GCM,
                transport=saml.RSA_OAEP,
            )
        return sign(document, self.idp, "_r1")

    def assert_ok(self, response):
        self.assertIn("result", response, response)
        self.assertEqual(
            schema.problems(
                response["result"], schema.result_schema("response.verify")
            ),
            [],
        )
        return response["result"]

    @rule("saml2int-SDP-IDP09")
    def test_idp09_success_response_needs_root_signature(self):
        self.assert_ok(self.verify(self.valid()))
        document = login_response(login_assertion(signature=signature_template("_a1")))
        document = sign(document, self.idp, "_a1")
        error = assert_error(
            self, self.verify(document), -32003, "saml2int-SDP-IDP09", "not_signed"
        )
        self.assertEqual(error["data"]["reason"], "signature")

    @rule("saml2int-SDP-IDP10")
    def test_idp10_one_assertion_and_statements(self):
        self.assert_ok(self.verify(self.valid()))
        two = login_response(
            login_assertion(assertion_id="_a1") + login_assertion(assertion_id="_a2"),
            signature=signature_template("_r1"),
        )
        two = sign(two, self.idp, "_r1")
        assert_error(self, self.verify(two), -32005, "saml2int-SDP-IDP10", "profile")
        none = login_assertion(statements="", attributes="")
        document = login_response(
            saml.encrypted(none), signature=signature_template("_r1")
        )
        document = encrypt(document, self.main, "_a1", data=saml.AES256_GCM)
        document = sign(document, self.idp, "_r1")
        assert_error(
            self, self.verify(document), -32005, "saml2int-SDP-IDP10", "profile"
        )

    @rule("saml2int-SDP-IDP11")
    def test_idp11_assertion_is_encrypted(self):
        self.assert_ok(self.verify(self.valid()))
        plain = login_response(login_assertion(), signature=signature_template("_r1"))
        plain = sign(plain, self.idp, "_r1")
        assert_error(self, self.verify(plain), -32005, "saml2int-SDP-IDP11", "profile")

    @rule("saml2int-SDP-IDP07")
    def test_idp07_force_authn_since(self):
        statement = (
            f'<saml:AuthnStatement AuthnInstant="{utc(-120)}" SessionIndex="_s1">'
            f"<saml:AuthnContext><saml:AuthnContextClassRef>{saml.PASSWORD}</saml:AuthnContextClassRef>"
            "</saml:AuthnContext></saml:AuthnStatement>"
        )
        old = self.valid(statements=statement)
        self.assert_ok(self.verify(old, force_authn_since=utc(-180)))
        assert_error(
            self,
            self.verify(old, force_authn_since=utc(-60)),
            -32005,
            "saml2int-SDP-IDP07",
            "profile",
        )

    @rule("saml2int-REQ-AUTHN-CONTEXT")
    def test_require_authn_context(self):
        document = self.valid()
        self.assert_ok(
            self.verify(
                document,
                authn_context={
                    "comparison": "exact",
                    "class_refs": [saml.PASSWORD],
                },
            )
        )
        error = assert_error(
            self,
            self.verify(
                document,
                authn_context={
                    "comparison": "exact",
                    "class_refs": ["urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos"],
                },
            ),
            -32005,
            "saml2int-REQ-AUTHN-CONTEXT",
            "authn_context",
        )
        self.assertEqual(error["data"]["reason"], "condition")
        error = assert_error(
            self,
            self.verify(
                document,
                authn_context={
                    "comparison": "minimum",
                    "class_refs": [saml.PASSWORD],
                },
            ),
            -32602,
            "saml2int-REQ-AUTHN-CONTEXT",
            "authn_context",
        )
        self.assertEqual(error["data"]["reason"], "invalid_params")

    @rule("saml2int-SDP-ALG01")
    def test_alg01_signature_method(self):
        allowed = self.valid(root_method=saml.RSA_SHA256)
        self.assert_ok(self.verify(allowed))
        refused = self.valid(root_method=saml.RSA_SHA1, root_digest=saml.SHA1)
        error = assert_error(
            self, self.verify(refused), -32003, "saml2int-SDP-ALG01", "not_permitted"
        )
        self.assertEqual(error["data"]["reason"], "signature")

    @rule("saml2int-SDP-ALG01")
    def test_alg01_with_restrictions(self):
        # The restrictions apply in addition to the profile: a word of their list never
        # permits an algorithm that the profile refuses.
        self.settings = settings(
            restrictions={
                "default": {
                    "signature_algorithms": ["rsa-sha1", "rsa-sha256"],
                    "digest_algorithms": ["sha1", "sha256"],
                }
            }
        )
        self.assert_ok(self.verify(self.valid()))
        refused = self.valid(root_method=saml.RSA_SHA1, root_digest=saml.SHA1)
        assert_error(
            self, self.verify(refused), -32003, "saml2int-SDP-ALG01", "not_permitted"
        )
        # They also refuse an algorithm that the profile permits.
        self.settings = settings(
            restrictions={"default": {"signature_algorithms": ["ecdsa-sha256"]}}
        )
        assert_error(
            self,
            self.verify(self.valid()),
            -32003,
            "restrictions-ALG-01",
            "not_permitted",
        )

    @rule("saml2int-SDP-G03")
    def test_g03_dtd_is_refused(self):
        document = (
            '<?xml version="1.0"?><!DOCTYPE samlp:Response [<!ENTITY x "y">]>'
            + self.valid()
        )
        error = assert_error(self, self.verify(document), -32002, detail="doctype")
        self.assertEqual(error["data"]["reason"], "malformed")

    @rule("saml2int-SDP-MD02")
    def test_md02_source_trust_is_accepted(self):
        self.assert_ok(self.verify(self.valid()))

    @rule("saml2int-SDP-MD03")
    def test_md03_peer_metadata_needs_valid_until(self):
        saml.write_metadata([self.idp])
        error = assert_error(
            self, self.verify(self.valid()), -32004, "saml2int-SDP-MD03"
        )
        self.assertEqual(error["data"]["cause"], "invalid")

    @rule("saml2int-SDP-MD05")
    def test_md05_key_descriptor_needs_x509(self):
        role = idp_role(
            '<md:KeyDescriptor use="signing"><ds:KeyInfo><ds:KeyValue/></ds:KeyInfo></md:KeyDescriptor>'
        )
        content = entity_descriptor(role, IDP).replace(
            b" entityID=", b' validUntil="2099-01-01T00:00:00Z" entityID=', 1
        )
        saml.write_metadata([], content=content)
        error = assert_error(
            self, self.verify(self.valid()), -32004, "saml2int-SDP-MD05"
        )
        self.assertEqual(error["data"]["cause"], "invalid")

    @rule("saml2int-SDP-MD06")
    def test_md06_peer_signing_key_size(self):
        weak = key("saml2int-peer-weak", "rsa:1024")
        valid_metadata(
            [weak], role=idp_role(key_descriptor(weak.certificate, "signing"))
        )
        error = assert_error(
            self, self.verify(self.valid()), -32004, "saml2int-SDP-MD06"
        )
        self.assertEqual(error["data"]["cause"], "invalid")

    @rule("saml2int-SDP-MD08")
    def test_md08_peer_idp_needs_signing_key(self):
        valid_metadata(
            [self.idp],
            role=idp_role(key_descriptor(self.idp.certificate, "encryption")),
        )
        error = assert_error(
            self, self.verify(self.valid()), -32004, "saml2int-SDP-MD08"
        )
        self.assertEqual(error["data"]["cause"], "invalid")

    @rule("saml2int-SDP-IDP08")
    def test_idp08_response_is_post_only(self):
        params = {
            "message": {"binding": "redirect", "query": "SAMLResponse=x"},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with saml2int_process("--settings", self.settings) as process:
            response = process.request("response.verify", params)
        assert_error(self, response, -32602)

    @rule("saml2int-SDP-IDP09")
    def test_selection_peer_in_the_map(self):
        value = json.loads(open(self.settings).read())
        value["profile"] = {
            "default": {"name": "web_sso"},
            "peers": {IDP: {"name": "saml2int"}},
        }
        path = write_file("saml2int-peer-map.json", json.dumps(value))
        document = login_response(login_assertion(signature=signature_template("_a1")))
        document = sign(document, self.idp, "_a1")
        params = {
            "message": {"binding": "post", "encoded": encode(document)},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with saml2int_process("--settings", path) as process:
            response = process.request("response.verify", params)
        assert_error(self, response, -32003, "saml2int-SDP-IDP09", "not_signed")

    @rule("saml2int-SDP-MD02")
    def test_selection_peer_not_in_the_map(self):
        value = json.loads(open(self.settings).read())
        value["profile"] = {
            "default": {"name": "web_sso"},
            "peers": {"https://other.example.org/idp": {"name": "saml2int"}},
        }
        path = write_file("saml2int-peer-web-sso.json", json.dumps(value))
        document = login_response(login_assertion(signature=signature_template("_a1")))
        document = sign(document, self.idp, "_a1")
        params = {
            "message": {"binding": "post", "encoded": encode(document)},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with saml2int_process("--settings", path) as process:
            response = process.request("response.verify", params)
        self.assertIn("result", response, response)

    @rule("saml2int-SDP-ALG01")
    def test_selection_false_issuer_cannot_choose_a_profile(self):
        document = login_response(
            login_assertion(issuer=IDP, signature=signature_template("_a1"))
        )
        document = sign(document, key("other"), "_a1")
        params = {
            "message": {"binding": "post", "encoded": encode(document)},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with saml2int_process("--settings", self.settings) as process:
            response = process.request("response.verify", params)
        error = assert_error(self, response, -32003, detail="not_verified")
        self.assertEqual(error["data"]["reason"], "signature")


class RequestRulesTest(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.sp = key("sp")
        saml.clear_metadata()
        self.idp_descriptor = idp_descriptor(self.main)
        self.settings = idp_settings()
        self.options = [
            "--descriptor",
            self.idp_descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--settings",
            self.settings,
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
        ]
        valid_metadata(
            [],
            entity_id=SP,
            role=sp_role(key_descriptor(self.sp.certificate)),
        )

    def decode(self, document, binding="post"):
        if binding == "post":
            message = {
                "binding": "post",
                "encoded": base64.b64encode(document.encode()).decode(),
            }
        else:
            message = {
                "binding": "redirect",
                "query": "SAMLRequest=" + encode(document),
            }
        with Process(*self.options, entity=False) as process:
            return process.request("authn_request.decode", {"message": message})

    @rule("saml2int-SDP-SP06")
    def test_sp06_acs_url_must_be_in_metadata(self):
        document = saml.authn_request(
            attributes=f' AssertionConsumerServiceURL="https://sp.example.org/unknown"'
        )
        error = assert_error(
            self, self.decode(document), -32005, detail="assertion_consumer_service"
        )
        self.assertEqual(error["data"]["reason"], "condition")

    @rule("saml2int-SDP-IDP04")
    def test_idp04_signed_request_required(self):
        valid_metadata(
            [],
            entity_id=SP,
            role=sp_role(
                key_descriptor(self.sp.certificate),
                attributes=' AuthnRequestsSigned="true"',
            ),
        )
        document = saml.authn_request()
        error = assert_error(self, self.decode(document), -32003, detail="not_signed")
        self.assertEqual(error["data"]["reason"], "signature")

    @rule("saml2int-SDP-IDP05")
    def test_idp05_unsigned_request_accepted(self):
        response = self.decode(saml.authn_request())
        self.assertIn("result", response, response)

    @rule("saml2int-SDP-ALG01")
    def test_alg01_request_signature(self):
        document = saml.authn_request(
            signature=signature_template("_q1", method=saml.RSA_SHA1)
        )
        document = sign(document, self.sp, "_q1")
        error = assert_error(
            self, self.decode(document), -32003, "saml2int-SDP-ALG01", "not_permitted"
        )
        self.assertEqual(error["data"]["reason"], "signature")


class CreateRulesTest(unittest.TestCase):
    """The create methods and the rules of the peer profile."""

    def setUp(self):
        self.main = key("main")
        self.idp = key("idp")
        self.sp = key("sp")
        saml.clear_metadata()
        self.sp_descriptor = sp_descriptor(self.main)
        self.idp_descriptor = idp_descriptor(self.idp)
        valid_metadata([self.idp])
        valid_metadata(
            [],
            entity_id=SP,
            role=sp_role(key_descriptor(self.sp.certificate)),
        )

    def authn_create(self, params):
        with Process(
            "--descriptor",
            self.sp_descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--settings",
            settings(),
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
            entity=False,
        ) as process:
            return process.request(
                "authn_request.create", {"idp": IDP, "relay_state": "rs", **params}
            )

    def response_create(self, params):
        with Process(
            "--descriptor",
            self.idp_descriptor,
            "--active-keys",
            key_directory(self.idp.path),
            "--settings",
            idp_settings(),
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
            entity=False,
        ) as process:
            return process.request(
                "response.create", {"sp": SP, "in_response_to": "_request1", **params}
            )

    def logout_create(self, method, params):
        with Process(
            "--descriptor",
            self.sp_descriptor,
            "--active-keys",
            key_directory(self.main.path),
            "--settings",
            settings(),
            "--metadata-dir",
            metadata_dir(),
            "--metadata-trust",
            "source",
            entity=False,
        ) as process:
            return process.request(method, {"peer": IDP, **params})

    @rule("saml2int-SDP-SP02")
    def test_sp02_redirect_binding(self):
        response = self.authn_create({})
        self.assertIn("result", response, response)
        response = self.authn_create({"binding": "post"})
        assert_error(self, response, -32602, "saml2int-SDP-SP02", "saml2int-SDP-SP02")

    @rule("saml2int-SDP-SP04")
    def test_sp04_name_id_policy(self):
        good = [
            {"name_id_policy": {"allow_create": True}},
            {},
        ]
        for options in good:
            response = self.authn_create({"options": options})
            self.assertIn("result", response, response)
        for options in (
            {"name_id_policy": {"format": saml.PERSISTENT}},
            {"name_id_policy": {}},
            {"name_id_policy": {"allow_create": False}},
        ):
            response = self.authn_create({"options": options})
            assert_error(
                self, response, -32602, "saml2int-SDP-SP04", "saml2int-SDP-SP04"
            )

    @rule("saml2int-SDP-SP05")
    def test_sp05_acs_url_is_written_without_index(self):
        result = self.authn_create(
            {"options": {"assertion_consumer_service_index": 0}}
        )["result"]
        query = result["query"].split("&")
        import urllib.parse
        import zlib

        parameters = dict(part.split("=", 1) for part in query)
        xml = zlib.decompress(
            base64.b64decode(urllib.parse.unquote(parameters["SAMLRequest"])), -15
        )
        self.assertIn(b"AssertionConsumerServiceURL=", xml)
        self.assertNotIn(b"AssertionConsumerServiceIndex", xml)

    @rule("saml2int-SDP-SP07")
    def test_sp07_comparison(self):
        for comparison in (None, "exact"):
            context = {"class_refs": [saml.PASSWORD]}
            if comparison:
                context["comparison"] = comparison
            response = self.authn_create(
                {"options": {"requested_authn_context": context}}
            )
            self.assertIn("result", response, response)
        response = self.authn_create(
            {
                "options": {
                    "requested_authn_context": {
                        "comparison": "minimum",
                        "class_refs": [saml.PASSWORD],
                    }
                }
            }
        )
        assert_error(self, response, -32602, "saml2int-SDP-SP07", "saml2int-SDP-SP07")

    def assertion(self, **changes):
        value = {
            "subject": {
                "name_id": {
                    "value": "u7x2k",
                    "format": "urn:oasis:names:tc:SAML:2.0:nameid-format:transient",
                }
            },
            "authn_statements": [
                {
                    "authn_instant": "2026-12-01T09:59:58Z",
                    "context": {"class_ref": saml.PASSWORD},
                }
            ],
            "attributes": [],
        }
        value.update(changes)
        return value

    @rule("saml2int-SDP-IDP10")
    def test_idp10_create(self):
        self.assertIn(
            "result", self.response_create({"assertions": [self.assertion()]})
        )
        assert_error(
            self,
            self.response_create({"assertions": [self.assertion(), self.assertion()]}),
            -32602,
            "saml2int-SDP-IDP10",
            "saml2int-SDP-IDP10",
        )
        two_statements = self.assertion()
        two_statements["authn_statements"] = two_statements["authn_statements"] * 2
        assert_error(
            self,
            self.response_create({"assertions": [two_statements]}),
            -32602,
            "saml2int-SDP-IDP10",
            "saml2int-SDP-IDP10",
        )

    @rule("saml2int-SDP-IDP11", "saml2int-SDP-IDP11b")
    def test_idp11_create(self):
        result = self.response_create({"assertions": [self.assertion()]})["result"]
        self.assertTrue(result["encrypted"])
        document = base64.b64decode(result["encoded"])
        self.assertIn(b"EncryptedAssertion", document)
        self.assertNotIn(b"EncryptedID", document)
        self.assertNotIn(b"EncryptedAttribute", document)

    @rule("saml2int-SDP-IDP12")
    def test_idp12_transient_name_id(self):
        persistent = self.assertion()
        persistent["subject"]["name_id"]["format"] = saml.PERSISTENT
        assert_error(
            self,
            self.response_create({"assertions": [persistent]}),
            -32602,
            "saml2int-SDP-IDP12",
            "saml2int-SDP-IDP12",
        )

    @rule("saml2int-SDP-IDP18")
    def test_idp18_attribute_name_format(self):
        attribute = {
            "name": "urn:oid:1.2.3",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "values": ["a"],
        }
        value = self.assertion(attributes=[attribute])
        self.assertIn("result", self.response_create({"assertions": [value]}))
        attribute["name_format"] = "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"
        assert_error(
            self,
            self.response_create(
                {"assertions": [self.assertion(attributes=[attribute])]}
            ),
            -32602,
            "saml2int-SDP-IDP18",
            "saml2int-SDP-IDP18",
        )

    @rule("saml2int-SDP-G02")
    def test_g02_attribute_value_length(self):
        attribute = {
            "name": "urn:oid:1.2.3",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "values": ["a" * 256],
        }
        self.assertIn(
            "result",
            self.response_create(
                {"assertions": [self.assertion(attributes=[attribute])]}
            ),
        )
        attribute["values"] = ["a" * 257]
        assert_error(
            self,
            self.response_create(
                {"assertions": [self.assertion(attributes=[attribute])]}
            ),
            -32602,
            "saml2int-SDP-G02",
            "saml2int-SDP-G02",
        )

    @rule("saml2int-SIA-3.3")
    def test_sia_3_3_one_string_value(self):
        attribute = {
            "name": "urn:oasis:names:tc:SAML:attribute:subject-id",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "values": ["u7x2k@example.org"],
        }
        self.assertIn(
            "result",
            self.response_create(
                {"assertions": [self.assertion(attributes=[attribute])]}
            ),
        )
        attribute["values"] = ["a@example.org", "b@example.org"]
        assert_error(
            self,
            self.response_create(
                {"assertions": [self.assertion(attributes=[attribute])]}
            ),
            -32602,
            "saml2int-SIA-3.3",
            "saml2int-SIA-3.3",
        )

    @rule("saml2int-SIA-3.3.1")
    def test_sia_3_3_1_value_syntax(self):
        attribute = {
            "name": "urn:oasis:names:tc:SAML:attribute:pairwise-id",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "values": ["bad value"],
        }
        assert_error(
            self,
            self.response_create(
                {"assertions": [self.assertion(attributes=[attribute])]}
            ),
            -32602,
            "saml2int-SIA-3.3.1",
            "saml2int-SIA-3.3.1",
        )

    @rule("saml2int-SIA-3.5")
    def test_sia_3_5_scope_is_declared(self):
        attribute = {
            "name": "urn:oasis:names:tc:SAML:attribute:subject-id",
            "name_format": "urn:oasis:names:tc:SAML:2.0:attrname-format:uri",
            "values": ["u7x2k@other.example"],
        }
        assert_error(
            self,
            self.response_create(
                {"assertions": [self.assertion(attributes=[attribute])]}
            ),
            -32602,
            "saml2int-SIA-3.5",
            "saml2int-SIA-3.5",
        )

    def redirect_logout_peer(self):
        role = (
            '<md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">'
            + key_descriptor(self.idp.certificate, "signing")
            + f'<md:SingleLogoutService Binding="{BINDING_REDIRECT}" Location="https://idp.example.org/slo"/>'
            + f'<md:SingleSignOnService Binding="{BINDING_REDIRECT}" Location="https://idp.example.org/sso"/>'
            + "</md:IDPSSODescriptor>"
        )
        valid_metadata([], role=role)

    @rule("saml2int-SDP-SP25")
    def test_sp25_logout_redirect(self):
        self.redirect_logout_peer()
        response = self.logout_create(
            "logout_request.create",
            {"name_id": {"value": "u7x2k"}, "session_indexes": ["_s1"]},
        )
        self.assertIn("result", response, response)
        assert_error(
            self,
            self.logout_create(
                "logout_request.create",
                {
                    "name_id": {"value": "u7x2k"},
                    "session_indexes": ["_s1"],
                    "binding": "post",
                },
            ),
            -32602,
            "saml2int-SDP-SP25",
            "saml2int-SDP-SP25",
        )

    @rule("saml2int-SDP-IDP24")
    def test_idp24_logout_response_redirect(self):
        self.redirect_logout_peer()
        response = self.logout_create(
            "logout_response.create", {"in_response_to": "_out1"}
        )
        self.assertIn("result", response, response)
        assert_error(
            self,
            self.logout_create(
                "logout_response.create",
                {"in_response_to": "_out1", "binding": "post"},
            ),
            -32602,
            "saml2int-SDP-IDP24",
            "saml2int-SDP-IDP24",
        )


class CoverageTest(unittest.TestCase):
    def test_every_rule_has_a_test(self):
        result = info(
            "--descriptor",
            sp_descriptor(key("main")),
            "--active-keys",
            key_directory(key("main").path),
            "--settings",
            settings(),
        )
        listed = set(result["profile"]["rules"]["saml2int"])
        covered = set()
        for name, value in list(globals().items()):
            if not isinstance(value, type) or not issubclass(value, unittest.TestCase):
                continue
            for method_name in dir(value):
                method = getattr(value, method_name)
                for rule_id in getattr(method, "rule_ids", []):
                    covered.add(rule_id)
        self.assertEqual(listed, covered)
