"""Tests of the settings that restrict the messages of a peer, and of the smallest keys.

SPECIFICATION.md, section 10.5. The restrictions apply in addition to the rules of the
process and to the profile of the peer.
"""

import itertools
import json
import subprocess
import unittest

import harness
import saml
import schema
from harness import (
    EXECUTABLE,
    Process,
    check_error,
    default_options,
    descriptor_file,
    entity_descriptor,
    idp_descriptor,
    idp_role,
    key,
    key_descriptor,
    key_directory,
    metadata_dir,
    signing_and_encryption_key,
    signing_key,
    sp_descriptor,
    sp_role,
    write_file,
)
from saml import (
    ACS,
    IDP,
    SP,
    authn_request,
    encode,
    encrypt,
    encrypted,
    login_assertion,
    login_response,
    logout_request,
    redirect_query,
    sign,
    signature_template,
)

RULE = "restrictions-ALG-01"
MODERN = {"signature_algorithms": ["rsa-sha256"], "digest_algorithms": ["sha256"]}

_ids = itertools.count()


def settings(restrictions=None, mode="sp", **members):
    """A settings file with the member `restrictions`."""
    value = {"mode": mode, **members}
    if restrictions is not None:
        value["restrictions"] = restrictions
    return write_file(f"restrictions-{next(_ids)}.json", json.dumps(value))


def default(**lists):
    return {"default": lists}


def entity_options(name, content):
    """The options of a start with the descriptor `content` in the place of the default one."""
    return [
        "--descriptor",
        descriptor_file(name, content),
        "--active-keys",
        key_directory(key("main").path),
        "--metadata-dir",
        metadata_dir(),
    ]


def local_idp(**members):
    """The options of a start of the idp mode."""
    keys = [signing_and_encryption_key(key("main").certificate)]
    content = idp_descriptor(keys, entity_id=IDP, **members)
    return entity_options("restrictions-idp.json", content)


class RestrictionsTestCase(unittest.TestCase):
    def setUp(self):
        self.main = key("main")
        self.idp = key("idp")
        saml.clear_metadata()
        saml.write_metadata([self.idp])

    def signed(self, method=saml.RSA_SHA256, digest=saml.SHA256, signer=None):
        signature = signature_template("_a1", method=method, digest=digest)
        document = login_response(login_assertion(signature=signature))
        return sign(document, signer or self.idp, "_a1")

    def verify(self, document, *options, require=None, entity=True):
        params = {
            "message": {"binding": "post", "encoded": encode(document)},
            "require": require
            or {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with Process(*options, entity=entity) as process:
            answer = process.request("response.verify", params)
            self.events = process.log_lines()
        return answer

    def assert_accepted(self, answer):
        self.assertIn("result", answer, answer)

    def assert_restricted(self, answer):
        check_error(self, answer, -32003, "not_permitted", 1)
        self.assertEqual(answer["error"]["data"]["rule"], RULE)


class SignatureTest(RestrictionsTestCase):
    def test_each_list(self):
        sha1 = (saml.RSA_SHA1, saml.SHA1)
        rows = [
            ("no setting", None, sha1, True),
            ("empty object", {}, sha1, True),
            ("modern message", {"default": MODERN}, (saml.RSA_SHA256, saml.SHA256), True),
            ("legacy message", {"default": MODERN}, sha1, False),
            (
                "only the digest is not in the lists",
                {"default": MODERN},
                (saml.RSA_SHA256, saml.SHA1),
                False,
            ),
            (
                "only the signature method is not in the lists",
                {"default": MODERN},
                (saml.RSA_SHA1, saml.SHA256),
                False,
            ),
            (
                "the absent digest list does not restrict",
                default(signature_algorithms=["rsa-sha256"]),
                (saml.RSA_SHA256, saml.SHA1),
                True,
            ),
        ]
        for name, value, (method, digest), accepted in rows:
            with self.subTest(name):
                answer = self.verify(
                    self.signed(method, digest), "--settings", settings(value)
                )
                if accepted:
                    self.assert_accepted(answer)
                else:
                    self.assert_restricted(answer)

    def test_a_peer_entry_replaces_the_default(self):
        legacy = self.signed(saml.RSA_SHA1, saml.SHA1)
        for name, peers, accepted in [
            ("an entry with no list", {IDP: {}}, True),
            (
                "an entry with one list keeps no list of the default",
                {IDP: {"signature_algorithms": ["rsa-sha1"]}},
                True,
            ),
            ("the entry of another peer", {IDP + "/other": {}}, False),
        ]:
            with self.subTest(name):
                value = {"default": MODERN, "peers": peers}
                answer = self.verify(legacy, "--settings", settings(value))
                if accepted:
                    self.assert_accepted(answer)
                else:
                    self.assert_restricted(answer)

    def test_logout_request(self):
        """The method has no expected issuer: the issuer of the message selects the lists."""
        signature = signature_template("_l1", method=saml.RSA_SHA1, digest=saml.SHA1)
        post = sign(logout_request(signature=signature), self.idp, "_l1")
        query = redirect_query(logout_request(), self.idp, algorithm=saml.RSA_SHA1)
        messages = {
            "post": {"binding": "post", "encoded": encode(post)},
            "redirect": {"binding": "redirect", "query": query},
        }
        for name, message in messages.items():
            for value, accepted in ((None, True), ({"default": MODERN}, False)):
                with self.subTest(name, restrictions=value):
                    with Process("--settings", settings(value)) as process:
                        answer = process.request(
                            "logout_request.verify", {"message": message}
                        )
                    if accepted:
                        self.assert_accepted(answer)
                    else:
                        self.assert_restricted(answer)


class DecryptionTest(RestrictionsTestCase):
    def encrypted(self, **options):
        signature = signature_template("_a1")
        document = login_response(encrypted(login_assertion(signature=signature)))
        document = sign(document, self.idp, "_a1")
        return encrypt(document, self.main, "_a1", **options)

    def test_each_list(self):
        gcm = {"encryption_algorithms": ["aes128-gcm", "aes256-gcm"]}
        oaep = {"key_transport_algorithms": ["rsa-oaep-mgf1p"]}
        permitted = self.encrypted()
        other_data = self.encrypted(data=saml.AES256_GCM)
        other_key = self.encrypted(transport=saml.RSA_1_5)
        only_128 = {"encryption_algorithms": ["aes128-gcm"]}
        for name, document, lists, accepted in [
            ("permitted data", permitted, gcm, True),
            ("permitted key", permitted, oaep, True),
            ("data with no restriction", other_data, {}, True),
            ("data not in the list", other_data, only_128, False),
            ("key with no restriction", other_key, gcm, True),
            ("key not in the list", other_key, oaep, False),
        ]:
            with self.subTest(name):
                path = settings({"default": lists})
                answer = self.verify(document, "--settings", path)
                if accepted:
                    self.assert_accepted(answer)
                else:
                    self.assertIn("error", answer)

    def test_a_refused_algorithm_has_the_answer_of_a_failed_decryption(self):
        """The answer does not tell the cause: section 6.7."""
        path = settings(default(encryption_algorithms=["aes128-gcm"]))
        refused = self.verify(self.encrypted(data=saml.AES256_GCM), "--settings", path)
        signature = signature_template("_a1")
        document = login_response(encrypted(login_assertion(signature=signature)))
        document = sign(document, self.idp, "_a1")
        other = encrypt(document, key("other"), "_a1")
        failed = self.verify(other, "--settings", path)
        self.assertEqual(refused["error"], failed["error"])
        self.assertNotIn("rule", refused["error"]["data"])


class MessageRuleTestCase(RestrictionsTestCase):
    def rows(self, rule, peer):
        """Each way that the settings give `rule` or not, and whether it is for `peer`."""
        other = {peer + "/other": rule}
        return [
            ("no rule", {"default": {}}, False),
            ("the default", {"default": rule}, True),
            ("the entry of the peer", {"peers": {peer: rule}}, True),
            (
                "the entry of the peer replaces the default",
                {"default": rule, "peers": {peer: {}}},
                False,
            ),
            ("the entry of another peer", {"peers": other}, False),
        ]

    def assert_refused(self, answer, code, detail, rule):
        check_error(self, answer, code, detail, 1)
        self.assertEqual(answer["error"]["data"].get("rule"), rule)


class SignaturePolicyTest(MessageRuleTestCase):
    SIG = "restrictions-SIG-01"

    def messages(self):
        """A response with a signature of the response, of the assertion, and of the two."""
        response = signature_template("_r1")
        own = login_assertion(signature=signature_template("_a1"))
        return {
            "response": sign(
                login_response(login_assertion(), signature=response), self.idp, "_r1"
            ),
            "assertions": self.signed(),
            "both": sign(
                sign(login_response(own, signature=response), self.idp, "_a1"),
                self.idp,
                "_r1",
            ),
        }

    def check_policy(self, answer, signed, needed, rule):
        """`needed` is the set of the signatures that the policies need together."""
        have = {"response", "assertions"} if signed == "both" else {signed}
        if needed <= have:
            self.assert_accepted(answer)
        elif "response" in needed - have:
            self.assert_refused(answer, -32003, "not_signed", rule)
        else:
            self.assert_refused(answer, -32003, "no_assertion", rule)

    def test_each_policy(self):
        messages = self.messages()
        for policy, needed in [
            ("response", {"response"}),
            ("assertions", {"assertions"}),
            ("both", {"response", "assertions"}),
        ]:
            path = settings(default(signature_policy=policy))
            for signed, document in messages.items():
                with self.subTest(policy, signed=signed):
                    answer = self.verify(document, "--settings", path)
                    self.check_policy(answer, signed, needed, self.SIG)

    def test_the_default_and_the_entry_of_a_peer(self):
        document = self.messages()["response"]
        for name, value, refused in self.rows({"signature_policy": "assertions"}, IDP):
            with self.subTest(name):
                answer = self.verify(document, "--settings", settings(value))
                if refused:
                    self.assert_refused(answer, -32003, "no_assertion", self.SIG)
                else:
                    self.assert_accepted(answer)

    def test_the_policy_of_the_process_stays(self):
        """The rule of a peer adds to verification.signature_policy: the two are in force."""
        messages = self.messages()
        for process, peer in [("response", "assertions"), ("assertions", "response")]:
            path = settings(
                {"peers": {IDP: {"signature_policy": peer}}},
                verification={"signature_policy": process},
            )
            for signed, document in messages.items():
                with self.subTest(process=process, peer=peer, signed=signed):
                    answer = self.verify(document, "--settings", path)
                    # The rule ID is there only if the policy of the process accepts.
                    rule = self.SIG if signed == process else None
                    self.check_policy(
                        answer, signed, {"response", "assertions"}, rule
                    )

    def test_the_policy_of_the_descriptor_stays(self):
        keys = [signing_and_encryption_key(self.main.certificate)]
        content = sp_descriptor(keys, want_assertions_signed=True)
        options = entity_options("restrictions-want.json", content)
        path = settings(default(signature_policy="response"))
        for signed, document in self.messages().items():
            with self.subTest(signed):
                answer = self.verify(document, *options, "--settings", path, entity=False)
                rule = self.SIG if signed == "assertions" else None
                self.check_policy(answer, signed, {"response", "assertions"}, rule)

    def test_the_policy_is_not_for_a_logout_message(self):
        document = logout_request(signature=signature_template("_l1"))
        message = {"binding": "post", "encoded": encode(sign(document, self.idp, "_l1"))}
        path = settings(
            default(signature_policy="both", require=["encrypted_assertions"])
        )
        with Process("--settings", path) as process:
            answer = process.request("logout_request.verify", {"message": message})
        self.assert_accepted(answer)


class EncryptedAssertionTest(MessageRuleTestCase):
    ENC = "restrictions-ENC-01"
    RULE = {"require": ["encrypted_assertions"]}

    def encrypted(self, recipient=None, more="", signer=None):
        signature = signature_template("_a1")
        content = encrypted(login_assertion(signature=signature)) + more
        document = sign(login_response(content), signer or self.idp, "_a1")
        return encrypt(document, recipient or self.main, "_a1")

    def test_the_default_and_the_entry_of_a_peer(self):
        plain = self.signed()
        secret = self.encrypted()
        for name, value, refused in self.rows(self.RULE, IDP):
            with self.subTest(name):
                path = settings(value)
                self.assert_accepted(self.verify(secret, "--settings", path))
                answer = self.verify(plain, "--settings", path)
                if refused:
                    self.assert_refused(answer, -32005, "restrictions", self.ENC)
                else:
                    self.assert_accepted(answer)

    def test_a_failed_decryption_keeps_its_answer(self):
        """Section 6.7: the rule gives no second answer for an encrypted assertion."""
        path = settings({"default": self.RULE})
        for name, document in [
            ("the key of another entity", self.encrypted(key("other"))),
            ("a wrong signature in the data", self.encrypted(signer=key("other"))),
        ]:
            with self.subTest(name):
                with_rule = self.verify(document, "--settings", path)
                self.assertIn("error", with_rule)
                self.assertNotIn("rule", with_rule["error"]["data"])
                self.assertEqual(with_rule["error"], self.verify(document)["error"])

    def test_a_plain_assertion_beside_an_encrypted_one(self):
        """The answer is the same if the decryption succeeds and if it fails."""
        path = settings({"default": self.RULE})
        plain = login_assertion("_a2")
        answers = [
            self.verify(self.encrypted(recipient, plain), "--settings", path)
            for recipient in (self.main, key("other"))
        ]
        for answer in answers:
            self.assert_refused(answer, -32005, "restrictions", self.ENC)
        self.assertEqual(answers[0]["error"], answers[1]["error"])


class UnsolicitedTest(MessageRuleTestCase):
    RESP = "restrictions-RESP-01"
    ALLOW = {"checks": {"allow_unsolicited": True}}

    def test_the_default_and_the_entry_of_a_peer(self):
        signature = signature_template("_a1")
        content = login_assertion(signature=signature, request_id=None)
        unsolicited = sign(login_response(content, request_id=None), self.idp, "_a1")
        require = {"mode": "unsolicited", "recipient": ACS}
        for name, value, refused in self.rows({"require": ["solicited_responses"]}, IDP):
            with self.subTest(name):
                path = settings(value, **self.ALLOW)
                # A response that answers a request is not changed by the rule.
                self.assert_accepted(self.verify(self.signed(), "--settings", path))
                answer = self.verify(unsolicited, "--settings", path, require=require)
                if refused:
                    self.assert_refused(answer, -32005, "in_response_to", self.RESP)
                else:
                    self.assert_accepted(answer)


class SignedAuthnRequestTest(MessageRuleTestCase):
    REQ = "restrictions-REQ-01"
    RULE = {"require": ["signed_authn_requests"]}

    def setUp(self):
        super().setUp()
        self.sp = key("sp")
        self.write(attributes="")
        self.options = local_idp()

    def write(self, attributes):
        role = sp_role(key_descriptor(self.sp.certificate), attributes)
        saml.write_metadata([], entity_id=SP, role=role)

    def decode(self, message, value):
        path = settings(value, mode="idp")
        with Process(*self.options, "--settings", path, entity=False) as process:
            return process.request("authn_request.decode", {"message": message})

    def test_the_default_and_the_entry_of_a_peer(self):
        signature = signature_template("_q1")
        signed = sign(authn_request(signature=signature), self.sp, "_q1")
        messages = [
            (True, {"binding": "post", "encoded": encode(signed)}),
            (True, {"binding": "redirect", "query": redirect_query(authn_request(), self.sp)}),
            (False, {"binding": "post", "encoded": encode(authn_request())}),
            (False, {"binding": "redirect", "query": redirect_query(authn_request(), None)}),
        ]
        for name, value, refused in self.rows(self.RULE, SP):
            for is_signed, message in messages:
                with self.subTest(name, signed=is_signed, binding=message["binding"]):
                    answer = self.decode(message, value)
                    if refused and not is_signed:
                        self.assert_refused(answer, -32003, "not_signed", self.REQ)
                    else:
                        self.assert_accepted(answer)

    def test_the_metadata_of_the_peer_has_its_own_rule(self):
        """An entry with no rule does not remove the rule of the metadata."""
        self.write(attributes=' AuthnRequestsSigned="true"')
        message = {"binding": "post", "encoded": encode(authn_request())}
        for value in ({"default": self.RULE}, {"peers": {SP: {}}}):
            with self.subTest(value):
                self.assert_refused(
                    self.decode(message, value), -32003, "not_signed", None
                )


class SmallKeyTest(RestrictionsTestCase):
    """The smallest key of a peer is the same under each profile."""

    def test_small_key_of_a_peer(self):
        for name, algorithm, method, accepted in [
            ("small-rsa-1024", "rsa:1024", saml.RSA_SHA256, False),
            ("small-rsa-2047", "rsa:2047", saml.RSA_SHA256, False),
            ("large-rsa-2048", "rsa:2048", saml.RSA_SHA256, True),
            ("small-ec-224", "ec:secp224r1", saml.ECDSA_SHA256, False),
            ("large-ec-256", "ec:P-256", saml.ECDSA_SHA256, True),
        ]:
            with self.subTest(name):
                signer = key(name, algorithm)
                saml.write_metadata([signer])
                answer = self.verify(self.signed(method, signer=signer))
                warnings = [
                    (line["level"], line["entity"], line["certificates"])
                    for line in self.events
                    if line["event"] == "certificate_key_too_small"
                ]
                if accepted:
                    self.assert_accepted(answer)
                    self.assertEqual(warnings, [])
                else:
                    check_error(self, answer, -32003, "not_verified", 1)
                    self.assertEqual(warnings, [("warning", IDP, 1)])

    def test_a_small_key_beside_a_large_one(self):
        """A peer that replaces its key: the large key verifies, and the log has the other."""
        saml.write_metadata([key("small-rsa-1024", "rsa:1024"), self.idp])
        self.assert_accepted(self.verify(self.signed()))
        self.assertEqual(
            [
                line["certificates"]
                for line in self.events
                if line["event"] == "certificate_key_too_small"
            ],
            [1],
        )

    def test_small_key_of_the_query_signature(self):
        signer = key("small-rsa-1024", "rsa:1024")
        saml.write_metadata([signer])
        query = redirect_query(logout_request(), signer)
        with Process() as process:
            answer = process.request(
                "logout_request.verify",
                {"message": {"binding": "redirect", "query": query}},
            )
        check_error(self, answer, -32003, "not_verified", 1)

    def test_small_key_of_a_trust_certificate(self):
        signer = key("small-rsa-1024", "rsa:1024")
        status, error = check(
            "--metadata-trust", "signed", "--metadata-trust-certificate", signer.certificate_path
        )
        self.assertEqual(status, 2, error)
        self.assertIn("RSA key of 2048 bits", error)


class MetadataSignatureTest(RestrictionsTestCase):
    """The signer of the metadata can be a federation, so its lists are not those of a peer."""

    def setUp(self):
        super().setUp()
        self.federation = key("response-federation")
        self.trust = [
            "--metadata-trust",
            "signed",
            "--metadata-trust-certificate",
            self.federation.certificate_path,
        ]

    def write(self, method, digest):
        # The profile eidas needs an RSA key of 3072 bits for the peer too.
        peer = key("restrictions-peer", "rsa:3072")
        role = idp_role(key_descriptor(peer.certificate))
        content = entity_descriptor(role, IDP).decode()
        attributes = f' ID="_md1" validUntil="{saml.utc(3600)}" entityID='
        content = content.replace(" entityID=", attributes, 1)
        template = signature_template("_md1", method=method, digest=digest)
        content = content.replace("<md:Extensions>", template + "<md:Extensions>", 1)
        saml.write_metadata([], content=sign(content, self.federation, "_md1").encode())

    def describe(self, *options):
        with Process(*self.trust, *options) as process:
            return process.request(
                "metadata.describe", {"entity": IDP, "role": "idp"}
            )

    def describe_as_peers(self, profile):
        """The peers mode has no local descriptor, so a profile needs no more settings."""
        path = settings(mode="peers", profile={"peers": {IDP: {"name": profile}}})
        options = [*self.trust, "--metadata-dir", metadata_dir(), "--settings", path]
        with Process(*options, entity=False, command=["peers", "jsonrpc"]) as process:
            return process.request(
                "metadata.describe", {"entity": IDP, "role": "idp"}
            )

    def assert_refused(self, answer, rule):
        check_error(self, answer, -32004, "signature", 1)
        self.assertEqual(answer["error"]["data"].get("rule"), rule)

    def test_the_lists_of_the_settings(self):
        lists = [
            "--metadata-signature-algorithms",
            "rsa-sha256",
            "--metadata-signature-algorithms",
            "ecdsa-sha256",
            "--metadata-digest-algorithms",
            "sha256",
        ]
        for name, method, digest, options, rule in [
            ("no list", saml.RSA_SHA1, saml.SHA1, [], None),
            ("permitted", saml.RSA_SHA256, saml.SHA256, lists, None),
            ("signature method", saml.RSA_SHA1, saml.SHA256, lists, RULE),
            ("digest", saml.RSA_SHA256, saml.SHA1, lists, RULE),
        ]:
            with self.subTest(name):
                self.write(method, digest)
                answer = self.describe(*options)
                if rule is None:
                    self.assert_accepted(answer)
                else:
                    self.assert_refused(answer, rule)

    def test_the_lists_of_the_settings_file(self):
        self.write(saml.RSA_SHA1, saml.SHA1)
        path = settings(metadata={"signature_algorithms": ["rsa-sha256"]})
        self.assert_refused(self.describe("--settings", path), RULE)
        # An option replaces the list of the file.
        answer = self.describe(
            "--settings", path, "--metadata-signature-algorithms", "rsa-sha1"
        )
        self.assert_accepted(answer)

    def test_the_restrictions_of_a_peer_are_not_for_its_metadata(self):
        self.write(saml.RSA_SHA1, saml.SHA1)
        path = settings({"default": MODERN})
        self.assert_accepted(self.describe("--settings", path))

    def test_a_strict_profile_refuses_sha1(self):
        for profile, rule in [
            ("saml2int", "saml2int-SDP-ALG01"),
            ("eidas", "eidas-ALG-01"),
        ]:
            for method, digest in [
                (saml.RSA_SHA1, saml.SHA256),
                (saml.RSA_SHA256, saml.SHA1),
            ]:
                with self.subTest(profile, method=method, digest=digest):
                    self.write(method, digest)
                    self.assert_refused(self.describe_as_peers(profile), rule)
            with self.subTest(profile, method="rsa-sha256"):
                self.write(saml.RSA_SHA256, saml.SHA256)
                self.assert_accepted(self.describe_as_peers(profile))


def check(*options, entity=None):
    """The status and the error text of `sp check`, with the options `entity` of the local
    entity or the default ones."""
    result = subprocess.run(
        [EXECUTABLE, "sp", "check", *(entity or default_options()), *options],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    return result.returncode, result.stderr


class StartTest(unittest.TestCase):
    def test_a_wrong_object_refuses_the_start(self):
        eidas = {"default": {"name": "eidas"}}
        for name, value, members, text in [
            ("not an object", [], {}, "must be an object"),
            ("unknown member", {"other": {}}, {}, "not known: other"),
            ("unknown list", default(algorithms=["sha1"]), {}, "not known: algorithms"),
            (
                "unknown word",
                default(digest_algorithms=["md5"]),
                {},
                "default.digest_algorithms has an algorithm that is not known: md5",
            ),
            ("empty list", default(digest_algorithms=[]), {}, "is an empty list"),
            (
                "duplicate word",
                default(digest_algorithms=["sha256", "sha256"]),
                {},
                "two times: sha256",
            ),
            ("text", default(digest_algorithms="sha256"), {}, "must be a list of text"),
            ("number", default(digest_algorithms=[1]), {}, "must be a list of text"),
            ("empty entity ID", {"peers": {"": {}}}, {}, "empty or too long entity ID"),
            (
                "the profile permits nothing of the default",
                default(signature_algorithms=["rsa-sha1"]),
                {"profile": eidas},
                "signature_algorithms of the restrictions of the default permits nothing",
            ),
            (
                "the profile of a peer permits nothing of the default",
                default(signature_algorithms=["rsa-sha1"]),
                {"profile": {"peers": {IDP: {"name": "saml2int"}}}},
                f"restrictions of the peer {IDP} permits nothing",
            ),
            (
                "the default profile permits nothing of the entry of a peer",
                {"peers": {IDP: {"digest_algorithms": ["sha1"]}}},
                {"profile": eidas},
                f"restrictions of the peer {IDP} permits nothing",
            ),
            (
                "unknown policy",
                default(signature_policy="either"),
                {},
                "signature_policy must be one of: response, assertions, both",
            ),
            (
                "policy that is not text",
                default(signature_policy=True),
                {},
                "signature_policy must be one of: response, assertions, both",
            ),
            (
                "unknown property",
                default(require=["encryption"]),
                {},
                "default.require has a word that is not known: encryption",
            ),
            (
                "property two times",
                default(require=["encrypted_assertions", "encrypted_assertions"]),
                {},
                "default.require has the word two times: encrypted_assertions",
            ),
            (
                "no property",
                {"peers": {IDP: {"require": []}}},
                {},
                "require is an empty list",
            ),
            ("property that is text", default(require="x"), {}, "must be a list of text"),
            ("property that is true", default(require=True), {}, "must be a list of text"),
            (
                "a rule of the idp mode",
                default(require=["encrypted_assertions", "signed_authn_requests"]),
                {},
                "the rule signed_authn_requests of the restrictions of the default "
                "is not for the sp mode",
            ),
            (
                "a rule of the idp mode for a peer",
                {"peers": {IDP: {"require": ["signed_authn_requests"]}}},
                {},
                f"of the peer {IDP} is not for the sp mode",
            ),
            (
                "no peer can send an unsolicited response",
                {"peers": {IDP: {"require": ["solicited_responses"]}}},
                {},
                f"of the peer {IDP} does nothing: checks.allow_unsolicited is false",
            ),
            (
                "ecdh-es is only with AES-GCM",
                default(
                    encryption_algorithms=["aes256-cbc"],
                    key_transport_algorithms=["ecdh-es"],
                ),
                {},
                "key_transport_algorithms of the restrictions of the default",
            ),
        ]:
            with self.subTest(name):
                status, error = check(
                    "--metadata-trust", "source", "--settings", settings(value, **members)
                )
                self.assertEqual(status, 2, error)
                self.assertIn(text, error)

    def test_a_rule_of_the_sp_mode_refuses_the_start_of_the_idp_mode(self):
        options = [*local_idp(), "--metadata-trust", "source"]
        for name, rule in [
            ("signature_policy", {"signature_policy": "response"}),
            ("encrypted_assertions", {"require": ["encrypted_assertions"]}),
            ("solicited_responses", {"require": ["solicited_responses"]}),
            ("signed_authn_requests", {"require": ["signed_authn_requests"]}),
        ]:
            for restrictions in ({"default": rule}, {"peers": {SP: rule}}):
                with self.subTest(name, restrictions=restrictions):
                    path = settings(restrictions, mode="idp")
                    result = subprocess.run(
                        [EXECUTABLE, "idp", "check", *options, "--settings", path],
                        capture_output=True,
                        text=True,
                        timeout=10,
                        check=False,
                        stdin=subprocess.DEVNULL,
                    )
                    if name == "signed_authn_requests":
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertEqual(result.returncode, 2, result.stderr)
                        self.assertIn(f"the rule {name} of", result.stderr)
                        self.assertIn("is not for the idp mode", result.stderr)

    def test_required_encryption_needs_a_decryption_key(self):
        content = sp_descriptor([signing_key(key("main").certificate)])
        entity = entity_options("restrictions-no-decryption.json", content)
        rule = {"require": ["encrypted_assertions"]}
        for restrictions, expected in [
            ({"default": rule}, 2),
            ({"peers": {IDP: rule}}, 2),
            ({}, 0),
        ]:
            with self.subTest(restrictions):
                status, error = check(
                    "--metadata-trust",
                    "source",
                    "--settings",
                    settings(restrictions),
                    entity=entity,
                )
                self.assertEqual(status, expected, error)
                if expected == 2:
                    self.assertIn("needs a decryption key", error)

    def test_the_schema_has_the_rules_of_each_mode(self):
        """settings.schema.json refuses the rule of another mode, as the process does."""
        with open(harness.schema_path("settings.schema.json")) as file:
            document = json.load(file)
        sp = {
            "signature_policy": "both",
            "require": ["encrypted_assertions", "solicited_responses"],
        }
        idp = {"require": ["signed_authn_requests"]}
        for mode, rules, accepted in [
            ("sp", sp, True),
            ("sp", idp, False),
            ("sp", {"require": []}, False),
            ("sp", {"require": True}, False),
            ("sp", {"signature_policy": "either"}, False),
            ("idp", idp, True),
            *[("idp", {name: value}, False) for name, value in sp.items()],
        ]:
            for value in ({"default": rules}, {"peers": {IDP: rules}}):
                with self.subTest(mode, value=value):
                    found = schema.problems(
                        {"mode": mode, "restrictions": value},
                        document["definitions"]["modes"][mode],
                        document=document,
                    )
                    self.assertEqual(found == [], accepted, found)

    def test_a_field_two_times_refuses_the_start(self):
        for text in [
            '"default": {}, "default": {}',
            f'"peers": {{"{IDP}": {{}}, "{IDP}": {{}}}}',
            '"default": {"digest_algorithms": ["sha256"], "digest_algorithms": ["sha1"]}',
            '"default": {"signature_policy": "both", "signature_policy": "response"}',
        ]:
            with self.subTest(text):
                path = write_file(
                    f"restrictions-{next(_ids)}.json",
                    f'{{"mode": "sp", "restrictions": {{{text}}}}}',
                )
                status, error = check("--metadata-trust", "source", "--settings", path)
                self.assertEqual(status, 2, error)
                self.assertIn("two times", error)

    def test_wrong_metadata_lists_refuse_the_start(self):
        federation = key("response-federation").certificate_path
        signed = ["--metadata-trust", "signed", "--metadata-trust-certificate", federation]
        source = ["--metadata-trust", "source"]
        name = "--metadata-digest-algorithms"
        eidas = settings(profile={"default": {"name": "eidas"}})
        empty = settings(metadata={"digest_algorithms": []})
        for options, text in [
            ([*signed, name, "md5"], "must be one of: sha1"),
            ([*signed, name, "sha1", name, "sha1"], "two times: sha1"),
            ([*source, name, "sha256"], "no signature is examined"),
            ([*signed, "--settings", eidas, name, "sha1"], "the profile eidas"),
            ([*signed, "--settings", empty], "is an empty list"),
        ]:
            with self.subTest(text):
                status, error = check(*options)
                self.assertEqual(status, 2, error)
                self.assertIn(text, error)

    def test_restrictions_have_no_option_and_no_place_in_the_peers_mode(self):
        status, error = check("--metadata-trust", "source", "--restrictions", "x")
        self.assertEqual(status, 2, error)
        self.assertIn("only in the settings file", error)
        result = subprocess.run(
            [
                EXECUTABLE,
                "peers",
                "check",
                "--metadata-dir",
                metadata_dir(),
                "--metadata-trust",
                "source",
                "--settings",
                settings({}, mode="peers"),
            ],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            stdin=subprocess.DEVNULL,
        )
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn("restrictions is not for the peers mode", result.stderr)


class DescribeTest(unittest.TestCase):
    def describe(self, *options, entity=True):
        with Process(*options, entity=entity) as process:
            result = process.request("process.describe")["result"]
        found = schema.problems(result, schema.result_schema("process.describe"))
        self.assertEqual(found, [])
        return result

    def test_the_rules_in_force(self):
        lists = {
            "signature_algorithms": ["rsa-sha256", "ecdsa-sha256"],
            "digest_algorithms": ["sha256"],
            "encryption_algorithms": ["aes256-gcm"],
            "key_transport_algorithms": ["rsa-oaep-mgf1p", "ecdh-es"],
        }
        rules = {
            "signature_policy": "both",
            "require": ["encrypted_assertions", "solicited_responses"],
        }
        value = {
            "default": {**lists, **rules},
            "peers": {
                IDP: {"digest_algorithms": ["sha1"]},
                IDP + "/other": {"signature_policy": "assertions"},
            },
        }
        path = settings(value, checks={"allow_unsolicited": True})
        result = self.describe("--settings", path)
        self.assertEqual(result["restrictions"], value)
        self.assertNotIn("metadata_signature_algorithms", result)

    def test_the_rule_of_the_idp_mode(self):
        value = {"default": {"require": ["signed_authn_requests"]}, "peers": {SP: {}}}
        path = settings(value, mode="idp")
        result = self.describe(*local_idp(), "--settings", path, entity=False)
        self.assertEqual(result["restrictions"], value)

    def test_no_setting(self):
        result = self.describe()
        self.assertEqual(result["restrictions"], {"default": {}, "peers": {}})

    def test_metadata_lists(self):
        result = self.describe(
            "--metadata-trust",
            "signed",
            "--metadata-trust-certificate",
            key("response-federation").certificate_path,
            "--metadata-signature-algorithms",
            "rsa-sha256",
            "--metadata-digest-algorithms",
            "sha256",
        )
        self.assertEqual(result["metadata_signature_algorithms"], ["rsa-sha256"])
        self.assertEqual(result["metadata_digest_algorithms"], ["sha256"])


if __name__ == "__main__":
    unittest.main()
