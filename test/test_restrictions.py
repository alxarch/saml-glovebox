"""Tests of the settings that restrict the algorithms, and of the smallest keys.

SPECIFICATION.md, section 10.5. The restrictions apply in addition to the rules of the
process and to the profile of the peer.
"""

import itertools
import json
import subprocess
import unittest

import saml
import schema
from harness import (
    EXECUTABLE,
    Process,
    check_error,
    default_options,
    entity_descriptor,
    idp_role,
    key,
    key_descriptor,
    metadata_dir,
    write_file,
)
from saml import (
    ACS,
    IDP,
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

    def verify(self, document, *options):
        params = {
            "message": {"binding": "post", "encoded": encode(document)},
            "require": {
                "mode": "solicited",
                "request_id": "_request1",
                "issuer": IDP,
                "recipient": ACS,
            },
        }
        with Process(*options) as process:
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


def check(*options):
    """The status and the error text of `sp check`."""
    result = subprocess.run(
        [EXECUTABLE, "sp", "check", *default_options(), *options],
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

    def test_a_field_two_times_refuses_the_start(self):
        for text in [
            '"default": {}, "default": {}',
            f'"peers": {{"{IDP}": {{}}, "{IDP}": {{}}}}',
            '"default": {"digest_algorithms": ["sha256"], "digest_algorithms": ["sha1"]}',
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
    def describe(self, *options):
        with Process(*options) as process:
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
        value = {"default": lists, "peers": {IDP: {"digest_algorithms": ["sha1"]}}}
        result = self.describe("--settings", settings(value))
        self.assertEqual(result["restrictions"], value)
        self.assertNotIn("metadata_signature_algorithms", result)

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
