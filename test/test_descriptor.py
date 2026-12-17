"""Tests of the descriptor through the production executable.

The schema and the reference rules are in descriptor_reference.py and schema.py. The
production `sign-metadata` subcommand reads a descriptor as the start reads it: it refuses a
value that does not have the form of the schema or that breaks a rule with a code. The
valid examples are signed with new keys, as `test_metadata_sign.py` does. The internal
decoder/encoder and XML reader/writer laws are in src/testing/descriptor_json_tests.cpp
and src/testing/descriptor_xml_tests.cpp.
"""

import copy
import json
import os
import re
import unittest

import descriptor_reference as reference
import schema as saml_glovebox_schema
from harness import DIRECTORY, key
from test_metadata_sign import EXAMPLE_KEYS, Signed, check, example, run, until

# The invalid-schema examples with no code in their name that a check before the form
# refuses. Each other one gets descriptor-JSON-02.
EARLY_CODES = {
    "document-is-not-a-descriptor.json": "descriptor-VERSION-01",
    "protocol-in-capital-letters.json": "descriptor-PROTOCOL-01",
}

# The code at the start of the name of an example, for example eidas-MD-04.
CODE_IN_NAME = re.compile(
    r"^(descriptor-[A-Z]+-[0-9]+|saml2int-SDP-[A-Z0-9]+|eidas-[A-Z]+-[0-9]+)"
)
ALL_CODES = re.compile(r"(?:descriptor|eidas|saml2int)-[A-Z][A-Z0-9]*-[A-Z0-9]+")


def read_example(path):
    with open(os.path.join(reference.EXAMPLES, path), encoding="utf-8") as file:
        return file.read()


def load_schema():
    with open(reference.SCHEMA_PATH, encoding="utf-8") as file:
        return json.load(file)


def expected_code(path):
    """The code that refuses an example of invalid-schema/ or invalid-rule/."""
    name = os.path.basename(path)
    match = CODE_IN_NAME.match(name)
    if match is not None:
        return match.group(1)
    return EARLY_CODES.get(name, "descriptor-JSON-02")


class DescriptorTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.schema = load_schema()
        cls.key = key("descriptor-invalid-key")
        cls.count = 0

    def schema_refuses(self, value):
        return bool(
            saml_glovebox_schema.problems(value, self.schema, "descriptor", self.schema)
        )

    def sign_invalid_file(self, path):
        """Runs the production signer for an invalid descriptor example."""
        full_path = os.path.join(reference.EXAMPLES, path)
        role = "sp"
        try:
            with open(full_path) as file:
                value = json.load(file)
            if value.get("role") in ("sp", "idp"):
                role = value["role"]
        except (OSError, ValueError):
            pass
        return run(
            role,
            "sign-metadata",
            "--descriptor",
            full_path,
            "--signing-key",
            self.key.path,
            "--valid-until",
            until(7),
        )

    def sign_text(self, signed, text):
        with open(signed.path, "w") as file:
            file.write(text)
        return signed.sign(valid_until=until(7))

    def valid_signed(self, directory="web_sso", role="sp"):
        algorithms, _ = EXAMPLE_KEYS[(directory, role)]
        return Signed(example(directory, role), algorithms)

    def test_valid_examples(self):
        for path in reference.example_files("valid"):
            with self.subTest(path=path):
                text = read_example(path)
                value = json.loads(text)
                self.assertFalse(self.schema_refuses(value))
                self.assertEqual(reference.rule_problems(text), [])
                directory, filename = os.path.split(path)
                directory = os.path.basename(directory)
                role = os.path.splitext(filename)[0]
                algorithms, _ = EXAMPLE_KEYS[(directory, role)]
                signed = Signed(example(directory, role), algorithms)
                result = signed.sign(valid_until=until(7))
                self.assertEqual(result.returncode, 0, result.stderr)
                checked = check(signed)
                self.assertEqual(checked.returncode, 0, checked.stderr)

    def test_invalid_schema_examples(self):
        for path in reference.example_files("invalid-schema"):
            with self.subTest(path=path):
                text = read_example(path)
                self.assertTrue(self.schema_refuses(json.loads(text)))
                result = self.sign_invalid_file(path)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected_code(path), result.stderr)
                if CODE_IN_NAME.match(os.path.basename(path)) is None:
                    self.assertEqual(
                        ALL_CODES.findall(result.stderr),
                        [expected_code(path)],
                        result.stderr,
                    )

    def test_invalid_rule_examples(self):
        for path in reference.example_files("invalid-rule"):
            with self.subTest(path=path):
                text = read_example(path)
                self.assertFalse(self.schema_refuses(json.loads(text)))
                self.assertEqual(reference.rule_problems(text), [expected_code(path)])
                result = self.sign_invalid_file(path)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected_code(path), result.stderr)

    def test_a_problem_has_the_place_of_the_value(self):
        result = self.sign_invalid_file("invalid-schema/unknown-member.json")
        self.assertNotEqual(result.returncode, 0)
        self.assertRegex(result.stderr, r"descriptor-JSON-02: at /[^:]+: .+")

    def test_strict_json(self):
        signed = self.valid_signed()
        valid = json.dumps(signed.value, indent=2)
        for text in [
            valid + " {}",
            valid.replace("{", "{/* a comment */", 1),
            "[" * 70 + "]" * 70,
            "\ufeff" + valid,
            valid.replace(
                '"document": "saml-glovebox-descriptor",',
                '"document": "saml-glovebox-descriptor",\n'
                '  "document": "saml-glovebox-descriptor",',
                1,
            ),
        ]:
            with self.subTest(text=text[:60]):
                result = self.sign_text(signed, text)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("descriptor-JSON-01", result.stderr)

    def test_extension_value_with_a_writer_prefix_is_refused(self):
        # Every prefix that the descriptor writer can declare, including xenc11.
        prefixes = [
            "md",
            "ds",
            "saml",
            "samlp",
            "alg",
            "mdui",
            "mdattr",
            "shibmd",
            "eidas",
            "mdrpi",
            "idpdisc",
            "xenc",
            "xenc11",
            "xsi",
            "xs",
            "xml",
            "xmlns",
            "x9",
        ]
        signed = self.valid_signed()
        for prefix in prefixes:
            with self.subTest(prefix=prefix):
                value = copy.deepcopy(signed.value)
                value["role_extensions"] = [
                    {
                        "content": "text",
                        "namespace": "urn:example:extension",
                        "name": "Note",
                        "text": f"{prefix}:Name",
                    }
                ]
                self.assertTrue(self.schema_refuses(value))
                result = self.sign_text(signed, json.dumps(value, indent=2))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("descriptor-JSON-02", result.stderr)

    def test_a_number_with_a_fraction_is_not_an_integer(self):
        for change in [
            lambda value: value.__setitem__("version", 1.0),
            lambda value: value["assertion_consumer_services"].__setitem__(
                "default_index", 0.0
            ),
        ]:
            with self.subTest(change=change):
                signed = self.valid_signed()
                value = copy.deepcopy(signed.value)
                change(value)
                result = self.sign_text(signed, json.dumps(value, indent=2))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("descriptor-JSON-02", result.stderr)

    def test_the_entity_id_rule_counts_bytes(self):
        signed = self.valid_signed()
        signed.value["entity_id"] = "https://example.org/" + "é" * 600
        result = self.sign_text(signed, json.dumps(signed.value, indent=2))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("descriptor-ID-01", result.stderr)

    def test_an_entity_id_with_white_space(self):
        for value in ("https://example.org/ ", " https://example.org/"):
            with self.subTest(value=value):
                signed = self.valid_signed()
                signed.value["entity_id"] = value
                result = self.sign_text(signed, json.dumps(signed.value, indent=2))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("descriptor-JSON-02", result.stderr)

    def test_two_equal_objects_in_another_member_order_are_equal(self):
        algorithms, _ = EXAMPLE_KEYS[("saml2int", "idp")]
        signed = Signed(example("saml2int", "idp"), algorithms)
        value = copy.deepcopy(signed.value)
        scope = value["scopes"][0]
        value["scopes"].append({name: scope[name] for name in reversed(list(scope))})
        self.assertTrue(self.schema_refuses(value))
        result = self.sign_text(signed, json.dumps(value, indent=2))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("descriptor-JSON-02", result.stderr)
        self.assertIn("the list has two equal items", result.stderr)

    def test_text_rules(self):
        signed = self.valid_signed()
        signed.value["organization"]["names"][0]["text"] = "\ufffe"
        result = self.sign_text(signed, json.dumps(signed.value, indent=2))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("descriptor-TEXT-02", result.stderr)
        signed = self.valid_signed()
        signed.value["organization"]["names"][0]["text"] = "é" * 2048
        self.assertFalse(self.schema_refuses(signed.value))
        result = self.sign_text(signed, json.dumps(signed.value, indent=2))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("descriptor-TEXT-01", result.stderr)

    def test_a_rule_with_a_code(self):
        signed = self.valid_signed()
        signed.value["assertion_consumer_services"]["default_index"] = 7
        result = self.sign_text(signed, json.dumps(signed.value, indent=2))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("descriptor-INDEX-02", result.stderr)


if __name__ == "__main__":
    unittest.main()
