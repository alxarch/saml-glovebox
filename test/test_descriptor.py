"""Tests of the decoder of the descriptor and of its rules. SPECIFICATION.md, section 13.1.

The executable does not load descriptor.schema.json: src/json/descriptor.cpp states the same
form in code, and src/descriptor_rules.cpp has the rules with a code and the rules of the
profiles. These tests prove that the executable and the schema give the same answer:

- for each of the examples of test/descriptor/;
- for documents that change one value of a valid example: a member is removed, a value
  gets another type, or an object gets a member that it does not know.

They also prove that the decoder and the encoder agree: each valid example and each file
of round-trip/ goes through the decoder and the encoder and gives JSON with the same
value.

The test method test.descriptor of the test executable reads a descriptor as the start
reads it and gives the codes of its problems.
"""

import copy
import json
import os
import random
import re
import unittest

import descriptor_reference as reference
import schema as saml_glovebox_schema
from harness import TEST_EXECUTABLE, Process

# The invalid-schema examples with no code in their name that a check before the form
# refuses. Each other one gets descriptor-JSON-02.
EARLY_CODES = {
    "document-is-not-a-descriptor.json": "descriptor-VERSION-01",
    "protocol-in-capital-letters.json": "descriptor-PROTOCOL-01",
}

# The codes of the rules of the profiles: the full schema states each of these rules too.
PROFILE_CODE = re.compile(r"^(saml2int-|eidas-|descriptor-EIDAS-01$)")

# The code at the start of the name of an example, for example eidas-MD-04.
CODE_IN_NAME = re.compile(
    r"^(descriptor-[A-Z]+-[0-9]+|saml2int-SDP-[A-Z0-9]+|eidas-[A-Z]+-[0-9]+)"
)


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
        cls.process = Process(executable=TEST_EXECUTABLE)
        cls.schema = load_schema()

    @classmethod
    def tearDownClass(cls):
        cls.process.close()

    def check(self, text):
        """The result of test.descriptor for a JSON text."""
        response = self.process.request("test.descriptor", {"text": text})
        self.assertIn("result", response, response)
        return response["result"]

    def codes(self, text):
        return [problem["code"] for problem in self.check(text)["problems"]]

    def schema_refuses(self, value):
        return bool(
            saml_glovebox_schema.problems(value, self.schema, "descriptor", self.schema)
        )

    def test_valid_examples(self):
        for path in reference.example_files("valid"):
            with self.subTest(path=path):
                text = read_example(path)
                result = self.check(text)
                self.assertEqual(result["problems"], [])
                # The encoder gives the same JSON value: no member is lost or added.
                self.assertEqual(json.loads(result["json"]), json.loads(text))

    def test_invalid_schema_examples(self):
        for path in reference.example_files("invalid-schema"):
            with self.subTest(path=path):
                codes = self.codes(read_example(path))
                self.assertIn(expected_code(path), codes)
                if CODE_IN_NAME.match(os.path.basename(path)) is None:
                    self.assertEqual(len(codes), 1, codes)

    def test_invalid_rule_examples(self):
        for path in reference.example_files("invalid-rule"):
            with self.subTest(path=path):
                self.assertEqual(self.codes(read_example(path)), [expected_code(path)])

    def test_each_example_gets_the_answer_of_the_schema(self):
        """The executable refuses an example if and only if test/schema.py or a rule with
        a code refuses it. An example that a rule of a profile refuses in the executable
        is refused by the full schema too."""
        checked = 0
        for directory in ("valid", "invalid-schema", "invalid-rule"):
            for path in reference.example_files(directory):
                checked = checked + 1
                with self.subTest(path=path):
                    text = read_example(path)
                    codes = self.codes(text)
                    expected = self.schema_refuses(json.loads(text)) or bool(
                        reference.rule_problems(text)
                    )
                    self.assertEqual(bool(codes), expected, codes)
                    if any(PROFILE_CODE.match(code) for code in codes):
                        self.assertTrue(self.schema_refuses(json.loads(text)))
        self.assertEqual(checked, 107)

    def test_round_trip_fixtures(self):
        """Each valid example, and each file of round-trip/ (each optional member, and
        extension elements of four levels), gives the same JSON value through the decoder
        and the encoder."""
        paths = reference.example_files("valid") + reference.example_files("round-trip")
        self.assertEqual(len(paths), 10)
        for path in paths:
            with self.subTest(path=path):
                text = read_example(path)
                self.assertFalse(self.schema_refuses(json.loads(text)))
                result = self.check(text)
                self.assertEqual(result["problems"], [])
                self.assertEqual(json.loads(result["json"]), json.loads(text))

    def test_a_problem_has_the_place_of_the_value(self):
        text = read_example("invalid-schema/unknown-member.json")
        problem = self.check(text)["problems"][0]
        self.assertEqual(problem["code"], "descriptor-JSON-02")
        self.assertTrue(problem["pointer"].startswith("/"), problem)
        self.assertTrue(problem["message"])

    def test_strict_json(self):
        valid = read_example("valid/web_sso/sp.json")
        for text in [
            valid + " {}",
            valid.replace("{", "{ /* a comment */", 1),
            "[" * 70 + "]" * 70,
            '{"document": "saml-glovebox-descriptor", "document": "saml-glovebox-descriptor"}',
        ]:
            with self.subTest(text=text[:40]):
                self.assertEqual(self.codes(text), ["descriptor-JSON-01"])

    def test_a_number_with_a_fraction_is_not_an_integer(self):
        value = json.loads(read_example("valid/web_sso/sp.json"))
        text = json.dumps(value).replace('"version": 1', '"version": 1.0')
        self.assertEqual(self.codes(text), ["descriptor-JSON-02"])
        text = json.dumps(value).replace('"default_index": 0', '"default_index": 0e0')
        self.assertIn("0e0", text)
        self.assertEqual(self.codes(text), ["descriptor-JSON-02"])

    def test_two_equal_objects_in_another_member_order_are_equal(self):
        """uniqueItems compares values: the order of the members of an object does not
        count."""
        value = json.loads(read_example("valid/saml2int/idp.json"))
        scope = value["scopes"][0]
        value["scopes"].append({name: scope[name] for name in reversed(list(scope))})
        self.assertTrue(self.schema_refuses(value))
        problems = self.check(json.dumps(value))["problems"]
        self.assertEqual(
            [(problem["code"], problem["message"]) for problem in problems],
            [("descriptor-JSON-02", "the list has two equal items")],
        )

    def test_a_byte_order_mark_is_refused(self):
        text = "\ufeff" + read_example("valid/web_sso/sp.json")
        self.assertEqual(self.codes(text), ["descriptor-JSON-01"])

    def test_the_entity_id_rule_counts_bytes(self):
        value = json.loads(read_example("valid/web_sso/sp.json"))
        value["entity_id"] = "https://example.org/" + "é" * 600
        self.assertFalse(self.schema_refuses(value))
        self.assertEqual(self.codes(json.dumps(value)), ["descriptor-ID-01"])

    def test_text_rules(self):
        value = json.loads(read_example("valid/web_sso/sp.json"))
        changed = copy.deepcopy(value)
        changed["organization"]["names"][0]["text"] = "Exampl￾"
        self.assertEqual(self.codes(json.dumps(changed)), ["descriptor-TEXT-02"])
        # 2048 characters of two bytes each: the schema accepts it, the byte rule refuses.
        changed = copy.deepcopy(value)
        changed["organization"]["names"][0]["text"] = "é" * 2048
        self.assertFalse(self.schema_refuses(changed))
        self.assertEqual(self.codes(json.dumps(changed)), ["descriptor-TEXT-01"])

    def test_the_executable_and_the_schema_agree_for_changed_documents(self):
        """A fixed seed changes one value of a valid example at a time: the executable
        refuses the document if and only if the schema or a rule with a code refuses it.
        """
        generator = random.Random(20261206)
        examples = [
            json.loads(read_example(path)) for path in reference.example_files("valid")
        ]
        disagreements = []
        rounds = int(os.environ.get("DESCRIPTOR_MUTATION_ROUNDS", "600"))
        for round_number in range(rounds):
            value = copy.deepcopy(generator.choice(examples))
            place = mutate(value, generator)
            text = json.dumps(value)
            expected = self.schema_refuses(value) or bool(reference.rule_problems(text))
            refused = bool(self.codes(text))
            if refused != expected:
                disagreements.append((round_number, place, expected, refused))
        self.assertEqual(disagreements, [])


def places(value, pointer=""):
    """Each object and list of a value, with its JSON pointer."""
    found = []
    if isinstance(value, dict):
        found.append((pointer, value))
        for name, item in value.items():
            found.extend(places(item, f"{pointer}/{name}"))
    elif isinstance(value, list):
        found.append((pointer, value))
        for index, item in enumerate(value):
            found.extend(places(item, f"{pointer}/{index}"))
    return found


# The values that a change puts in the place of another value.
OTHER_VALUES = [
    None,
    True,
    False,
    0,
    -1,
    65536,
    1.5,
    "",
    " x",
    "x\n",
    [],
    {},
    ["x"],
    "sp",
]


def mutate(value, generator):
    """Changes one value of `value` in place. Returns a text that names the change."""
    pointer, container = generator.choice(places(value))
    if isinstance(container, dict):
        if not container or generator.random() < 0.2:
            container["unknown_member"] = generator.choice(OTHER_VALUES)
            return f"{pointer}: a new member"
        name = generator.choice(sorted(container))
        if generator.random() < 0.4:
            del container[name]
            return f"{pointer}/{name}: removed"
        container[name] = generator.choice(OTHER_VALUES)
        return f"{pointer}/{name}: changed"
    if not container:
        return f"{pointer}: no change"
    index = generator.randrange(len(container))
    if generator.random() < 0.3:
        del container[index]
        return f"{pointer}/{index}: removed"
    if generator.random() < 0.3:
        container.append(copy.deepcopy(container[index]))
        return f"{pointer}/{index}: two times"
    container[index] = generator.choice(OTHER_VALUES)
    return f"{pointer}/{index}: changed"


if __name__ == "__main__":
    unittest.main()
