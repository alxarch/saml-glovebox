"""Tests of descriptor.schema.json and its examples. SPECIFICATION.md, section 13.1.

- The schema obeys the rules of its design (descriptor_reference.lint).
- valid/NAME/: each file agrees with the schema and breaks no rule with a code. NAME is
  the list `conforms_to` of the file, with "-and-" between two profiles.
- invalid-schema/: each file does not agree with the schema. A file with the ID of a
  profile rule in its name names that profile in `conforms_to` and breaks the rule.
- invalid-rule/: each file agrees with the schema, and the rule in its name refuses it.
- `conforms_to` only adds checks: the schema without the profile rules accepts what the
  schema accepts, and a valid descriptor stays valid when it names fewer profiles.

The checker is test/schema.py. If the Python package jsonschema is there, it is a second
checker, and the two must give the same answer. The test image has only the standard
library, so there the first checker is the one.
"""

import copy
import json
import os
import re
import subprocess
import unittest

import descriptor_reference as reference
import schema as saml_glovebox_schema
from harness import EXECUTABLE


def load_schema():
    with open(reference.SCHEMA_PATH, encoding="utf-8") as file:
        return json.load(file, object_pairs_hook=reference.no_duplicates)


def checkers():
    """The checkers: a function (value, schema) that is True if the schema refuses the
    value."""
    found = {
        "test/schema.py": lambda value, document: bool(
            saml_glovebox_schema.problems(value, document, "descriptor", document)
        )
    }
    try:
        import jsonschema
    except ImportError:
        return found
    found["jsonschema"] = lambda value, document: bool(
        list(jsonschema.Draft7Validator(document).iter_errors(value))
    )
    return found


def read_example(path):
    with open(os.path.join(reference.EXAMPLES, path), encoding="utf-8") as file:
        return file.read()


class DescriptorSchemaTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.document = load_schema()
        # "plain" is the schema without the rules that conforms_to brings.
        cls.plain = copy.deepcopy(cls.document)
        del cls.plain["definitions"]["saml_descriptor"]["allOf"]
        cls.checkers = checkers()

    def refused(self, value, document, path):
        """True if `document` refuses the value. The checkers must agree."""
        answers = {
            name: refuses(value, document) for name, refuses in self.checkers.items()
        }
        self.assertEqual(len(set(answers.values())), 1, f"{path}: {answers}")
        return any(answers.values())

    def test_the_schema_obeys_its_design(self):
        self.assertEqual(reference.lint(self.document), [])

    def test_the_schema_is_a_draft_07_schema(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("the package jsonschema is not installed")
        jsonschema.Draft7Validator.check_schema(self.document)

    def test_the_examples_are_there(self):
        counts = {
            directory: len(reference.example_files(directory))
            for directory in ("valid", "invalid-schema", "invalid-rule")
        }
        self.assertEqual(counts, {"valid": 8, "invalid-schema": 88, "invalid-rule": 11})

    def test_valid_examples(self):
        for path in reference.example_files("valid"):
            with self.subTest(path=path):
                text = read_example(path)
                value = json.loads(text)
                self.assertFalse(self.refused(value, self.document, path))
                self.assertFalse(self.refused(value, self.plain, path))
                self.assertEqual(
                    "-and-".join(value["conforms_to"]), path.split(os.sep)[1]
                )
                self.assertEqual(reference.rule_problems(text), [])

    def test_a_valid_descriptor_is_valid_with_fewer_profiles(self):
        checked = 0
        for path in reference.example_files("valid"):
            value = json.loads(read_example(path))
            for other in reference.with_fewer_profiles(value):
                checked = checked + 1
                with self.subTest(path=path, conforms_to=other["conforms_to"]):
                    self.assertFalse(self.refused(other, self.document, path))
        self.assertEqual(checked, 10)

    def test_invalid_schema_examples(self):
        for path in reference.example_files("invalid-schema"):
            with self.subTest(path=path):
                value = json.loads(read_example(path))
                self.assertTrue(self.refused(value, self.document, path))
                rule = re.match(r"(saml2int|eidas)-[A-Z]", os.path.basename(path))
                if rule is not None:
                    self.assertIn(rule.group(1), value["conforms_to"])

    def test_the_profile_rules_only_refuse(self):
        for directory in ("valid", "invalid-schema", "invalid-rule"):
            for path in reference.example_files(directory):
                with self.subTest(path=path):
                    value = json.loads(read_example(path))
                    if self.refused(value, self.plain, path):
                        self.assertTrue(self.refused(value, self.document, path))

    def test_invalid_rule_examples(self):
        for path in reference.example_files("invalid-rule"):
            with self.subTest(path=path):
                text = read_example(path)
                self.assertFalse(self.refused(json.loads(text), self.document, path))
                expected = re.match(
                    r"descriptor-[A-Z]+-[0-9]+", os.path.basename(path)
                ).group(0)
                self.assertEqual(reference.rule_problems(text), [expected])

    def test_descriptor_schema_is_the_file_of_the_repository(self):
        result = subprocess.run(
            [EXECUTABLE, "schema", "descriptor"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
            stdin=subprocess.DEVNULL,
        )
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        with open(reference.SCHEMA_PATH, encoding="utf-8") as file:
            self.assertEqual(result.stdout, file.read())


if __name__ == "__main__":
    unittest.main()
