"""Tests of the JSON Schema checker of the tests (schema.py)."""

import unittest

import schema


class PatternTest(unittest.TestCase):
    def test_a_line_feed_at_the_end_is_refused(self):
        # In ECMA 262, "$" is the end of the text: "en\n" does not have the pattern.
        rule = {"type": "string", "pattern": "^[a-z]{2}$"}
        self.assertEqual(schema.problems("en", rule), [])
        self.assertNotEqual(schema.problems("en\n", rule), [])

    def test_an_escaped_dollar_at_the_end_is_a_dollar(self):
        rule = {"type": "string", "pattern": "^a\\$"}
        self.assertEqual(schema.problems("a$", rule), [])
        self.assertNotEqual(schema.problems("a", rule), [])

    def test_a_pattern_with_no_end_is_unchanged(self):
        rule = {"type": "string", "pattern": "^[a-z]+"}
        self.assertEqual(schema.problems("abc\n", rule), [])


if __name__ == "__main__":
    unittest.main()
