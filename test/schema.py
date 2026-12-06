"""Checks a JSON value against a schema of openrpc.json.

The test image has only the standard library of Python, so this file has a small checker
for the parts of JSON Schema that openrpc.json uses.
"""

import json
import os
import re

with open(os.path.join(os.path.dirname(__file__), "openrpc.json")) as _file:
    DOCUMENT = json.load(_file)

TYPES = {
    "object": dict,
    "array": list,
    "string": str,
    "boolean": bool,
    "integer": int,
    "number": (int, float),
    "null": type(None),
}


def result_schema(method):
    """The schema of the result of a method."""
    for item in DOCUMENT["methods"]:
        if item["name"] == method:
            return item["result"]["schema"]
    raise KeyError(method)


def pattern_matches(pattern, text):
    """True if `text` has the JSON Schema `pattern`.

    JSON Schema uses the regular expressions of ECMA 262. There `$` is the end of the text;
    in Python, `$` also agrees before a line feed at the end of the text. A last `$` with no
    backslash before it becomes `\\Z`, so that a value with a line feed at its end is
    refused, as the schema says. The schema files keep `$`: ECMA 262 has no `\\Z`.
    """
    if pattern.endswith("$") and not pattern.endswith("\\$"):
        pattern = pattern[:-1] + "\\Z"
    return re.search(pattern, text) is not None


def problems(value, schema, path="result"):
    """Returns the list of the places where `value` does not agree with `schema`."""
    if "$ref" in schema:
        name = schema["$ref"].split("/")[-1]
        return problems(value, DOCUMENT["components"]["schemas"][name], path)
    found = []
    for part in schema.get("allOf", []):
        found += problems(value, part, path)
    if "oneOf" in schema:
        matches = [part for part in schema["oneOf"] if not problems(value, part, path)]
        if len(matches) != 1:
            found.append(f"{path}: agrees with {len(matches)} of the forms, not with 1")
    if "enum" in schema and value not in schema["enum"]:
        found.append(f"{path}: {value!r} is not one of {schema['enum']}")
    expected = schema.get("type")
    if expected:
        correct = isinstance(value, TYPES[expected])
        if expected in ("integer", "number") and isinstance(value, bool):
            correct = False
        if not correct:
            return found + [f"{path}: {value!r} is not {expected}"]
    if isinstance(value, str):
        if "pattern" in schema and not pattern_matches(schema["pattern"], value):
            found.append(
                f"{path}: {value!r} does not have the pattern {schema['pattern']}"
            )
        if len(value) < schema.get("minLength", 0) or len(value) > schema.get(
            "maxLength", len(value)
        ):
            found.append(f"{path}: the length of the text is not permitted")
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if value < schema.get("minimum", value) or value > schema.get("maximum", value):
            found.append(f"{path}: {value} is out of range")
    if isinstance(value, list) and "items" in schema:
        for index, item in enumerate(value):
            found += problems(item, schema["items"], f"{path}[{index}]")
    if isinstance(value, dict) and expected == "object":
        properties = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                found.append(f"{path}: {name} is missing")
        for name, item in value.items():
            if name in properties:
                found += problems(item, properties[name], f"{path}.{name}")
            elif isinstance(schema.get("additionalProperties"), dict):
                found += problems(
                    item, schema["additionalProperties"], f"{path}.{name}"
                )
            elif schema.get("additionalProperties") is False:
                found.append(f"{path}: {name} is not in the schema")
    return found
