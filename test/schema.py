"""Checks a JSON value against a JSON Schema.

The test image has only the standard library of Python, so this file has a small checker
for the parts of JSON Schema that the schemas of this repository use: openrpc.json, the
settings schema, descriptor.schema.json and entity.schema.json. It is not a general
validator. A keyword that the checker does not know is an error, so that a schema cannot
have a rule that no test checks.
"""

import json
import os
import re

with open(os.path.join(os.path.dirname(__file__), "openrpc.json")) as _file:
    DOCUMENT = json.load(_file)
with open(os.path.join(os.path.dirname(__file__), "entity.schema.json")) as _file:
    ENTITY_SCHEMA = json.load(_file)

# The keywords that problems() checks, and the keywords that only describe.
KNOWN = {
    "$ref",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
    "enum",
    "const",
    "type",
    "pattern",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "contains",
    "properties",
    "required",
    "additionalProperties",
    "propertyNames",
    "minProperties",
    "maxProperties",
    "description",
    "title",
    "$schema",
    "$id",
    "definitions",
    "examples",
    "default",
}

# The keywords that problems() checks, and the keywords that only describe.
KNOWN = {
    "$ref",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "if",
    "then",
    "else",
    "enum",
    "const",
    "type",
    "pattern",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "items",
    "minItems",
    "maxItems",
    "uniqueItems",
    "contains",
    "properties",
    "required",
    "additionalProperties",
    "propertyNames",
    "minProperties",
    "maxProperties",
    "description",
    "title",
    "$schema",
    "$id",
    "definitions",
    "examples",
    "default",
}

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


def _resolve(document, reference):
    """The schema that an internal reference names."""
    path = reference.split("/")[1:]
    value = document
    for part in path:
        part = part.replace("~1", "/").replace("~0", "~")
        value = value[part]
    return value


def _same_json_value(first, second):
    """True if two values have the same JSON type and value."""
    if isinstance(first, bool) != isinstance(second, bool):
        return False
    if isinstance(first, (int, float)) and isinstance(second, (int, float)):
        return first == second
    return type(first) is type(second) and first == second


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


def problems(value, schema, path="result", document=None):
    """Returns the list of the places where `value` does not agree with `schema`. A `$ref`
    is a JSON pointer in `document` (openrpc.json if it is None)."""
    if document is None:
        document = DOCUMENT
    unknown = set(schema) - KNOWN
    if unknown:
        return [
            f"{path}: the schema has keywords that the checker does not know: {unknown}"
        ]
    if "$ref" in schema:
        return problems(value, _resolve(document, schema["$ref"]), path, document)

    found = []
    for part in schema.get("allOf", []):
        found += problems(value, part, path, document)

    if "anyOf" in schema:
        if not any(
            not problems(value, part, path, document) for part in schema["anyOf"]
        ):
            found.append(f"{path}: agrees with none of the forms")

    if "oneOf" in schema:
        matches = [
            part
            for part in schema["oneOf"]
            if not problems(value, part, path, document)
        ]
        if len(matches) != 1:
            found.append(f"{path}: agrees with {len(matches)} of the forms, not with 1")

    if "not" in schema and not problems(value, schema["not"], path, document):
        found.append(f"{path}: agrees with a form that is refused")

    if "if" in schema:
        if not problems(value, schema["if"], path, document):
            if "then" in schema:
                found += problems(value, schema["then"], path, document)
        elif "else" in schema:
            found += problems(value, schema["else"], path, document)

    if "const" in schema and not _same_json_value(value, schema["const"]):
        found.append(f"{path}: {value!r} is not {schema['const']!r}")

    if "enum" in schema and not any(
        _same_json_value(value, item) for item in schema["enum"]
    ):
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

    if isinstance(value, list):
        if len(value) < schema.get("minItems", 0):
            found.append(f"{path}: has fewer than {schema['minItems']} items")
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            found.append(f"{path}: has more than {schema['maxItems']} items")
        if schema.get("uniqueItems"):
            text = [json.dumps(item, sort_keys=True) for item in value]
            if len(set(text)) != len(text):
                found.append(f"{path}: has two equal items")
        if "items" in schema:
            for index, item in enumerate(value):
                found += problems(item, schema["items"], f"{path}[{index}]", document)
        if "contains" in schema:
            if not any(
                not problems(item, schema["contains"], f"{path}[{index}]", document)
                for index, item in enumerate(value)
            ):
                found.append(f"{path}: has no item of the required form")

    if isinstance(value, dict):
        if len(value) < schema.get("minProperties", 0):
            found.append(f"{path}: has fewer than {schema['minProperties']} properties")
        if "maxProperties" in schema and len(value) > schema["maxProperties"]:
            found.append(f"{path}: has more than {schema['maxProperties']} properties")
        properties = schema.get("properties", {})
        for name in schema.get("required", []):
            if name not in value:
                found.append(f"{path}: {name} is missing")
        for name, item in value.items():
            if "propertyNames" in schema:
                found += problems(
                    name, schema["propertyNames"], f"{path} name {name!r}", document
                )
            if name in properties:
                found += problems(item, properties[name], f"{path}.{name}", document)
            elif isinstance(schema.get("additionalProperties"), dict):
                found += problems(
                    item, schema["additionalProperties"], f"{path}.{name}", document
                )
            elif schema.get("additionalProperties") is False:
                found.append(f"{path}: {name} is not in the schema")
    return found
