#!/usr/bin/env python3
"""Checks openrpc.json and publish-request.schema.json.

- Each "$ref" points to a definition that exists.
- Each method has a summary, a description, and one example at least.
- Each parameter and each schema property has a description.
- Each example agrees with the schemas of its method: the parameters and the result.
- Each object schema refuses properties that it does not name.
- publish-request.schema.json is a valid draft-07 schema, each of its object schemas
  refuses properties that it does not name, each property has a description, and its
  examples agree with it.

Run it with the jsonschema package:

    uv run --with jsonschema projects/saml-glovebox/docs/check-schema.py
"""

import json
import pathlib
import sys

import jsonschema

PATH = pathlib.Path(__file__).resolve().parent.parent / "openrpc.json"
PUBLISH_PATH = (
    pathlib.Path(__file__).resolve().parent.parent / "publish-request.schema.json"
)


def resolve(document, reference):
    """The definition that a "#/a/b" reference points to."""
    node = document
    for part in reference.removeprefix("#/").split("/"):
        node = node[part]
    return node


def walk(node, path, visit):
    """Calls visit(node, path) for each object in the document."""
    if isinstance(node, dict):
        visit(node, path)
        for key, value in node.items():
            walk(value, f"{path}/{key}", visit)
    elif isinstance(node, list):
        for index, value in enumerate(node):
            walk(value, f"{path}/{index}", visit)


def check_publish_request(problems):
    """Adds the problems of publish-request.schema.json to problems."""
    schema = json.loads(PUBLISH_PATH.read_text())
    try:
        jsonschema.Draft7Validator.check_schema(schema)
    except jsonschema.SchemaError as error:
        problems.append(f"publish request: {error.message[:200]}")
        return

    def check_node(node, path):
        if node.get("type") == "object" and "/examples/" not in path:
            if node.get("additionalProperties") is not False:
                problems.append(
                    f"publish request {path}: additionalProperties is not false"
                )
            for name, property_schema in node.get("properties", {}).items():
                if (
                    "description" not in property_schema
                    and "$ref" not in property_schema
                ):
                    problems.append(
                        f"publish request {path}/properties/{name}: no description"
                    )

    walk(schema, "#", check_node)
    if not schema.get("examples"):
        problems.append("publish request: no example")
    for index, example in enumerate(schema.get("examples", [])):
        for error in jsonschema.Draft7Validator(schema).iter_errors(example):
            problems.append(f"publish request example {index}: {error.message[:200]}")


def main():
    document = json.loads(PATH.read_text())
    problems = []

    def check_node(node, path):
        reference = node.get("$ref")
        if isinstance(reference, str):
            try:
                resolve(document, reference)
            except (KeyError, TypeError):
                problems.append(f"{path}: {reference} does not exist")
        if (
            node.get("type") == "object"
            and "properties" in node
            and "/examples/" not in path
        ):
            if "additionalProperties" not in node:
                problems.append(
                    f"{path}: an object schema must set additionalProperties"
                )
            for name, schema in node["properties"].items():
                if (
                    isinstance(schema, dict)
                    and "description" not in schema
                    and "$ref" not in schema
                ):
                    problems.append(f"{path}/properties/{name}: no description")

    walk(document, "#", check_node)

    def validator(schema):
        # The schemas use references to "#/components/schemas/...": give the full
        # document as the root of each schema.
        return jsonschema.Draft7Validator(
            {**schema, "components": document["components"]}
        )

    for method in document["methods"]:
        name = method["name"]
        for field in ("summary", "description"):
            if not method.get(field):
                problems.append(f"{name}: no {field}")
        if not method.get("examples"):
            problems.append(f"{name}: no example")
        parameters = {parameter["name"]: parameter for parameter in method["params"]}
        for parameter in parameters.values():
            if not parameter.get("description"):
                problems.append(f"{name}.{parameter['name']}: no description")
        for example in method.get("examples", []):
            where = f"{name} example {example['name']}"
            given = {item["name"]: item["value"] for item in example["params"]}
            for key in given.keys() - parameters.keys():
                problems.append(f"{where}: {key} is not a parameter")
            for key, parameter in parameters.items():
                if parameter.get("required") and key not in given:
                    problems.append(
                        f"{where}: the necessary parameter {key} is missing"
                    )
                if key in given:
                    for error in validator(parameter["schema"]).iter_errors(given[key]):
                        problems.append(f"{where}: {key}: {error.message[:200]}")
            for error in validator(method["result"]["schema"]).iter_errors(
                example["result"]["value"]
            ):
                problems.append(f"{where}: result: {error.message[:200]}")

    check_publish_request(problems)

    for problem in problems:
        print(problem)
    print(
        f"{len(document['methods'])} methods, {len(document['components']['schemas'])} schemas, {len(problems)} problems"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
