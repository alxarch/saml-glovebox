#!/usr/bin/env python3
"""Checks openrpc.json, the mode method schemas and the settings schema.

- Each "$ref" points to a definition that exists.
- Each method has a summary, a description, and one example at least.
- Each parameter and each schema property has a description.
- Each example agrees with the schemas of its method: the parameters and the result.
- Each object schema refuses properties that it does not name.
- feed-methods.schema.json, publish-methods.schema.json and settings.schema.json are
  valid draft-07 schemas, each object schema refuses properties that it does not name (a
  map gives the schema of its values), each "$ref" points to a definition that exists, and
  each property has a description.

Run it with the jsonschema package:

    uv run --with jsonschema docs/check-schema.py
"""

import json
import pathlib
import re
import sys

import jsonschema

PATH = pathlib.Path(__file__).resolve().parent.parent / "openrpc.json"
METHODS_PATHS = {
    "feed methods": pathlib.Path(__file__).resolve().parent.parent
    / "feed-methods.schema.json",
    "publish methods": pathlib.Path(__file__).resolve().parent.parent
    / "publish-methods.schema.json",
    "settings": pathlib.Path(__file__).resolve().parent.parent / "settings.schema.json",
}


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


def check_methods_schema(path, label, problems):
    """Adds the problems of one mode method schema to problems."""
    schema = json.loads(path.read_text())
    try:
        jsonschema.Draft7Validator.check_schema(schema)
    except jsonschema.SchemaError as error:
        problems.append(f"{label}: {error.message[:200]}")
        return

    def check_node(node, node_path):
        reference = node.get("$ref")
        if isinstance(reference, str):
            try:
                resolve(schema, reference)
            except (KeyError, TypeError):
                problems.append(f"{label} {node_path}: {reference} does not exist")
        if node.get("type") == "object" and "/examples/" not in node_path:
            # A map, such as feed.sources, refuses each value that its schema refuses.
            if node.get("additionalProperties") is not False and not isinstance(
                node.get("additionalProperties"), dict
            ):
                problems.append(
                    f"{label} {node_path}: additionalProperties is not false"
                )
            for name, property_schema in node.get("properties", {}).items():
                if (
                    "description" not in property_schema
                    and "$ref" not in property_schema
                ):
                    problems.append(
                        f"{label} {node_path}/properties/{name}: no description"
                    )

    walk(schema, "#", check_node)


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

    method_name = re.compile(r"^[a-z][a-z0-9_]*\.([a-z][a-z0-9_]*)$")
    actions = {"create", "verify", "decode", "describe", "sign", "discover"}
    modes = {"sp", "idp", "peers", "feed", "publish"}
    for method in document["methods"]:
        name = method["name"]
        match = method_name.match(name)
        if match is None or match.group(1) not in actions:
            problems.append(f"{name}: the method name does not use resource.action")
        tags = [tag.get("name") for tag in method.get("tags", [])]
        if len(set(tags)) != len(tags):
            problems.append(f"{name}: tags must not repeat")
        if not any(tag in modes for tag in tags):
            problems.append(f"{name}: the method has no mode tag")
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

    for label, path in METHODS_PATHS.items():
        check_methods_schema(path, label, problems)

    for problem in problems:
        print(problem)
    print(
        f"{len(document['methods'])} methods, {len(document['components']['schemas'])} schemas, {len(problems)} problems"
    )
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
