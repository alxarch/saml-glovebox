"""The types of `saml_glovebox.models` against the schemas of `openrpc.json`.

The tests read the methods from the file, so that a new method of saml-glovebox needs its types.
"""

import json
import sys
import types
import typing
from pathlib import Path

import pytest
from pydantic import BaseModel, RootModel

import saml_glovebox
from saml_glovebox import files, models
from saml_glovebox.client import (
    ERRORS,
    FeedClient,
    IdpClient,
    PeersClient,
    PublishClient,
    SpClient,
)
from saml_glovebox.models import METHODS, ConditionCheck, ErrorData, MetadataCause

OPENRPC = Path(__file__).resolve().parents[2] / "openrpc.json"

if not OPENRPC.exists():
    pytest.skip(f"{OPENRPC} is not in this checkout", allow_module_level=True)

DOCUMENT = json.loads(OPENRPC.read_text())
METHOD_SCHEMAS = {method["name"]: method for method in DOCUMENT["methods"]}


def resolve(schema):
    """Follows `$ref`, and an `allOf` with one schema."""
    while True:
        if "$ref" in schema:
            node = DOCUMENT
            for part in schema["$ref"].removeprefix("#/").split("/"):
                node = node[part]
            schema = node
        elif "allOf" in schema and "properties" not in schema:
            # The first schema has the form; the others only add limits.
            schema = schema["allOf"][0]
        else:
            return schema


def role_properties(schema):
    """The properties of an object schema, with the forms of its `then` and `else` too.

    A property with a form in `then` and a different form in `else` is the `anyOf` of the
    two forms.
    """
    properties = dict(schema.get("properties", {}))
    for name in properties:
        forms = [
            branch["properties"][name]
            for branch in (schema.get("then", {}), schema.get("else", {}))
            if name in branch.get("properties", {})
        ]
        if forms:
            properties[name] = {"anyOf": forms}
    return properties


def object_schemas(schema):
    """The object schemas with properties in a schema: in its items and its alternatives too."""
    schema = resolve(schema)
    if schema.get("properties"):
        yield schema
    if "items" in schema:
        yield from object_schemas(schema["items"])
    for alternative in schema.get("oneOf", []) + schema.get("anyOf", []):
        yield from object_schemas(alternative)
    if isinstance(schema.get("additionalProperties"), dict):
        yield from object_schemas(schema["additionalProperties"])


def model_classes(annotation):
    """The model classes in a type: in its lists, dicts and unions too."""
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return {annotation}
    classes = set()
    for argument in typing.get_args(annotation):
        classes |= model_classes(argument)
    return classes


SIMPLE_TYPES = {"string": str, "integer": int, "boolean": bool}


def without_none(annotation):
    """The type in `Optional[...]` and in `Annotated[...]`, or the type itself."""
    if typing.get_origin(annotation) is typing.Annotated:
        return without_none(typing.get_args(annotation)[0])
    if typing.get_origin(annotation) in (typing.Union, types.UnionType):
        arguments = [a for a in typing.get_args(annotation) if a is not types.NoneType]
        if len(arguments) == 1:
            return without_none(arguments[0])
    return annotation


def check_type(annotation, schema, path):
    """Checks a field type against the `type` or the `enum` of its schema.

    A union of several types (a `oneOf` of the schema) is not examined here. The members
    of its object alternatives are examined by `check_model`.
    """
    schema = resolve(schema)
    annotation = without_none(annotation)
    origin = typing.get_origin(annotation)
    if origin in (typing.Union, types.UnionType):
        assert "oneOf" in schema or "anyOf" in schema, path
        return
    if "enum" in schema and all(isinstance(word, list) for word in schema["enum"]):
        # A list with one of some contents: the words of these contents.
        (item,) = typing.get_args(annotation)
        words = {word for content in schema["enum"] for word in content}
        assert origin is list and set(typing.get_args(item)) == words, path
        return
    if origin is typing.Literal:
        words = schema["enum"] if "enum" in schema else [schema.get("const")]
        assert set(typing.get_args(annotation)) == set(words), path
        return
    assert "const" not in schema, f"{path}: a const needs a Literal"
    assert "enum" not in schema, f"{path}: an enum needs a Literal"
    kind = schema.get("type")
    if kind in SIMPLE_TYPES:
        assert annotation is SIMPLE_TYPES[kind], f"{path}: {annotation} is not {kind}"
    elif kind == "array":
        assert origin is list, f"{path}: {annotation} is not a list"
        check_type(typing.get_args(annotation)[0], schema["items"], f"{path}[]")
    elif kind == "object":
        if isinstance(annotation, type) and issubclass(annotation, BaseModel):
            return
        assert origin is dict, f"{path}: {annotation} is not a model or a dict"
        values = schema.get("additionalProperties")
        if isinstance(values, dict):
            check_type(typing.get_args(annotation)[1], values, f"{path}{{}}")
    else:
        assert kind is None and ("oneOf" in schema or "anyOf" in schema), path


def has_tags(model, schema):
    """True if each `const` of the schema is the one word of the field of the model."""
    return all(
        typing.get_args(model.model_fields[name].annotation) == (form["const"],)
        for name, form in schema["properties"].items()
        if "const" in form
    )


def check_model(model, schema, path, seen):
    """Checks that `model` has the members of the object `schema`, and its nested objects."""
    if (model, id(schema)) in seen:
        return
    seen.add((model, id(schema)))
    properties = role_properties(schema)
    required = set(schema.get("required", []))
    fields = model.model_fields
    if schema.get("additionalProperties") is False:
        assert set(fields) == set(properties), path
        assert model.model_config.get("extra") == "forbid", path
    else:
        assert set(properties) <= set(fields), path
        assert model.model_config.get("extra") != "forbid", path
    for name in properties:
        default = fields[name].get_default()
        if name in required and not fields[name].is_required():
            # A member that has one value can have it as the default.
            assert default == properties[name]["const"], f"{path}.{name}"
        else:
            assert fields[name].is_required() == (name in required), f"{path}.{name}"
            assert default is None or name in required, f"{path}.{name}"
        check_type(fields[name].annotation, properties[name], f"{path}.{name}")
        classes = model_classes(fields[name].annotation)
        for sub in object_schemas(properties[name]):
            names = set(sub["properties"])
            matching = [cls for cls in classes if set(cls.model_fields) == names]
            if len(matching) > 1:
                # Objects with the same members: the tag selects the model.
                matching = [cls for cls in matching if has_tags(cls, sub)]
            if sub.get("additionalProperties") is not False:
                matching = matching or [
                    cls for cls in classes if names <= set(cls.model_fields)
                ]
            assert (
                len(matching) == 1
            ), f"{path}.{name}: no model for the members {sorted(names)}"
            check_model(matching[0], sub, f"{path}.{name}", seen)


def params_schema(method):
    params = method.get("params", [])
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": {param["name"]: param["schema"] for param in params},
        "required": [param["name"] for param in params if param.get("required")],
    }


def test_each_method_has_types():
    assert set(METHOD_SCHEMAS) <= set(METHODS)


CLIENT_FUNCTIONS = {
    "rpc.discover": "discover_rpc",
    "process.describe": "get_process_info",
    "response.verify": "verify_response",
    "authn_request.decode": "decode_authn_request",
    "logout_request.verify": "verify_logout_request",
    "logout_response.verify": "verify_logout_response",
    "authn_request.create": "create_authn_request",
    "response.create": "create_response",
    "logout_request.create": "create_logout_request",
    "logout_response.create": "create_logout_response",
    "metadata.sign": "get_self_metadata",
    "metadata.describe": "describe_metadata",
    "feed.verify": "verify_feed",
    "descriptor.sign": "sign_descriptor",
}


ROLE_CLIENTS = {
    "sp": SpClient,
    "idp": IdpClient,
    "peers": PeersClient,
    "feed": FeedClient,
    "publish": PublishClient,
}


def test_each_mode_has_a_client():
    # `process` is the group of the method; its other tags are the modes.
    tags = {tag["name"] for tag in METHOD_SCHEMAS["process.describe"]["tags"]}
    assert tags - {"process"} == set(ROLE_CLIENTS)


@pytest.mark.parametrize("mode", ROLE_CLIENTS)
def test_a_client_has_exactly_the_methods_of_its_mode(mode):
    # The mode tags of openrpc.json are the mode allowlist. `rpc.discover` is in each mode.
    allowed = {"rpc.discover"} | {
        name
        for name, method in METHOD_SCHEMAS.items()
        if mode in {tag["name"] for tag in method["tags"]}
    }
    functions = {
        name
        for name in dir(ROLE_CLIENTS[mode])
        if not name.startswith("_") and callable(getattr(ROLE_CLIENTS[mode], name))
    }
    assert functions == {CLIENT_FUNCTIONS[name] for name in allowed}


def test_metadata_describe_is_in_the_file():
    if "metadata.describe" not in METHOD_SCHEMAS:
        pytest.skip("openrpc.json does not have metadata.describe")


@pytest.mark.parametrize("name", sorted(METHOD_SCHEMAS))
def test_params_model(name):
    params_model, _ = METHODS[name]
    check_model(
        params_model, params_schema(METHOD_SCHEMAS[name]), f"{name}.params", set()
    )


@pytest.mark.parametrize("name", sorted(METHOD_SCHEMAS))
def test_result_model(name):
    _, result_model = METHODS[name]
    schema = resolve(METHOD_SCHEMAS[name]["result"]["schema"])
    if isinstance(result_model, type) and issubclass(result_model, RootModel):
        # A tagged union: one model of the root for each alternative of the schema.
        classes = model_classes(result_model.model_fields["root"].annotation)
        alternatives = list(object_schemas(schema))
        assert len(alternatives) == len(classes) > 1, name
        for alternative in alternatives:
            names = set(alternative["properties"])
            matches = [cls for cls in classes if set(cls.model_fields) == names]
            tag = alternative["properties"].get("mode")
            if tag is not None and len(matches) > 1:
                # Shapes with the same members: the `mode` tag selects the model.
                tags = {tag["const"]} if "const" in tag else set(tag["enum"])
                matches = [
                    cls
                    for cls in matches
                    if set(typing.get_args(cls.model_fields["mode"].annotation)) == tags
                ]
            (match,) = matches
            check_model(match, alternative, f"{name}.result", set())
        return
    check_model(result_model, schema, f"{name}.result", set())


EXAMPLES = [
    pytest.param(name, example, id=f"{name}-{example.get('name', index)}")
    for name, method in sorted(METHOD_SCHEMAS.items())
    for index, example in enumerate(method.get("examples", []))
]


@pytest.mark.parametrize(("name", "example"), EXAMPLES)
def test_example(name, example):
    params_model, result_model = METHODS[name]
    params = {param["name"]: param["value"] for param in example.get("params", [])}
    assert (
        params_model.model_validate(params).model_dump(mode="json", exclude_none=True)
        == params
    )
    if "result" in example:
        result = example["result"]["value"]
        assert (
            result_model.model_validate(result).model_dump(
                mode="json", exclude_none=True
            )
            == result
        )


def test_each_method_has_an_example():
    assert all(method.get("examples") for method in METHOD_SCHEMAS.values())


def test_error_codes():
    for name, error in DOCUMENT["components"]["errors"].items():
        assert error["code"] in ERRORS, name
        assert ERRORS[error["code"]][1] == name.lower()
    reasons = resolve({"$ref": "#/components/schemas/ErrorData"})["properties"][
        "reason"
    ]["enum"]
    assert sorted(reason for _, reason in ERRORS.values()) == sorted(reasons)


def test_error_data_has_the_members_of_the_contract():
    properties = resolve({"$ref": "#/components/schemas/ErrorData"})["properties"]
    assert set(ErrorData.model_fields) == set(properties)
    assert set(typing.get_args(MetadataCause)) == set(properties["cause"]["enum"])
    assert set(typing.get_args(ConditionCheck)) == set(properties["check"]["enum"])
    types_of = {"string": str, "boolean": bool, "integer": int}
    for name in set(properties) - {"cause", "check", "status"}:
        annotation = without_none(ErrorData.model_fields[name].annotation)
        assert annotation is types_of[resolve(properties[name])["type"]], name


def file_schema(monkeypatch, name, *path):
    """A schema of a JSON file. `resolve` then reads the references of that file."""
    document = json.loads((OPENRPC.parent / f"{name}.schema.json").read_text())
    monkeypatch.setattr(sys.modules[__name__], "DOCUMENT", document)
    for part in path:
        document = document[part]
    return document


FILE_MODELS = [
    (files.SpDescriptor, "descriptor", ("definitions", "sp_descriptor")),
    (files.IdpDescriptor, "descriptor", ("definitions", "idp_descriptor")),
    (files.Entity, "entity", ()),
    (files.SpModeSettings, "settings", ("definitions", "modes", "sp")),
    (files.IdpModeSettings, "settings", ("definitions", "modes", "idp")),
    (files.PeersModeSettings, "settings", ("definitions", "modes", "peers")),
    (files.FeedModeSettings, "settings", ("definitions", "modes", "feed")),
    (files.PublishModeSettings, "settings", ("definitions", "modes", "publish")),
]


@pytest.mark.parametrize(("model", "name", "path"), FILE_MODELS)
def test_file_model(monkeypatch, model, name, path):
    check_model(model, file_schema(monkeypatch, name, *path), model.__name__, set())


def test_each_mode_has_a_settings_model(monkeypatch):
    modes = file_schema(monkeypatch, "settings", "definitions", "modes")
    assert set(modes) == {
        path[-1] for _, name, path in FILE_MODELS if name == "settings"
    }


@pytest.mark.parametrize("module", [models, files])
def test_each_model_is_a_name_of_the_package(module):
    public = {
        name
        for name, value in vars(module).items()
        if isinstance(value, type)
        and issubclass(value, BaseModel)
        and (value.__module__, value.__name__) == (module.__name__, name)
        and not name.startswith("_")
        # pydantic also puts the generic bases of the root models in the module.
        and "[" not in name
    } - {"Closed"}
    assert public <= set(module.__all__)
    for name in module.__all__:
        assert getattr(saml_glovebox, name) is getattr(module, name)
        assert name in saml_glovebox.__all__


def test_the_names_of_the_package_are_different():
    assert len(saml_glovebox.__all__) == len(set(saml_glovebox.__all__))


@pytest.mark.parametrize("module", [models, files])
def test_each_model_is_strict_and_frozen(module):
    for name in module.__all__:
        value = getattr(module, name)
        if isinstance(value, type) and issubclass(value, BaseModel):
            assert value.model_config.get("strict") is True, name
            assert value.model_config.get("frozen") is True, name


def test_model_classes_helper():
    assert model_classes(typing.Optional[list[typing.Union[str, BaseModel]]]) == {
        BaseModel
    }
    assert model_classes(types.NoneType) == set()
