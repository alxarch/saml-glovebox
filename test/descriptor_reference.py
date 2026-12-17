"""The reference rules of the descriptor (SPECIFICATION.md, section 13.1) in Python.

- `lint` checks that descriptor.schema.json obeys the rules of its design: closed
  objects, tagged unions, no default, no empty list, a maximum for each list and text,
  patterns that give the same answer with each regular expression engine.
- `rule_problems` gives the codes of the rules that draft-07 cannot state and that need no
  key and no certificate. It is the reference for the rules of the executable.
- `claim_lists` and `with_fewer_profiles` are for the rule that `conforms_to` only adds
  checks.

test_descriptor_schema.py and test_descriptor.py use this module. The examples are in
test/descriptor/: valid/NAME/ (NAME is the list `conforms_to`), invalid-schema/ and
invalid-rule/.
"""

import json
import os
import re

from harness import schema_path

DIRECTORY = os.path.dirname(os.path.abspath(__file__))
SCHEMA_PATH = schema_path("descriptor.schema.json")
EXAMPLES = os.path.join(DIRECTORY, "descriptor")

# The profiles of the settings of saml-glovebox. Each one has a definition NAME_rules.
PROFILES = ["web_sso", "saml2int", "eidas"]

# The keywords that test/schema.py of saml-glovebox checks.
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
# Keywords whose value is one schema, a list of schemas, or a map of schemas.
ONE = {
    "not",
    "if",
    "then",
    "else",
    "items",
    "contains",
    "propertyNames",
    "additionalProperties",
}
MANY = {"allOf", "anyOf", "oneOf"}
MAP = {"properties", "definitions"}

# Members with the same name in the two forms of the descriptor whose schemas are
# different on purpose: the tag, and the eIDAS facts (only a service provider has an SP
# type).
DIFFERENT_IN_EACH_FORM = {"role", "eidas"}


class DuplicateMember(ValueError):
    pass


def no_duplicates(pairs):
    names = [name for name, _ in pairs]
    if len(set(names)) != len(names):
        raise DuplicateMember("a member is there two times")
    return dict(pairs)


def resolve(schema, document):
    while "$ref" in schema:
        value = document
        for part in schema["$ref"].split("/")[1:]:
            value = value[part]
        schema = value
    return schema


# ---- The lint of the schema ----


def walk(schema, path, visit):
    visit(schema, path)
    if not isinstance(schema, dict):
        return
    for keyword, value in schema.items():
        if keyword == "additionalProperties" and value is False:
            # A closed object. This is the one place where the schema has `false`.
            continue
        if keyword in ONE and isinstance(value, (dict, bool)):
            walk(value, f"{path}/{keyword}", visit)
        elif keyword in MANY:
            for index, item in enumerate(value):
                walk(item, f"{path}/{keyword}/{index}", visit)
        elif keyword in MAP:
            for name, item in value.items():
                walk(item, f"{path}/{keyword}/{name}", visit)


def tag_of(form):
    """The necessary members of a closed object that have a fixed word."""
    return {
        name: item["const"]
        for name, item in form.get("properties", {}).items()
        if isinstance(item, dict)
        and "const" in item
        and name in form.get("required", [])
    }


def pattern_problems(pattern):
    """A pattern must give the same answer with each engine: ECMA 262, Python `re`, and
    std::regex, which reads the bytes of UTF-8 text. So it has ASCII characters only, no
    escape for a character over U+007F, and no class whose content depends on Unicode
    (\\s, \\d, \\w, \\b). `[\\s\\S]` is permitted: it is each character."""
    found = []
    if any(ord(character) > 127 for character in pattern):
        found.append("has a character that is not ASCII")
    for escape in re.findall(r"\\u([0-9a-fA-F]{4})", pattern):
        if int(escape, 16) > 0x7F:
            found.append(
                f"has the escape \\u{escape}, which an engine for bytes cannot read"
            )
    if re.search(r"\\[sSdDwWbBpP]", pattern.replace("[\\s\\S]", "")):
        found.append("has a class that depends on Unicode")
    return found


def lint(document):
    found = []

    def visit(schema, path):
        if not isinstance(schema, dict):
            found.append(f"{path}: a schema that is true or false")
            return
        unknown = set(schema) - KNOWN
        if unknown:
            found.append(
                f"{path}: keywords that test/schema.py does not check: {unknown}"
            )
        if "$ref" in schema and set(schema) - {"$ref"}:
            found.append(f"{path}: $ref with other keywords, which draft-07 ignores")
        # The root is the choice of the protocol; each form of a protocol is a closed
        # object.
        if schema.get("type") == "object" and path != "#":
            if schema.get("additionalProperties") is None:
                found.append(f"{path}: an object that is not closed")
            if "properties" not in schema and "additionalProperties" not in schema:
                found.append(f"{path}: an object with no members")
        if schema.get("type") == "array" and "maxItems" not in schema:
            found.append(f"{path}: a list with no maximum")
        if schema.get("type") == "array" and schema.get("minItems", 0) < 1:
            found.append(f"{path}: a list that can be empty")
        if schema.get("type") == "string" and "maxLength" not in schema:
            found.append(f"{path}: a text with no maximum")
        if schema.get("type") == "string" and "pattern" not in schema:
            found.append(f"{path}: a text with no pattern")
        if isinstance(schema.get("pattern"), str):
            found.extend(
                f"{path}: the pattern {problem}"
                for problem in pattern_problems(schema["pattern"])
            )
        if schema.get("type") == "integer" and not {"minimum", "maximum"} <= set(
            schema
        ):
            found.append(f"{path}: a number with no range")
        if schema.get("type") in ("number", "null"):
            found.append(f"{path}: a type that the descriptor does not use")
        for name, item in schema.get("properties", {}).items():
            if not isinstance(item, dict):
                continue
            if (
                schema.get("type") == "object"
                and resolve(item, document).get("type") == "boolean"
                and name not in schema.get("required", [])
            ):
                found.append(
                    f"{path}: the flag {name} is not necessary, so it has a default"
                )
        if "default" in schema:
            found.append(f"{path}: a default")
        if "oneOf" in schema:
            found.extend(lint_union(schema["oneOf"], path, document))

    walk(document, "#", visit)
    found.extend(lint_root(document))

    for profile in PROFILES:
        rules = document["definitions"].get(f"{profile}_rules")
        if rules is None:
            found.append(f"#: the profile {profile} has no rules definition")
        elif "type" in rules or "additionalProperties" in rules:
            found.append(
                f"#/definitions/{profile}_rules: rules only check; they are not "
                "a form of the descriptor"
            )
    for name in ("sp_descriptor", "idp_descriptor"):
        form = document["definitions"].get(name, {})
        if "profile" in form.get("properties", {}):
            found.append(f"#/definitions/{name}: the descriptor has a profile member")
    return found


def lint_union(forms, path, document):
    """Each form of a choice is a closed object, and one necessary member with a fixed
    word, the tag, has the same name in each form and a different word."""
    found = []
    tags = None
    words = []
    for index, form in enumerate(forms):
        form = resolve(form, document)
        if (
            form.get("type") != "object"
            or form.get("additionalProperties") is not False
        ):
            found.append(f"{path}/oneOf/{index}: a form that is not a closed object")
            continue
        consts = tag_of(form)
        tags = set(consts) if tags is None else tags & set(consts)
        words.append(consts)
    if tags is None:
        return found
    if len(tags) != 1:
        found.append(f"{path}: the forms do not have exactly one tag: {sorted(tags)}")
        return found
    tag = next(iter(tags))
    values = [consts[tag] for consts in words]
    if len(set(values)) != len(values):
        found.append(f"{path}: two forms have the same word for the tag {tag}")
    return found


def strip_descriptions(rules):
    return [
        {name: value for name, value in rule.items() if name != "description"}
        for rule in rules
    ]


def lint_root(document):
    """The root is the choice of the protocol. `protocol` is necessary and its words are a
    closed list. For each word NAME the root has one `if` that tests the word and one
    `then` with the definition NAME_descriptor, and the root has no other rule. A checker
    then gives the errors of the correct form, and a document with a word that is not in
    the list gets one error. Each closed object of a form has `protocol` as a necessary
    member with the word of the form."""
    found = []
    words = document.get("properties", {}).get("protocol", {}).get("enum")
    if not isinstance(words, list) or not words or len(set(words)) != len(words):
        return ["#: the root does not limit protocol to a list of different words"]
    if "protocol" not in document.get("required", []):
        found.append("#: protocol is not necessary at the root")
    if {"if", "then", "else", "oneOf", "anyOf", "not"} & set(document):
        found.append("#: the root has a rule that is not the choice of the protocol")
    expected = [
        {
            "if": {
                "properties": {"protocol": {"const": word}},
                "required": ["protocol"],
            },
            "then": {"$ref": f"#/definitions/{word}_descriptor"},
        }
        for word in words
    ]
    if strip_descriptions(document.get("allOf", [])) != expected:
        found.append(
            "#: the root does not have exactly one `if` and `then` for each " "protocol"
        )
    for word in words:
        name = f"{word}_descriptor"
        form = document["definitions"].get(name)
        if form is None:
            found.append(f"#: the protocol {word} has no definition {name}")
            continue
        closed_forms = [
            resolve(form[keyword], document)
            for keyword in ("then", "else")
            if keyword in form
        ] or [form]
        for closed_form in closed_forms:
            if tag_of(closed_form).get("protocol") != word:
                found.append(
                    f"#/definitions/{name}: a form does not have the tag "
                    f"protocol with the word {word}"
                )
    if words != ["saml"]:
        found.append("#: this lint knows the form of the protocol saml only")
    found.extend(lint_roles(document))
    return found


def lint_roles(document):
    """The SAML form is the choice of the role: `if` the tag has the word of the first
    form, `then` that form, `else` the other one. A checker then gives the errors of the
    correct form. The two forms are closed objects, the tag `role` has a different word in
    each one, and a member that the two forms have is the same in the two."""
    found = []
    place = "#/definitions/saml_descriptor"
    saml = document["definitions"].get("saml_descriptor", {})
    if not {"if", "then", "else"} <= set(saml):
        return [f"{place}: it is not a choice with if, then and else"]
    first = resolve(saml["then"], document)
    second = resolve(saml["else"], document)
    for name, form in (("then", first), ("else", second)):
        if (
            form.get("type") != "object"
            or form.get("additionalProperties") is not False
        ):
            found.append(f"{place}/{name}: a form that is not a closed object")
    first_word = tag_of(first).get("role")
    second_word = tag_of(second).get("role")
    if first_word is None or second_word is None or first_word == second_word:
        found.append(
            f"{place}: the two forms do not have the tag role with different words"
        )
    condition = saml["if"]
    if condition.get("properties", {}).get("role", {}).get(
        "const"
    ) != first_word or "role" not in condition.get("required", []):
        found.append(f"{place}: `if` does not test the word of the form of `then`")
    if saml.get("properties", {}).get("role", {}).get("enum") != [
        first_word,
        second_word,
    ]:
        found.append(f"{place}: it does not limit role to the words of the two forms")
    if "role" not in saml.get("required", []):
        found.append(f"{place}: role is not necessary")
    found.extend(lint_claims(document))
    for name in set(first.get("properties", {})) & set(second.get("properties", {})):
        if name in DIFFERENT_IN_EACH_FORM:
            continue
        if first["properties"][name] != second["properties"][name]:
            found.append(f"{place}: the member {name} is different in the two forms")
        if (name in first.get("required", [])) != (name in second.get("required", [])):
            found.append(f"{place}: the member {name} is necessary in one form only")
    return found


def claim_lists():
    """The lists that conforms_to can be: the base profile alone, or each set of the other
    profiles in the order of PROFILES. One set has one form."""
    others = PROFILES[1:]
    found = [[PROFILES[0]]]
    for bits in range(1, 2 ** len(others)):
        found.append([name for index, name in enumerate(others) if bits >> index & 1])
    return sorted(
        found, key=lambda names: (len(names), [PROFILES.index(n) for n in names])
    )


def lint_claims(document):
    """conforms_to is a closed list of lists, and the SAML form applies the rules of each
    profile that the descriptor names. The eidas member needs eidas in the list."""
    found = []
    permitted = document["definitions"].get("conforms_to", {}).get("enum")
    if permitted != claim_lists():
        found.append(f"#/definitions/conforms_to: the lists are not {claim_lists()}")
    for name in ("sp_descriptor", "idp_descriptor"):
        form = document["definitions"][name]
        if (
            form["properties"].get("conforms_to")
            != {"$ref": "#/definitions/conforms_to"}
            or "conforms_to" not in form["required"]
        ):
            found.append(f"#/definitions/{name}: conforms_to is not necessary")
    expected = []
    for profile in PROFILES[1:]:
        expected.append(
            {
                "if": {
                    "properties": {"conforms_to": {"contains": {"const": profile}}},
                    "required": ["conforms_to"],
                },
                "then": {"$ref": f"#/definitions/{profile}_rules"},
            }
        )
    expected.append(
        {
            "if": {"required": ["eidas"]},
            "then": {"properties": {"conforms_to": {"contains": {"const": "eidas"}}}},
        }
    )
    saml = document["definitions"].get("saml_descriptor", {})
    if strip_descriptions(saml.get("allOf", [])) != expected:
        found.append(
            "#/definitions/saml_descriptor: it does not apply exactly the rules "
            "of each profile of conforms_to, and the rule for the eidas member"
        )
    if "eidas" not in document["definitions"]["eidas_rules"].get("required", []):
        found.append("#/definitions/eidas_rules: the eidas member is not necessary")
    return found


# ---- The rules that draft-07 cannot state (SPECIFICATION.md, section 13.1) ----


def rule_problems(text):
    """The codes of the rules that the descriptor breaks. `text` is the text of the file."""
    try:
        document = json.loads(text, object_pairs_hook=no_duplicates)
    except DuplicateMember:
        return ["descriptor-JSON-01"]
    found = []
    if len(document["entity_id"].encode("utf-8")) > 1024:
        found.append("descriptor-ID-01")

    # XML 1.0 cannot have U+FFFE and U+FFFF. The patterns of the schema have ASCII classes
    # only, so that each regular expression engine gives the same answer; this rule is
    # for the two characters.
    def texts(value):
        if isinstance(value, dict):
            for name, item in value.items():
                yield name
                yield from texts(item)
        elif isinstance(value, list):
            for item in value:
                yield from texts(item)
        elif isinstance(value, str):
            yield value

    if any("\ufffe" in text or "\uffff" in text for text in texts(document)):
        found.append("descriptor-TEXT-02")

    for name, items in (
        ("assertion_consumer_services", "endpoints"),
        ("discovery_responses", "endpoints"),
        ("attribute_consuming_services", "services"),
    ):
        if name not in document:
            continue
        indexes = [item["index"] for item in document[name][items]]
        if len(set(indexes)) != len(indexes):
            found.append("descriptor-INDEX-01")
        if document[name]["default_index"] not in indexes:
            found.append("descriptor-INDEX-02")

    lists = [
        document.get("single_logout_services", []),
        document.get("single_sign_on_services", []),
    ]
    for name in ("assertion_consumer_services", "discovery_responses"):
        lists.append(document.get(name, {}).get("endpoints", []))
    for endpoints in lists:
        places = [
            (endpoint.get("binding"), endpoint["location"]) for endpoint in endpoints
        ]
        if len(set(places)) != len(places):
            found.append("descriptor-ENDPOINT-01")

    names = [
        (item["name"], item.get("name_format"))
        for item in document.get("entity_attributes", [])
    ]
    if len(set(names)) != len(names):
        found.append("descriptor-ATTR-01")

    ui_info = document.get("ui_info", {})
    for name in (
        "display_names",
        "descriptions",
        "keywords",
        "information_urls",
        "privacy_statement_urls",
    ):
        languages = [item["lang"] for item in ui_info.get(name, [])]
        if len(set(languages)) != len(languages):
            found.append("descriptor-LANG-01")

    for method in document.get("algorithm_support", {}).get("signing_methods", []):
        if method.get("max_key_bits", 16384) < method.get("min_key_bits", 0):
            found.append("descriptor-ALG-02")

    # The same certificate two times is an error if the two keys have a use in common.
    # This reference compares the sources; the process compares the DER bytes.
    uses = {
        "signing": {"signing"},
        "encryption": {"encryption"},
        "signing_and_encryption": {"signing", "encryption"},
    }
    seen = []
    for key in document["keys"]:
        source = json.dumps(key["certificate"], sort_keys=True)
        for other_source, other_uses in seen:
            if other_source == source and other_uses & uses[key["use"]]:
                found.append("descriptor-CERT-02")
        seen.append((source, uses[key["use"]]))

    def count(elements):
        return sum(1 + count(element.get("elements", [])) for element in elements)

    for name in ("entity_extensions", "role_extensions"):
        if count(document.get(name, [])) > 256:
            found.append("descriptor-EXT-01")
    return sorted(set(found))


# ---- The examples ----


def example_files(directory):
    """The JSON files below a directory of the examples, as paths from EXAMPLES."""
    found = []
    for folder, _, names in os.walk(os.path.join(EXAMPLES, directory)):
        for name in names:
            if name.endswith(".json"):
                found.append(os.path.relpath(os.path.join(folder, name), EXAMPLES))
    return sorted(found)


def with_fewer_profiles(value):
    """The descriptor with each smaller list of profiles. A descriptor that does not name
    eIDAS has no eidas member."""
    found = []
    names = value["conforms_to"]
    for smaller in claim_lists():
        if smaller == names or not set(smaller) < set(names) | {PROFILES[0]}:
            continue
        other = {
            name: item
            for name, item in value.items()
            if not (name == "eidas" and "eidas" not in smaller)
        }
        other["conforms_to"] = smaller
        found.append(other)
    return found
