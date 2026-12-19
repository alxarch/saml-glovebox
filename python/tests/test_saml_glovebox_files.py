"""The JSON files of `saml_glovebox.files`: the descriptors of `test/descriptor`, and the settings."""

import json
from pathlib import Path

import pytest

from saml_glovebox import UsageError
from saml_glovebox.files import (
    ConfiguredFeedSource,
    FeedModeSettings,
    FeedSettings,
    IdpDescriptor,
    MetadataSettings,
    SpDescriptor,
    SpModeSettings,
    json_text,
    read_descriptor,
    read_entity,
    read_settings,
)

DESCRIPTORS = Path(__file__).resolve().parents[2] / "test" / "descriptor"
FILES = sorted(DESCRIPTORS.glob("valid/*/*.json")) + sorted(
    DESCRIPTORS.glob("round-trip/*.json")
)


def test_there_are_descriptor_files():
    if not DESCRIPTORS.exists():
        pytest.skip(f"{DESCRIPTORS} is not in this checkout")
    assert len(FILES) >= 10


@pytest.mark.parametrize(
    "path", FILES, ids=lambda path: f"{path.parent.name}-{path.stem}"
)
def test_a_descriptor_does_not_change(path):
    text = path.read_text()
    descriptor = read_descriptor(text)
    role = json.loads(text)["role"]
    assert type(descriptor) is (SpDescriptor if role == "sp" else IdpDescriptor)
    assert json.loads(json_text(descriptor)) == json.loads(text)


def test_settings_have_only_the_given_members():
    settings = SpModeSettings(metadata=MetadataSettings(trust="source"))
    text = json_text(settings)
    assert json.loads(text) == {"mode": "sp", "metadata": {"trust": "source"}}
    assert read_settings(text) == settings


def test_restrictions_of_the_settings():
    text = json.dumps(
        {
            "mode": "idp",
            "restrictions": {
                "default": {"digest_algorithms": ["sha256"]},
                "peers": {"https://old": {}},
            },
            "metadata": {"signature_algorithms": ["rsa-sha256"]},
        }
    )
    assert json.loads(json_text(read_settings(text))) == json.loads(text)
    sp_rules = {
        "signature_policy": "both",
        "require": ["encrypted_assertions", "solicited_responses"],
    }
    idp_rules = {"require": ["signed_authn_requests"]}
    for mode, rules, others in [
        ("sp", sp_rules, idp_rules),
        ("idp", idp_rules, sp_rules),
    ]:
        value = {"mode": mode, "restrictions": {"peers": {"https://peer": rules}}}
        assert json.loads(json_text(read_settings(json.dumps(value)))) == value
        # A rule of the other mode, and values that are not a list of words.
        wrong = [
            ("require", item) for item in (True, "encrypted_assertions", ["other"])
        ]
        for name, item in [*others.items(), *wrong]:
            value = {"mode": mode, "restrictions": {"default": {name: item}}}
            with pytest.raises(UsageError):
                read_settings(json.dumps(value))
    # The peers mode verifies no message, so it has no restrictions.
    with pytest.raises(UsageError):
        read_settings('{"mode": "peers", "restrictions": {}}')


def test_the_mode_selects_the_settings():
    source = ConfiguredFeedSource(mode="configured", require_valid_until=True)
    settings = FeedModeSettings(feed=FeedSettings(sources={"https://f": source}))
    assert read_settings(json_text(settings)) == settings
    # A member of another mode.
    with pytest.raises(UsageError):
        read_settings('{"mode": "peers", "feed": {}}')


@pytest.mark.parametrize("read", [read_descriptor, read_settings, read_entity])
@pytest.mark.parametrize("text", ["", "[]", "{}", '{"mode": "secret-value"}'])
def test_a_wrong_file_is_a_usage_error_with_no_value(read, text):
    with pytest.raises(UsageError) as error:
        read(text)
    assert "secret-value" not in str(error.value)
    assert error.value.__cause__ is None and error.value.__context__ is None
