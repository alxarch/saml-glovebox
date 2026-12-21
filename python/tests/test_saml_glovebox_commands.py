"""`CommandLine` with a small program in the place of saml-glovebox."""

import logging
import os
import sys
import time

import pytest

from saml_glovebox import (
    CommandFailed,
    CommandLine,
    GloveboxError,
    GloveboxUnavailable,
    UsageError,
)


def program(code, **options):
    return CommandLine(
        [sys.executable, "-c", "import os, sys, time\n" + code], **options
    )


ARGUMENTS = "print(sys.argv[1:], file=sys.stderr)"


def arguments_of(caplog, call):
    caplog.clear()
    with caplog.at_level(logging.DEBUG, logger="saml-glovebox"):
        call()
    return eval(caplog.records[-1].getMessage())


def test_the_arguments_of_each_command(caplog):
    line = program(ARGUMENTS)
    options = ("--metadata-dir", "/m")
    for call, expected in [
        (lambda: line.check("peers", options), ["peers", "check", *options]),
        (lambda: line.self_test("sp", options), ["sp", "self-test", *options]),
        (
            lambda: line.sign_metadata(
                "idp", descriptor="d", signing_key="k", valid_until="t", now="n"
            ),
            ["idp", "sign-metadata", "--descriptor", "d", "--signing-key", "k"]
            + ["--valid-until", "t", "--now", "n"],
        ),
        (
            lambda: line.sign_metadata(
                "sp",
                descriptor="d",
                signing_key="k",
                valid_until="t",
                certificates_dir="c",
            ),
            ["sp", "sign-metadata", "--descriptor", "d", "--signing-key", "k"]
            + ["--valid-until", "t", "--certificates-dir", "c"],
        ),
    ]:
        assert arguments_of(caplog, call) == expected


def test_a_failed_command_has_the_status_and_the_text():
    with pytest.raises(CommandFailed) as error:
        program("sys.exit('the key is missing')").check("sp", ["--descriptor", "/d"])
    assert isinstance(error.value, GloveboxError)
    assert (error.value.command, error.value.status) == ("sp check", 1)
    assert error.value.text == "the key is missing"


def test_a_signal_is_a_negative_status():
    with pytest.raises(CommandFailed) as error:
        program("os.kill(os.getpid(), 9)").check("sp", [])
    assert error.value.status == -9


def test_a_command_that_does_not_start(tmp_path):
    with pytest.raises(GloveboxUnavailable):
        CommandLine([str(tmp_path / "missing")]).get_versions()


def test_the_time_limit_stops_the_descendants_of_a_wrapper():
    # The child has the pipes: the wait ends only if it stops too.
    code = "import subprocess; subprocess.run(['sleep', '30'])"
    start = time.monotonic()
    with pytest.raises(GloveboxUnavailable):
        program(code, timeout=0.5).get_versions()
    assert time.monotonic() - start < 10


def test_a_command_does_not_get_the_secrets_of_the_caller(monkeypatch):
    monkeypatch.setenv("PGPASSWORD", "secret")
    code = "print('password', os.environ.get('PGPASSWORD'))"
    assert program(code).get_versions() == {"password": "None"}
    assert program(code, env=os.environ).get_versions() == {"password": "secret"}


@pytest.mark.parametrize("output", ["", "[]", "1", "{", '[{"new": 1}]'])
def test_an_output_of_another_form_is_an_error(output):
    line = program(f"print({output!r})")
    with pytest.raises(GloveboxError):
        line.get_schema("openrpc")
    if output != "[]":
        with pytest.raises(GloveboxError):
            line.get_sql_migrations()
    if output != "1":
        with pytest.raises(GloveboxError):
            line.get_sql_schema_version()


def test_wrong_arguments_are_usage_errors():
    for options in [{"command": "saml-glovebox"}, {"command": []}, {"timeout": 0}]:
        with pytest.raises(UsageError):
            CommandLine(**options)
    with pytest.raises(UsageError):
        CommandLine().check("sp", "--descriptor")
