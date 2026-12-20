"""A host program for the type checker: the types of the package that its users get.

`tools/test-sdk-wheel.sh` checks this file with mypy and the installed wheel. Nothing runs it.
"""

from typing import assert_type

from saml_glovebox import (
    CommandLine,
    GloveboxError,
    MetadataUnusable,
    PostMessage,
    ProcessTransport,
    ReplayProtectedClient,
    ReplayProtectedResponse,
    SolicitedRequirement,
    SpClient,
    SpProcessInfo,
    VerifiedAssertion,
)
from saml_glovebox.postgres import PostgresReplayGuard


def login(form_value: str, request_id: str, issuer: str) -> list[VerifiedAssertion]:
    options = ["--descriptor", "sp.json", "--active-keys", "keys/active"]
    CommandLine(["saml-glovebox"]).self_test("sp", options)
    client = SpClient(
        ProcessTransport(
            ["saml-glovebox", "sp", "jsonrpc", *options], slots_dir="slots", slots=4
        ),
        timeout=5.0,
    )
    assert_type(client.get_process_info(), SpProcessInfo)
    guard = PostgresReplayGuard("my-gate")
    try:
        verified = ReplayProtectedClient(client, guard).verify_login_response(
            message=PostMessage(binding="post", encoded=form_value),
            require=SolicitedRequirement(
                mode="solicited",
                request_id=request_id,
                issuer=issuer,
                recipient="https://sp.example.org/acs",
            ),
        )
    except MetadataUnusable as error:
        assert_type(error.path, str | None)
        return []
    except GloveboxError:
        return []
    assert_type(verified, ReplayProtectedResponse)
    return verified.assertions
