"""The role clients with a fake `RpcTransport` that gives prepared replies, and with saml-glovebox."""

import copy
import errno
import hashlib
import json
import logging
import os
import shutil
import socket
import subprocess
import time
import traceback

import pytest
from pydantic import ValidationError

from saml_glovebox import client as saml_glovebox_client
from saml_glovebox.client import (
    SUPPORTED_INTERFACES,
    ConditionFailed,
    Deadline,
    FeedClient,
    GloveboxError,
    GloveboxRefusal,
    GloveboxUnavailable,
    IdpClient,
    InterfaceMismatch,
    InternalError,
    InvalidRequest,
    IssuerRefused,
    LimitExceeded,
    LoginFailed,
    MalformedMessage,
    MetadataUnusable,
    PeersClient,
    PublishClient,
    ReplayProtectedClient,
    ReplayProtectedResponse,
    ReplayRefused,
    ReplayUnavailable,
    SignatureRefused,
    SpClient,
    UnexpectedResult,
    Unsupported,
    UsageError,
)
from saml_glovebox.errors import TransportError
from saml_glovebox.models import (
    Assertion,
    AssertionInput,
    Attribute,
    AuthnRequestOptions,
    DecodedAuthnRequest,
    DescriptorIdpEidas,
    DescriptorSignResult,
    DescriptorSpEidas,
    EncodedRedirectMessage,
    ExtensionName,
    FeedProcessInfo,
    FeedVerifyResult,
    IdpProcessInfo,
    MetadataDescription,
    NameId,
    NameIdPolicy,
    PeersProcessInfo,
    PostMessage,
    ProcessInfo,
    ProcessReplay,
    PublishProcessInfo,
    RedirectMessage,
    ReplayContract,
    ReplayEntry,
    SelfMetadata,
    SolicitedRequirement,
    SpProcessInfo,
    Status,
    UnsolicitedRequirement,
    VerifiedLogoutRequest,
    VerifiedLogoutResponse,
    VerifiedResponse,
    problems_of,
)
from saml_glovebox.transport import NoReply, NoSlot, ProcessTransport, RpcError

METADATA = {
    "path": "/m/5b1c.xml",
    "sha256": "e" * 64,
    "valid_until": "2026-12-08T00:00:00Z",
    "age_seconds": 420,
}

VERIFIED_RESPONSE = {
    "assertions": [
        {
            "id": "_a1",
            "issuer": "https://idp.example.edu/idp",
            "issue_instant": "2026-12-01T10:00:00Z",
            "covered_by": "own_signature",
            "subject": {"name_id": {"value": "u7x2k"}},
            "attributes": [
                {
                    "name": "urn:oid:1",
                    "values": [
                        "a",
                        None,
                        {"type": {"namespace": "urn:x", "name": "t"}, "text": "b"},
                        {"name_id": {"value": "n"}},
                        {
                            "element": {
                                "namespace": "urn:x",
                                "name": "e",
                                "children": ["c", {"namespace": "", "name": "f"}],
                            }
                        },
                    ],
                }
            ],
            "advice": {
                "assertions": [
                    {
                        "id": "_a2",
                        "issuer": "i",
                        "issue_instant": "t",
                        "covered_by": "enclosing_assertion",
                    }
                ]
            },
        }
    ],
    "replay": [],
    "replay_contract": {
        "authority": "gate",
        "dialect": "postgres",
        "contract_version": 1,
        "schema_version": 1,
        "function_version": 1,
    },
    "signatures": [],
    "removed": [
        {
            "name": "{urn:oasis:names:tc:SAML:2.0:assertion}Assertion",
            "id": "_a3",
            "reason": "not_signed",
        }
    ],
    "metadata": METADATA,
    "not_decrypted": 0,
}

VERIFIED_REQUEST = {
    "unsigned_request": {
        "issuer": "https://sp.example.com/sp",
        "id": "_q1",
        "issue_instant": "2026-12-01T10:00:00Z",
        "relay_state": "abc",
        "name_id_policy": {"allow_create": True},
    },
    "response_endpoint": {"binding": "urn:b", "location": "https://sp.example.com/acs"},
    "removed": [],
    "metadata": METADATA,
    "signatures": [],
}

VERIFIED_LOGOUT_REQUEST = {
    "id": "_l1",
    "issue_instant": "2026-12-01T10:00:00Z",
    "issuer": "https://idp.example.edu/idp",
    "name_id": {"value": "u"},
    "session_indexes": ["_s1"],
    "removed": [],
    "metadata": METADATA,
    "signatures": [],
}

VERIFIED_LOGOUT_RESPONSE = {
    "id": "_l2",
    "issue_instant": "2026-12-01T10:00:00Z",
    "issuer": "https://idp.example.edu/idp",
    "in_response_to": "_9c",
    "status": {"code": "urn:oasis:names:tc:SAML:2.0:status:Success"},
    "removed": [],
    "metadata": METADATA,
    "signatures": [],
}

ENCODED = {
    "id": "_3f",
    "issue_instant": "2026-12-01T10:00:00Z",
    "binding": "redirect",
    "destination": "https://idp.example.edu/sso",
    "form_field": "SAMLRequest",
    "query": "SAMLRequest=x",
}

LIBRARIES = {"libxml2": "2.15.4", "xmlsec": "1.3.13", "openssl": "4.1.1"}
PROCESS_VERSION = "0.2.0"

PROCESS_INFO = {
    "name": "saml-glovebox",
    "mode": "sp",
    "version": PROCESS_VERSION,
    "interface": "1",
    "libraries": LIBRARIES,
    "sandbox": {"system_calls": True, "files": True},
    "limits": {
        "request_bytes": 1,
        "response_bytes": 2,
        "message_bytes": 3,
        "metadata_bytes": 15,
        "elements": 4,
        "attributes": 5,
        "namespaces": 6,
        "namespace_uri_bytes": 7,
        "namespace_prefix_bytes": 8,
        "inclusive_prefixes": 9,
        "signatures": 10,
        "nested_levels": 11,
        "encrypted_in_child": 12,
        "certificates": 13,
        "other_limit": 14,
    },
    "entity": {
        "entity_id": "https://proxy.example.org/sp",
        "role": "sp",
        "conforms_to": ["web_sso"],
        "descriptor_sha256": "f" * 64,
        "signing": [],
        "decryption": [],
        "endpoints": [],
    },
    "metadata_dir": "/m",
    "metadata_max_age_seconds": 3600,
    "metadata_trust": "signed",
    "metadata_trust_certificates": 1,
    "profile": {"default": "web_sso", "peers": {}, "rules": {"web_sso": []}},
    "restrictions": {"default": {}, "peers": {}},
    "policy": {
        "verification": {"signature": "descriptor"},
        "decryption": {"signed_only": False},
        "checks": {
            "allow_unsolicited": False,
            "enforce_audience": True,
            "enforce_destination_when_signed": True,
            "enforce_authn_statement": True,
            "clock_skew_seconds": 60,
            "max_message_age_seconds": 300,
        },
    },
    "replay": {
        "mode": "report",
        "authority": "gate",
        "dialect": "postgres",
        "contract_version": 1,
        "schema_version": 1,
        "function_version": 1,
    },
    "methods": ["process.describe"],
}

IDP_PROCESS_INFO = {
    **PROCESS_INFO,
    "mode": "idp",
    "entity": {**PROCESS_INFO["entity"], "role": "idp"},
    "policy": {
        "response": {
            "signing": "both",
            "encryption": "if_supported",
            "encryption_algorithm": "aes256-gcm",
        },
        "decryption": {"signed_only": False},
        "checks": {
            "enforce_destination_when_signed": True,
            "clock_skew_seconds": 60,
            "max_message_age_seconds": 300,
        },
    },
}

FIXED_LIMITS = {
    "request_bytes": 1,
    "response_bytes": 2,
    "namespace_uri_bytes": 7,
    "namespace_prefix_bytes": 8,
    "inclusive_prefixes": 9,
}

PEERS_PROCESS_INFO = {
    "name": "saml-glovebox",
    "mode": "peers",
    "version": PROCESS_VERSION,
    "interface": "1",
    "libraries": LIBRARIES,
    "sandbox": {"system_calls": True, "files": True},
    "limits": {
        **FIXED_LIMITS,
        "metadata_bytes": 15,
        "elements": 4,
        "attributes": 5,
        "namespaces": 6,
        "certificates": 13,
    },
    "metadata_dir": "/m",
    "metadata_max_age_seconds": 3600,
    "metadata_trust": "signed",
    "metadata_trust_certificates": 1,
    "profile": {"default": "web_sso", "peers": {}, "rules": {"web_sso": []}},
    "methods": ["rpc.discover", "process.describe", "metadata.describe"],
}

FEED_PROCESS_INFO = {
    "name": "saml-glovebox",
    "mode": "feed",
    "version": PROCESS_VERSION,
    "interface": "1",
    "libraries": LIBRARIES,
    "sandbox": {"system_calls": True, "files": True},
    "limits": {**FIXED_LIMITS, "feed_bytes": 16},
    "sources": [
        {
            "url": "https://feed.example.org/feed.xml",
            "mode": "signature",
            "certificate_sha256": ["b" * 64],
            "certificates": [{"sha256": "b" * 64, "not_after": "2030-01-01T00:00:00Z"}],
            "require_valid_until": True,
        }
    ],
    "input_dir": "/in",
    "store_dir": "/cas",
    "methods": ["rpc.discover", "process.describe", "feed.verify"],
}

PUBLISH_PROCESS_INFO = {
    "name": "saml-glovebox",
    "mode": "publish",
    "version": PROCESS_VERSION,
    "interface": "1",
    "libraries": LIBRARIES,
    "sandbox": {"system_calls": True, "files": True},
    "limits": {
        **FIXED_LIMITS,
        "metadata_bytes": 15,
        "elements": 4,
        "attributes": 5,
        "namespaces": 6,
    },
    "publisher": {
        "sha256": "c" * 64,
        "certificate": "MIIC",
        "not_after": "2030-01-01T00:00:00Z",
        "has_key": True,
    },
    "store_dir": "/cas",
    "mdrpi_publisher": "https://mdq.example.org/",
    "max_validity_seconds": 345600,
    "methods": ["rpc.discover", "process.describe", "descriptor.sign"],
}

FEED_VERIFY_RESULT = {
    "version": 1,
    "body_sha256": "0" * 64,
    "verify_key": "1" * 64,
    "out": "feeds/" + "0" * 64 + "/" + "1" * 64,
    "descriptor_count": 2,
    "descriptors_sha256": "2" * 64,
    "skipped_count": 0,
    "verified_sha256": "3" * 64,
    "feed_valid_until": "2026-12-13T12:00:00Z",
}

DESCRIPTOR_SIGN_RESULT = {
    "version": 1,
    "descriptor_sha256": "4" * 64,
    "certificate_sha256": "5" * 64,
    "sign_inputs_key": "6" * 64,
    "out": "signatures/" + "4" * 64 + "/" + "6" * 64,
    "signed_sha256": "7" * 64,
    "valid_until": "2026-12-13T12:00:00Z",
    "result_sha256": "8" * 64,
}

DESCRIPTION = {
    "entity_id": "https://sp.example.org/sp",
    "role": "sp",
    "conforms_to": ["web_sso"],
    "metadata": METADATA,
    "authn_requests_signed": False,
    "want_assertions_signed": True,
    "assertion_consumer_services": {
        "default_index": 0,
        "endpoints": [{"index": 0, "binding": "post", "location": "https://sp/acs"}],
    },
    "single_logout_services": [
        {"binding": "redirect", "location": "https://sp/slo"},
    ],
    "name_id_formats": ["urn:f"],
    "attribute_consuming_services": {
        "default_index": 0,
        "services": [
            {
                "index": 0,
                "names": [{"lang": "en", "text": "SP"}],
                "requested_attributes": [{"name": "urn:oid:1", "is_required": True}],
            }
        ],
    },
    "eidas": {"node_country": "DE", "sp_type": "public"},
    "organization": {
        "names": [{"lang": "en", "text": "O"}],
        "display_names": [{"lang": "en", "text": "O"}],
        "urls": [{"lang": "en", "url": "https://o/"}],
    },
    "contacts": [{"type": "technical", "email_addresses": ["mailto:a@b"]}],
    "entity_attributes": [
        {
            "name": "http://macedir.org/entity-category",
            "values": [{"type": "text", "text": "urn:c"}],
        }
    ],
    "entity_extensions": [
        {
            "content": "elements",
            "namespace": "urn:x",
            "name": "Outer",
            "attributes": {"{urn:x}a": "1"},
            "elements": [
                {"content": "text", "namespace": "urn:x", "name": "Inner", "text": "t"}
            ],
        }
    ],
}

IDP_DESCRIPTION = {
    "entity_id": "https://idp.example.org/idp",
    "role": "idp",
    "conforms_to": ["web_sso"],
    "metadata": METADATA,
    "want_authn_requests_signed": True,
    "single_sign_on_services": [
        {"binding": "redirect", "location": "https://idp/sso"},
        {"binding": "post", "location": "https://idp/sso/post"},
    ],
    "eidas": {"node_country": "DE"},
    "attributes": [{"name": "urn:oid:1"}],
    "scopes": [
        {"match": "literal", "value": "example.org"},
        {"match": "regexp", "pattern": "^.*\\.example\\.org$"},
    ],
    "disco_hints": {"domain_hints": ["example.org"]},
    "registration": {
        "authority": "https://federation.example.org",
        "policies": [{"lang": "en", "url": "https://federation.example.org/p"}],
    },
}


class FakeTransport:
    """Records the calls and gives the prepared replies in order.

    A reply is a result, or an exception to raise.
    """

    def __init__(self, *replies):
        self.replies = list(replies)
        self.calls = []

    def call(self, method, params, timeout, *, validate=None):
        self.calls.append((method, params, timeout))
        reply = self.replies.pop(0)
        if isinstance(reply, BaseException):
            raise reply
        if validate is not None:
            return validate(reply)
        return reply


def checked(client):
    """The client after the check of the interface, which its first call makes."""
    client._interface_checked = True
    return client


def checked_sp_client(transport, timeout):
    return checked(SpClient(transport, timeout))


def client_with(*replies, role=SpClient, timeout=4.0):
    transport = FakeTransport(*replies)
    return checked(role(transport, timeout)), transport


class FakeReplayGuard:
    """A guard that records the calls, and raises its error or returns its answer."""

    def __init__(self, error: BaseException | None = None, answer=None) -> None:
        self.error = error
        self.answer = answer
        self.calls = []

    def lock(self, contract, entries, deadline):
        self.calls.append((contract, entries, deadline))
        if self.error is not None:
            raise self.error
        return self.answer


# `require` and `message` for the calls whose values do not matter for the test.
UNSOLICITED = UnsolicitedRequirement(
    mode="unsolicited", recipient="https://sp.example.org/acs"
)
POST = PostMessage(binding="post", encoded="PHI=")

CALLS = [
    (
        SpClient,
        "get_process_info",
        {},
        "process.describe",
        None,
        PROCESS_INFO,
        SpProcessInfo,
    ),
    (
        IdpClient,
        "get_process_info",
        {},
        "process.describe",
        None,
        IDP_PROCESS_INFO,
        IdpProcessInfo,
    ),
    (
        PeersClient,
        "get_process_info",
        {},
        "process.describe",
        None,
        PEERS_PROCESS_INFO,
        PeersProcessInfo,
    ),
    (
        FeedClient,
        "get_process_info",
        {},
        "process.describe",
        None,
        FEED_PROCESS_INFO,
        FeedProcessInfo,
    ),
    (
        PublishClient,
        "get_process_info",
        {},
        "process.describe",
        None,
        PUBLISH_PROCESS_INFO,
        PublishProcessInfo,
    ),
    (
        FeedClient,
        "verify_feed",
        {"version": 1, "url": "https://feed.example.org/feed.xml", "input": "a.xml"},
        "feed.verify",
        {"version": 1, "url": "https://feed.example.org/feed.xml", "input": "a.xml"},
        FEED_VERIFY_RESULT,
        FeedVerifyResult,
    ),
    (
        PublishClient,
        "sign_descriptor",
        {
            "version": 1,
            "body_sha256": "0" * 64,
            "verify_key": "1" * 64,
            "descriptor_sha256": "4" * 64,
            "now": "2026-12-09T12:00:00Z",
        },
        "descriptor.sign",
        {
            "version": 1,
            "body_sha256": "0" * 64,
            "verify_key": "1" * 64,
            "descriptor_sha256": "4" * 64,
            "now": "2026-12-09T12:00:00Z",
        },
        DESCRIPTOR_SIGN_RESULT,
        DescriptorSignResult,
    ),
    (
        PublishClient,
        "sign_descriptor",
        {
            "version": 1,
            "body_sha256": "0" * 64,
            "verify_key": "1" * 64,
            "descriptor_sha256": "4" * 64,
            "now": "2026-12-09T12:00:00Z",
            "publication_id": "release-1",
            "creation_instant": "2026-12-09T12:00:00Z",
        },
        "descriptor.sign",
        {
            "version": 1,
            "body_sha256": "0" * 64,
            "verify_key": "1" * 64,
            "descriptor_sha256": "4" * 64,
            "now": "2026-12-09T12:00:00Z",
            "publication_id": "release-1",
            "creation_instant": "2026-12-09T12:00:00Z",
        },
        DESCRIPTOR_SIGN_RESULT,
        DescriptorSignResult,
    ),
    (SpClient, "discover_rpc", {}, "rpc.discover", None, {"openrpc": "1.3.2"}, dict),
    (
        SpClient,
        "get_self_metadata",
        {},
        "metadata.sign",
        None,
        {
            "xml": "<md:EntityDescriptor/>",
            "valid_until": "2026-12-07T10:00:00Z",
            "sha256": "0" * 64,
        },
        SelfMetadata,
    ),
    (
        SpClient,
        "verify_response",
        {
            "message": PostMessage(binding="post", encoded="PHI="),
            "require": SolicitedRequirement(
                mode="solicited",
                request_id="_q",
                issuer="https://idp",
                recipient="https://sp.example.org/acs",
            ),
        },
        "response.verify",
        {
            "message": {"binding": "post", "encoded": "PHI="},
            "require": {
                "mode": "solicited",
                "request_id": "_q",
                "issuer": "https://idp",
                "recipient": "https://sp.example.org/acs",
            },
        },
        VERIFIED_RESPONSE,
        VerifiedResponse,
    ),
    (
        SpClient,
        "verify_response",
        {
            "message": PostMessage(binding="post", encoded="PHI="),
            "require": UnsolicitedRequirement(
                mode="unsolicited", recipient="https://sp.example.org/acs"
            ),
        },
        "response.verify",
        {
            "message": {"binding": "post", "encoded": "PHI="},
            "require": {
                "mode": "unsolicited",
                "recipient": "https://sp.example.org/acs",
            },
        },
        VERIFIED_RESPONSE,
        VerifiedResponse,
    ),
    (
        IdpClient,
        "decode_authn_request",
        {"message": RedirectMessage(binding="redirect", query="SAMLRequest=x&a=b")},
        "authn_request.decode",
        {"message": {"binding": "redirect", "query": "SAMLRequest=x&a=b"}},
        VERIFIED_REQUEST,
        DecodedAuthnRequest,
    ),
    (
        IdpClient,
        "decode_authn_request",
        {"message": PostMessage(binding="post", encoded="PHE=")},
        "authn_request.decode",
        {"message": {"binding": "post", "encoded": "PHE="}},
        VERIFIED_REQUEST,
        DecodedAuthnRequest,
    ),
    (
        SpClient,
        "verify_logout_request",
        {"message": RedirectMessage(binding="redirect", query="SAMLRequest=x")},
        "logout_request.verify",
        {"message": {"binding": "redirect", "query": "SAMLRequest=x"}},
        VERIFIED_LOGOUT_REQUEST,
        VerifiedLogoutRequest,
    ),
    (
        SpClient,
        "verify_logout_request",
        {"message": PostMessage(binding="post", encoded="PHg=")},
        "logout_request.verify",
        {"message": {"binding": "post", "encoded": "PHg="}},
        VERIFIED_LOGOUT_REQUEST,
        VerifiedLogoutRequest,
    ),
    (
        SpClient,
        "verify_logout_response",
        {
            "message": RedirectMessage(binding="redirect", query="SAMLResponse=x"),
            "request_id": "_9c",
            "issuer": "https://idp",
        },
        "logout_response.verify",
        {
            "message": {"binding": "redirect", "query": "SAMLResponse=x"},
            "request_id": "_9c",
            "issuer": "https://idp",
        },
        VERIFIED_LOGOUT_RESPONSE,
        VerifiedLogoutResponse,
    ),
    (
        SpClient,
        "create_authn_request",
        {
            "idp": "https://idp",
            "binding": "redirect",
            "relay_state": "abc",
            "options": AuthnRequestOptions(
                force_authn=True, name_id_policy=NameIdPolicy(allow_create=True)
            ),
        },
        "authn_request.create",
        {
            "idp": "https://idp",
            "binding": "redirect",
            "relay_state": "abc",
            "options": {"force_authn": True, "name_id_policy": {"allow_create": True}},
        },
        ENCODED,
        EncodedRedirectMessage,
    ),
    (
        SpClient,
        "create_authn_request",
        {"idp": "https://idp"},
        "authn_request.create",
        {"idp": "https://idp"},
        ENCODED,
        EncodedRedirectMessage,
    ),
    (
        IdpClient,
        "create_response",
        {
            "sp": "https://sp",
            "destination": "https://sp/acs",
            "in_response_to": "_q1",
            "assertions": [
                AssertionInput.model_validate(
                    {
                        "subject": {"name_id": {"value": "u"}},
                        "attributes": [{"name": "a", "values": ["x", None]}],
                    }
                )
            ],
        },
        "response.create",
        {
            "sp": "https://sp",
            "destination": "https://sp/acs",
            "in_response_to": "_q1",
            "assertions": [
                {
                    "subject": {"name_id": {"value": "u"}},
                    "attributes": [{"name": "a", "values": ["x", None]}],
                }
            ],
        },
        ENCODED,
        EncodedRedirectMessage,
    ),
    (
        IdpClient,
        "create_response",
        {
            "sp": "https://sp",
            "status": Status(code="urn:oasis:names:tc:SAML:2.0:status:Responder"),
        },
        "response.create",
        {
            "sp": "https://sp",
            "status": {"code": "urn:oasis:names:tc:SAML:2.0:status:Responder"},
        },
        ENCODED,
        EncodedRedirectMessage,
    ),
    (
        SpClient,
        "create_logout_request",
        {
            "peer": "https://idp",
            "name_id": NameId(value="u", format="urn:f"),
            "session_indexes": ("_s1",),
        },
        "logout_request.create",
        {
            "peer": "https://idp",
            "name_id": {"value": "u", "format": "urn:f"},
            "session_indexes": ["_s1"],
        },
        ENCODED,
        EncodedRedirectMessage,
    ),
    (
        SpClient,
        "create_logout_response",
        {"peer": "https://idp", "in_response_to": "_l1", "binding": "post"},
        "logout_response.create",
        {"peer": "https://idp", "in_response_to": "_l1", "binding": "post"},
        ENCODED,
        EncodedRedirectMessage,
    ),
    (
        SpClient,
        "describe_metadata",
        {
            "entity": "https://sp",
            "extension_names": [ExtensionName(namespace="urn:ui", name="UIInfo")],
        },
        "metadata.describe",
        {
            "entity": "https://sp",
            "extension_names": [{"namespace": "urn:ui", "name": "UIInfo"}],
        },
        DESCRIPTION,
        MetadataDescription,
    ),
    (
        PeersClient,
        "describe_metadata",
        {"entity": "https://idp", "role": "idp"},
        "metadata.describe",
        {"entity": "https://idp", "role": "idp"},
        IDP_DESCRIPTION,
        MetadataDescription,
    ),
]


@pytest.mark.parametrize(
    ("role", "function", "arguments", "method", "params", "result", "model"), CALLS
)
def test_request_and_result(role, function, arguments, method, params, result, model):
    client, transport = client_with(result, role=role)
    value = getattr(client, function)(**arguments)
    called, sent, timeout = transport.calls[0]
    assert (called, sent) == (method, params)
    assert 0 < timeout <= 4.0
    assert isinstance(value, model)
    if model is not dict:
        assert value.model_dump(mode="json", exclude_none=True) == result


def test_the_eidas_member_has_the_form_of_the_role():
    client, _ = client_with(DESCRIPTION)
    assert isinstance(
        client.describe_metadata(entity="https://sp").eidas, DescriptorSpEidas
    )
    client, _ = client_with(IDP_DESCRIPTION)
    eidas = client.describe_metadata(entity="https://idp").eidas
    assert isinstance(eidas, DescriptorIdpEidas)
    assert eidas.node_country == "DE"


def test_parameters_are_keyword_only():
    client, _ = client_with(VERIFIED_RESPONSE)
    with pytest.raises(TypeError):
        client.verify_response("PHI=")


def test_result_types():
    client, _ = client_with(VERIFIED_RESPONSE)
    verified = client.verify_response(message=POST, require=UNSOLICITED)
    (assertion,) = verified.assertions
    assert isinstance(assertion, Assertion)
    assert assertion.subject.name_id.value == "u7x2k"
    (attribute,) = assertion.attributes
    assert isinstance(attribute, Attribute)
    assert attribute.values[0] == "a" and attribute.values[1] is None
    assert attribute.values[3].name_id.value == "n"
    assert attribute.values[4].element.children[0] == "c"
    assert assertion.advice.assertions[0].covered_by == "enclosing_assertion"
    assert verified.signed_response is None
    assert verified.replay == []
    assert verified.replay_contract.dialect == "postgres"
    assert verified.metadata.age_seconds == 420
    assert verified.metadata.sha256 == "e" * 64


REPLAY_ENTRY = {
    "replay_key": "a" * 64,
    "expires_at_ms": 1796119560000,
}


def verified_with_replay(entries):
    return {**VERIFIED_RESPONSE, "replay": entries}


def test_a_deadline_reports_the_remaining_time(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(saml_glovebox_client, "monotonic", lambda: now[0])
    deadline = Deadline.after(2.0)
    assert deadline.remaining() == pytest.approx(2.0)
    now[0] += 0.75
    assert deadline.remaining() == pytest.approx(1.25)
    now[0] += 5.0
    assert deadline.remaining() == 0
    assert deadline.expired()


@pytest.mark.parametrize("timeout", [0, -1, True, "5", float("inf"), float("nan")])
def test_the_client_time_limit_must_be_a_positive_number(timeout):
    with pytest.raises(UsageError):
        SpClient(FakeTransport(), timeout)
    with pytest.raises(UsageError):
        Deadline.after(timeout)


def test_the_time_limit_covers_the_transport(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(saml_glovebox_client, "monotonic", lambda: now[0])

    class SlowTransport:
        def call(self, method, params, timeout, *, validate=None):
            now[0] += 5.0
            return validate(PROCESS_INFO) if validate is not None else PROCESS_INFO

    client = checked_sp_client(SlowTransport(), 4.0)
    with pytest.raises(GloveboxUnavailable):
        client.get_process_info()


def test_the_time_limit_covers_the_replay_guard(monkeypatch):
    now = [100.0]
    monkeypatch.setattr(saml_glovebox_client, "monotonic", lambda: now[0])

    class SlowGuard(FakeReplayGuard):
        def lock(self, contract, entries, deadline):
            super().lock(contract, entries, deadline)
            assert deadline.remaining() > 0
            now[0] += 5.0

    guard = SlowGuard()
    client = ReplayProtectedClient(
        checked_sp_client(FakeTransport(verified_with_replay([REPLAY_ENTRY])), 4.0),
        guard,
    )
    with pytest.raises(ReplayUnavailable):
        client.verify_login_response(message=POST, require=UNSOLICITED)
    assert len(guard.calls) == 1


def test_the_client_gives_the_transport_a_validator():
    class ValidatingTransport:
        def call(self, method, params, timeout, *, validate=None):
            assert validate is not None
            result = validate(PROCESS_INFO)
            assert isinstance(result, SpProcessInfo)
            return result

    client = checked_sp_client(ValidatingTransport(), 4.0)
    assert isinstance(client.get_process_info(), SpProcessInfo)


def test_the_replay_guard_reserves_the_entries():
    guard = FakeReplayGuard()
    client = ReplayProtectedClient(
        checked_sp_client(FakeTransport(verified_with_replay([REPLAY_ENTRY])), 4.0),
        guard,
    )
    verified = client.verify_login_response(message=POST, require=UNSOLICITED)
    assert isinstance(verified, ReplayProtectedResponse)
    assert verified.model_dump(mode="json", exclude_none=True) == verified_with_replay(
        [REPLAY_ENTRY]
    )
    contract, entries, deadline = guard.calls[0]
    assert contract.dialect == "postgres"
    assert [entry.model_dump(mode="json") for entry in entries] == [REPLAY_ENTRY]
    assert isinstance(deadline, Deadline)
    assert deadline.remaining() > 0


def test_the_replay_guard_is_not_called_for_no_entries():
    guard = FakeReplayGuard()
    client = ReplayProtectedClient(
        checked_sp_client(FakeTransport(VERIFIED_RESPONSE), 4.0), guard
    )
    client.verify_login_response(message=POST, require=UNSOLICITED)
    assert guard.calls == []


@pytest.mark.parametrize(
    "error",
    [
        ReplayRefused("an assertion was already used"),
        ReplayUnavailable("the database is down"),
    ],
)
def test_a_replay_error_refuses_the_login(error):
    guard = FakeReplayGuard(error)
    client = ReplayProtectedClient(
        checked_sp_client(FakeTransport(verified_with_replay([REPLAY_ENTRY])), 4.0),
        guard,
    )
    with pytest.raises(type(error)) as raised:
        client.verify_login_response(message=POST, require=UNSOLICITED)
    assert raised.value is error


def test_verify_response_does_not_reserve_replay_entries():
    client = checked_sp_client(FakeTransport(verified_with_replay([REPLAY_ENTRY])), 4.0)
    verified = client.verify_response(message=POST, require=UNSOLICITED)
    assert type(verified) is VerifiedResponse


def test_the_protected_client_does_not_expose_verify_response():
    guard = FakeReplayGuard()
    base = checked_sp_client(FakeTransport(VERIFIED_RESPONSE), 4.0)
    client = ReplayProtectedClient(base, guard)
    assert not hasattr(client, "verify_response")


def test_no_slot_means_the_request_was_not_started():
    client, _ = client_with(NoSlot("no free slot"))
    with pytest.raises(NoSlot) as raised:
        client.get_process_info()
    assert isinstance(raised.value, GloveboxError)
    assert not isinstance(raised.value, GloveboxUnavailable)


async def async_lock():
    pass


@pytest.mark.parametrize("answer", [False, True, 0, "reserved"])
def test_a_guard_that_returns_a_value_gives_no_login(answer):
    guard = FakeReplayGuard(answer=answer)
    client = ReplayProtectedClient(
        checked_sp_client(FakeTransport(verified_with_replay([REPLAY_ENTRY])), 4.0),
        guard,
    )
    with pytest.raises(ReplayUnavailable, match=type(answer).__name__):
        client.verify_login_response(message=POST, require=UNSOLICITED)
    assert len(guard.calls) == 1


def test_a_guard_with_an_async_method_gives_no_login():
    answer = async_lock()
    client = ReplayProtectedClient(
        checked_sp_client(FakeTransport(verified_with_replay([REPLAY_ENTRY])), 4.0),
        FakeReplayGuard(answer=answer),
    )
    with pytest.raises(ReplayUnavailable, match="coroutine"):
        client.verify_login_response(message=POST, require=UNSOLICITED)
    answer.close()


def test_verify_logout_request_takes_no_issuer():
    client, _ = client_with()
    with pytest.raises(TypeError):
        client.verify_logout_request(message=POST, issuer="https://idp")


def test_extra_limits_are_kept():
    client, _ = client_with(PROCESS_INFO)
    assert client.get_process_info().limits.model_extra == {"other_limit": 14}


@pytest.mark.parametrize(
    ("role", "result", "shape", "absent"),
    [
        (SpClient, PROCESS_INFO, SpProcessInfo, ["sources", "publisher", "store_dir"]),
        (
            IdpClient,
            IDP_PROCESS_INFO,
            IdpProcessInfo,
            ["sources", "publisher", "store_dir"],
        ),
        (
            PeersClient,
            PEERS_PROCESS_INFO,
            PeersProcessInfo,
            ["entity", "policy", "replay"],
        ),
        (
            FeedClient,
            FEED_PROCESS_INFO,
            FeedProcessInfo,
            ["entity", "metadata_dir", "profile"],
        ),
        (
            PublishClient,
            PUBLISH_PROCESS_INFO,
            PublishProcessInfo,
            ["entity", "metadata_dir", "sources"],
        ),
    ],
)
def test_process_info_has_one_shape_for_each_mode(role, result, shape, absent):
    client, _ = client_with(result, role=role)
    info = client.get_process_info()
    assert isinstance(info, shape)
    assert info.mode == result["mode"]
    for member in absent:
        assert not hasattr(info, member)


def test_process_info_refuses_the_policy_of_the_other_side():
    # The idp mode has no response.verify: its policy has no verification and no checks
    # of a response. The sp mode builds no response: its policy has no response member.
    sp_policy = PROCESS_INFO["policy"]
    idp_policy = IDP_PROCESS_INFO["policy"]
    for role, info, policy in [
        (
            IdpClient,
            IDP_PROCESS_INFO,
            {**idp_policy, "verification": sp_policy["verification"]},
        ),
        (IdpClient, IDP_PROCESS_INFO, {**idp_policy, "checks": sp_policy["checks"]}),
        (SpClient, PROCESS_INFO, {**sp_policy, "response": idp_policy["response"]}),
    ]:
        client, _ = client_with({**info, "policy": policy}, role=role)
        with pytest.raises(UnexpectedResult):
            client.get_process_info()


def test_process_info_refuses_the_members_of_another_mode():
    client, _ = client_with(
        {**FEED_PROCESS_INFO, "entity": PROCESS_INFO["entity"]}, role=FeedClient
    )
    with pytest.raises(UnexpectedResult):
        client.get_process_info()
    client, _ = client_with({**PROCESS_INFO, "mode": "feed"}, role=FeedClient)
    with pytest.raises(UnexpectedResult):
        client.get_process_info()


def test_process_info_refuses_an_unsupported_interface():
    client, _ = client_with({**PROCESS_INFO, "interface": "2"}, role=SpClient)
    with pytest.raises(InterfaceMismatch) as error:
        client.get_process_info()
    assert error.value.actual == "2"
    assert error.value.supported == SUPPORTED_INTERFACES


# A result of a later interface, with no member of the shape of interface 1.
LATER_PROCESS_INFO = {"interface": "2", "new": {"shape": True}}


def test_an_unsupported_interface_is_found_before_the_shape():
    client, _ = client_with(LATER_PROCESS_INFO)
    with pytest.raises(InterfaceMismatch):
        client.get_process_info()


def test_the_first_call_examines_the_interface():
    transport = FakeTransport(LATER_PROCESS_INFO, LATER_PROCESS_INFO)
    client = SpClient(transport, 4.0)
    # The message is not sent, and the next call examines the interface again.
    for number in [1, 2]:
        with pytest.raises(InterfaceMismatch):
            client.verify_response(message=POST, require=UNSOLICITED)
        assert [call[0] for call in transport.calls] == ["process.describe"] * number


def test_the_interface_is_examined_one_time():
    # The check reads only `interface`: the mode is for get_process_info.
    transport = FakeTransport({"interface": "1"}, VERIFIED_RESPONSE, VERIFIED_RESPONSE)
    client = SpClient(transport, 4.0)
    for _ in range(2):
        client.verify_response(message=POST, require=UNSOLICITED)
    assert [call[0] for call in transport.calls] == [
        "process.describe",
        "response.verify",
        "response.verify",
    ]
    transport = FakeTransport(PROCESS_INFO, VERIFIED_RESPONSE)
    client = SpClient(transport, 4.0)
    client.get_process_info()
    client.verify_response(message=POST, require=UNSOLICITED)
    assert len(transport.calls) == 2


@pytest.mark.parametrize("result", [{}, {"interface": 1}, [], None])
def test_a_process_with_no_interface_is_refused(result):
    for call in [
        lambda client: client.get_process_info(),
        lambda client: client.verify_response(message=POST, require=UNSOLICITED),
    ]:
        with pytest.raises(UnexpectedResult):
            call(SpClient(FakeTransport(result), 4.0))


PROCESS_INFOS = {
    SpClient: PROCESS_INFO,
    IdpClient: IDP_PROCESS_INFO,
    PeersClient: PEERS_PROCESS_INFO,
    FeedClient: FEED_PROCESS_INFO,
    PublishClient: PUBLISH_PROCESS_INFO,
}


@pytest.mark.parametrize("role", PROCESS_INFOS)
def test_process_info_refuses_a_process_of_another_mode(role):
    for other, result in PROCESS_INFOS.items():
        if other is not role:
            client, _ = client_with(result, role=role)
            with pytest.raises(UnexpectedResult):
                client.get_process_info()


def test_peers_describe_metadata_requires_the_role():
    client, transport = client_with(role=PeersClient)
    with pytest.raises(TypeError):
        client.describe_metadata(entity="https://idp")
    with pytest.raises(UsageError):
        client.describe_metadata(entity="https://idp", role=None)
    assert transport.calls == []


def test_the_version_of_a_publication_request_has_a_default():
    client, transport = client_with(FEED_VERIFY_RESULT, role=FeedClient)
    client.verify_feed(url="https://feed.example.org/feed.xml", input="a.xml")
    assert transport.calls[0][1]["version"] == 1
    client, transport = client_with(DESCRIPTOR_SIGN_RESULT, role=PublishClient)
    client.sign_descriptor(
        body_sha256="0" * 64,
        verify_key="1" * 64,
        descriptor_sha256="4" * 64,
        now="2026-12-09T12:00:00Z",
    )
    assert transport.calls[0][1]["version"] == 1


@pytest.mark.parametrize("value", ["12", 12.0, True])
def test_a_number_of_a_result_must_be_an_integer(value):
    entry = {**REPLAY_ENTRY, "expires_at_ms": value}
    client, _ = client_with(verified_with_replay([entry]))
    with pytest.raises(UnexpectedResult):
        client.verify_response(message=POST, require=UNSOLICITED)


def test_a_result_cannot_be_changed():
    client, _ = client_with(VERIFIED_RESPONSE)
    verified = client.verify_response(message=POST, require=UNSOLICITED)
    with pytest.raises(ValidationError):
        verified.not_decrypted = 1
    with pytest.raises(ValidationError):
        verified.assertions[0].issuer = "https://other"


def test_a_wrong_eidas_member_does_not_show_the_values():
    eidas = {"node_country": "DE", "secret_name": "secret-value"}
    client, _ = client_with({**DESCRIPTION, "eidas": eidas})
    with pytest.raises(UnexpectedResult) as error:
        client.describe_metadata(entity="https://sp")
    assert "eidas.secret_name" in str(error.value)
    assert "secret-value" not in exception_texts(error.value)


def test_feed_verify_has_no_trust_parameters():
    client, _ = client_with(FEED_VERIFY_RESULT, role=FeedClient)
    with pytest.raises(TypeError):
        client.verify_feed(
            version=1,
            url="https://feed.example.org/feed.xml",
            input="a.xml",
            source={"url": "https://feed.example.org/feed.xml"},
        )


def test_descriptor_sign_has_no_signature_method():
    client, _ = client_with(DESCRIPTOR_SIGN_RESULT, role=PublishClient)
    with pytest.raises(TypeError):
        client.sign_descriptor(
            version=1,
            body_sha256="0" * 64,
            verify_key="1" * 64,
            descriptor_sha256="4" * 64,
            now="2026-12-09T12:00:00Z",
            signature_method="rsa-sha256",
        )


@pytest.mark.parametrize(
    ("code", "cls", "reason"),
    [
        (-32700, InvalidRequest, "parse_error"),
        (-32600, InvalidRequest, "invalid_request"),
        (-32601, InvalidRequest, "method_not_found"),
        (-32602, InvalidRequest, "invalid_params"),
        (-32603, InternalError, "internal_error"),
        (-32001, LimitExceeded, "limit"),
        (-32002, MalformedMessage, "malformed"),
        (-32003, SignatureRefused, "signature"),
        (-32004, MetadataUnusable, "metadata"),
        (-32005, ConditionFailed, "condition"),
        (-32006, IssuerRefused, "issuer"),
        (-32007, Unsupported, "unsupported"),
        (-32008, LoginFailed, "status"),
    ],
)
def test_error_classes(code, cls, reason):
    data = {"reason": reason, "detail": "some_detail"}
    client, _ = client_with(RpcError(code, "text", data))
    with pytest.raises(cls) as error:
        client.verify_response(message=POST, require=UNSOLICITED)
    assert isinstance(error.value, GloveboxRefusal) and isinstance(
        error.value, GloveboxError
    )
    assert (
        error.value.code,
        error.value.reason,
        error.value.detail,
        error.value.message,
    ) == (
        code,
        reason,
        "some_detail",
        "text",
    )
    assert error.value.data == data


def test_a_failed_login_is_an_exception_with_the_signed_status():
    status = {"code": "urn:oasis:names:tc:SAML:2.0:status:Responder", "sub_codes": []}
    data = {
        "reason": "status",
        "detail": "not_success",
        "signed": True,
        "status": status,
        "not_decrypted": 0,
    }
    client, _ = client_with(RpcError(-32008, "the response is not a success", data))
    with pytest.raises(LoginFailed) as error:
        client.verify_response(message=POST, require=UNSOLICITED)
    assert (error.value.signed, error.value.status) == (True, status)
    # With no signature on the root, the exception has no status, also if the data has one.
    data = {"reason": "status", "detail": "not_success", "signed": False}
    client, _ = client_with(RpcError(-32008, "text", {**data, "status": status}))
    with pytest.raises(LoginFailed) as error:
        client.verify_response(message=POST, require=UNSOLICITED)
    assert (error.value.signed, error.value.status) == (False, None)


def test_metadata_missing_has_the_path():
    data = {
        "reason": "metadata",
        "detail": "no_file",
        "cause": "missing",
        "entity": "https://idp",
        "path": "/m/ab.xml",
    }
    client, transport = client_with(RpcError(-32004, "no metadata", data))
    with pytest.raises(MetadataUnusable) as error:
        client.create_authn_request(idp="https://idp")
    assert (error.value.cause, error.value.entity, error.value.path) == (
        "missing",
        "https://idp",
        "/m/ab.xml",
    )
    assert len(transport.calls) == 1


def test_condition_failed_has_the_check():
    data = {"reason": "condition", "detail": "expired", "check": "time"}
    client, _ = client_with(RpcError(-32005, "x", data))
    with pytest.raises(ConditionFailed) as error:
        client.verify_response(message=POST, require=UNSOLICITED)
    assert error.value.check == "time"
    assert error.value.rule is None


def test_a_refusal_has_the_rule():
    data = {"reason": "condition", "detail": "x", "check": "profile"}
    data["rule"] = "saml2int-SDP-IDP10"
    client, _ = client_with(RpcError(-32005, "x", data))
    with pytest.raises(ConditionFailed) as error:
        client.verify_response(message=POST, require=UNSOLICITED)
    assert error.value.rule == "saml2int-SDP-IDP10"


@pytest.mark.parametrize(
    "data",
    [None, "text", {"detail": 3}, {"reason": "new_reason", "detail": "d", "new": 1}],
)
def test_unknown_error_shapes(data):
    client, _ = client_with(RpcError(-32099, "new", data))
    with pytest.raises(GloveboxRefusal) as error:
        client.get_process_info()
    assert type(error.value) is GloveboxRefusal
    assert error.value.code == -32099
    assert error.value.data == data


def test_no_reply_is_not_sent_again():
    client, transport = client_with(NoReply("timeout"), ENCODED, timeout=4.0)
    with pytest.raises(GloveboxUnavailable) as error:
        client.create_authn_request(idp="https://idp")
    assert isinstance(error.value, GloveboxError)
    assert isinstance(error.value.__cause__, NoReply)
    called, sent, timeout = transport.calls[0]
    assert (called, sent) == ("authn_request.create", {"idp": "https://idp"})
    assert 0 < timeout <= 4.0


@pytest.mark.parametrize(
    "result",
    [
        None,
        [],
        "x",
        {"id": "_3f"},
        {**ENCODED, "binding": "artifact"},
        {**ENCODED, "new": 1},
    ],
)
def test_unexpected_result(result):
    client, _ = client_with(result)
    with pytest.raises(UnexpectedResult):
        client.create_authn_request(idp="https://idp")


def exception_texts(error):
    """The text of an exception, and its traceback as a log has it."""
    return str(error) + "".join(traceback.format_exception(error))


def test_an_unexpected_result_does_not_show_the_values():
    result = copy.deepcopy(VERIFIED_RESPONSE)
    result["assertions"][0]["subject"]["name_id"]["value"] = ["secret-value"]
    result["new"] = "secret-value"
    client, _ = client_with(result)
    with pytest.raises(UnexpectedResult) as raised:
        client.verify_response(message=POST, require=UNSOLICITED)
    assert "secret-value" not in exception_texts(raised.value)
    # The place and the cause stay, for the operator.
    assert str(raised.value) == (
        "response.verify: the result does not have the expected shape: "
        "assertions.0.subject.name_id.value: Input should be a valid string; "
        "new: Extra inputs are not permitted"
    )
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


def test_an_unexpected_union_tag_does_not_show_the_tag():
    with pytest.raises(ValidationError) as raised:
        ProcessInfo.model_validate({**PROCESS_INFO, "mode": "secret-value"})
    assert "secret-value" in str(raised.value)
    assert problems_of(raised.value) == "the tag is not one of the expected tags"


def test_a_usage_error_does_not_show_the_values():
    # A traceback has the source line of the call, so the value is not in that line.
    binding = "secret-value"
    client, transport = client_with()
    with pytest.raises(UsageError) as raised:
        client.create_authn_request(idp="https://idp", binding=binding)
    assert binding not in exception_texts(raised.value)
    assert "binding: Input should be" in str(raised.value)
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None
    assert transport.calls == []


def test_rpc_discover_needs_an_object():
    client, _ = client_with([])
    with pytest.raises(UnexpectedResult):
        client.discover_rpc()


def test_invalid_parameters_are_refused_before_the_call():
    client, transport = client_with()
    with pytest.raises(UsageError):
        client.create_authn_request(idp="https://idp", binding="artifact")
    assert transport.calls == []


def test_invalid_sequences_are_usage_errors_before_the_call():
    client, transport = client_with(role=IdpClient)
    with pytest.raises(UsageError):
        client.create_response(sp="https://sp", assertions=5)
    with pytest.raises(UsageError):
        client.describe_metadata(entity="https://idp", extension_names=5)
    assert transport.calls == []


@pytest.mark.parametrize(
    "error",
    [
        TypeError("the params are not JSON"),
        ValueError("a circular reference"),
    ],
)
def test_a_value_that_cannot_be_sent_is_a_usage_error(error):
    client, _ = client_with(error)
    with pytest.raises(UsageError) as raised:
        client.get_process_info()
    assert raised.value.__cause__ is error
    assert isinstance(raised.value, GloveboxError)


def test_a_failure_of_the_operating_system_is_a_transport_error(tmp_path):
    error = OSError(errno.EMFILE, "too many open files")
    client, _ = client_with(error)
    with pytest.raises(TransportError) as raised:
        client.get_process_info()
    assert raised.value.__cause__ is error
    assert isinstance(raised.value, GloveboxError)
    assert not isinstance(raised.value, UsageError)
    # The slot files of the transport of the SDK.
    transport = ProcessTransport(["saml-glovebox"], str(tmp_path / "slots"))
    os.rmdir(tmp_path / "slots")
    with pytest.raises(TransportError):
        SpClient(transport, 4.0).get_process_info()


def test_usage_error_is_exported_from_the_package():
    from saml_glovebox import UsageError as exported

    assert exported is UsageError


# The tests with the real executable. They run only if SAML_GLOVEBOX names it.

SAML_GLOVEBOX = os.environ.get("SAML_GLOVEBOX", "")
needs_saml_glovebox = pytest.mark.skipif(
    not (
        os.path.isfile(SAML_GLOVEBOX)
        and os.access(SAML_GLOVEBOX, os.X_OK)
        and shutil.which("openssl")
    ),
    reason="SAML_GLOVEBOX does not name an executable file, or openssl is missing",
)


@pytest.fixture
def real_client(tmp_path):
    key = tmp_path / "sp.key"
    certificate = tmp_path / "sp.crt"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-nodes",
            "-days",
            "30",
            "-subj",
            "/CN=sp",
            "-newkey",
            "rsa:2048",
        ]
        + ["-keyout", str(key), "-out", str(certificate)],
        check=True,
        capture_output=True,
    )
    # The active key directory: the key file is named by the SHA-256 of its public key.
    public_key = subprocess.run(
        ["openssl", "pkey", "-in", str(key), "-pubout", "-outform", "DER"],
        check=True,
        capture_output=True,
    ).stdout
    keys = tmp_path / "keys"
    keys.mkdir(mode=0o700)
    key_file = keys / ("spki-sha256-" + hashlib.sha256(public_key).hexdigest() + ".pem")
    shutil.copyfile(key, key_file)
    key_file.chmod(0o600)
    descriptor = tmp_path / "sp.json"
    descriptor.write_text(
        json.dumps(
            {
                "document": "saml-glovebox-descriptor",
                "version": 1,
                "protocol": "saml",
                "conforms_to": ["web_sso"],
                "role": "sp",
                "entity_id": "https://sp.example.org/sp",
                "authn_requests_signed": True,
                "want_assertions_signed": False,
                "keys": [
                    {
                        "use": use,
                        "certificate": {"source": "file", "path": str(certificate)},
                    }
                    for use in ("signing", "encryption")
                ],
                "assertion_consumer_services": {
                    "default_index": 0,
                    "endpoints": [
                        {
                            "index": 0,
                            "binding": "post",
                            "location": "https://sp.example.org/acs",
                        }
                    ],
                },
            }
        )
    )
    metadata_dir = tmp_path / "metadata"
    metadata_dir.mkdir()
    command = [
        SAML_GLOVEBOX,
        "sp",
        "jsonrpc",
        "--descriptor",
        str(descriptor),
        "--active-keys",
        str(keys),
        "--metadata-dir",
        str(metadata_dir),
        "--metadata-trust",
        "source",
    ]
    transport = ProcessTransport(
        command,
        slots_dir=str(tmp_path / "slots"),
        slots=2,
        logger="saml-glovebox.test.real",
    )
    yield SpClient(transport, 5.0), transport, metadata_dir


@needs_saml_glovebox
def test_real_process_info(real_client, caplog):
    client, transport, metadata_dir = real_client
    caplog.set_level(logging.DEBUG, logger="saml-glovebox.test.real")
    info = client.get_process_info()
    assert info.name == "saml-glovebox"
    assert info.entity.entity_id == "https://sp.example.org/sp"
    assert info.entity.role == "sp"
    assert "response.verify" in info.methods
    assert info.metadata_dir == str(metadata_dir)
    assert client.discover_rpc()["openrpc"]
    # The stderr lines of the process are in the log when the call returns.
    assert any(
        getattr(record, "saml_glovebox_method", None) == "process.describe"
        for record in caplog.records
    )


@needs_saml_glovebox
def test_real_refusals(real_client):
    client, transport, metadata_dir = real_client
    with pytest.raises(GloveboxRefusal) as error:
        client.verify_response(
            message=PostMessage(binding="post", encoded="bm90IHhtbA=="),
            require=UNSOLICITED,
        )
    assert error.value.reason and error.value.detail
    with pytest.raises(MetadataUnusable) as missing:
        client.create_authn_request(idp="https://idp.example.org/idp")
    assert missing.value.cause == "missing"
    assert missing.value.entity == "https://idp.example.org/idp"
    assert missing.value.path.startswith(str(metadata_dir))
    with pytest.raises(MetadataUnusable):
        client.describe_metadata(entity="https://idp.example.org/idp")
    # A client of another mode than the process is a fault of the deployment.
    idp_client = IdpClient(transport, 5.0)
    with pytest.raises(UnexpectedResult):
        idp_client.get_process_info()
    with pytest.raises(InvalidRequest) as wrong_role:
        idp_client.decode_authn_request(
            message=PostMessage(binding="post", encoded="PHg+")
        )
    assert (wrong_role.value.code, wrong_role.value.detail) == (
        -32601,
        "method_not_found",
    )
    # A refusal is a reply: each call had its own process, which stopped with status 0.


@needs_saml_glovebox
def test_real_peers_client(tmp_path):
    metadata_dir = tmp_path / "metadata"
    metadata_dir.mkdir()
    client = PeersClient(
        ProcessTransport(
            [SAML_GLOVEBOX, "peers", "jsonrpc", "--metadata-dir", str(metadata_dir)]
            + ["--metadata-trust", "source"],
            slots_dir=str(tmp_path / "slots"),
        )
    )
    info = client.get_process_info()
    assert info.mode == "peers"
    assert info.methods == ["rpc.discover", "process.describe", "metadata.describe"]
    with pytest.raises(MetadataUnusable) as missing:
        client.describe_metadata(entity="https://idp.example.org/idp", role="idp")
    assert missing.value.cause == "missing"


# The PostgresReplayGuard tests against a live PostgreSQL server. They run only if
# PGUSER and PGPASSWORD are set and the optional postgres dependency is installed.
# PGHOST and PGPORT default to localhost and 5432.

PGUSER = os.environ.get("PGUSER")
PGPASSWORD = os.environ.get("PGPASSWORD")
needs_postgres = pytest.mark.skipif(
    not (PGUSER and PGPASSWORD),
    reason="PGUSER and PGPASSWORD are not set",
)
POSTGRES_SQL = os.path.join(
    os.path.dirname(__file__), "..", "..", "sql", "replay", "0001_replay.sql"
)
POSTGRES_CONTRACT = ReplayContract(
    authority="gate",
    dialect="postgres",
    contract_version=1,
    schema_version=1,
    function_version=1,
)


@pytest.fixture(scope="module")
def postgres_guard_factory():
    psycopg = pytest.importorskip("psycopg")
    from saml_glovebox.postgres import PostgresReplayGuard

    host = os.environ.get("PGHOST") or "localhost"
    port = int(os.environ.get("PGPORT") or "5432")
    database = os.environ.get("PGDATABASE")
    parameters = {
        "host": host,
        "port": port,
        "user": PGUSER,
        "password": PGPASSWORD,
    }
    if database:
        parameters["dbname"] = database
    connection = psycopg.connect(**parameters, autocommit=True)
    with open(POSTGRES_SQL, encoding="utf-8") as file:
        sql = file.read()
    try:
        connection.execute("DROP SCHEMA IF EXISTS saml_glovebox CASCADE")
        connection.execute(sql)

        def make_guard(namespace):
            return PostgresReplayGuard(
                namespace,
                host=host,
                port=port,
                user=PGUSER,
                password=PGPASSWORD,
                dbname=database,
            )

        yield make_guard, connection
    finally:
        connection.execute("DROP SCHEMA IF EXISTS saml_glovebox CASCADE")
        connection.close()


def postgres_namespace():
    return "test-" + os.urandom(8).hex()


def postgres_entry():
    return ReplayEntry(
        replay_key=os.urandom(32).hex(),
        expires_at_ms=int(time.time() * 1000) + 60_000,
    )


def count_replay_rows(connection, namespace):
    row = connection.execute(
        "SELECT count(*) FROM saml_glovebox.replay WHERE namespace = %s",
        (namespace,),
    ).fetchone()
    return int(row[0])


@pytest.mark.postgres
@needs_postgres
def test_the_postgres_guard_reserves_an_assertion_once(postgres_guard_factory):
    make_guard, connection = postgres_guard_factory
    namespace = postgres_namespace()
    entry = postgres_entry()
    guard = make_guard(namespace)
    guard.lock(POSTGRES_CONTRACT, [entry], Deadline.after(5.0))
    assert count_replay_rows(connection, namespace) == 1
    with pytest.raises(ReplayRefused):
        guard.lock(POSTGRES_CONTRACT, [entry], Deadline.after(5.0))
    assert count_replay_rows(connection, namespace) == 1


@pytest.mark.postgres
@needs_postgres
def test_the_postgres_guard_rolls_back_a_partial_set(postgres_guard_factory):
    make_guard, connection = postgres_guard_factory
    namespace = postgres_namespace()
    existing = postgres_entry()
    new = postgres_entry()
    guard = make_guard(namespace)
    guard.lock(POSTGRES_CONTRACT, [existing], Deadline.after(5.0))
    with pytest.raises(ReplayRefused):
        guard.lock(POSTGRES_CONTRACT, [new, existing], Deadline.after(5.0))
    assert count_replay_rows(connection, namespace) == 1


@pytest.mark.postgres
@needs_postgres
@pytest.mark.parametrize(
    "contract",
    [
        ReplayContract(
            authority="gate",
            dialect="redis",
            contract_version=1,
            schema_version=1,
            function_version=1,
        ),
        ReplayContract(
            authority="gate",
            dialect="postgres",
            contract_version=1,
            schema_version=2,
            function_version=1,
        ),
        ReplayContract(
            authority="gate",
            dialect="postgres",
            contract_version=1,
            schema_version=1,
            function_version=None,
        ),
    ],
)
def test_the_postgres_guard_refuses_an_unknown_contract(
    postgres_guard_factory, contract
):
    make_guard, connection = postgres_guard_factory
    namespace = postgres_namespace()
    guard = make_guard(namespace)
    with pytest.raises(ReplayUnavailable):
        guard.lock(contract, [postgres_entry()], Deadline.after(5.0))
    assert count_replay_rows(connection, namespace) == 0


@pytest.mark.postgres
@needs_postgres
def test_the_postgres_guard_refuses_an_expired_deadline(
    postgres_guard_factory, monkeypatch
):
    make_guard, connection = postgres_guard_factory
    now = [100.0]
    monkeypatch.setattr(saml_glovebox_client, "monotonic", lambda: now[0])
    namespace = postgres_namespace()
    guard = make_guard(namespace)
    deadline = Deadline.after(1.0)
    now[0] += 2.0
    with pytest.raises(ReplayUnavailable):
        guard.lock(POSTGRES_CONTRACT, [postgres_entry()], deadline)
    assert count_replay_rows(connection, namespace) == 0


@pytest.mark.postgres
@needs_postgres
def test_the_postgres_guard_reserves_no_entries_for_an_empty_set(
    postgres_guard_factory,
):
    make_guard, connection = postgres_guard_factory
    namespace = postgres_namespace()
    make_guard(namespace).lock(POSTGRES_CONTRACT, [], Deadline.after(5.0))
    assert count_replay_rows(connection, namespace) == 0


@pytest.mark.postgres
@needs_postgres
def test_the_postgres_guard_reserves_a_login_through_the_client(
    postgres_guard_factory,
):
    make_guard, connection = postgres_guard_factory
    namespace = postgres_namespace()
    entry = postgres_entry()
    reply = verified_with_replay([entry.model_dump(mode="json")])
    client = ReplayProtectedClient(
        checked_sp_client(FakeTransport(reply, reply), 5.0),
        make_guard(namespace),
    )
    verified = client.verify_login_response(message=POST, require=UNSOLICITED)
    assert [replay.model_dump(mode="json") for replay in verified.replay] == [
        entry.model_dump(mode="json")
    ]
    with pytest.raises(ReplayRefused):
        client.verify_login_response(message=POST, require=UNSOLICITED)
    assert count_replay_rows(connection, namespace) == 1


def postgres_connection(**options):
    import psycopg

    return psycopg.connect(
        host=os.environ.get("PGHOST") or "localhost", password=PGPASSWORD, **options
    )


@pytest.fixture
def login_table(postgres_guard_factory):
    """The table of a caller, for the write that accepts a login."""
    _, connection = postgres_guard_factory
    connection.execute("CREATE TABLE saml_glovebox.test_login (name text)")
    yield connection
    connection.execute("DROP TABLE saml_glovebox.test_login")


def accept_login(connection, guard, entry):
    connection.execute("INSERT INTO saml_glovebox.test_login VALUES ('user')")
    guard.lock(POSTGRES_CONTRACT, [entry], Deadline.after(5.0))


def count_logins(connection):
    return connection.execute(
        "SELECT count(*) FROM saml_glovebox.test_login"
    ).fetchone()[0]


@pytest.mark.postgres
@needs_postgres
def test_the_postgres_guard_reserves_in_the_transaction_of_the_caller(login_table):
    from psycopg.rows import dict_row

    from saml_glovebox.postgres import PostgresReplayGuard

    namespace = postgres_namespace()
    entry = postgres_entry()
    # The rows of the connection of a caller can have another type.
    with postgres_connection(row_factory=dict_row) as connection:
        guard = PostgresReplayGuard(namespace, connection=connection)
        connection.execute("SET LOCAL statement_timeout = '7s'")
        accept_login(connection, guard, entry)
        # Nothing is committed, and the timeout of the caller is as before.
        assert count_replay_rows(login_table, namespace) == 0
        row = connection.execute("SHOW statement_timeout").fetchone()
        assert row == {"statement_timeout": "7s"}
        # The login fails after the reservation: the entry is free again.
        connection.rollback()
        assert count_logins(login_table) == 0
        accept_login(connection, guard, entry)
        connection.commit()
    assert count_replay_rows(login_table, namespace) == 1
    assert count_logins(login_table) == 1


@pytest.mark.postgres
@needs_postgres
def test_a_refused_entry_aborts_the_transaction_of_the_caller(login_table):
    from saml_glovebox.postgres import PostgresReplayGuard

    namespace = postgres_namespace()
    entry = postgres_entry()
    with postgres_connection() as connection:
        guard = PostgresReplayGuard(namespace, connection=connection)
        guard.lock(POSTGRES_CONTRACT, [entry], Deadline.after(5.0))
        connection.commit()
        with pytest.raises(ReplayRefused):
            accept_login(connection, guard, entry)
        # A caller that ignores the exception cannot commit the login.
        connection.commit()
    assert count_logins(login_table) == 0


@pytest.mark.postgres
@needs_postgres
def test_an_autocommit_connection_needs_an_open_transaction(login_table):
    from saml_glovebox.postgres import PostgresReplayGuard

    namespace = postgres_namespace()
    with postgres_connection(autocommit=True) as connection:
        guard = PostgresReplayGuard(namespace, connection=connection)
        with pytest.raises(UsageError):
            guard.lock(POSTGRES_CONTRACT, [postgres_entry()], Deadline.after(5.0))
        with pytest.raises(RuntimeError):
            with connection.transaction():
                accept_login(connection, guard, postgres_entry())
                raise RuntimeError("the login fails")
        assert count_replay_rows(login_table, namespace) == 0
        with connection.transaction():
            accept_login(connection, guard, postgres_entry())
    assert count_replay_rows(login_table, namespace) == 1
    assert count_logins(login_table) == 1


@pytest.mark.postgres
@needs_postgres
def test_the_postgres_guard_connects_with_a_conninfo(
    postgres_guard_factory, monkeypatch
):
    from saml_glovebox.postgres import PostgresReplayGuard

    _, connection = postgres_guard_factory
    namespace = postgres_namespace()
    # libpq reads PGPASSWORD. The other values must come from the conninfo.
    host = os.environ.get("PGHOST") or "localhost"
    port = os.environ.get("PGPORT") or "5432"
    monkeypatch.setenv("PGHOST", "host.invalid")
    monkeypatch.setenv("PGPORT", "1")
    conninfo = f"host={host} port={port} user={PGUSER} dbname={connection.info.dbname}"
    PostgresReplayGuard(namespace, conninfo=conninfo).lock(
        POSTGRES_CONTRACT, [postgres_entry()], Deadline.after(5.0)
    )
    assert count_replay_rows(connection, namespace) == 1
    strict = f"{conninfo} sslmode=verify-full sslrootcert=/missing/ca.pem"
    with pytest.raises(ReplayUnavailable):
        PostgresReplayGuard(namespace, conninfo=strict).lock(
            POSTGRES_CONTRACT, [postgres_entry()], Deadline.after(5.0)
        )
    assert count_replay_rows(connection, namespace) == 1


@pytest.fixture(params=["closed", "silent"])
def unreachable_postgres(request):
    """The port of a server that refuses each connection, or that gives no answer."""
    with socket.socket() as server:
        server.bind(("127.0.0.1", 0))
        if request.param == "silent":
            server.listen()
        yield server.getsockname()[1]


def test_an_unreachable_database_gives_no_login(unreachable_postgres):
    pytest.importorskip("psycopg")
    from saml_glovebox.postgres import PostgresReplayGuard

    guard = PostgresReplayGuard(
        "gate", host="127.0.0.1", port=unreachable_postgres, user="u", password="p"
    )
    transport = FakeTransport(verified_with_replay([REPLAY_ENTRY]))
    client = ReplayProtectedClient(checked_sp_client(transport, 1.0), guard)
    start = time.monotonic()
    with pytest.raises(ReplayUnavailable):
        client.verify_login_response(message=POST, require=UNSOLICITED)
    assert time.monotonic() - start < 10
    with pytest.raises(ReplayUnavailable):
        guard.check(POSTGRES_CONTRACT, timeout=1.0)
    with pytest.raises(ReplayUnavailable):
        guard.purge_expired(timeout=1.0)


def test_the_settings_of_the_postgres_guard_are_examined():
    psycopg = pytest.importorskip("psycopg")
    from saml_glovebox.postgres import PostgresReplayGuard

    for settings in [
        {"conninfo": "host=db", "host": "db"},
        {"conninfo": "host=db", "connection": object()},
        {"connection": object()},
        {"conninfo": ""},
    ]:
        with pytest.raises(UsageError):
            PostgresReplayGuard("gate", **settings)
    conninfo = "host=db password=secret value"
    with pytest.raises(psycopg.ProgrammingError):
        psycopg.conninfo.conninfo_to_dict(conninfo)
    with pytest.raises(UsageError) as raised:
        PostgresReplayGuard("gate", conninfo=conninfo)
    assert raised.value.__cause__ is None
    assert raised.value.__context__ is None


def test_the_postgres_guard_refuses_a_purge_limit_that_is_not_positive():
    pytest.importorskip("psycopg")
    from saml_glovebox.postgres import PostgresReplayGuard

    for limit in [0, -1, True, 1.5]:
        with pytest.raises(UsageError):
            PostgresReplayGuard("gate").purge_expired(limit=limit)


POSTGRES_PROCESS_REPLAY = ProcessReplay(mode="report", **POSTGRES_CONTRACT.model_dump())


@pytest.mark.postgres
@needs_postgres
def test_the_start_check_finds_a_missing_or_other_schema(postgres_guard_factory):
    make_guard, connection = postgres_guard_factory
    namespace = postgres_namespace()
    guard = make_guard(namespace)
    guard.check(POSTGRES_PROCESS_REPLAY)
    assert count_replay_rows(connection, namespace) == 0
    with pytest.raises(ReplayUnavailable):
        guard.check(POSTGRES_PROCESS_REPLAY.model_copy(update={"schema_version": 2}))
    connection.execute("UPDATE saml_glovebox.schema_version SET version = 2")
    try:
        with pytest.raises(ReplayUnavailable):
            guard.check(POSTGRES_PROCESS_REPLAY)
    finally:
        connection.execute("UPDATE saml_glovebox.schema_version SET version = 1")
    connection.execute("ALTER SCHEMA saml_glovebox RENAME TO saml_glovebox_away")
    try:
        with pytest.raises(ReplayUnavailable):
            guard.check(POSTGRES_PROCESS_REPLAY)
    finally:
        connection.execute("ALTER SCHEMA saml_glovebox_away RENAME TO saml_glovebox")


@pytest.mark.postgres
@needs_postgres
def test_the_documented_privileges_are_sufficient(postgres_guard_factory):
    """The grants of the head of the SQL file, and the start check without one of them."""
    from saml_glovebox.postgres import PostgresReplayGuard

    _, connection = postgres_guard_factory
    with open(POSTGRES_SQL, encoding="utf-8") as file:
        grants = [line[5:] for line in file if line.startswith("--   GRANT ")]
    assert len(grants) == 4
    role = "saml_glovebox_test_" + os.urandom(4).hex()
    connection.execute(f"CREATE ROLE {role}")
    try:
        for grant in grants:
            connection.execute(grant.replace("<role>", role))
        with postgres_connection() as limited:
            limited.execute(f"SET ROLE {role}")
            limited.commit()
            guard = PostgresReplayGuard(postgres_namespace(), connection=limited)
            guard.check(POSTGRES_PROCESS_REPLAY)
            guard.lock(POSTGRES_CONTRACT, [postgres_entry()], Deadline.after(5.0))
            assert guard.purge_expired() == 0
            limited.commit()
            connection.execute(f"REVOKE INSERT ON saml_glovebox.replay FROM {role}")
            with pytest.raises(ReplayUnavailable):
                guard.check(POSTGRES_PROCESS_REPLAY)
    finally:
        connection.execute(f"DROP OWNED BY {role}")
        connection.execute(f"DROP ROLE {role}")


@pytest.mark.postgres
@needs_postgres
def test_the_purge_deletes_only_old_entries_of_the_namespace(postgres_guard_factory):
    make_guard, connection = postgres_guard_factory
    namespace = postgres_namespace()
    other = postgres_namespace()
    guard = make_guard(namespace)
    guard.lock(POSTGRES_CONTRACT, [postgres_entry()], Deadline.after(5.0))
    for name, age, count in [
        (namespace, "2 hours", 5),
        # Expired, and in the time of the margin.
        (namespace, "30 minutes", 1),
        (other, "2 hours", 1),
    ]:
        for _ in range(count):
            connection.execute(
                "INSERT INTO saml_glovebox.replay VALUES (%s, %s, now() - %s::interval)",
                (name, os.urandom(32), age),
            )
    assert guard.purge_expired(limit=3) == 3
    assert guard.purge_expired(limit=3) == 2
    assert guard.purge_expired(limit=3) == 0
    assert count_replay_rows(connection, namespace) == 2
    assert count_replay_rows(connection, other) == 1
