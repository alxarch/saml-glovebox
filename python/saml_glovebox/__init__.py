"""The Python SDK of saml-glovebox: the client of its JSON-RPC interface.

`transport` sends JSON-RPC requests to saml-glovebox processes, `client` has one typed function for
each method of saml-glovebox, and `models` has the parameters and the results as Python types.
"""

from .client import (
    ConditionFailed,
    Deadline,
    GloveboxClient,
    GloveboxError,
    GloveboxRefusal,
    GloveboxUnavailable,
    InternalError,
    InvalidRequest,
    IssuerRefused,
    LimitExceeded,
    MalformedMessage,
    MetadataUnusable,
    ReplayGuard,
    ReplayProtectedClient,
    ReplayProtectedResponse,
    ReplayRefused,
    ReplayUnavailable,
    SignatureRefused,
    UnexpectedResult,
    Unsupported,
    UsageError,
)
from .transport import NoReply, NoSlot, ProcessTransport, RpcError, RpcTransport

__all__ = [
    "ConditionFailed",
    "Deadline",
    "InternalError",
    "InvalidRequest",
    "IssuerRefused",
    "LimitExceeded",
    "MalformedMessage",
    "MetadataUnusable",
    "NoReply",
    "NoSlot",
    "ProcessTransport",
    "ReplayGuard",
    "ReplayProtectedClient",
    "ReplayProtectedResponse",
    "ReplayRefused",
    "ReplayUnavailable",
    "RpcError",
    "RpcTransport",
    "GloveboxClient",
    "GloveboxError",
    "GloveboxRefusal",
    "GloveboxUnavailable",
    "SignatureRefused",
    "UnexpectedResult",
    "Unsupported",
    "UsageError",
]
