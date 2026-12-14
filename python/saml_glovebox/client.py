"""`GloveboxClient`: one Python function with types for each method of saml-glovebox.

The client talks only to an `RpcTransport`. It does not know processes, and it does not
parse XML. A refusal of saml-glovebox becomes an exception with a type. `NoReply` becomes
`GloveboxUnavailable`, and the client does not send the request again: a message that stops a
process must not stop a second one (SPECIFICATION.md, section 4.4).

A result with a member that its model does not have raises `UnexpectedResult`.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any, Optional, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from .models import (
    AssertionInput,
    AuthnRequestCreateParams,
    AuthnRequestDecodeParams,
    AuthnRequestOptions,
    Binding,
    DecodedAuthnRequest,
    Element,
    EncodedMessage,
    EncodedPostMessage,
    EncodedRedirectMessage,
    ErrorData,
    ExtensionName,
    IncomingMessage,
    LogoutRequestCreateParams,
    LogoutRequestVerifyParams,
    LogoutResponseCreateParams,
    LogoutResponseVerifyParams,
    MetadataDescribeParams,
    MetadataDescription,
    NameId,
    PostMessage,
    ProcessInfo,
    ReplayContract,
    ReplayEntry,
    Requirement,
    ResponseCreateParams,
    ResponseVerifyParams,
    Role,
    SelfMetadata,
    Status,
    VerifiedLogoutRequest,
    VerifiedLogoutResponse,
    VerifiedResponse,
)
from .transport import NoReply, RpcError, RpcTransport

ResultModel = TypeVar("ResultModel", bound=BaseModel)


class GloveboxError(Exception):
    """The base class of the errors of the client."""


class GloveboxUnavailable(GloveboxError):
    """Two attempts got no reply: the processes stopped, did not start, or were too slow."""


class ReplayRefused(GloveboxError):
    """The replay guard refused the login: an assertion ID was already reserved."""


class ReplayUnavailable(GloveboxError):
    """The replay guard cannot reserve the entries: it fails closed."""


class ReplayGuard(Protocol):
    """Reserves the replay entries of a verified response, or refuses the login."""

    def lock(self, contract: ReplayContract, entries: Sequence[ReplayEntry]) -> None:
        """Reserves `entries` in one transaction.

        Raises `ReplayRefused` if an entry was already reserved, and
        `ReplayUnavailable` if the guard cannot reserve them.
        """
        ...


class UnexpectedResult(GloveboxError):
    """The result of saml-glovebox does not have the shape of its model."""

    def __init__(self, method: str, detail: str) -> None:
        super().__init__(
            f"{method}: the result does not have the expected shape: {detail}"
        )
        self.method = method


class GloveboxRefusal(GloveboxError):
    """An `error` reply of saml-glovebox.

    `reason` and `detail` come from `error.data`. They are stable words; `message` is text
    for a person and can change. `data` is `error.data` as saml-glovebox sent it.
    """

    def __init__(
        self,
        code: int,
        reason: Optional[str],
        detail: Optional[str],
        message: str,
        data: Any = None,
    ) -> None:
        super().__init__(f"saml-glovebox error {code} {reason}/{detail}: {message}")
        self.code = code
        self.reason = reason
        self.detail = detail
        self.message = message
        self.data = data
        fields = data if isinstance(data, dict) else {}
        self.cause: Optional[str] = _text(fields.get("cause"))
        self.check: Optional[str] = _text(fields.get("check"))
        self.entity: Optional[str] = _text(fields.get("entity"))
        self.path: Optional[str] = _text(fields.get("path"))


class InvalidRequest(GloveboxRefusal):
    """saml-glovebox refused the request itself (-32700 to -32602): an error of the caller."""


class InternalError(GloveboxRefusal):
    """A library of saml-glovebox failed for a cause that is not the message (-32603)."""


class LimitExceeded(GloveboxRefusal):
    """The request, the message or the result is more than a limit (-32001)."""


class MalformedMessage(GloveboxRefusal):
    """The message is not XML, or does not have the SAML shape (-32002)."""


class SignatureRefused(GloveboxRefusal):
    """A necessary signature is missing or not valid (-32003)."""


class MetadataUnusable(GloveboxRefusal):
    """The process cannot use the metadata of the peer (-32004).

    `cause` tells why: only `missing`, `stale` and `expired` are corrected by a new file.
    `no_issuer` and `no_role` are faults of the message, `invalid` and `signature` faults
    of the source, `no_certificate` and `no_endpoint` facts of the metadata. `entity` is
    the peer, and `path` is where the caller writes the file.
    """


class ConditionFailed(GloveboxRefusal):
    """A SAML check failed (-32005). `check` names it."""


class IssuerRefused(GloveboxRefusal):
    """The issuer rules refused the message (-32006)."""


class Unsupported(GloveboxRefusal):
    """A message type, an element or a method that the process does not have (-32007)."""


# The exception class and the reason of each error code of saml-glovebox.
ERRORS: dict[int, tuple[type[GloveboxRefusal], str]] = {
    -32700: (InvalidRequest, "parse_error"),
    -32600: (InvalidRequest, "invalid_request"),
    -32601: (InvalidRequest, "method_not_found"),
    -32602: (InvalidRequest, "invalid_params"),
    -32603: (InternalError, "internal_error"),
    -32001: (LimitExceeded, "limit"),
    -32002: (MalformedMessage, "malformed"),
    -32003: (SignatureRefused, "signature"),
    -32004: (MetadataUnusable, "metadata"),
    -32005: (ConditionFailed, "condition"),
    -32006: (IssuerRefused, "issuer"),
    -32007: (Unsupported, "unsupported"),
}


def _text(value: Any) -> Optional[str]:
    return value if isinstance(value, str) else None


def refusal(error: RpcError) -> GloveboxRefusal:
    """Returns the exception for an `error` reply."""
    cls, reason = ERRORS.get(error.code, (GloveboxRefusal, None))
    detail = None
    if isinstance(error.data, dict):
        try:
            data = ErrorData.model_validate(error.data)
        except ValidationError:
            reason = _text(error.data.get("reason")) or reason
            detail = _text(error.data.get("detail"))
        else:
            reason = data.reason
            detail = data.detail
    return cls(error.code, reason, detail, error.message, error.data)


class GloveboxClient:
    """The methods of saml-glovebox, with types, through one `RpcTransport`.

    `timeout` is the time limit of one method call in seconds. It covers the two
    attempts.
    """

    def __init__(
        self,
        transport: RpcTransport,
        timeout: float = 5.0,
        replay_guard: Optional[ReplayGuard] = None,
    ) -> None:
        self.transport = transport
        self.timeout = timeout
        self.replay_guard = replay_guard

    def call(self, method: str, params: BaseModel | None) -> Any:
        """Calls `method` and returns its result as JSON.

        The members of `params` that are `None` are not sent. A refusal raises a
        `GloveboxRefusal`. No reply raises `GloveboxUnavailable`: the client does not send the
        request again, because a message that stops a process must not stop a second one.
        """
        values = (
            None
            if params is None
            else params.model_dump(mode="json", exclude_none=True, by_alias=True)
        )
        if not values:
            values = None
        try:
            return self.transport.call(method, values, self.timeout)
        except RpcError as e:
            raise refusal(e) from e
        except NoReply as e:
            raise GloveboxUnavailable(f"{method}: no reply: {e}") from e

    def _typed(
        self, method: str, params: BaseModel | None, model: type[ResultModel]
    ) -> ResultModel:
        result = self.call(method, params)
        try:
            return model.model_validate(result)
        except ValidationError as e:
            raise UnexpectedResult(method, str(e)) from e

    def rpc_discover(self) -> dict[str, Any]:
        """Returns the OpenRPC document of the interface of the process."""
        result = self.call("rpc.discover", None)
        if not isinstance(result, dict):
            raise UnexpectedResult("rpc.discover", "not a JSON object")
        return result

    def process_info(self) -> ProcessInfo:
        return self._typed("process.info", None, ProcessInfo)

    def response_verify(
        self,
        *,
        message: PostMessage,
        require: Requirement,
    ) -> VerifiedResponse:
        params = ResponseVerifyParams(message=message, require=require)
        verified = self._typed("response.verify", params, VerifiedResponse)
        if self.replay_guard is not None and verified.replay:
            self.replay_guard.lock(verified.replay_contract, verified.replay)
        return verified

    def authn_request_decode(self, *, message: IncomingMessage) -> DecodedAuthnRequest:
        params = AuthnRequestDecodeParams(message=message)
        return self._typed("authn_request.decode", params, DecodedAuthnRequest)

    def logout_request_verify(
        self, *, message: IncomingMessage, issuer: Optional[str] = None
    ) -> VerifiedLogoutRequest:
        params = LogoutRequestVerifyParams(message=message, issuer=issuer)
        return self._typed("logout_request.verify", params, VerifiedLogoutRequest)

    def logout_response_verify(
        self, *, message: IncomingMessage, request_id: str, issuer: str
    ) -> VerifiedLogoutResponse:
        params = LogoutResponseVerifyParams(
            message=message, request_id=request_id, issuer=issuer
        )
        return self._typed("logout_response.verify", params, VerifiedLogoutResponse)

    def authn_request_create(
        self,
        *,
        idp: str,
        binding: Optional[Binding] = None,
        relay_state: Optional[str] = None,
        options: Optional[AuthnRequestOptions] = None,
    ) -> EncodedPostMessage | EncodedRedirectMessage:
        params = AuthnRequestCreateParams(
            idp=idp, binding=binding, relay_state=relay_state, options=options
        )
        return self._typed("authn_request.create", params, EncodedMessage).root

    def response_create(
        self,
        *,
        sp: str,
        destination: Optional[str] = None,
        in_response_to: Optional[str] = None,
        status: Optional[Status] = None,
        assertions: Optional[Sequence[AssertionInput]] = None,
        extensions: Optional[Sequence[Element]] = None,
    ) -> EncodedPostMessage | EncodedRedirectMessage:
        params = ResponseCreateParams(
            sp=sp,
            destination=destination,
            in_response_to=in_response_to,
            status=status,
            assertions=None if assertions is None else list(assertions),
            extensions=None if extensions is None else list(extensions),
        )
        return self._typed("response.create", params, EncodedMessage).root

    def logout_request_create(
        self,
        *,
        peer: str,
        name_id: NameId,
        session_indexes: Optional[Sequence[str]] = None,
        reason: Optional[str] = None,
        binding: Optional[Binding] = None,
        relay_state: Optional[str] = None,
    ) -> EncodedPostMessage | EncodedRedirectMessage:
        params = LogoutRequestCreateParams(
            peer=peer,
            name_id=name_id,
            session_indexes=None if session_indexes is None else list(session_indexes),
            reason=reason,
            binding=binding,
            relay_state=relay_state,
        )
        return self._typed("logout_request.create", params, EncodedMessage).root

    def logout_response_create(
        self,
        *,
        peer: str,
        in_response_to: str,
        status: Optional[Status] = None,
        binding: Optional[Binding] = None,
        relay_state: Optional[str] = None,
    ) -> EncodedPostMessage | EncodedRedirectMessage:
        params = LogoutResponseCreateParams(
            peer=peer,
            in_response_to=in_response_to,
            status=status,
            binding=binding,
            relay_state=relay_state,
        )
        return self._typed("logout_response.create", params, EncodedMessage).root

    def metadata_describe(
        self,
        *,
        entity: str,
        role: Optional[Role] = None,
        extension_names: Optional[Sequence[ExtensionName]] = None,
    ) -> MetadataDescription:
        params = MetadataDescribeParams(
            entity=entity,
            role=role,
            extension_names=None if extension_names is None else list(extension_names),
        )
        return self._typed("metadata.describe", params, MetadataDescription)

    def metadata_self(self) -> SelfMetadata:
        """Returns the signed metadata of the local entity.

        saml-glovebox has the method only with the setting `self_metadata.valid_for_seconds`.
        """
        return self._typed("metadata.self", None, SelfMetadata)
