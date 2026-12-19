"""Typed JSON-RPC clients for saml-glovebox.

Each role mode of saml-glovebox has its client: `SpClient`, `IdpClient`, `PeersClient`,
`FeedClient` and `PublishClient`. A client has one verb-first Python method for each method
of the allowlist of its mode, and no other (SPECIFICATION.md, section 5).
`ReplayProtectedClient` wraps an `SpClient` with a caller-supplied `ReplayGuard` and
has only the login verification that reserves replay entries.

The clients talk only to an `RpcTransport`. They do not know processes, and they do not
parse XML. A refusal of saml-glovebox becomes an exception with a type. `NoReply` becomes
`GloveboxUnavailable`, except `NoSlot`, which says that no process was started. The client
does not send the request again: a message that stops a process must not stop a second one
(SPECIFICATION.md, section 4.4).

A result with a member that its model does not have raises `UnexpectedResult`.

`timeout` is a best-effort deadline for the whole Python call. `Deadline` carries the
remaining time from the client to the replay guard.

A local parameter or transport failure raises `UsageError`.
"""

from __future__ import annotations

import math
from collections.abc import Callable, Sequence
from time import monotonic
from typing import Any, Generic, Optional, Protocol, TypeVar

from pydantic import BaseModel, ValidationError

from .errors import GloveboxError, TransportError, UsageError
from .models import (
    AssertionInput,
    AuthnRequestCreateParams,
    AuthnRequestDecodeParams,
    AuthnRequestOptions,
    Binding,
    DecodedAuthnRequest,
    DescriptorSignParams,
    DescriptorSignResult,
    Element,
    EncodedMessage,
    EncodedPostMessage,
    EncodedRedirectMessage,
    ErrorData,
    ExtensionName,
    FeedProcessInfo,
    FeedVerifyParams,
    FeedVerifyResult,
    IdpProcessInfo,
    IncomingMessage,
    LogoutRequestCreateParams,
    LogoutRequestVerifyParams,
    LogoutResponseCreateParams,
    LogoutResponseVerifyParams,
    MetadataDescribeParams,
    MetadataDescription,
    NameId,
    PeersProcessInfo,
    PostMessage,
    PublishProcessInfo,
    ReplayContract,
    ReplayEntry,
    Requirement,
    ResponseCreateParams,
    ResponseVerifyParams,
    Role,
    SelfMetadata,
    SpProcessInfo,
    Status,
    VerifiedLogoutRequest,
    VerifiedLogoutResponse,
    VerifiedResponse,
)
from .transport import NoReply, NoSlot, RpcError, RpcTransport

ResultModel = TypeVar("ResultModel", bound=BaseModel)
ParamsModel = TypeVar("ParamsModel", bound=BaseModel)
InfoModel = TypeVar("InfoModel", bound=BaseModel)

# The JSON-RPC interface versions this SDK can parse and use. Interface changes
# are independent of the executable and SDK release versions.
SUPPORTED_INTERFACES: frozenset[str] = frozenset({"1"})


def _positive_timeout(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise UsageError(f"the {name} is not a positive number: {value}")
    if not math.isfinite(value) or value <= 0:
        raise UsageError(f"the {name} is not a positive number: {value}")
    return float(value)


def _problems(error: ValidationError) -> str:
    """Returns the place and the cause of each problem of `error`, with no input value.

    The text of a `ValidationError` has the values that it refuses. They can be the decrypted
    content of a message, and a host writes the text of an exception to its log.
    """
    texts = []
    for problem in error.errors(
        include_url=False, include_context=False, include_input=False
    ):
        place = ".".join(str(part) for part in problem["loc"])
        cause = problem["msg"]
        if problem["type"] == "union_tag_invalid":
            # This message has the tag of the input.
            cause = "the tag is not one of the expected tags"
        texts.append(f"{place}: {cause}" if place else cause)
    return "; ".join(texts)


def _params(model: type[ParamsModel], /, **values: Any) -> ParamsModel:
    try:
        return model(**values)
    except ValidationError as error:
        problems = _problems(error)
    # Not in the `except` block: a traceback also has the text of the exception in
    # `__cause__` or `__context__`.
    raise UsageError(f"{model.__name__}: {problems}")


def _sequence(name: str, values: Any) -> list[Any] | None:
    if values is None:
        return None
    try:
        return list(values)
    except TypeError as error:
        raise UsageError(f"{name} is not a sequence") from error


class Deadline:
    """A monotonic wall-clock deadline for one client operation.

    `Deadline.after(seconds)` creates one. `remaining` is a number of seconds, and `expired`
    is true when it is zero. The deadline is best effort: Python cannot interrupt CPU work
    or a guard that ignores it.
    """

    __slots__ = ("_at",)

    def __init__(self, at: float) -> None:
        self._at = at

    @classmethod
    def after(cls, seconds: float) -> Deadline:
        return cls(monotonic() + _positive_timeout(seconds, "time limit"))

    def remaining(self) -> float:
        """Returns the seconds left, or 0 when the deadline has passed."""
        return max(0.0, self._at - monotonic())

    def expired(self) -> bool:
        """Returns whether the deadline has passed."""
        return self._at <= monotonic()


class GloveboxUnavailable(GloveboxError):
    """No reply came: the process stopped, did not start, or was too slow.

    This does not mean the request was not sent. Do not send the same message again.
    `NoSlot` separately means that no slot was free and no process was started.
    """


class ReplayRefused(GloveboxError):
    """The replay guard refused the login: an assertion ID was already reserved."""


class ReplayUnavailable(GloveboxError):
    """The replay guard cannot reserve the entries: it fails closed."""


class ReplayGuard(Protocol):
    """Reserves the replay entries of a verified response, or refuses the login.

    `saml_glovebox.postgres.PostgresReplayGuard` is the implementation for PostgreSQL. A caller
    with another persistence layer supplies its own.
    """

    def lock(
        self,
        contract: ReplayContract,
        entries: Sequence[ReplayEntry],
        deadline: Deadline,
    ) -> None:
        """Reserves `entries` in one transaction.

        `deadline` is the deadline of the login verification. Use `deadline.remaining()` for
        the persistence-layer timeout, for example PostgreSQL `statement_timeout`. Do not
        ignore it: the SDK cannot interrupt this call.

        Returns `None` only after it reserved every entry. Raises `ReplayRefused` if an entry
        was already reserved, and `ReplayUnavailable` if the guard cannot reserve them or the
        deadline passes. `ReplayProtectedClient` refuses the login for each exception, and for
        each other return value: for example `False`, or the coroutine of an `async` method.
        """
        ...


class UnexpectedResult(GloveboxError):
    """The result of saml-glovebox does not have the shape of its model."""

    def __init__(self, method: str, detail: str) -> None:
        super().__init__(
            f"{method}: the result does not have the expected shape: {detail}"
        )
        self.method = method


class InterfaceMismatch(GloveboxError):
    """The executable reports a JSON-RPC interface this SDK does not support."""

    def __init__(self, actual: str, supported: frozenset[str]) -> None:
        expected = ", ".join(sorted(supported))
        super().__init__(
            f"saml-glovebox interface {actual} is not supported; "
            f"this SDK supports {expected}"
        )
        self.actual = actual
        self.supported = supported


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
    `no_role` is a fault of the message, `invalid` and `signature` faults of the source,
    `no_certificate` and `no_endpoint` facts of the metadata. `entity` is the peer, and `path` is where the caller writes the file.
    """


class ConditionFailed(GloveboxRefusal):
    """A SAML check failed (-32005). `check` names it."""


class IssuerRefused(GloveboxRefusal):
    """The issuer rules refused the message (-32006)."""


class Unsupported(GloveboxRefusal):
    """A message type, an element or a method that the process does not have (-32007)."""


class LoginFailed(GloveboxRefusal):
    """The response is good and its status is not success (-32008): no login.

    The identity provider reports a failure. `signed` is true if a verified signature
    covers the root of the response; `status` is then its status (`code`, `sub_codes` and
    the optional `message`). With `signed` false, `status` is None: an attacker can write
    the status of a root with no signature.
    """

    def __init__(
        self,
        code: int,
        reason: Optional[str],
        detail: Optional[str],
        message: str,
        data: Any = None,
    ) -> None:
        super().__init__(code, reason, detail, message, data)
        fields = data if isinstance(data, dict) else {}
        self.signed: bool = fields.get("signed") is True
        status = fields.get("status")
        self.status: Optional[dict[str, Any]] = (
            status if self.signed and isinstance(status, dict) else None
        )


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
    -32008: (LoginFailed, "status"),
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


def _check_interface(result: Any) -> None:
    """Examines `interface` of a `process.describe` result, and no other member.

    A process with another interface can have a result of another shape, so this comes
    before the model.
    """
    interface = result.get("interface") if isinstance(result, dict) else None
    if not isinstance(interface, str):
        raise UnexpectedResult("process.describe", "interface: not a text")
    if interface not in SUPPORTED_INTERFACES:
        raise InterfaceMismatch(interface, SUPPORTED_INTERFACES)


class RoleClient(Generic[InfoModel]):
    """The base of the clients of the five role modes: the methods that each mode has.

    Use the client of the mode of the process: `SpClient`, `IdpClient`, `PeersClient`,
    `FeedClient` or `PublishClient`. The Python method names are verb-first, as Python
    names are; each docstring names the RPC method.

    `timeout` is the best-effort wall-clock deadline of one Python call in seconds. It covers
    the wait for a slot, the process, validation and, for `ReplayProtectedClient`, the replay
    guard. `NoSlot` means the wait for a slot ended before a process started.

    The first call of a client, if it is not `get_process_info`, also reads
    `process.describe` and raises `InterfaceMismatch` for an executable that this SDK does
    not support. The request itself is then not sent. Keep the client for all calls.
    """

    # The shape of `process.describe` in the mode of the client.
    _info_model: type[InfoModel]

    def __init__(
        self,
        transport: RpcTransport,
        timeout: float = 5.0,
    ) -> None:
        timeout = _positive_timeout(timeout, "time limit")
        self.transport = transport
        self.timeout = timeout
        # True after the process reported an interface that this SDK supports.
        self._interface_checked = False

    def _call(
        self,
        method: str,
        params: BaseModel | None,
        deadline: Deadline,
        validate: Callable[[Any], Any] | None = None,
    ) -> Any:
        """Calls `method` and returns its result as JSON.

        The members of `params` that are `None` are not sent. A refusal raises a
        `GloveboxRefusal`. No reply raises `GloveboxUnavailable`: the client does not send the
        request again, because a message that stops a process must not stop a second one.
        `NoSlot` means that the wait for a slot ended and no process was started.
        A value that cannot be sent raises `UsageError`, and a failure of the operating system
        raises `TransportError`.

        `validate` is passed to the transport, which calls it while it still holds its
        resources (for example a slot).

        This is the raw path. It does not validate the result and does not reserve replay
        entries.
        """
        remaining = deadline.remaining()
        if remaining <= 0:
            raise GloveboxUnavailable(
                f"{method}: the time limit is over before the call"
            )
        try:
            values = (
                None
                if params is None
                else params.model_dump(mode="json", exclude_none=True, by_alias=True)
            )
            if params is not None:
                for name, field in type(params).model_fields.items():
                    if field.is_required() and getattr(params, name) is None:
                        values[name] = None
            if not values:
                values = None
            result = self.transport.call(method, values, remaining, validate=validate)
        except NoSlot:
            raise
        except RpcError as e:
            raise refusal(e) from e
        except NoReply as e:
            raise GloveboxUnavailable(f"{method}: no reply: {e}") from e
        except OSError as e:
            raise TransportError(f"{method}: {e}") from e
        except (TypeError, ValueError) as e:
            raise UsageError(f"{method}: {e}") from e
        if deadline.expired():
            raise GloveboxUnavailable(
                f"{method}: the time limit is over after the reply"
            )
        return result

    def _typed(
        self,
        method: str,
        params: BaseModel | None,
        model: type[ResultModel],
        deadline: Deadline,
    ) -> ResultModel:
        describes = method == "process.describe"
        if not describes and not self._interface_checked:
            self._call("process.describe", None, deadline, _check_interface)
            self._interface_checked = True

        def validate(result: Any) -> ResultModel:
            if describes:
                _check_interface(result)
            typed = None
            problems = ""
            try:
                typed = model.model_validate(result)
            except ValidationError as e:
                problems = _problems(e)
            if typed is None:
                # Not in the `except` block, as in `_params`.
                raise UnexpectedResult(method, problems)
            if deadline.expired():
                raise GloveboxUnavailable(
                    f"{method}: the time limit is over after validation"
                )
            return typed

        return self._call(method, params, deadline, validate)

    def discover_rpc(self) -> dict[str, Any]:
        """Returns the OpenRPC document of the interface of the process (`rpc.discover`)."""
        deadline = Deadline.after(self.timeout)

        def validate(result: Any) -> dict[str, Any]:
            if not isinstance(result, dict):
                raise UnexpectedResult("rpc.discover", "not a JSON object")
            return result

        return self._call("rpc.discover", None, deadline, validate)

    def get_process_info(self) -> InfoModel:
        """Returns the facts and settings of the process (`process.describe`).

        The result has the shape of the mode of this client. A process of another mode
        raises `UnexpectedResult`: call this method at start to find a wrong command.
        An executable whose JSON-RPC `interface` is not in `SUPPORTED_INTERFACES`
        raises `InterfaceMismatch`.
        """
        deadline = Deadline.after(self.timeout)
        info = self._typed("process.describe", None, self._info_model, deadline)
        self._interface_checked = True
        return info


class EntityClient(RoleClient[InfoModel]):
    """The base of `SpClient` and `IdpClient`: the methods of a local entity with its keys."""

    def verify_logout_request(
        self, *, message: IncomingMessage
    ) -> VerifiedLogoutRequest:
        """Verifies a logout request (`logout_request.verify`).

        The method takes no expected issuer. The result gives the verified issuer: end a
        session only if the issuer, the name ID and the session index match it.
        """
        deadline = Deadline.after(self.timeout)
        params = _params(LogoutRequestVerifyParams, message=message)
        return self._typed(
            "logout_request.verify", params, VerifiedLogoutRequest, deadline
        )

    def verify_logout_response(
        self, *, message: IncomingMessage, request_id: str, issuer: str
    ) -> VerifiedLogoutResponse:
        """Verifies a logout response (`logout_response.verify`)."""
        deadline = Deadline.after(self.timeout)
        params = _params(
            LogoutResponseVerifyParams,
            message=message,
            request_id=request_id,
            issuer=issuer,
        )
        return self._typed(
            "logout_response.verify", params, VerifiedLogoutResponse, deadline
        )

    def create_logout_request(
        self,
        *,
        peer: str,
        name_id: NameId,
        session_indexes: Optional[Sequence[str]] = None,
        reason: Optional[str] = None,
        binding: Optional[Binding] = None,
        relay_state: Optional[str] = None,
    ) -> EncodedPostMessage | EncodedRedirectMessage:
        """Creates a logout request (`logout_request.create`)."""
        deadline = Deadline.after(self.timeout)
        params = _params(
            LogoutRequestCreateParams,
            peer=peer,
            name_id=name_id,
            session_indexes=_sequence("session_indexes", session_indexes),
            reason=reason,
            binding=binding,
            relay_state=relay_state,
        )
        return self._typed(
            "logout_request.create", params, EncodedMessage, deadline
        ).root

    def create_logout_response(
        self,
        *,
        peer: str,
        in_response_to: str,
        status: Optional[Status] = None,
        binding: Optional[Binding] = None,
        relay_state: Optional[str] = None,
    ) -> EncodedPostMessage | EncodedRedirectMessage:
        """Creates a logout response (`logout_response.create`)."""
        deadline = Deadline.after(self.timeout)
        params = _params(
            LogoutResponseCreateParams,
            peer=peer,
            in_response_to=in_response_to,
            status=status,
            binding=binding,
            relay_state=relay_state,
        )
        return self._typed(
            "logout_response.create", params, EncodedMessage, deadline
        ).root

    def describe_metadata(
        self,
        *,
        entity: str,
        role: Optional[Role] = None,
        extension_names: Optional[Sequence[ExtensionName]] = None,
    ) -> MetadataDescription:
        """Describes the metadata of a peer for one role (`metadata.describe`).

        Without `role`, it is the role opposite to the local entity.
        """
        deadline = Deadline.after(self.timeout)
        params = _params(
            MetadataDescribeParams,
            entity=entity,
            role=role,
            extension_names=_sequence("extension_names", extension_names),
        )
        return self._typed("metadata.describe", params, MetadataDescription, deadline)

    def get_self_metadata(self) -> SelfMetadata:
        """Returns the signed metadata of the local entity (`metadata.sign`).

        saml-glovebox has the method only with the setting `self_metadata.valid_for_seconds`.
        """
        deadline = Deadline.after(self.timeout)
        return self._typed("metadata.sign", None, SelfMetadata, deadline)


class SpClient(EntityClient[SpProcessInfo]):
    """The client of `saml-glovebox sp jsonrpc`: the local service provider.

    `verify_response` does not reserve replay entries: use
    `ReplayProtectedClient.verify_login_response` to accept a login.
    """

    _info_model = SpProcessInfo

    def create_authn_request(
        self,
        *,
        idp: str,
        binding: Optional[Binding] = None,
        relay_state: Optional[str] = None,
        options: Optional[AuthnRequestOptions] = None,
    ) -> EncodedPostMessage | EncodedRedirectMessage:
        """Creates an authentication request (`authn_request.create`)."""
        deadline = Deadline.after(self.timeout)
        params = _params(
            AuthnRequestCreateParams,
            idp=idp,
            binding=binding,
            relay_state=relay_state,
            options=options,
        )
        return self._typed(
            "authn_request.create", params, EncodedMessage, deadline
        ).root

    def _verify_response(
        self,
        *,
        message: PostMessage,
        require: Requirement,
        deadline: Deadline,
    ) -> VerifiedResponse:
        params = _params(ResponseVerifyParams, message=message, require=require)
        return self._typed("response.verify", params, VerifiedResponse, deadline)

    def verify_response(
        self,
        *,
        message: PostMessage,
        require: Requirement,
    ) -> VerifiedResponse:
        """Verifies a response (`response.verify`).

        This method does **not** reserve replay entries. To accept a login, use
        `ReplayProtectedClient.verify_login_response`.
        """
        deadline = Deadline.after(self.timeout)
        return self._verify_response(
            message=message, require=require, deadline=deadline
        )


class IdpClient(EntityClient[IdpProcessInfo]):
    """The client of `saml-glovebox idp jsonrpc`: the local identity provider."""

    _info_model = IdpProcessInfo

    def decode_authn_request(self, *, message: IncomingMessage) -> DecodedAuthnRequest:
        """Decodes an authentication request (`authn_request.decode`)."""
        deadline = Deadline.after(self.timeout)
        params = _params(AuthnRequestDecodeParams, message=message)
        return self._typed(
            "authn_request.decode", params, DecodedAuthnRequest, deadline
        )

    def create_response(
        self,
        *,
        sp: str,
        destination: Optional[str] = None,
        in_response_to: Optional[str] = None,
        status: Optional[Status] = None,
        assertions: Optional[Sequence[AssertionInput]] = None,
        extensions: Optional[Sequence[Element]] = None,
    ) -> EncodedPostMessage | EncodedRedirectMessage:
        """Creates a response (`response.create`)."""
        deadline = Deadline.after(self.timeout)
        params = _params(
            ResponseCreateParams,
            sp=sp,
            destination=destination,
            in_response_to=in_response_to,
            status=status,
            assertions=_sequence("assertions", assertions),
            extensions=_sequence("extensions", extensions),
        )
        return self._typed("response.create", params, EncodedMessage, deadline).root


class PeersClient(RoleClient[PeersProcessInfo]):
    """The client of `saml-glovebox peers jsonrpc`: peer metadata lookup, with no private key."""

    _info_model = PeersProcessInfo

    def describe_metadata(
        self,
        *,
        entity: str,
        role: Role,
        extension_names: Optional[Sequence[ExtensionName]] = None,
    ) -> MetadataDescription:
        """Describes the metadata of a peer for one role (`metadata.describe`).

        `role` is necessary: the process has no local entity that gives it.
        """
        if role is None:
            raise UsageError("metadata.describe needs a role in the peers mode")
        deadline = Deadline.after(self.timeout)
        params = _params(
            MetadataDescribeParams,
            entity=entity,
            role=role,
            extension_names=_sequence("extension_names", extension_names),
        )
        return self._typed("metadata.describe", params, MetadataDescription, deadline)


class FeedClient(RoleClient[FeedProcessInfo]):
    """The client of `saml-glovebox feed jsonrpc`: feed verification, with no private key."""

    _info_model = FeedProcessInfo

    def verify_feed(
        self,
        *,
        version: int,
        url: str,
        input: str,
    ) -> FeedVerifyResult:
        """Verifies one feed body of the feed input folder and writes its bundle to the
        store (`feed.verify`).

        `url` names a feed source of the setting `feed.sources`, which gives its trust;
        `input` is the name of the body inside the setting `feed.input_dir`.
        """
        deadline = Deadline.after(self.timeout)
        params = _params(FeedVerifyParams, version=version, url=url, input=input)
        return self._typed("feed.verify", params, FeedVerifyResult, deadline)


class PublishClient(RoleClient[PublishProcessInfo]):
    """The client of `saml-glovebox publish jsonrpc`: descriptor signing with the publisher key."""

    _info_model = PublishProcessInfo

    def sign_descriptor(
        self,
        *,
        version: int,
        body_sha256: str,
        verify_key: str,
        descriptor_sha256: str,
        now: str,
        publication_id: Optional[str] = None,
        creation_instant: Optional[str] = None,
    ) -> DescriptorSignResult:
        """Changes and signs one descriptor of a feed bundle of the store
        (`descriptor.sign`).

        The publisher key, the store and the publisher policy are settings of the process.
        `publication_id` and `creation_instant` are necessary exactly when the process has
        the setting `mdrpi.publisher`.
        """
        deadline = Deadline.after(self.timeout)
        params = _params(
            DescriptorSignParams,
            version=version,
            body_sha256=body_sha256,
            verify_key=verify_key,
            descriptor_sha256=descriptor_sha256,
            now=now,
            publication_id=publication_id,
            creation_instant=creation_instant,
        )
        return self._typed("descriptor.sign", params, DescriptorSignResult, deadline)


class ReplayProtectedResponse(VerifiedResponse):
    """The result of `ReplayProtectedClient.verify_login_response`.

    Only `ReplayProtectedClient.verify_login_response` returns this type. If the response
    has replay entries, the guard reserved them before the value was returned.
    """


class ReplayProtectedClient:
    """Reserves replay entries when a response is accepted as a login.

    This client is opt-in because the guard needs a persistence layer that the SDK does not
    provide. It exposes only `verify_login_response`; use the wrapped `SpClient` for
    every other method. `SpClient.verify_response` does not reserve replay entries.

    One deadline covers the verification and the replay guard. The guard must use the
    remaining time for its persistence-layer timeout.
    """

    def __init__(self, client: SpClient, replay_guard: ReplayGuard) -> None:
        self._client = client
        self._replay_guard = replay_guard

    def verify_login_response(
        self,
        *,
        message: PostMessage,
        require: Requirement,
    ) -> ReplayProtectedResponse:
        """Verifies a response and reserves its replay entries (`response.verify`).

        The guard reserves each entry before this method returns. The guard raises
        `ReplayRefused` or `ReplayUnavailable` when it cannot, and then no response is
        returned. The deadline of the client covers the verification and the guard.
        """
        deadline = Deadline.after(self._client.timeout)
        verified = self._client._verify_response(
            message=message, require=require, deadline=deadline
        )
        if verified.replay:
            if deadline.expired():
                raise ReplayUnavailable("no time left to reserve replay entries")
            answer: Any = self._replay_guard.lock(
                verified.replay_contract, verified.replay, deadline
            )
            if answer is not None:
                raise ReplayUnavailable(
                    "the replay guard did not return None but a value of the type"
                    f" {type(answer).__name__}"
                )
            if deadline.expired():
                raise ReplayUnavailable("the replay guard returned after the deadline")
        # `verify_response` validated the fields; only the type changes here.
        return ReplayProtectedResponse.model_construct(**verified.__dict__)
