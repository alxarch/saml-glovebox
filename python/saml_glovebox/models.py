"""The parameters and the results of the saml-glovebox methods as Python types.

The schemas are in `openrpc.json`. A field has the name of its JSON member.
An optional member is `None` when the JSON has no such member. A schema with
`additionalProperties: false` is a model that refuses other members. Thus a result with a
member that the model does not have, also from a newer saml-glovebox, raises an error and is not
used. Text values such as times and entity IDs stay `str`, as saml-glovebox gives them: the
caller sends some of them back, for example `force_authn_since`. `datetime.fromisoformat`
reads a time.

The models are strict: a value must have the JSON type of its member, so `"12"` and `12.0`
are not integers. They are also frozen: a member cannot get another value. `model_copy` with
`update` makes a changed copy, and does not examine it.
"""

from __future__ import annotations

from typing import Annotated, Any, Literal, Optional, Union

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    RootModel,
    ValidationError,
    ValidationInfo,
    field_validator,
)


def problems_of(error: ValidationError) -> str:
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


# Fixed word lists of the interface.
Role = Literal["idp", "sp"]
ProfileName = Literal["web_sso", "saml2int", "eidas"]
Binding = Literal["post", "redirect"]
FormField = Literal["SAMLRequest", "SAMLResponse"]
CoveredBy = Literal["own_signature", "response_signature", "enclosing_assertion"]
Comparison = Literal["exact", "minimum", "maximum", "better"]
EndpointKind = Literal[
    "assertion_consumer_service", "single_sign_on_service", "single_logout_service"
]
RemovedReason = Literal[
    "not_verified",
    "wrong_reference",
    "no_id",
    "two_signatures",
    "not_permitted",
    "not_signed",
]
# Why the process cannot use the metadata of a peer (`cause` of an error).
MetadataCause = Literal[
    "missing",
    "stale",
    "expired",
    "invalid",
    "signature",
    "no_role",
    "no_certificate",
    "no_endpoint",
]
# The SAML check that failed (`check` of an error).
ConditionCheck = Literal[
    "version",
    "destination",
    "in_response_to",
    "time",
    "audience",
    "subject_confirmation",
    "authn_statement",
    "assertion_consumer_service",
    "unknown_condition",
    "name_id_policy",
    "authn_context",
    "required_attribute",
    "profile",
    "valid_until",
    "id",
    "restrictions",
    "session_index",
]


class Closed(BaseModel):
    """A JSON object with `additionalProperties: false`."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


# The shared shapes (components/schemas).


class ElementAttribute(Closed):
    # "" for no namespace, as for an element.
    namespace: str
    name: str
    value: str


class Element(Closed):
    """An XML element that saml-glovebox does not interpret: a name, attributes and children."""

    namespace: str
    name: str
    attributes: Optional[list[ElementAttribute]] = None
    children: Optional[list[Union[str, Element]]] = None


class NameId(Closed):
    value: str
    format: Optional[str] = None
    name_qualifier: Optional[str] = None
    sp_name_qualifier: Optional[str] = None
    sp_provided_id: Optional[str] = None


class QualifiedName(Closed):
    namespace: str
    name: str


class TypedValue(Closed):
    """An attribute value with an `xsi:type`."""

    type: QualifiedName
    text: str


class NameIdValue(Closed):
    """An attribute value that is a name ID."""

    name_id: NameId


class ElementValue(Closed):
    """An attribute value that is an XML element."""

    element: Element


# A text, `None` for `xsi:nil`, or one of the three objects.
AttributeValue = Union[str, None, TypedValue, NameIdValue, ElementValue]


class Attribute(Closed):
    name: str
    name_format: Optional[str] = None
    friendly_name: Optional[str] = None
    values: list[AttributeValue]


class Status(Closed):
    code: str
    sub_codes: Optional[list[str]] = None
    message: Optional[str] = None
    detail: Optional[list[Element]] = None


class SubjectConfirmation(Closed):
    method: str
    recipient: Optional[str] = None
    not_on_or_after: Optional[str] = None
    not_before: Optional[str] = None
    in_response_to: Optional[str] = None
    address: Optional[str] = None


class ProxyRestriction(Closed):
    count: Optional[int] = None
    audiences: Optional[list[str]] = None


class Conditions(Closed):
    not_before: Optional[str] = None
    not_on_or_after: Optional[str] = None
    audiences: Optional[list[list[str]]] = None
    one_time_use: Optional[bool] = None
    proxy_restriction: Optional[ProxyRestriction] = None


class AuthnContext(Closed):
    class_ref: Optional[str] = None
    decl_ref: Optional[str] = None
    authenticating_authorities: Optional[list[str]] = None


class SubjectLocality(Closed):
    address: Optional[str] = None
    dns_name: Optional[str] = None


class AuthnStatement(Closed):
    authn_instant: str
    session_index: Optional[str] = None
    session_not_on_or_after: Optional[str] = None
    context: Optional[AuthnContext] = None
    subject_locality: Optional[SubjectLocality] = None


class Subject(Closed):
    name_id: Optional[NameId] = None
    # Only the bearer confirmation that passed the checks of saml-glovebox.
    confirmation: Optional[SubjectConfirmation] = None


class Advice(Closed):
    assertion_id_refs: Optional[list[str]] = None
    assertion_uri_refs: Optional[list[str]] = None
    assertions: Optional[list[Assertion]] = None
    elements: Optional[list[Element]] = None


class Assertion(Closed):
    id: str
    issuer: str
    issue_instant: str
    covered_by: CoveredBy
    encrypted: Optional[bool] = None
    subject: Optional[Subject] = None
    conditions: Optional[Conditions] = None
    authn_statements: Optional[list[AuthnStatement]] = None
    attributes: Optional[list[Attribute]] = None
    advice: Optional[Advice] = None
    not_decrypted: Optional[int] = None


class NameIdPolicy(Closed):
    format: Optional[str] = None
    sp_name_qualifier: Optional[str] = None
    allow_create: Optional[bool] = None


class RequestedAuthnContext(Closed):
    comparison: Optional[Comparison] = None
    class_refs: Optional[list[str]] = None
    decl_refs: Optional[list[str]] = None


class RequestedAuthnContextOptions(Closed):
    """The requested context of `authn_request.create`. `maximum` and `better` are not in
    it: `response.verify` has no check of a response for them."""

    comparison: Optional[Literal["exact", "minimum"]] = None
    class_refs: Optional[list[str]] = None
    decl_refs: Optional[list[str]] = None


class IdpEntry(Closed):
    provider_id: str
    name: Optional[str] = None
    loc: Optional[str] = None


class Scoping(Closed):
    proxy_count: Optional[int] = None
    idp_list: Optional[list[IdpEntry]] = None
    requester_ids: Optional[list[str]] = None


class AuthnRequestFields(Closed):
    issuer: str
    id: str
    issue_instant: str
    destination: Optional[str] = None
    extensions: Optional[list[Element]] = None
    relay_state: Optional[str] = None
    force_authn: Optional[bool] = None
    is_passive: Optional[bool] = None
    protocol_binding: Optional[str] = None
    assertion_consumer_service_url: Optional[str] = None
    assertion_consumer_service_index: Optional[int] = None
    attribute_consuming_service_index: Optional[int] = None
    provider_name: Optional[str] = None
    name_id_policy: Optional[NameIdPolicy] = None
    requested_authn_context: Optional[RequestedAuthnContext] = None
    scoping: Optional[Scoping] = None
    subject_name_id: Optional[NameId] = None


class Endpoint(Closed):
    kind: Optional[EndpointKind] = None
    binding: str
    location: str
    response_location: Optional[str] = None
    index: Optional[int] = None
    is_default: Optional[bool] = None


class VerifiedSignature(Closed):
    # The name in Clark notation, `{namespace}local`, or "query" for a redirect query string.
    element: str
    id: Optional[str] = None
    algorithm: str
    digest: Optional[str] = None
    certificate_sha256: str


class RemovedElement(Closed):
    # The name in Clark notation, `{namespace}local`.
    name: str
    id: Optional[str] = None
    reason: RemovedReason


class MetadataUse(Closed):
    """The metadata file that the process used."""

    path: str
    valid_until: Optional[str] = None
    age_seconds: int


class EncodedPostMessage(Closed):
    """A message that saml-glovebox made for HTTP-POST: a form to `destination`."""

    id: str
    issue_instant: str
    binding: Literal["post"]
    destination: str
    form_field: FormField
    encoded: str
    assertion_ids: Optional[list[str]] = None
    encrypted: Optional[bool] = None


class EncodedRedirectMessage(Closed):
    """A message that saml-glovebox made for HTTP-Redirect: `query` added to `destination`."""

    id: str
    issue_instant: str
    binding: Literal["redirect"]
    destination: str
    form_field: FormField
    query: str
    assertion_ids: Optional[list[str]] = None
    encrypted: Optional[bool] = None


class EncodedMessage(RootModel[Union[EncodedPostMessage, EncodedRedirectMessage]]):
    """The result of a create method. `binding` is the tag: `root` is the message of its
    binding, with only its own member."""

    model_config = ConfigDict(strict=True, frozen=True)


class SubjectConfirmationInput(Closed):
    recipient: Optional[str] = None
    lifetime_seconds: Optional[int] = None
    address: Optional[str] = None


class SubjectInput(Closed):
    name_id: NameId
    confirmation: Optional[SubjectConfirmationInput] = None


class ConditionsInput(Closed):
    lifetime_seconds: Optional[int] = None
    not_before_skew_seconds: Optional[int] = None
    audiences: Optional[list[list[str]]] = None
    one_time_use: Optional[bool] = None
    proxy_restriction: Optional[ProxyRestriction] = None


class AuthnStatementInput(Closed):
    authn_instant: str
    session_index: Optional[str] = None
    session_lifetime_seconds: Optional[int] = None
    context: Optional[AuthnContext] = None
    subject_locality: Optional[SubjectLocality] = None


class AssertionInput(Closed):
    """An assertion for `response.create`."""

    subject: SubjectInput
    conditions: Optional[ConditionsInput] = None
    authn_statements: Optional[list[AuthnStatementInput]] = None
    attributes: Optional[list[Attribute]] = None


class KeyCertificate(Closed):
    sha256: str
    certificate: str
    not_after: Optional[str] = None
    has_key: Optional[bool] = None


class ErrorData(BaseModel):
    """The `data` of a saml-glovebox error.

    It accepts other members and other words, so that an error of a newer saml-glovebox is still
    reported. `MetadataCause` and `ConditionCheck` are the words of this interface.
    """

    model_config = ConfigDict(strict=True, frozen=True)

    reason: str
    detail: str
    # The stable ID of the rule of a profile or of the descriptor that caused the error.
    rule: Optional[str] = None
    cause: Optional[Union[MetadataCause, str]] = None
    check: Optional[Union[ConditionCheck, str]] = None
    entity: Optional[str] = None
    path: Optional[str] = None
    # For the reason `status`: see `LoginFailed`.
    signed: Optional[bool] = None
    status: Optional[dict[str, Any]] = None
    not_decrypted: Optional[int] = None


class EidasRequestedAttribute(Closed):
    name: str
    is_required: bool


class EidasRequest(Closed):
    sp_type: Optional[Literal["public", "private"]] = None
    requested_attributes: list[EidasRequestedAttribute]


class AuthnContextRequirement(Closed):
    comparison: Optional[Literal["exact", "minimum"]] = None
    class_refs: list[str]


class AuthnRequestOptions(Closed):
    """The options of `authn_request.create`."""

    force_authn: Optional[bool] = None
    is_passive: Optional[bool] = None
    provider_name: Optional[str] = None
    name_id_policy: Optional[NameIdPolicy] = None
    requested_authn_context: Optional[RequestedAuthnContextOptions] = None
    scoping: Optional[Scoping] = None
    subject_name_id: Optional[NameId] = None
    attribute_consuming_service_index: Optional[int] = None
    assertion_consumer_service_index: Optional[int] = None
    extensions: Optional[list[Element]] = None
    eidas: Optional[EidasRequest] = None


class ResponseFields(Closed):
    """The fields of the `Response` element."""

    id: str
    issuer: Optional[str] = None
    issue_instant: str
    destination: Optional[str] = None
    in_response_to: Optional[str] = None
    status: Status
    extensions: Optional[list[Element]] = None


class ReplayEntry(Closed):
    """One accepted assertion that the gate reserves."""

    replay_key: str
    expires_at_ms: int


class ReplayContract(Closed):
    """How the gate reserves the replay entries."""

    authority: Literal["gate"]
    dialect: Literal["postgres", "redis"]
    contract_version: Literal[1]
    schema_version: Optional[int] = None
    function_version: Optional[int] = None
    script_version: Optional[int] = None
    script_sha256: Optional[str] = None


class VerifiedAssertion(Assertion):
    """An assertion of `response.verify`: it always has `covered_by`."""


class VerifiedResponse(Closed):
    """The result of `response.verify`.

    `signed_response` is present only if the root has a verified signature. The issuer is
    in `signed_response` and in each assertion. `replay` has one entry for each accepted
    assertion; the gate reserves the entries.
    """

    signed_response: Optional[ResponseFields] = None
    assertions: list[VerifiedAssertion]
    replay: list[ReplayEntry]
    replay_contract: ReplayContract
    signatures: list[VerifiedSignature]
    removed: list[RemovedElement]
    metadata: MetadataUse
    not_decrypted: int


class UnsignedAuthnRequest(Closed):
    """The content of an `AuthnRequest` with no verified signature: anyone can write it."""

    issuer: str
    id: str
    issue_instant: str
    destination: Optional[str] = None
    extensions: Optional[list[Element]] = None
    relay_state: Optional[str] = None
    force_authn: Optional[bool] = None
    is_passive: Optional[bool] = None
    protocol_binding: Optional[str] = None
    assertion_consumer_service_url: Optional[str] = None
    assertion_consumer_service_index: Optional[int] = None
    attribute_consuming_service_index: Optional[int] = None
    provider_name: Optional[str] = None
    name_id_policy: Optional[NameIdPolicy] = None
    requested_authn_context: Optional[RequestedAuthnContext] = None
    scoping: Optional[Scoping] = None


class DecodedAuthnRequest(Closed):
    """The result of `authn_request.decode`.

    The content is in `signed_request` only if the request has a verified signature, and
    else in `unsigned_request`: anyone can write that one. `response_endpoint` is from the
    metadata of the issuer of the request.
    """

    signed_request: Optional[AuthnRequestFields] = None
    unsigned_request: Optional[UnsignedAuthnRequest] = None
    response_endpoint: Endpoint
    signatures: list[VerifiedSignature]
    removed: list[RemovedElement]
    metadata: MetadataUse


class VerifiedLogoutRequest(Closed):
    """The result of `logout_request.verify`.

    Match the session to end by `issuer`, by each field of `name_id` and, if present, by
    one of `session_indexes`: the value of a name ID alone is not sufficient.
    """

    id: str
    issue_instant: str
    issuer: str
    destination: Optional[str] = None
    extensions: Optional[list[Element]] = None
    relay_state: Optional[str] = None
    signatures: list[VerifiedSignature]
    removed: list[RemovedElement]
    metadata: MetadataUse
    name_id: NameId
    session_indexes: Optional[list[str]] = None
    reason: Optional[str] = None
    not_on_or_after: Optional[str] = None


class VerifiedLogoutResponse(Closed):
    """The result of `logout_response.verify`."""

    id: str
    issue_instant: str
    issuer: str
    destination: Optional[str] = None
    extensions: Optional[list[Element]] = None
    relay_state: Optional[str] = None
    signatures: list[VerifiedSignature]
    removed: list[RemovedElement]
    metadata: MetadataUse
    in_response_to: str
    status: Status


class LocalEntity(Closed):
    entity_id: str
    role: Role
    conforms_to: list[ProfileName]
    descriptor_sha256: str
    signing: list[KeyCertificate]
    decryption: list[KeyCertificate]
    retired_keys: Optional[int] = None
    endpoints: list[Endpoint]


class FixedLimits(BaseModel):
    """The limits of each mode. Other members are other limits, by the names of the
    settings."""

    model_config = ConfigDict(extra="allow", strict=True, frozen=True)

    request_bytes: int
    response_bytes: int
    namespace_uri_bytes: int
    namespace_prefix_bytes: int
    inclusive_prefixes: int


class FeedLimits(FixedLimits):
    """The limits of the feed mode: also the bytes of a feed body."""

    feed_bytes: int


class PublishLimits(FixedLimits):
    """The limits of the publish mode: also the bytes of a stored descriptor and those of
    the parser."""

    metadata_bytes: int
    elements: int
    attributes: int
    namespaces: int


class PeersLimits(PublishLimits):
    """The limits of the peers mode: also the certificates of a metadata file."""

    certificates: int


class Limits(PeersLimits):
    """The limits of the sp and idp modes: also those of a SAML message."""

    message_bytes: int
    signatures: int
    nested_levels: int
    encrypted_in_child: int


class VerificationPolicy(Closed):
    signature: Literal["descriptor", "response", "assertions"]


class ResponsePolicy(Closed):
    signing: Literal["both", "assertions"]
    encryption: Literal["required", "if_supported", "never"]
    encryption_algorithm: Literal[
        "aes256-gcm", "aes128-gcm", "aes256-cbc", "aes128-cbc"
    ]


class DecryptionPolicy(Closed):
    signed_only: bool


class IdpChecksPolicy(Closed):
    """The checks of the incoming requests of an identity provider."""

    enforce_destination_when_signed: bool
    clock_skew_seconds: int
    max_message_age_seconds: int


class SpChecksPolicy(IdpChecksPolicy):
    """The checks of a service provider: also those of `response.verify`."""

    allow_unsolicited: bool
    enforce_audience: bool
    enforce_authn_statement: bool


class SpPolicyInfo(Closed):
    """The policy of the sp mode: the verification of a response and its checks."""

    verification: VerificationPolicy
    decryption: DecryptionPolicy
    checks: SpChecksPolicy


class IdpPolicyInfo(Closed):
    """The policy of the idp mode: the responses that the process builds."""

    response: ResponsePolicy
    decryption: DecryptionPolicy
    checks: IdpChecksPolicy


# The words of the signature and digest algorithms, also in the descriptor.
DigestMethod = Literal["sha1", "sha224", "sha256", "sha384", "sha512"]
SigningMethodName = Literal[
    "rsa-sha1",
    "rsa-sha224",
    "rsa-sha256",
    "rsa-sha384",
    "rsa-sha512",
    "rsa-pss-sha256",
    "rsa-pss-sha384",
    "rsa-pss-sha512",
    "ecdsa-sha1",
    "ecdsa-sha224",
    "ecdsa-sha256",
    "ecdsa-sha384",
    "ecdsa-sha512",
]
ContentEncryptionMethod = Literal[
    "aes128-cbc",
    "aes192-cbc",
    "aes256-cbc",
    "aes128-gcm",
    "aes192-gcm",
    "aes256-gcm",
    "tripledes-cbc",
]
KeyTransportWord = Literal["rsa-oaep-mgf1p", "rsa-oaep", "rsa-1_5", "ecdh-es"]


class ProfileInfo(Closed):
    default: Literal["web_sso", "saml2int", "eidas"]
    peers: dict[str, Literal["web_sso", "saml2int", "eidas"]]
    rules: dict[str, list[str]]


class RestrictionLists(Closed):
    """The algorithms that the settings permit for the incoming messages of a peer, in
    addition to the rules of its profile. An absent list does not restrict."""

    signature_algorithms: Optional[list[SigningMethodName]] = None
    digest_algorithms: Optional[list[DigestMethod]] = None
    encryption_algorithms: Optional[list[ContentEncryptionMethod]] = None
    key_transport_algorithms: Optional[list[KeyTransportWord]] = None


class SpRestrictions(RestrictionLists):
    """The rules for the messages of a peer in the sp mode. An absent rule does not
    restrict."""

    signature_policy: Optional[Literal["response", "assertions", "both"]] = None
    """The signatures that a response must have, in addition to the policy of the descriptor
    and of `verification.signature_policy`."""
    require: Optional[list[Literal["encrypted_assertions", "solicited_responses"]]] = (
        None
    )
    """The properties that a message must have. `encrypted_assertions`: a response with an
    assertion that is not encrypted is refused. `solicited_responses`: an unsolicited response
    is refused, also when `checks.allow_unsolicited` is true."""


class IdpRestrictions(RestrictionLists):
    """The rules for the messages of a peer in the idp mode. An absent rule does not
    restrict."""

    require: Optional[list[Literal["signed_authn_requests"]]] = None
    """The properties that a message must have. `signed_authn_requests`: an AuthnRequest with
    no signature is refused, also when the metadata of the peer does not have
    `AuthnRequestsSigned`."""


class SpRestrictionsInfo(Closed):
    """The setting `restrictions` of the sp mode: the default and each named peer."""

    default: SpRestrictions
    peers: dict[str, SpRestrictions]


class IdpRestrictionsInfo(Closed):
    """The setting `restrictions` of the idp mode: the default and each named peer."""

    default: IdpRestrictions
    peers: dict[str, IdpRestrictions]


class ProcessReplay(Closed):
    """The replay interlock of the gate at start."""

    mode: Literal["report"]
    authority: Literal["gate"]
    dialect: Literal["postgres", "redis"]
    contract_version: Literal[1]
    schema_version: Optional[int] = None
    function_version: Optional[int] = None
    script_version: Optional[int] = None
    script_sha256: Optional[str] = None


class ProcessSandbox(Closed):
    """The restrictions that the process put on itself before the first request: the
    option `--sandbox`."""

    system_calls: bool
    """True if a seccomp filter is on the process: no socket, no new process, and only the
    system calls of the mode."""
    files: bool
    """True if the two Landlock restrictions are on the process: of the start, before the
    settings file is read, and of the requests, where it can open only the files beneath
    the folders of its mode. False with `--sandbox syscalls` and `--sandbox off`."""


class EntityProcessInfo(Closed):
    """The members of `process.describe` in the sp and idp modes."""

    name: str
    version: str
    interface: str
    libraries: dict[str, str]
    limits: Limits
    sandbox: ProcessSandbox
    entity: LocalEntity
    metadata_dir: str
    metadata_max_age_seconds: int
    metadata_trust: Literal["signed", "source"]
    metadata_trust_certificates: int
    metadata_signature_algorithms: Optional[list[SigningMethodName]] = None
    metadata_digest_algorithms: Optional[list[DigestMethod]] = None
    replay: ProcessReplay
    profile: ProfileInfo
    methods: list[str]


class SpProcessInfo(EntityProcessInfo):
    """The result of `process.describe` in the sp mode."""

    mode: Literal["sp"]
    policy: SpPolicyInfo
    restrictions: SpRestrictionsInfo


class IdpProcessInfo(EntityProcessInfo):
    """The result of `process.describe` in the idp mode."""

    mode: Literal["idp"]
    policy: IdpPolicyInfo
    restrictions: IdpRestrictionsInfo


class PeersProcessInfo(Closed):
    """The result of `process.describe` in the peers mode."""

    name: str
    version: str
    interface: str
    mode: Literal["peers"]
    libraries: dict[str, str]
    limits: PeersLimits
    sandbox: ProcessSandbox
    metadata_dir: str
    metadata_max_age_seconds: int
    metadata_trust: Literal["signed", "source"]
    metadata_trust_certificates: int
    metadata_signature_algorithms: Optional[list[SigningMethodName]] = None
    metadata_digest_algorithms: Optional[list[DigestMethod]] = None
    profile: ProfileInfo
    methods: list[str]


class FeedCertificateInfo(Closed):
    """One pinned certificate of a feed source. The process does not check its dates:
    a host can alert on `not_after`."""

    sha256: str
    not_after: str


class FeedSourceInfo(Closed):
    """One feed source of the setting `feed.sources`."""

    url: str
    mode: Literal["signature", "configured"]
    certificate_sha256: list[str]
    certificates: list[FeedCertificateInfo]
    require_valid_until: bool


class FeedProcessInfo(Closed):
    """The result of `process.describe` in the feed mode."""

    name: str
    version: str
    interface: str
    mode: Literal["feed"]
    libraries: dict[str, str]
    limits: FeedLimits
    sandbox: ProcessSandbox
    sources: list[FeedSourceInfo]
    input_dir: str
    store_dir: str
    methods: list[str]


class PublishProcessInfo(Closed):
    """The result of `process.describe` in the publish mode."""

    name: str
    version: str
    interface: str
    mode: Literal["publish"]
    libraries: dict[str, str]
    limits: PublishLimits
    sandbox: ProcessSandbox
    publisher: KeyCertificate
    store_dir: str
    mdrpi_publisher: Optional[str] = None
    assets_base_url: Optional[str] = None
    max_validity_seconds: int
    methods: list[str]


class ProcessInfo(
    RootModel[
        Annotated[
            Union[
                SpProcessInfo,
                IdpProcessInfo,
                PeersProcessInfo,
                FeedProcessInfo,
                PublishProcessInfo,
            ],
            Field(discriminator="mode"),
        ]
    ]
):
    """The result of `process.describe`: one shape for each mode, tagged by `mode`, with
    only the context of the mode. `root` is the shape of the mode."""

    model_config = ConfigDict(strict=True, frozen=True)


# metadata.sign.


class SelfMetadata(Closed):
    """The result of `metadata.sign`: the signed metadata of the local entity."""

    xml: str
    valid_until: str
    sha256: str


# metadata.describe.


class ExtensionName(Closed):
    """The name of an element that the caller wants from `md:Extensions`.

    `namespace` is `""` for no namespace.
    """

    namespace: str
    name: str


# The types of the descriptor (`descriptor.schema.json`), with the names of the schemas
# `Descriptor...` of `openrpc.json`. `metadata.describe` gives them.

ContactType = Literal["technical", "support", "administrative", "billing", "other"]


class DescriptorLocalizedText(Closed):
    """A text with its language. `lang` is never empty."""

    lang: str
    text: str


class DescriptorLocalizedUrl(Closed):
    """A URL with its language."""

    lang: str
    url: str


class DescriptorKeywords(Closed):
    lang: str
    words: list[str]


class DescriptorLogo(Closed):
    url: str
    width_pixels: int
    height_pixels: int
    lang: Optional[str] = None


class DescriptorUiInfo(Closed):
    """`mdui:UIInfo` of a role."""

    display_names: Optional[list[DescriptorLocalizedText]] = None
    descriptions: Optional[list[DescriptorLocalizedText]] = None
    keywords: Optional[list[DescriptorKeywords]] = None
    information_urls: Optional[list[DescriptorLocalizedUrl]] = None
    privacy_statement_urls: Optional[list[DescriptorLocalizedUrl]] = None
    logos: Optional[list[DescriptorLogo]] = None


class DescriptorAssertionConsumerService(Closed):
    index: int
    binding: Literal["post"]
    location: str


class DescriptorAssertionConsumerServices(Closed):
    """The assertion consumer services, and the index of the default one."""

    default_index: int
    endpoints: list[DescriptorAssertionConsumerService]


class DescriptorSingleSignOnService(Closed):
    binding: Binding
    location: str


class DescriptorSingleLogoutService(Closed):
    binding: Binding
    location: str
    response_location: Optional[str] = None


class DescriptorXsiType(Closed):
    """The `xsi:type` of a typed attribute value."""

    namespace: Literal["http://www.w3.org/2001/XMLSchema"]
    name: Literal["string", "anyURI"]


class DescriptorTextValue(Closed):
    """An attribute value with no `xsi:type`."""

    type: Literal["text"]
    text: str


class DescriptorTypedTextValue(Closed):
    """An attribute value with an `xsi:type`."""

    type: Literal["typed_text"]
    xsi_type: DescriptorXsiType
    text: str


# `type` is the tag.
DescriptorAttributeValue = Union[DescriptorTextValue, DescriptorTypedTextValue]


class DescriptorAttribute(Closed):
    """A `saml:Attribute` of `mdattr:EntityAttributes`."""

    name: str
    name_format: Optional[str] = None
    friendly_name: Optional[str] = None
    values: list[DescriptorAttributeValue]


class DescriptorAttributeDeclaration(Closed):
    """A `saml:Attribute` of `md:IDPSSODescriptor`."""

    name: str
    name_format: Optional[str] = None
    friendly_name: Optional[str] = None
    values: Optional[list[DescriptorAttributeValue]] = None


class DescriptorRequestedAttribute(Closed):
    name: str
    name_format: Optional[str] = None
    friendly_name: Optional[str] = None
    is_required: bool
    values: Optional[list[DescriptorAttributeValue]] = None


class DescriptorAttributeConsumingService(Closed):
    index: int
    names: list[DescriptorLocalizedText]
    descriptions: Optional[list[DescriptorLocalizedText]] = None
    requested_attributes: list[DescriptorRequestedAttribute]


class DescriptorAttributeConsumingServices(Closed):
    """The attribute consuming services, and the index of the default one."""

    default_index: int
    services: list[DescriptorAttributeConsumingService]


class DescriptorDiscoveryResponse(Closed):
    index: int
    location: str


class DescriptorDiscoveryResponses(Closed):
    default_index: int
    endpoints: list[DescriptorDiscoveryResponse]


class DescriptorSpEidas(Closed):
    node_country: Optional[str] = None
    sp_type: Optional[Literal["public", "private"]] = None


class DescriptorIdpEidas(Closed):
    node_country: str


class DescriptorLiteralScope(Closed):
    match: Literal["literal"]
    value: str


class DescriptorRegexpScope(Closed):
    """A scope that is a regular expression, as the metadata gives it."""

    match: Literal["regexp"]
    pattern: str


# `match` is the tag.
DescriptorScope = Union[DescriptorLiteralScope, DescriptorRegexpScope]


class DescriptorDiscoHints(Closed):
    ip_hints: Optional[list[str]] = None
    domain_hints: Optional[list[str]] = None
    geolocation_hints: Optional[list[str]] = None


class DescriptorEmptyExtension(Closed):
    """An extension element with no content.

    `attributes` has the name of each attribute, as `{namespace}name` if the attribute
    has a namespace.
    """

    content: Literal["empty"]
    namespace: str
    name: str
    attributes: Optional[dict[str, str]] = None


class DescriptorTextExtension(Closed):
    """An extension element with text."""

    content: Literal["text"]
    namespace: str
    name: str
    attributes: Optional[dict[str, str]] = None
    text: str


class DescriptorElementsExtension(Closed):
    """An extension element with child elements, 4 levels at most."""

    content: Literal["elements"]
    namespace: str
    name: str
    attributes: Optional[dict[str, str]] = None
    elements: list[DescriptorExtensionElement]


# `content` is the tag.
DescriptorExtensionElement = Union[
    DescriptorEmptyExtension, DescriptorTextExtension, DescriptorElementsExtension
]


class DescriptorOrganization(Closed):
    names: list[DescriptorLocalizedText]
    display_names: list[DescriptorLocalizedText]
    urls: list[DescriptorLocalizedUrl]


class DescriptorContact(Closed):
    type: ContactType
    company: Optional[str] = None
    given_name: Optional[str] = None
    sur_name: Optional[str] = None
    email_addresses: Optional[list[str]] = None
    telephone_numbers: Optional[list[str]] = None


class DescriptorRegistration(Closed):
    """`mdrpi:RegistrationInfo`."""

    authority: str
    instant: Optional[str] = None
    policies: Optional[list[DescriptorLocalizedUrl]] = None


class DescriptorSigningMethod(Closed):
    method: SigningMethodName
    min_key_bits: Optional[int] = None
    max_key_bits: Optional[int] = None


class DescriptorAlgorithmSupport(Closed):
    digest_methods: Optional[list[DigestMethod]] = None
    signing_methods: Optional[list[DescriptorSigningMethod]] = None


class MetadataDescription(Closed):
    """The result of `metadata.describe`: the metadata file of a peer for one role.

    The members have the names and the forms of the descriptor. A member that the file
    does not have, or that does not have its form, is `None`. The members for one role
    only are `None` for the other role. `eidas` is `DescriptorSpEidas` for `sp` and
    `DescriptorIdpEidas` for `idp`.
    """

    metadata: MetadataUse
    role: Role
    entity_id: str
    conforms_to: list[ProfileName]
    authn_requests_signed: Optional[bool] = None
    want_assertions_signed: Optional[bool] = None
    want_authn_requests_signed: Optional[bool] = None
    assertion_consumer_services: Optional[DescriptorAssertionConsumerServices] = None
    single_sign_on_services: Optional[list[DescriptorSingleSignOnService]] = None
    single_logout_services: Optional[list[DescriptorSingleLogoutService]] = None
    name_id_formats: Optional[list[str]] = None
    ui_info: Optional[DescriptorUiInfo] = None
    attribute_consuming_services: Optional[DescriptorAttributeConsumingServices] = None
    discovery_responses: Optional[DescriptorDiscoveryResponses] = None
    eidas: Optional[Union[DescriptorSpEidas, DescriptorIdpEidas]] = None
    attributes: Optional[list[DescriptorAttributeDeclaration]] = None
    scopes: Optional[list[DescriptorScope]] = None
    disco_hints: Optional[DescriptorDiscoHints] = None
    role_extensions: Optional[list[DescriptorExtensionElement]] = None
    organization: Optional[DescriptorOrganization] = None
    contacts: Optional[list[DescriptorContact]] = None
    registration: Optional[DescriptorRegistration] = None
    entity_attributes: Optional[list[DescriptorAttribute]] = None
    algorithm_support: Optional[DescriptorAlgorithmSupport] = None
    entity_extensions: Optional[list[DescriptorExtensionElement]] = None

    @field_validator("eidas", mode="before")
    @classmethod
    def _eidas_of_the_role(cls, value: Any, info: ValidationInfo) -> Any:
        # `role` is not in the data if it is not valid: that error is then sufficient.
        if value is None or "role" not in info.data:
            return value
        expected = (
            DescriptorSpEidas if info.data["role"] == "sp" else DescriptorIdpEidas
        )
        return expected.model_validate(value)


# The parameters of each method.


class NoParams(Closed):
    pass


class SolicitedRequirement(Closed):
    """`require`: the message answers the request `request_id`, which went to `issuer`."""

    mode: Literal["solicited"]
    request_id: str
    issuer: str
    # The ACS location that received the response. It must be an ACS of the local descriptor.
    recipient: str
    # The `issue_instant` of the JSON result of `authn_request.create`. Each AuthnInstant
    # of the response must be at or after it. Omit it when the request did not ask for
    # `ForceAuthn` (saml2int SDP-IDP07).
    force_authn_since: Optional[str] = None
    authn_context: Optional[AuthnContextRequirement] = None
    required_attributes: Optional[list[str]] = None


class UnsolicitedRequirement(Closed):
    """`require`: the message answers no request. `issuer` is the only peer that can send it."""

    mode: Literal["unsolicited"]
    issuer: Optional[str] = None
    # The ACS location that received the response.
    recipient: str
    authn_context: Optional[AuthnContextRequirement] = None
    required_attributes: Optional[list[str]] = None


# `mode` is the tag, and it has no default: the caller names the mode at each call.
Requirement = Union[SolicitedRequirement, UnsolicitedRequirement]


class PostMessage(Closed):
    """`message` that came with HTTP-POST: the value of the form field, as it came."""

    binding: Literal["post"]
    encoded: str


class RedirectMessage(Closed):
    """`message` that came with HTTP-Redirect: the raw query string, as it came."""

    binding: Literal["redirect"]
    query: str


# `binding` is the tag. The message is the one parameter that an attacker writes.
IncomingMessage = Union[PostMessage, RedirectMessage]


class ResponseVerifyParams(Closed):
    message: PostMessage
    require: Requirement


class AuthnRequestDecodeParams(Closed):
    message: IncomingMessage


class LogoutRequestVerifyParams(Closed):
    message: IncomingMessage


class LogoutResponseVerifyParams(Closed):
    message: IncomingMessage
    request_id: str
    issuer: str


class AuthnRequestCreateParams(Closed):
    idp: str
    binding: Optional[Binding] = None
    relay_state: Optional[str] = None
    options: Optional[AuthnRequestOptions] = None


class ResponseCreateParams(Closed):
    sp: str
    destination: Optional[str] = None
    in_response_to: Optional[str] = None
    status: Optional[Status] = None
    assertions: Optional[list[AssertionInput]] = None
    extensions: Optional[list[Element]] = None


class LogoutRequestCreateParams(Closed):
    peer: str
    name_id: NameId
    session_indexes: Optional[list[str]] = None
    reason: Optional[str] = None
    binding: Optional[Binding] = None
    relay_state: Optional[str] = None


class LogoutResponseCreateParams(Closed):
    peer: str
    in_response_to: str
    status: Optional[Status] = None
    binding: Optional[Binding] = None
    relay_state: Optional[str] = None


class FeedVerifyParams(Closed):
    """The parameters of `feed.verify`: a feed source of the settings and the name of a
    feed body inside the feed input folder. The request has no trust data."""

    version: Literal[1]
    url: str
    input: str


class FeedVerifyResult(Closed):
    """The result of `feed.verify`."""

    version: Literal[1]
    body_sha256: str
    verify_key: str
    out: str
    descriptor_count: int
    descriptors_sha256: str
    skipped_count: int
    verified_sha256: str
    feed_valid_until: Optional[str]


class DescriptorSignParams(Closed):
    """The parameters of `descriptor.sign`: a descriptor of a feed bundle of the store by
    its content address, the time of the run, and the MDRPI values of the release when the
    process has the setting `mdrpi.publisher`."""

    version: Literal[1]
    body_sha256: str
    verify_key: str
    descriptor_sha256: str
    now: str
    publication_id: Optional[str] = None
    creation_instant: Optional[str] = None


class DescriptorSignResult(Closed):
    """The result of `descriptor.sign`."""

    version: Literal[1]
    descriptor_sha256: str
    certificate_sha256: str
    sign_inputs_key: str
    out: str
    signed_sha256: str
    valid_until: str
    result_sha256: str


class MetadataDescribeParams(Closed):
    entity: str
    role: Optional[Role] = None
    extension_names: Optional[list[ExtensionName]] = None


# Each method: the model of its parameters and the model of its result. The result of
# `rpc.discover` is the OpenRPC document as a dict.
METHODS: dict[str, tuple[type[BaseModel], Optional[type[BaseModel]]]] = {
    "rpc.discover": (NoParams, None),
    "process.describe": (NoParams, ProcessInfo),
    "response.verify": (ResponseVerifyParams, VerifiedResponse),
    "authn_request.decode": (AuthnRequestDecodeParams, DecodedAuthnRequest),
    "logout_request.verify": (LogoutRequestVerifyParams, VerifiedLogoutRequest),
    "logout_response.verify": (LogoutResponseVerifyParams, VerifiedLogoutResponse),
    "authn_request.create": (AuthnRequestCreateParams, EncodedMessage),
    "response.create": (ResponseCreateParams, EncodedMessage),
    "logout_request.create": (LogoutRequestCreateParams, EncodedMessage),
    "logout_response.create": (LogoutResponseCreateParams, EncodedMessage),
    "metadata.sign": (NoParams, SelfMetadata),
    "metadata.describe": (MetadataDescribeParams, MetadataDescription),
    "feed.verify": (FeedVerifyParams, FeedVerifyResult),
    "descriptor.sign": (DescriptorSignParams, DescriptorSignResult),
}

for _model in (Element, Advice, Assertion, DescriptorElementsExtension):
    _model.model_rebuild()

__all__ = [
    "Advice",
    "Assertion",
    "AssertionInput",
    "Attribute",
    "AttributeValue",
    "AuthnContext",
    "AuthnContextRequirement",
    "AuthnRequestCreateParams",
    "AuthnRequestDecodeParams",
    "AuthnRequestFields",
    "AuthnRequestOptions",
    "AuthnStatement",
    "AuthnStatementInput",
    "Binding",
    "Comparison",
    "ConditionCheck",
    "Conditions",
    "ConditionsInput",
    "ContactType",
    "CoveredBy",
    "DecodedAuthnRequest",
    "DecryptionPolicy",
    "DescriptorAlgorithmSupport",
    "DescriptorAssertionConsumerService",
    "DescriptorAssertionConsumerServices",
    "DescriptorAttribute",
    "DescriptorAttributeConsumingService",
    "DescriptorAttributeConsumingServices",
    "DescriptorAttributeDeclaration",
    "DescriptorAttributeValue",
    "DescriptorContact",
    "DescriptorDiscoHints",
    "DescriptorDiscoveryResponse",
    "DescriptorDiscoveryResponses",
    "DescriptorElementsExtension",
    "DescriptorEmptyExtension",
    "DescriptorExtensionElement",
    "DescriptorIdpEidas",
    "DescriptorKeywords",
    "DescriptorLiteralScope",
    "DescriptorLocalizedText",
    "DescriptorLocalizedUrl",
    "DescriptorLogo",
    "DescriptorOrganization",
    "DescriptorRegexpScope",
    "DescriptorRegistration",
    "DescriptorRequestedAttribute",
    "DescriptorScope",
    "DescriptorSignParams",
    "DescriptorSignResult",
    "DescriptorSigningMethod",
    "DescriptorSingleLogoutService",
    "DescriptorSingleSignOnService",
    "DescriptorSpEidas",
    "DescriptorTextExtension",
    "DescriptorTextValue",
    "DescriptorTypedTextValue",
    "DescriptorUiInfo",
    "DescriptorXsiType",
    "DigestMethod",
    "EidasRequest",
    "EidasRequestedAttribute",
    "Element",
    "ElementAttribute",
    "ElementValue",
    "EncodedMessage",
    "EncodedPostMessage",
    "EncodedRedirectMessage",
    "Endpoint",
    "EndpointKind",
    "EntityProcessInfo",
    "ErrorData",
    "ExtensionName",
    "FeedCertificateInfo",
    "FeedLimits",
    "FeedProcessInfo",
    "FeedSourceInfo",
    "FeedVerifyParams",
    "FeedVerifyResult",
    "FixedLimits",
    "FormField",
    "IdpChecksPolicy",
    "IdpEntry",
    "IdpPolicyInfo",
    "IdpProcessInfo",
    "IdpRestrictions",
    "IdpRestrictionsInfo",
    "IncomingMessage",
    "KeyCertificate",
    "Limits",
    "LocalEntity",
    "LogoutRequestCreateParams",
    "LogoutRequestVerifyParams",
    "LogoutResponseCreateParams",
    "LogoutResponseVerifyParams",
    "MetadataCause",
    "MetadataDescribeParams",
    "MetadataDescription",
    "MetadataUse",
    "NameId",
    "NameIdPolicy",
    "NameIdValue",
    "NoParams",
    "PeersLimits",
    "PeersProcessInfo",
    "PostMessage",
    "ProcessInfo",
    "ProcessReplay",
    "ProcessSandbox",
    "ProfileInfo",
    "ProfileName",
    "ProxyRestriction",
    "PublishLimits",
    "PublishProcessInfo",
    "QualifiedName",
    "RedirectMessage",
    "RemovedElement",
    "RemovedReason",
    "ReplayContract",
    "ReplayEntry",
    "RequestedAuthnContext",
    "RequestedAuthnContextOptions",
    "Requirement",
    "ResponseCreateParams",
    "ResponseFields",
    "ResponsePolicy",
    "ResponseVerifyParams",
    "RestrictionLists",
    "Role",
    "Scoping",
    "SelfMetadata",
    "SigningMethodName",
    "SolicitedRequirement",
    "SpChecksPolicy",
    "SpPolicyInfo",
    "SpProcessInfo",
    "SpRestrictions",
    "SpRestrictionsInfo",
    "Status",
    "Subject",
    "SubjectConfirmation",
    "SubjectConfirmationInput",
    "SubjectInput",
    "SubjectLocality",
    "TypedValue",
    "UnsignedAuthnRequest",
    "UnsolicitedRequirement",
    "VerificationPolicy",
    "VerifiedAssertion",
    "VerifiedLogoutRequest",
    "VerifiedLogoutResponse",
    "VerifiedResponse",
    "VerifiedSignature",
]
