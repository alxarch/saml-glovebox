"""The JSON files of saml-glovebox as Python types.

`SpDescriptor` and `IdpDescriptor` are the descriptor of the local entity
(`descriptor.schema.json`), the `...Settings` models are the settings file of each mode
(`settings.schema.json`), and `Entity` is the facts of a published entity that `feed.verify` and
`descriptor.sign` write in the store (`entity.schema.json`).

A host writes a file with `json_text`, and reads one with `read_descriptor`, `read_settings` or
`read_entity`. The models have the members and the types of a file. They do not have the limits of
the schemas or the rules of the profiles: `CommandLine.check` examines a file with the code that
uses it. As in `models`, an optional member is `None` when the file has no such member, and then
the default of saml-glovebox applies.
"""

from __future__ import annotations

from typing import Annotated, Literal, Optional, TypeVar, Union

from pydantic import BaseModel, Field, TypeAdapter, ValidationError

from .errors import UsageError
from .models import (
    Closed,
    ContentEncryptionMethod,
    DescriptorAlgorithmSupport,
    DescriptorAssertionConsumerServices,
    DescriptorAttribute,
    DescriptorAttributeConsumingServices,
    DescriptorAttributeDeclaration,
    DescriptorContact,
    DescriptorDiscoHints,
    DescriptorDiscoveryResponses,
    DescriptorExtensionElement,
    DescriptorIdpEidas,
    DescriptorOrganization,
    DescriptorRegistration,
    DescriptorScope,
    DescriptorSingleLogoutService,
    DescriptorSingleSignOnService,
    DescriptorSpEidas,
    DescriptorUiInfo,
    DigestMethod,
    EndpointKind,
    IdpRestrictions,
    ProfileName,
    SigningMethodName,
    SpRestrictions,
    problems_of,
)

KeyTransportMethod = Literal["rsa-oaep-mgf1p", "rsa-oaep-sha256"]

# The descriptor.


class CertificateFile(Closed):
    """A PEM certificate file. A relative path is relative to the folder of the descriptor."""

    source: Literal["file"]
    path: str


class CertificateInline(Closed):
    source: Literal["inline"]
    der_base64: str


# `source` is the tag.
DescriptorCertificate = Annotated[
    Union[CertificateFile, CertificateInline], Field(discriminator="source")
]


class DescriptorSigningKey(Closed):
    use: Literal["signing"]
    certificate: DescriptorCertificate


class DescriptorEncryptionKey(Closed):
    use: Literal["encryption"]
    certificate: DescriptorCertificate
    content_encryption_methods: Optional[list[ContentEncryptionMethod]] = None
    key_transport_methods: Optional[list[KeyTransportMethod]] = None


class DescriptorSigningAndEncryptionKey(Closed):
    use: Literal["signing_and_encryption"]
    certificate: DescriptorCertificate
    content_encryption_methods: Optional[list[ContentEncryptionMethod]] = None
    key_transport_methods: Optional[list[KeyTransportMethod]] = None


# `use` is the tag.
DescriptorKey = Annotated[
    Union[
        DescriptorSigningKey, DescriptorEncryptionKey, DescriptorSigningAndEncryptionKey
    ],
    Field(discriminator="use"),
]


class SpDescriptor(Closed):
    """The descriptor of a local service provider."""

    document: Literal["saml-glovebox-descriptor"] = "saml-glovebox-descriptor"
    version: Literal[1] = 1
    protocol: Literal["saml"] = "saml"
    conforms_to: list[ProfileName]
    role: Literal["sp"] = "sp"
    entity_id: str
    authn_requests_signed: bool
    want_assertions_signed: bool
    keys: list[DescriptorKey]
    assertion_consumer_services: DescriptorAssertionConsumerServices
    single_logout_services: Optional[list[DescriptorSingleLogoutService]] = None
    name_id_formats: Optional[list[str]] = None
    ui_info: Optional[DescriptorUiInfo] = None
    attribute_consuming_services: Optional[DescriptorAttributeConsumingServices] = None
    discovery_responses: Optional[DescriptorDiscoveryResponses] = None
    eidas: Optional[DescriptorSpEidas] = None
    role_extensions: Optional[list[DescriptorExtensionElement]] = None
    organization: Optional[DescriptorOrganization] = None
    contacts: Optional[list[DescriptorContact]] = None
    registration: Optional[DescriptorRegistration] = None
    entity_attributes: Optional[list[DescriptorAttribute]] = None
    algorithm_support: Optional[DescriptorAlgorithmSupport] = None
    entity_extensions: Optional[list[DescriptorExtensionElement]] = None


class IdpDescriptor(Closed):
    """The descriptor of a local identity provider."""

    document: Literal["saml-glovebox-descriptor"] = "saml-glovebox-descriptor"
    version: Literal[1] = 1
    protocol: Literal["saml"] = "saml"
    conforms_to: list[ProfileName]
    role: Literal["idp"] = "idp"
    entity_id: str
    want_authn_requests_signed: bool
    keys: list[DescriptorKey]
    single_sign_on_services: list[DescriptorSingleSignOnService]
    single_logout_services: Optional[list[DescriptorSingleLogoutService]] = None
    name_id_formats: Optional[list[str]] = None
    ui_info: Optional[DescriptorUiInfo] = None
    attributes: Optional[list[DescriptorAttributeDeclaration]] = None
    scopes: Optional[list[DescriptorScope]] = None
    disco_hints: Optional[DescriptorDiscoHints] = None
    eidas: Optional[DescriptorIdpEidas] = None
    role_extensions: Optional[list[DescriptorExtensionElement]] = None
    organization: Optional[DescriptorOrganization] = None
    contacts: Optional[list[DescriptorContact]] = None
    registration: Optional[DescriptorRegistration] = None
    entity_attributes: Optional[list[DescriptorAttribute]] = None
    algorithm_support: Optional[DescriptorAlgorithmSupport] = None
    entity_extensions: Optional[list[DescriptorExtensionElement]] = None


# `role` is the tag.
Descriptor = Annotated[Union[SpDescriptor, IdpDescriptor], Field(discriminator="role")]

# The entity file.


class OtherEndpoint(Closed):
    """An endpoint with a binding that saml-glovebox does not use."""

    kind: EndpointKind
    binding_uri: str
    location: str


class EntityIdp(Closed):
    """The facts of the identity provider role of an entity."""

    conforms_to: list[ProfileName]
    single_sign_on_services: Optional[list[DescriptorSingleSignOnService]] = None
    single_logout_services: Optional[list[DescriptorSingleLogoutService]] = None
    name_id_formats: Optional[list[str]] = None
    ui_info: Optional[DescriptorUiInfo] = None
    attributes: Optional[list[DescriptorAttributeDeclaration]] = None
    scopes: Optional[list[DescriptorScope]] = None
    disco_hints: Optional[DescriptorDiscoHints] = None
    eidas: Optional[DescriptorIdpEidas] = None
    other_endpoints: Optional[list[OtherEndpoint]] = None


class EntitySp(Closed):
    """The facts of the service provider role of an entity."""

    conforms_to: list[ProfileName]
    assertion_consumer_services: Optional[DescriptorAssertionConsumerServices] = None
    single_logout_services: Optional[list[DescriptorSingleLogoutService]] = None
    name_id_formats: Optional[list[str]] = None
    ui_info: Optional[DescriptorUiInfo] = None
    attribute_consuming_services: Optional[DescriptorAttributeConsumingServices] = None
    discovery_responses: Optional[DescriptorDiscoveryResponses] = None
    eidas: Optional[DescriptorSpEidas] = None
    other_endpoints: Optional[list[OtherEndpoint]] = None


class Entity(Closed):
    """The facts of a published entity. It has `idp`, `sp` or both."""

    version: Literal[2] = 2
    protocol: Literal["saml"] = "saml"
    entity_id: str
    organization: Optional[DescriptorOrganization] = None
    contacts: Optional[list[DescriptorContact]] = None
    registration: Optional[DescriptorRegistration] = None
    entity_attributes: Optional[list[DescriptorAttribute]] = None
    algorithm_support: Optional[DescriptorAlgorithmSupport] = None
    idp: Optional[EntityIdp] = None
    sp: Optional[EntitySp] = None


# The settings file.


class ProfileChoice(Closed):
    name: ProfileName


class ProfileSettings(Closed):
    """The default profile, and the profile of each peer by its entity ID."""

    default: Optional[ProfileChoice] = None
    peers: Optional[dict[str, ProfileChoice]] = None


class SpRestrictionSettings(Closed):
    """The default restrictions of the sp mode, and those of each peer by its entity ID.
    The rules of a peer replace all of the default."""

    default: Optional[SpRestrictions] = None
    peers: Optional[dict[str, SpRestrictions]] = None


class IdpRestrictionSettings(Closed):
    """The default restrictions of the idp mode, and those of each peer by its entity ID.
    The rules of a peer replace all of the default."""

    default: Optional[IdpRestrictions] = None
    peers: Optional[dict[str, IdpRestrictions]] = None


class FeedLimitSettings(Closed):
    namespace_uri_bytes: Optional[int] = None
    namespace_prefix_bytes: Optional[int] = None
    inclusive_prefixes: Optional[int] = None


class PublishLimitSettings(FeedLimitSettings):
    elements: Optional[int] = None
    attributes: Optional[int] = None
    namespaces: Optional[int] = None


class PeersLimitSettings(PublishLimitSettings):
    certificates: Optional[int] = None


class EntityLimitSettings(PeersLimitSettings):
    """The limits of the sp and idp modes."""

    signatures: Optional[int] = None
    nested_levels: Optional[int] = None
    encrypted_in_child: Optional[int] = None


class ProcessSettings(Closed):
    max_requests: Optional[int] = None


class MetadataSettings(Closed):
    max_age_seconds: Optional[int] = None
    require_valid_until: Optional[bool] = None
    trust: Optional[Literal["signed", "source"]] = None
    signature_algorithms: Optional[list[SigningMethodName]] = None
    digest_algorithms: Optional[list[DigestMethod]] = None


class IdpCheckSettings(Closed):
    clock_skew_seconds: Optional[int] = None
    max_message_age_seconds: Optional[int] = None
    enforce_destination_when_signed: Optional[bool] = None


class SpCheckSettings(IdpCheckSettings):
    allow_unsolicited: Optional[bool] = None
    enforce_audience: Optional[bool] = None
    enforce_authn_statement: Optional[bool] = None


class VerificationSettings(Closed):
    signature_policy: Optional[Literal["response", "assertions"]] = None


class SignatureSettings(Closed):
    rsa_padding: Optional[Literal["pkcs1", "pss"]] = None


class SelfMetadataSettings(Closed):
    valid_for_seconds: Optional[int] = None


class DecryptionSettings(Closed):
    signed_only: Optional[bool] = None


class ResponseSettings(Closed):
    signing: Optional[Literal["both", "assertions"]] = None
    encryption: Optional[Literal["required", "if_supported", "never"]] = None
    encryption_algorithm: Optional[
        Literal["aes256-gcm", "aes128-gcm", "aes256-cbc", "aes128-cbc"]
    ] = None
    key_transport: Optional[Literal["rsa-oaep-mgf1p", "rsa-oaep-sha256", "ecdh-es"]] = (
        None
    )


class PinnedCertificate(Closed):
    sha256: str
    path: str


class SignatureFeedSource(Closed):
    """A feed source that a signature with a pinned certificate protects."""

    mode: Literal["signature"]
    certificates: list[PinnedCertificate]
    require_valid_until: bool


class ConfiguredFeedSource(Closed):
    """A feed source that the operator trusts with no signature."""

    mode: Literal["configured"]
    require_valid_until: bool


# `mode` is the tag.
FeedSource = Annotated[
    Union[SignatureFeedSource, ConfiguredFeedSource], Field(discriminator="mode")
]


class FeedSettings(Closed):
    """The feed sources by their URL."""

    sources: Optional[dict[str, FeedSource]] = None


class PublishValiditySettings(Closed):
    max_validity_seconds: Optional[int] = None


class MdrpiSettings(Closed):
    publisher: Optional[str] = None


class SpModeSettings(Closed):
    """The settings file of the sp mode."""

    mode: Literal["sp"] = "sp"
    profile: Optional[ProfileSettings] = None
    restrictions: Optional[SpRestrictionSettings] = None
    limits: Optional[EntityLimitSettings] = None
    process: Optional[ProcessSettings] = None
    metadata: Optional[MetadataSettings] = None
    checks: Optional[SpCheckSettings] = None
    verification: Optional[VerificationSettings] = None
    signature: Optional[SignatureSettings] = None
    self_metadata: Optional[SelfMetadataSettings] = None
    decryption: Optional[DecryptionSettings] = None


class IdpModeSettings(Closed):
    """The settings file of the idp mode."""

    mode: Literal["idp"] = "idp"
    profile: Optional[ProfileSettings] = None
    restrictions: Optional[IdpRestrictionSettings] = None
    limits: Optional[EntityLimitSettings] = None
    process: Optional[ProcessSettings] = None
    metadata: Optional[MetadataSettings] = None
    checks: Optional[IdpCheckSettings] = None
    signature: Optional[SignatureSettings] = None
    response: Optional[ResponseSettings] = None
    self_metadata: Optional[SelfMetadataSettings] = None
    decryption: Optional[DecryptionSettings] = None


class PeersModeSettings(Closed):
    """The settings file of the peers mode."""

    mode: Literal["peers"] = "peers"
    profile: Optional[ProfileSettings] = None
    limits: Optional[PeersLimitSettings] = None
    process: Optional[ProcessSettings] = None
    metadata: Optional[MetadataSettings] = None


class FeedModeSettings(Closed):
    """The settings file of the feed mode."""

    mode: Literal["feed"] = "feed"
    limits: Optional[FeedLimitSettings] = None
    process: Optional[ProcessSettings] = None
    feed: Optional[FeedSettings] = None


class PublishModeSettings(Closed):
    """The settings file of the publish mode."""

    mode: Literal["publish"] = "publish"
    limits: Optional[PublishLimitSettings] = None
    process: Optional[ProcessSettings] = None
    publish: Optional[PublishValiditySettings] = None
    mdrpi: Optional[MdrpiSettings] = None
    assets_base_url: Optional[str] = None


# `mode` is the tag.
Settings = Annotated[
    Union[
        SpModeSettings,
        IdpModeSettings,
        PeersModeSettings,
        FeedModeSettings,
        PublishModeSettings,
    ],
    Field(discriminator="mode"),
]

# Reading and writing.

FileModel = TypeVar("FileModel")

_DESCRIPTOR: TypeAdapter[SpDescriptor | IdpDescriptor] = TypeAdapter(Descriptor)
_SETTINGS: TypeAdapter[
    SpModeSettings
    | IdpModeSettings
    | PeersModeSettings
    | FeedModeSettings
    | PublishModeSettings
] = TypeAdapter(Settings)
_ENTITY: TypeAdapter[Entity] = TypeAdapter(Entity)


def json_text(document: BaseModel) -> str:
    """Returns the text of the JSON file of `document`, with no member that is `None`."""
    return document.model_dump_json(indent=2, exclude_none=True) + "\n"


def _read(adapter: TypeAdapter[FileModel], name: str, text: str | bytes) -> FileModel:
    try:
        return adapter.validate_json(text)
    except ValidationError as error:
        problems = problems_of(error)
    # Not in the `except` block: the text of the cause has the values of the file.
    raise UsageError(f"{name}: {problems}")


def read_descriptor(text: str | bytes) -> SpDescriptor | IdpDescriptor:
    """Reads the text of a descriptor file. Raises `UsageError` for another form."""
    return _read(_DESCRIPTOR, "descriptor", text)


def read_settings(
    text: str | bytes,
) -> (
    SpModeSettings
    | IdpModeSettings
    | PeersModeSettings
    | FeedModeSettings
    | PublishModeSettings
):
    """Reads the text of a settings file. Raises `UsageError` for another form."""
    return _read(_SETTINGS, "settings", text)


def read_entity(text: str | bytes) -> Entity:
    """Reads the text of an entity file of the store. Raises `UsageError` for another form."""
    return _read(_ENTITY, "entity", text)


__all__ = [
    "CertificateFile",
    "CertificateInline",
    "ConfiguredFeedSource",
    "ContentEncryptionMethod",
    "DecryptionSettings",
    "Descriptor",
    "DescriptorCertificate",
    "DescriptorEncryptionKey",
    "DescriptorKey",
    "DescriptorSigningAndEncryptionKey",
    "DescriptorSigningKey",
    "Entity",
    "EntityIdp",
    "EntityLimitSettings",
    "EntitySp",
    "FeedLimitSettings",
    "FeedModeSettings",
    "FeedSettings",
    "FeedSource",
    "IdpCheckSettings",
    "IdpDescriptor",
    "IdpModeSettings",
    "IdpRestrictionSettings",
    "KeyTransportMethod",
    "MdrpiSettings",
    "MetadataSettings",
    "OtherEndpoint",
    "PeersLimitSettings",
    "PeersModeSettings",
    "PinnedCertificate",
    "ProcessSettings",
    "ProfileChoice",
    "ProfileSettings",
    "PublishLimitSettings",
    "PublishModeSettings",
    "PublishValiditySettings",
    "ResponseSettings",
    "SelfMetadataSettings",
    "Settings",
    "SignatureFeedSource",
    "SignatureSettings",
    "SpCheckSettings",
    "SpDescriptor",
    "SpModeSettings",
    "SpRestrictionSettings",
    "VerificationSettings",
    "json_text",
    "read_descriptor",
    "read_entity",
    "read_settings",
]
