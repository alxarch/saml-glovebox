// The descriptor of the local entity as typed data. SPECIFICATION.md, section 13.1, and
// descriptor.schema.json.
//
// This header has the descriptor of each role, and includes the headers of the parts:
// descriptor_model_texts.hpp, descriptor_model_endpoints.hpp, descriptor_model_keys.hpp,
// descriptor_model_ui.hpp and descriptor_model_extensions.hpp. A file that uses only the
// structs of some parts includes the headers of those parts, and a change of a different
// part does not compile it again.
//
// The descriptor is the JSON form of one md:EntityDescriptor with one SAML 2.0 role. These
// headers have its structs and no JSON type: src/json/descriptor.cpp makes them from the
// JSON text and the JSON text from them. The rules with a code (descriptor_rules.hpp) and
// the XML (descriptor_xml.hpp) take these structs.
//
// The rules of the model:
// - Each definition of the schema is a struct, with its members in the order of the
//   schema. A member that the JSON can leave out is a std::optional: a member that is not
//   there means that the XML has no such element or attribute. No member has a default.
// - Each choice of the schema (a union) has a tag: an `enum class` with one value for each
//   form. Each form is a struct with its tag as a constant, with the name of the JSON
//   member (`static constexpr KeyUse use = KeyUse::SIGNING;`). The struct has no variable
//   for the tag: its type tells which form it is. The union is a std::variant of its forms.
// - Each union has one tag function, directly below it: NAME_of(value). It is the one place
//   where std::visit, a lambda and `auto` are used: std::visit calls the function in the
//   brackets with the form that the value has. All other code selects a form with a
//   `switch` on the tag function, a `case Form::tag` for each form and no `default`; in the
//   `case`, std::get<Form> gives the form. The compiler stops if a form has no `case`.
// - A union with a different set of forms has its own tag enum (ExtensionLeafContent).
// - A value whose definition has a pattern, a length or a range is a struct with one field
//   (EntityId, HttpUrl). A list whose definition has minItems or maxItems is an alias of an
//   Items with its limits (items.hpp): `using Contacts = Items<Contact, 1, 32>;`, and the
//   member `std::optional<Contacts> contacts;`. These types have no check: src/json refuses
//   a JSON value that does not have the form, when it reads it.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "descriptor_model_endpoints.hpp"
#include "descriptor_model_extensions.hpp"
#include "descriptor_model_keys.hpp"
#include "descriptor_model_texts.hpp"
#include "descriptor_model_ui.hpp"
#include "profiles.hpp"
#include "words.hpp"

// The version of the descriptor that this executable reads and writes.
const int64_t DESCRIPTOR_VERSION = 1;

// ---- The tag of the descriptor ----

// The tag `protocol` of the descriptor.
enum class Protocol {
    SAML,
};

// ---- The descriptor ----

// The SAML descriptor of a service provider.
struct SpDescriptor {
    static constexpr Role role = Role::SP;
    // The profiles that the descriptor obeys, in the order of the settings: [web_sso],
    // [saml2int], [eidas] or [saml2int, eidas].
    std::vector<profiles::Profile> conforms_to;
    EntityId entity_id;
    bool authn_requests_signed = false;
    bool want_assertions_signed = false;
    // The definition `keys`: 1 to 8 keys.
    DescriptorKeys keys;
    AssertionConsumerServices assertion_consumer_services;
    std::optional<SingleLogoutServices> single_logout_services;
    std::optional<NameIdFormats> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<AttributeConsumingServices> attribute_consuming_services;
    std::optional<DiscoveryResponses> discovery_responses;
    std::optional<SpEidas> eidas;
    std::optional<ExtensionList1> role_extensions;
    std::optional<Organization> organization;
    std::optional<Contacts> contacts;
    std::optional<Registration> registration;
    std::optional<EntityAttributes> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<ExtensionList1> entity_extensions;
    bool operator==(const SpDescriptor &other) const = default;
};

// The SAML descriptor of an identity provider.
struct IdpDescriptor {
    static constexpr Role role = Role::IDP;
    // The profiles that the descriptor obeys, as for SpDescriptor.
    std::vector<profiles::Profile> conforms_to;
    EntityId entity_id;
    bool want_authn_requests_signed = false;
    // The definition `keys`: 1 to 8 keys.
    DescriptorKeys keys;
    SingleSignOnServices single_sign_on_services;
    std::optional<SingleLogoutServices> single_logout_services;
    std::optional<NameIdFormats> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<AttributeDeclarations> attributes;
    std::optional<Scopes> scopes;
    std::optional<DiscoHints> disco_hints;
    std::optional<IdpEidas> eidas;
    std::optional<ExtensionList1> role_extensions;
    std::optional<Organization> organization;
    std::optional<Contacts> contacts;
    std::optional<Registration> registration;
    std::optional<EntityAttributes> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<ExtensionList1> entity_extensions;
    bool operator==(const IdpDescriptor &other) const = default;
};

// The SAML descriptor of one role.
using SamlForm = std::variant<SpDescriptor, IdpDescriptor>;
inline Role role_of(const SamlForm &form) {
    return std::visit([](const auto &alternative) { return alternative.role; }, form);
}

// A descriptor with the protocol saml. In JSON the members of `form` are the members of
// the document: the JSON has no member `form`.
struct SamlDescriptor {
    static constexpr Protocol protocol = Protocol::SAML;
    SamlForm form;
    bool operator==(const SamlDescriptor &other) const = default;
};

// A descriptor: one form for each protocol.
using Descriptor = std::variant<SamlDescriptor>;
inline Protocol protocol_of(const Descriptor &descriptor) {
    return std::visit([](const auto &alternative) { return alternative.protocol; }, descriptor);
}

// ---- Problems ----

// A rule that a descriptor breaks. `code` is the code of the rule: descriptor-JSON-02,
// descriptor-INDEX-01, or the ID of a profile rule such as eidas-MD-04. `pointer` is the
// place of the value as a JSON pointer ("" for the document). `message` is English text
// for the operator.
struct DescriptorProblem {
    std::string code;
    std::string pointer;
    std::string message;
    bool operator==(const DescriptorProblem &other) const = default;
};

// The error of a descriptor that cannot be read: json::decode_descriptor throws it.
struct DescriptorError {
    DescriptorProblem problem;
};

// ---- The members that the two SAML forms have ----
//
// Each function gives the member of the form that `form` has.

const std::vector<profiles::Profile> &conforms_to_of(const SamlForm &form);
const std::string &entity_id_of(const SamlForm &form);
const std::vector<DescriptorKey> &keys_of(const SamlForm &form);
const std::optional<SingleLogoutServices> &single_logout_services_of(const SamlForm &form);
const std::optional<NameIdFormats> &name_id_formats_of(const SamlForm &form);
const std::optional<UiInfo> &ui_info_of(const SamlForm &form);
const std::optional<ExtensionList1> &role_extensions_of(const SamlForm &form);
const std::optional<Organization> &organization_of(const SamlForm &form);
const std::optional<Contacts> &contacts_of(const SamlForm &form);
const std::optional<Registration> &registration_of(const SamlForm &form);
const std::optional<EntityAttributes> &entity_attributes_of(const SamlForm &form);
const std::optional<AlgorithmSupport> &algorithm_support_of(const SamlForm &form);
const std::optional<ExtensionList1> &entity_extensions_of(const SamlForm &form);
