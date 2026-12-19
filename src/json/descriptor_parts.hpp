// The parts of the reader and the writer of the descriptor that more than one file of
// src/json uses. Only the files descriptor*.cpp, encode_entity.cpp and encode_metadata.cpp
// include this header: it names yyjson.
//
// The read functions. Each one takes a JSON value and gives the struct of
// descriptor_model.hpp, or throws FormProblem for the first value that does not have the
// form of descriptor.schema.json. In an object the first problem is the first one in the
// order of the text: a member that the object cannot have, or a member whose value does
// not have its form. A necessary member that is not there comes after these, in the order
// of the schema. A list is examined item by item, and its number of items after that.
//
// `context` is the place of the value: the text in front of the message of a problem, and
// the JSON pointer. The pointer comes from the names and the indexes of the levels, and not
// from a message: a message can have text of the document.
//
// The write functions. Each one gives the JSON value of a struct, made in `doc`. A member
// with no value is not written, and a list with no item is not written (put_list).
//
// The files: descriptor_values.cpp (the JSON types, the values with a form, the words),
// descriptor_texts.cpp, descriptor_endpoints.cpp, descriptor_keys.cpp, descriptor_ui.cpp,
// descriptor_extensions.cpp (one group of the model each), descriptor_sp.cpp and
// descriptor_idp.cpp (the members of a role).
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../descriptor_model.hpp"
#include "yy.hpp"

namespace json {

// A value that does not have the form of the schema. `message` is the full text, with the
// text of the context in front. `pointer` is the JSON pointer of the problem.
struct FormProblem {
    std::string message;
    std::string pointer;
};

// The place of a value. `text` names each member from the root object to the value ("Failed
// to parse field 'ui_info': "), and `pointer` is its JSON pointer. Both are "" for the root
// object.
struct Context {
    std::string text;
    std::string pointer;
};

// ---- The JSON types (descriptor_values.cpp) ----

// The members of a JSON object, in the order of the text.
using Members = std::vector<std::pair<std::string, yyjson_val *>>;

// The problem `message` of the value at `context`.
FormProblem problem_at(const Context &context, std::string_view message);

// The members of `value`. Throws if it is not a JSON object.
Members expect_object(yyjson_val *value, const Context &context);

// The context of the member `name` of the object with the context `context`.
Context member_context(const Context &context, std::string_view name);

// The context of item `index` of a list with the context `context`.
Context item_context(const Context &context, size_t index);

// The problem of a member that the object cannot have. Its pointer is that of the member.
FormProblem unused_member(const Context &context, std::string_view name);

// Throws if `object` does not have the member `name`. The pointer of the problem is the one
// that the member would have.
void expect_member(yyjson_val *object, const char *name, const Context &context);

// The items of `value`. Throws if it is not a JSON array.
std::vector<yyjson_val *> expect_array(yyjson_val *value, const Context &context);

// Throws if a list of `count` items does not have `minimum` to `maximum` items.
void expect_item_count(size_t count, size_t minimum, size_t maximum, const Context &context);

// The text of a JSON string.
std::string read_string(yyjson_val *value, const Context &context);

// The text of a JSON string of `minimum` to `maximum` characters.
std::string read_string_of(yyjson_val *value, size_t minimum, size_t maximum,
                           const Context &context);

// true or false.
bool read_bool(yyjson_val *value, const Context &context);

// A JSON integer from `minimum` to `maximum`. A number with a fraction or an exponent is
// not an integer.
int64_t read_number(yyjson_val *value, int64_t minimum, int64_t maximum, const Context &context);

// The problem of a text that does not have its form. `form` names the form: "a language
// tag".
FormProblem wrong_form(const Context &context, std::string_view text, std::string_view form);

// The problem of a text that is not a word of its list.
FormProblem not_a_word(const Context &context);

// ---- The unions (descriptor_values.cpp) ----
//
// A union is a JSON object with a tag member: its word selects the form, and the other
// members are those of the form.

// The word of the tag member `tag` of the union `value`. Throws if `value` is not an
// object, or has no tag that is a text.
std::string read_union_tag(yyjson_val *value, const char *tag, const Context &context);

// The context of the members of the form with the word `word`.
Context form_context(const Context &context, std::string_view tag, std::string_view word);

// The problem of a tag whose word is no form. `words` has the words of the forms: "file,
// inline".
FormProblem unknown_form(const Context &context, std::string_view tag, std::string_view word,
                         std::string_view words);

// ---- The values with a form (descriptor_values.cpp) ----

EntityId read_entity_id(yyjson_val *value, const Context &context);
Uri read_uri(yyjson_val *value, const Context &context);
HttpUrl read_http_url(yyjson_val *value, const Context &context);
Lang read_lang(yyjson_val *value, const Context &context);
Text read_text(yyjson_val *value, const Context &context);
EndpointIndex read_endpoint_index(yyjson_val *value, const Context &context);

// The member `conforms_to`: a list of the names of profiles, with no limit here.
std::vector<profiles::Profile> read_conforms_to(yyjson_val *value, const Context &context);

// ---- The groups of the model: read ----

// descriptor_texts.cpp
LocalizedTexts read_localized_texts(yyjson_val *value, const Context &context);
LocalizedUrls read_localized_urls(yyjson_val *value, const Context &context);
Organization read_organization(yyjson_val *value, const Context &context);
Contacts read_contacts(yyjson_val *value, const Context &context);
Registration read_registration(yyjson_val *value, const Context &context);
AttributeValues read_attribute_values(yyjson_val *value, const Context &context);
EntityAttributes read_entity_attributes(yyjson_val *value, const Context &context);
AttributeDeclarations read_attribute_declarations(yyjson_val *value, const Context &context);

// descriptor_endpoints.cpp
AssertionConsumerServices read_assertion_consumer_services(yyjson_val *value,
                                                           const Context &context);
AttributeConsumingServices read_attribute_consuming_services(yyjson_val *value,
                                                             const Context &context);
DiscoveryResponses read_discovery_responses(yyjson_val *value, const Context &context);
SingleSignOnServices read_single_sign_on_services(yyjson_val *value, const Context &context);
SingleLogoutServices read_single_logout_services(yyjson_val *value, const Context &context);
NameIdFormats read_name_id_formats(yyjson_val *value, const Context &context);

// descriptor_keys.cpp
DescriptorKeys read_keys(yyjson_val *value, const Context &context);
AlgorithmSupport read_algorithm_support(yyjson_val *value, const Context &context);
Scopes read_scopes(yyjson_val *value, const Context &context);

// descriptor_ui.cpp
UiInfo read_ui_info(yyjson_val *value, const Context &context);
DiscoHints read_disco_hints(yyjson_val *value, const Context &context);
SpEidas read_sp_eidas(yyjson_val *value, const Context &context);
IdpEidas read_idp_eidas(yyjson_val *value, const Context &context);

// descriptor_extensions.cpp
ExtensionList1 read_extensions(yyjson_val *value, const Context &context);

// The descriptor of a role of the root object `root`: the members of the role, and the
// members `document`, `version`, `protocol` and `role`, which descriptor.cpp examined
// (descriptor_sp.cpp and descriptor_idp.cpp).
SpDescriptor read_sp_descriptor(yyjson_val *root);
IdpDescriptor read_idp_descriptor(yyjson_val *root);

// ---- The groups of the model: write ----

// Adds the member `name` with the JSON array `list` at the end of `object`. Adds nothing
// for an array with no item: a descriptor has no list with no item, and the projection of
// metadata.describe and the file of an entity do not write one.
void put_list(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name, yyjson_mut_val *list);

// descriptor_texts.cpp
yyjson_mut_val *localized_texts_value(yyjson_mut_doc *doc, const LocalizedTexts &texts);
yyjson_mut_val *localized_urls_value(yyjson_mut_doc *doc, const LocalizedUrls &urls);
yyjson_mut_val *organization_value(yyjson_mut_doc *doc, const Organization &organization);
yyjson_mut_val *contacts_value(yyjson_mut_doc *doc, const Contacts &contacts);
yyjson_mut_val *registration_value(yyjson_mut_doc *doc, const Registration &registration);
yyjson_mut_val *attribute_values_value(yyjson_mut_doc *doc, const AttributeValues &values);
yyjson_mut_val *entity_attributes_value(yyjson_mut_doc *doc, const EntityAttributes &attributes);
yyjson_mut_val *attribute_declarations_value(yyjson_mut_doc *doc,
                                             const AttributeDeclarations &attributes);

// descriptor_endpoints.cpp
yyjson_mut_val *assertion_consumer_services_value(yyjson_mut_doc *doc,
                                                  const AssertionConsumerServices &services);
yyjson_mut_val *attribute_consuming_services_value(yyjson_mut_doc *doc,
                                                   const AttributeConsumingServices &services);
yyjson_mut_val *discovery_responses_value(yyjson_mut_doc *doc, const DiscoveryResponses &responses);
yyjson_mut_val *single_sign_on_services_value(yyjson_mut_doc *doc,
                                              const SingleSignOnServices &services);
yyjson_mut_val *single_logout_services_value(yyjson_mut_doc *doc,
                                             const SingleLogoutServices &services);
yyjson_mut_val *name_id_formats_value(yyjson_mut_doc *doc, const NameIdFormats &formats);

// descriptor_keys.cpp
yyjson_mut_val *keys_value(yyjson_mut_doc *doc, const DescriptorKeys &keys);
yyjson_mut_val *algorithm_support_value(yyjson_mut_doc *doc, const AlgorithmSupport &support);
yyjson_mut_val *scopes_value(yyjson_mut_doc *doc, const Scopes &scopes);

// descriptor_ui.cpp
yyjson_mut_val *ui_info_value(yyjson_mut_doc *doc, const UiInfo &ui_info);
yyjson_mut_val *disco_hints_value(yyjson_mut_doc *doc, const DiscoHints &hints);
yyjson_mut_val *sp_eidas_value(yyjson_mut_doc *doc, const SpEidas &eidas);
yyjson_mut_val *idp_eidas_value(yyjson_mut_doc *doc, const IdpEidas &eidas);

// descriptor_extensions.cpp
yyjson_mut_val *extensions_value(yyjson_mut_doc *doc, const ExtensionList1 &extensions);

// Adds the members of a role that are optional and that the descriptor and the projection
// of metadata.describe have, at the end of `object`: `single_logout_services` to
// `entity_extensions`, in the order of the schema (descriptor_sp.cpp and
// descriptor_idp.cpp).
void put_sp_optional_members(yyjson_mut_doc *doc, yyjson_mut_val *object, const SpDescriptor &sp);
void put_idp_optional_members(yyjson_mut_doc *doc, yyjson_mut_val *object,
                              const IdpDescriptor &idp);

// Adds the members of the role of a descriptor at the end of `object`: `conforms_to` to
// `entity_extensions` (descriptor_sp.cpp and descriptor_idp.cpp).
void put_sp_descriptor(yyjson_mut_doc *doc, yyjson_mut_val *object, const SpDescriptor &sp);
void put_idp_descriptor(yyjson_mut_doc *doc, yyjson_mut_val *object, const IdpDescriptor &idp);

} // namespace json
