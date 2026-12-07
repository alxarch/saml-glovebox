// The parts of the decoder of the descriptor that more than one of its files uses, for
// descriptor.cpp, descriptor_values.cpp, descriptor_roles.cpp and descriptor_common.cpp
// only.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include <yyjson.h>

#include "../descriptor_model.hpp"

namespace json {

// The members of a JSON object, with the place of the object.
struct Members {
    yyjson_val *object;
    std::string pointer;
};

// The members of the SAML descriptor that the two forms have, after the members of the
// role.
struct CommonTail {
    std::optional<std::vector<SingleLogoutService>> single_logout_services;
    std::optional<std::vector<std::string>> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<std::vector<ExtensionElement1>> role_extensions;
    std::optional<Organization> organization;
    std::optional<std::vector<Contact>> contacts;
    std::optional<Registration> registration;
    std::optional<std::vector<DescriptorAttribute>> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<std::vector<ExtensionElement1>> entity_extensions;
};

// ---- Errors ----

// The error descriptor-JSON-02 at `pointer`.
DescriptorError form_error(const std::string &pointer, const std::string &message);

// The JSON pointer of a member of the object at `pointer` (RFC 6901: "~" is "~0" and "/"
// is "~1").
std::string member_pointer(const std::string &pointer, std::string_view name);

// The JSON pointer of an item of the array at `pointer`.
std::string item_pointer(const std::string &pointer, size_t index);

// ---- Forms of texts that only the decoder checks ----

// The characters of a text that the schema counts: the code points of UTF-8, not the bytes.
size_t character_count(std::string_view text);

// ---- Reading values ----

// The object at `pointer`. Throws for a value that is not an object, and for a member
// whose name is not in `permitted`: each object of the descriptor is closed.
Members expect_object(yyjson_val *value, const std::string &pointer,
                      const std::vector<std::string_view> &permitted);

// A member of the object, or nullptr if the object does not have it.
yyjson_val *find_member(const Members &members, const char *name);

// A member that is necessary.
yyjson_val *expect_member(const Members &members, const char *name);

// A value that is true or false.
bool read_bool(yyjson_val *value, const std::string &pointer);

// An integer from `minimum` to `maximum`. A number with a fraction or an exponent is not
// an integer.
int64_t read_integer(yyjson_val *value, const std::string &pointer, int64_t minimum,
                     int64_t maximum);

// descriptor-TEXT-01: a text is not more bytes than its maximum in characters; the schema
// counts characters and the process counts bytes. descriptor-TEXT-02: no text has U+FFFE or
// U+FFFF, which XML 1.0 cannot have.
void expect_xml_text(std::string_view text, const std::string &pointer, size_t maximum);

// A text of `minimum` to `maximum` characters.
std::string read_string(yyjson_val *value, const std::string &pointer, size_t minimum,
                        size_t maximum);

// Throws the form error "the text does not have the form of <form>" if `correct` is false.
void expect_form(bool correct, const std::string &pointer, const std::string &form);

// The definition `text` of 1 to `maximum` characters.
std::string read_text(yyjson_val *value, const std::string &pointer, size_t maximum);

// An absolute URI of 1 to `maximum` characters.
std::string read_uri(yyjson_val *value, const std::string &pointer, size_t maximum);

// An http or https URL of 1 to 2048 characters.
std::string read_http_url(yyjson_val *value, const std::string &pointer);

// A language tag of 1 to 64 characters.
std::string read_lang(yyjson_val *value, const std::string &pointer);

// The items of an array of `minimum` to `maximum` items.
std::vector<yyjson_val *> read_array(yyjson_val *value, const std::string &pointer, size_t minimum,
                                     size_t maximum);

// Throws if two items of a list are equal (uniqueItems).
void expect_unique_texts(const std::vector<std::string> &texts, const std::string &pointer);

// ---- The shapes of the descriptor ----

// A list of 1 to 32 localized texts.
std::vector<LocalizedText> read_localized_texts(yyjson_val *value, const std::string &pointer);

// A list of 1 to 32 localized URLs.
std::vector<LocalizedUrl> read_localized_urls(yyjson_val *value, const std::string &pointer);

// The member `entity_attributes`: 1 to 64 attributes.
std::vector<DescriptorAttribute> read_entity_attributes(yyjson_val *value,
                                                        const std::string &pointer);

// The member `attributes` of an identity provider: 1 to 64 attributes.
std::vector<AttributeDeclaration> read_attribute_declarations(yyjson_val *value,
                                                              const std::string &pointer);

// A requested attribute of an attribute consuming service.
RequestedAttribute read_requested_attribute(yyjson_val *value, const std::string &pointer);

// ---- The members of the role ----

// The member `single_logout_services`: 1 to 16 endpoints.
std::vector<SingleLogoutService> read_single_logout_services(yyjson_val *value,
                                                             const std::string &pointer);

// The members of a service provider before the common tail, with conforms_to, entity_id
// and keys.
SpDescriptor read_sp_head(const Members &members, const std::vector<profiles::Profile> &conforms_to,
                          const std::string &entity_id, const std::vector<DescriptorKey> &keys);

// The members of an identity provider before the common tail, as for a service provider.
IdpDescriptor read_idp_head(const Members &members,
                            const std::vector<profiles::Profile> &conforms_to,
                            const std::string &entity_id, const std::vector<DescriptorKey> &keys);

// ---- The members that the two roles have ----

// The member `keys`: 1 to 8 keys. Throws if no key can sign.
std::vector<DescriptorKey> read_keys(yyjson_val *value, const std::string &pointer);

// The common tail of the descriptor object `members`.
CommonTail read_common_tail(const Members &members);

} // namespace json
