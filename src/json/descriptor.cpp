// The JSON text of a descriptor to its structs, and the structs to JSON text.
// SPECIFICATION.md, section 13.1.1, and descriptor.schema.json.
//
// reflect-cpp reads and writes the structs of descriptor_model.hpp: the members and their
// names, the required members, the closed objects, the words of the enums, the tag of each
// union, and the form of each value: a pattern, a length, a range and the number of items of
// a list (descriptor_reflect.hpp). The rules with a code and the rules on more than one
// value are checks on the decoded structs (descriptor_checks.cpp).
//
// The four rules that a JSON library cannot state are here, in front of reflect-cpp:
// - strict JSON: UTF-8, no comment, no member two times in an object, no data after the
//   value, 64 levels and 1 MiB at most (descriptor-JSON-01);
// - `document`, `version` and `protocol`: their words have their own codes
//   (descriptor-VERSION-01 and descriptor-PROTOCOL-01);
// - no value is null: reflect-cpp reads null as an absent member (descriptor-JSON-02).
#include "descriptor.hpp"

#include <cstdint>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>

#include <yyjson.h>

#include "descriptor_checks.hpp"
#include "descriptor_reflect.hpp"

#include "../descriptor_forms.hpp"
#include "../handles.hpp"
#include "../limits.hpp"

namespace json {

static const char CODE_JSON_STRICT[] = "descriptor-JSON-01";
static const char CODE_FORM[] = "descriptor-JSON-02";
static const char CODE_VERSION[] = "descriptor-VERSION-01";
static const char CODE_PROTOCOL[] = "descriptor-PROTOCOL-01";

static const char DOCUMENT_WORD[] = "saml-glovebox-descriptor";
static const char PROTOCOL_SAML[] = "saml";

// ---- Errors ----

static DescriptorError form_error(const std::string &pointer, const std::string &message) {
    return DescriptorError{{.code = CODE_FORM, .pointer = pointer, .message = message}};
}

static DescriptorError strict_error(const std::string &message) {
    return DescriptorError{{.code = CODE_JSON_STRICT, .pointer = "", .message = message}};
}

// The JSON pointer of a member of the object at `pointer` (RFC 6901: "~" is "~0" and "/"
// is "~1").
static std::string member_pointer(const std::string &pointer, std::string_view name) {
    std::string result = pointer + "/";
    for (char character : name) {
        if (character == '~') {
            result += "~0";
        } else if (character == '/') {
            result += "~1";
        } else {
            result += character;
        }
    }
    return result;
}

// The JSON pointer of an item of the array at `pointer`.
static std::string item_pointer(const std::string &pointer, size_t index) {
    return pointer + "/" + std::to_string(index);
}

// ---- Strict JSON ----

// The deepest level of brackets in a JSON text. It reads the bytes and builds nothing.
// Brackets in a string do not count.
static size_t json_depth(std::string_view text) {
    size_t depth = 0;
    size_t deepest = 0;
    bool in_string = false;
    bool escaped = false;
    for (char character : text) {
        if (in_string) {
            if (escaped) {
                escaped = false;
            } else if (character == '\\') {
                escaped = true;
            } else if (character == '"') {
                in_string = false;
            }
            continue;
        }
        if (character == '"') {
            in_string = true;
        } else if (character == '{' || character == '[') {
            depth = depth + 1;
            if (depth > deepest) {
                deepest = depth;
            }
        } else if ((character == '}' || character == ']') && depth > 0) {
            depth = depth - 1;
        }
    }
    return deepest;
}

// Throws descriptor-JSON-01 if an object of the value, at each level, has a member two
// times. A JSON library keeps one of two equal members and says nothing. The function
// calls itself for each level; json_depth limits the levels.
static void expect_no_duplicate_members(yyjson_val *value, const std::string &pointer) {
    if (yyjson_is_arr(value)) {
        size_t index = 0;
        yyjson_arr_iter iterator = yyjson_arr_iter_with(value);
        for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != nullptr;
             item = yyjson_arr_iter_next(&iterator)) {
            expect_no_duplicate_members(item, item_pointer(pointer, index));
            index = index + 1;
        }
        return;
    }
    if (!yyjson_is_obj(value)) {
        return;
    }
    std::set<std::string> names;
    yyjson_obj_iter iterator = yyjson_obj_iter_with(value);
    for (yyjson_val *key = yyjson_obj_iter_next(&iterator); key != nullptr;
         key = yyjson_obj_iter_next(&iterator)) {
        std::string name(yyjson_get_str(key), yyjson_get_len(key));
        std::string place = member_pointer(pointer, name);
        if (!names.insert(name).second) {
            throw DescriptorError{{.code = CODE_JSON_STRICT,
                                   .pointer = place,
                                   .message = "the member is there two times in one object"}};
        }
        expect_no_duplicate_members(yyjson_obj_iter_get_val(key), place);
    }
}

// Throws descriptor-JSON-02 if a value of the document, at each level, is null. The
// descriptor has no null: an absent member is the only way to say that the XML has no such
// element, and reflect-cpp reads a null as an absent member.
static void expect_no_null(yyjson_val *value, const std::string &pointer) {
    if (yyjson_is_null(value)) {
        throw form_error(pointer, "the value is null");
    }
    if (yyjson_is_arr(value)) {
        size_t index = 0;
        yyjson_arr_iter iterator = yyjson_arr_iter_with(value);
        for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != nullptr;
             item = yyjson_arr_iter_next(&iterator)) {
            expect_no_null(item, item_pointer(pointer, index));
            index = index + 1;
        }
        return;
    }
    if (!yyjson_is_obj(value)) {
        return;
    }
    yyjson_obj_iter iterator = yyjson_obj_iter_with(value);
    for (yyjson_val *key = yyjson_obj_iter_next(&iterator); key != nullptr;
         key = yyjson_obj_iter_next(&iterator)) {
        std::string name(yyjson_get_str(key), yyjson_get_len(key));
        expect_no_null(yyjson_obj_iter_get_val(key), member_pointer(pointer, name));
    }
}

// ---- The members of the root object ----

// True for a text of `minimum` to `maximum` characters.
static bool is_text_of(yyjson_val *value, size_t minimum, size_t maximum) {
    if (!yyjson_is_str(value)) {
        return false;
    }
    size_t count = 0;
    std::string_view text(yyjson_get_str(value), yyjson_get_len(value));
    for (char character : text) {
        uint8_t byte = static_cast<uint8_t>(character);
        if ((byte & 0xC0) != 0x80) {
            count = count + 1;
        }
    }
    return count >= minimum && count <= maximum;
}

// The member `document`, `version` or `protocol` of the root object, with its own code.
static void expect_root_words(yyjson_val *root) {
    yyjson_val *document_word = yyjson_obj_get(root, "document");
    if (document_word == nullptr) {
        throw form_error("", "the member document is necessary");
    }
    if (!is_text_of(document_word, 1, 2048)) {
        throw form_error("/document", "the value is not a text");
    }
    if (std::string_view(yyjson_get_str(document_word), yyjson_get_len(document_word)) !=
        DOCUMENT_WORD) {
        throw DescriptorError{{.code = CODE_VERSION,
                               .pointer = "/document",
                               .message = "the document is not a saml-glovebox-descriptor"}};
    }
    yyjson_val *version = yyjson_obj_get(root, "version");
    if (version == nullptr) {
        throw form_error("", "the member version is necessary");
    }
    if (!yyjson_is_int(version)) {
        throw form_error("/version", "the value is not an integer");
    }
    if (!yyjson_is_uint(version) ||
        yyjson_get_uint(version) != static_cast<uint64_t>(DESCRIPTOR_VERSION)) {
        throw DescriptorError{{.code = CODE_VERSION,
                               .pointer = "/version",
                               .message = "this executable reads the version 1 of the descriptor"}};
    }
    yyjson_val *protocol = yyjson_obj_get(root, "protocol");
    if (protocol == nullptr) {
        throw form_error("", "the member protocol is necessary");
    }
    if (!is_text_of(protocol, 1, 2048)) {
        throw form_error("/protocol", "the value is not a text");
    }
    if (std::string_view(yyjson_get_str(protocol), yyjson_get_len(protocol)) != PROTOCOL_SAML) {
        throw DescriptorError{{.code = CODE_PROTOCOL,
                               .pointer = "/protocol",
                               .message = "this executable serves the protocol saml only"}};
    }
}

// ---- The problem that reflect-cpp reports ----

// The JSON pointer of a problem from the text of the error of reflect-cpp. reflect-cpp names
// the member of each level and no place: "Failed to parse field 'ui_info': Value named
// 'logos' not used." gives /ui_info/logos.
static std::string pointer_of(const std::string &message) {
    std::string pointer;
    for (size_t i = 0; i < message.size(); i++) {
        bool names_a_member =
            message.compare(i, 7, "field '") == 0 || message.compare(i, 7, "named '") == 0;
        if (!names_a_member) {
            continue;
        }
        size_t start = i + 7;
        size_t end = message.find('\'', start);
        if (end == std::string::npos) {
            continue;
        }
        pointer = member_pointer(pointer, message.substr(start, end - start));
        i = end;
    }
    return pointer;
}

// The pointer of the first object of `value` that has the member `name` with the text
// `word`. A tagged union reports the tag and its word but not the object that has them.
static bool find_member_word(yyjson_val *value, const std::string &pointer, std::string_view name,
                             std::string_view word, std::string *found) {
    if (yyjson_is_obj(value)) {
        yyjson_val *member = yyjson_obj_getn(value, name.data(), name.size());
        if (member != nullptr && yyjson_is_str(member) &&
            std::string_view(yyjson_get_str(member), yyjson_get_len(member)) == word) {
            *found = pointer;
            return true;
        }
        yyjson_obj_iter iterator = yyjson_obj_iter_with(value);
        for (yyjson_val *key = yyjson_obj_iter_next(&iterator); key != nullptr;
             key = yyjson_obj_iter_next(&iterator)) {
            std::string member_name(yyjson_get_str(key), yyjson_get_len(key));
            if (find_member_word(yyjson_obj_iter_get_val(key), member_pointer(pointer, member_name),
                                 name, word, found)) {
                return true;
            }
        }
        return false;
    }
    if (!yyjson_is_arr(value)) {
        return false;
    }
    size_t index = 0;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(value);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != nullptr;
         item = yyjson_arr_iter_next(&iterator)) {
        if (find_member_word(item, item_pointer(pointer, index), name, word, found)) {
            return true;
        }
        index = index + 1;
    }
    return false;
}

// The place of the union that the text of an error names: "could not match use 'other'". A
// union in a list reports no index, so the document gives the place.
static std::string placed_pointer_of(yyjson_val *root, const std::string &message) {
    std::string pointer = pointer_of(message);
    static const std::string MARKER = "could not match ";
    size_t at = message.find(MARKER);
    if (at == std::string::npos) {
        return pointer;
    }
    size_t start = at + MARKER.size();
    size_t quote = message.find(" '", start);
    if (quote == std::string::npos) {
        return pointer;
    }
    size_t end = message.find('\'', quote + 2);
    if (end == std::string::npos) {
        return pointer;
    }
    std::string name = message.substr(start, quote - start);
    std::string word = message.substr(quote + 2, end - quote - 2);
    std::string found;
    if (find_member_word(root, "", name, word, &found)) {
        return found;
    }
    return pointer;
}

// The error of the descriptor for the error of reflect-cpp.
static DescriptorError reflect_error(yyjson_val *root, const std::string &message) {
    return form_error(placed_pointer_of(root, message), message);
}

// ---- The descriptor ----

// The SAML form of the descriptor: the form of the role that `root` has.
static SamlForm form_of(yyjson_val *root) {
    yyjson_val *role = yyjson_obj_get(root, "role");
    if (role != nullptr && yyjson_is_str(role) &&
        std::string_view(yyjson_get_str(role), yyjson_get_len(role)) == "sp") {
        rfl::Result<SpRootJson> read = read_sp_root(ReflectInput(root));
        if (!read) {
            throw reflect_error(root, read.error().what());
        }
        return SamlForm(read.value().form());
    }
    rfl::Result<IdpRootJson> read = read_idp_root(ReflectInput(root));
    if (!read) {
        throw reflect_error(root, read.error().what());
    }
    return SamlForm(read.value().form());
}

// The JSON text of `descriptor`, with two spaces for each level.
static std::string write_saml_descriptor(const SamlDescriptor &descriptor) {
    std::string members;
    switch (role_of(descriptor.form)) {
    case SpDescriptor::role: {
        const SpRootJson root = {
            .document = DOCUMENT_WORD,
            .version = DESCRIPTOR_VERSION,
            .protocol = PROTOCOL_SAML,
            .role = rfl::Literal<"sp">::make<"sp">(),
            .form = rfl::Flatten<SpDescriptor>(std::get<SpDescriptor>(descriptor.form))};
        members = write_sp_root(root);
        break;
    }
    case IdpDescriptor::role: {
        const IdpRootJson root = {
            .document = DOCUMENT_WORD,
            .version = DESCRIPTOR_VERSION,
            .protocol = PROTOCOL_SAML,
            .role = rfl::Literal<"idp">::make<"idp">(),
            .form = rfl::Flatten<IdpDescriptor>(std::get<IdpDescriptor>(descriptor.form))};
        members = write_idp_root(root);
        break;
    }
    }
    return members + "\n";
}

Descriptor decode_descriptor(std::string_view text) {
    if (text.size() > MAX_METADATA_BYTES) {
        throw strict_error("the descriptor is more than 1 MiB");
    }
    if (json_depth(text) > MAX_JSON_DEPTH) {
        throw strict_error("the descriptor has more than 64 levels");
    }
    // The flags 0: strict JSON. No comment, no data after the value, UTF-8 only.
    JsonDoc document(yyjson_read(text.data(), text.size(), 0));
    if (document == nullptr) {
        throw strict_error("the descriptor is not strict JSON in UTF-8");
    }
    yyjson_val *root = yyjson_doc_get_root(document.get());
    expect_no_duplicate_members(root, "");
    if (!yyjson_is_obj(root)) {
        throw form_error("", "the document is not an object");
    }
    expect_root_words(root);
    expect_no_null(root, "");

    SamlDescriptor descriptor = {.form = form_of(root)};
    check_descriptor(descriptor);
    return Descriptor{descriptor};
}

std::string encode_descriptor(const Descriptor &descriptor) {
    switch (protocol_of(descriptor)) {
    case SamlDescriptor::protocol:
        return write_saml_descriptor(std::get<SamlDescriptor>(descriptor));
    }
}

} // namespace json
