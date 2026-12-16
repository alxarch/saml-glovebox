// The JSON text of a descriptor to its structs, and the structs to JSON text.
// SPECIFICATION.md, section 13.1.1, and descriptor.schema.json.
//
// reflect-cpp reads and writes the structs of descriptor_model.hpp: the members and their
// names, the required members, the closed objects, the words of the enums, the tag of each
// union, and the form of each value: a pattern, a length, a range and the number of items of
// a list (descriptor_reflect.hpp). The rules with a code and the rules on more than one
// value are checks on the decoded structs (descriptor_checks.cpp). This file includes only
// the root objects (descriptor_roots.hpp): descriptor_sp.cpp and descriptor_idp.cpp read
// and write them.
//
// The four rules that a JSON library cannot state are here, in front of reflect-cpp:
// - strict JSON: UTF-8, no comment, no member two times in an object, no data after the
//   value, 64 levels and 1 MiB at most (descriptor-JSON-01);
// - `document`, `version` and `protocol`: their words have their own codes
//   (descriptor-VERSION-01 and descriptor-PROTOCOL-01);
// - no value is null: reflect-cpp reads null as an absent member (descriptor-JSON-02).
#include "descriptor.hpp"

#include <cstdint>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "descriptor_checks.hpp"
#include "descriptor_parts.hpp"
#include "descriptor_roots.hpp"
#include "levels.hpp"

#include "../descriptor_forms.hpp"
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

// The text of `value` if it is a JSON string.
static std::optional<std::string> text_of(const ReflectReader &reader, const ReflectInput &value) {
    rfl::Result<std::string> text = reader.to_basic_type<std::string>(value);
    if (!text) {
        return std::nullopt;
    }
    return text.value();
}

// The member `name` of the object `value`, if `value` is an object with that member.
static std::optional<ReflectInput> member_of(const ReflectReader &reader, const ReflectInput &value,
                                             const std::string &name) {
    rfl::Result<ReflectInput> member = reader.to_object(value).and_then(
        [&reader, &name](const ReflectReader::InputObjectType &object) {
            return reader.get_field_from_object(name, object);
        });
    if (!member) {
        return std::nullopt;
    }
    return member.value();
}

// Throws descriptor-JSON-01 if an object of the value, at each level, has a member two
// times. A JSON library keeps one of two equal members and says nothing. The function
// calls itself for each level; json_depth limits the levels.
static void expect_no_duplicate_members(const ReflectReader &reader, const ReflectInput &value,
                                        const std::string &pointer) {
    std::optional<std::vector<ReflectInput>> items = items_of(reader, value);
    if (items.has_value()) {
        for (size_t index = 0; index < items.value().size(); index++) {
            expect_no_duplicate_members(reader, items.value()[index], item_pointer(pointer, index));
        }
        return;
    }
    std::optional<std::vector<std::pair<std::string, ReflectInput>>> members =
        members_of(reader, value);
    if (!members.has_value()) {
        return;
    }
    std::set<std::string> names;
    for (const std::pair<std::string, ReflectInput> &member : members.value()) {
        std::string place = member_pointer(pointer, member.first);
        if (!names.insert(member.first).second) {
            throw DescriptorError{{.code = CODE_JSON_STRICT,
                                   .pointer = place,
                                   .message = "the member is there two times in one object"}};
        }
        expect_no_duplicate_members(reader, member.second, place);
    }
}

// Throws descriptor-JSON-02 if a value of the document, at each level, is null. The
// descriptor has no null: an absent member is the only way to say that the XML has no such
// element, and reflect-cpp reads a null as an absent member.
static void expect_no_null(const ReflectReader &reader, const ReflectInput &value,
                           const std::string &pointer) {
    if (reader.is_empty(value)) {
        throw form_error(pointer, "the value is null");
    }
    std::optional<std::vector<ReflectInput>> items = items_of(reader, value);
    if (items.has_value()) {
        for (size_t index = 0; index < items.value().size(); index++) {
            expect_no_null(reader, items.value()[index], item_pointer(pointer, index));
        }
        return;
    }
    std::optional<std::vector<std::pair<std::string, ReflectInput>>> members =
        members_of(reader, value);
    if (!members.has_value()) {
        return;
    }
    for (const std::pair<std::string, ReflectInput> &member : members.value()) {
        expect_no_null(reader, member.second, member_pointer(pointer, member.first));
    }
}

// ---- The members of the root object ----

// True for a text of `minimum` to `maximum` characters.
static bool is_text_of(const std::string &text, size_t minimum, size_t maximum) {
    size_t count = text_characters(text);
    return count >= minimum && count <= maximum;
}

// The member `document`, `version` or `protocol` of the root object, with its own code.
static void expect_root_words(const ReflectReader &reader, const ReflectInput &root) {
    std::optional<ReflectInput> document_word = member_of(reader, root, "document");
    if (!document_word.has_value()) {
        throw form_error("", "the member document is necessary");
    }
    std::optional<std::string> document_text = text_of(reader, document_word.value());
    if (!document_text.has_value() || !is_text_of(document_text.value(), 1, 2048)) {
        throw form_error("/document", "the value is not a text");
    }
    if (document_text.value() != DOCUMENT_WORD) {
        throw DescriptorError{{.code = CODE_VERSION,
                               .pointer = "/document",
                               .message = "the document is not a saml-glovebox-descriptor"}};
    }
    std::optional<ReflectInput> version = member_of(reader, root, "version");
    if (!version.has_value()) {
        throw form_error("", "the member version is necessary");
    }
    // A whole number that is not negative, or a negative one: the two are integers.
    rfl::Result<uint64_t> whole = reader.to_basic_type<uint64_t>(version.value());
    if (!whole && !reader.to_basic_type<int64_t>(version.value())) {
        throw form_error("/version", "the value is not an integer");
    }
    if (!whole || whole.value() != static_cast<uint64_t>(DESCRIPTOR_VERSION)) {
        throw DescriptorError{{.code = CODE_VERSION,
                               .pointer = "/version",
                               .message = "this executable reads the version 1 of the descriptor"}};
    }
    std::optional<ReflectInput> protocol = member_of(reader, root, "protocol");
    if (!protocol.has_value()) {
        throw form_error("", "the member protocol is necessary");
    }
    std::optional<std::string> protocol_text = text_of(reader, protocol.value());
    if (!protocol_text.has_value() || !is_text_of(protocol_text.value(), 1, 2048)) {
        throw form_error("/protocol", "the value is not a text");
    }
    if (protocol_text.value() != PROTOCOL_SAML) {
        throw DescriptorError{{.code = CODE_PROTOCOL,
                               .pointer = "/protocol",
                               .message = "this executable serves the protocol saml only"}};
    }
}

// ---- The problem that reflect-cpp reports ----

// True if the text at `position` is `prefix`.
static bool starts_with_at(const std::string &text, size_t position, const std::string &prefix) {
    return text.compare(position, prefix.size(), prefix) == 0;
}

// The number of the digits at `position`, and the position after them. Nothing if there is
// no digit or no ':' and space after them.
static std::optional<std::pair<size_t, size_t>> item_number_at(const std::string &text,
                                                               size_t position) {
    size_t end = position;
    size_t number = 0;
    while (end < text.size() && text[end] >= '0' && text[end] <= '9') {
        number = number * 10 + static_cast<size_t>(text[end] - '0');
        end = end + 1;
    }
    if (end == position || end + 2 > text.size() || text[end] != ':' ||
        text[end + 1] != ' ') {
        return std::nullopt;
    }
    return std::make_pair(number, end + 2);
}

// The JSON pointer of a problem from the text of the error of reflect-cpp. reflect-cpp names
// the member of each level and no place: "Failed to parse field 'ui_info': Value named
// 'logos' not used." gives /ui_info/logos. A list parser of this process adds the index of
// an item ("Array item 3: "), and reflect-cpp names the index of a fixed array in the same
// way. Both become the number of the array item.
static std::string pointer_of(const std::string &message) {
    std::string pointer;
    for (size_t i = 0; i < message.size(); i++) {
        bool names_a_member =
            message.compare(i, 7, "field '") == 0 || message.compare(i, 7, "named '") == 0;
        if (names_a_member) {
            size_t start = i + 7;
            size_t end = message.find('\'', start);
            if (end == std::string::npos) {
                continue;
            }
            pointer = member_pointer(pointer, message.substr(start, end - start));
            i = end;
            continue;
        }
        static const std::string ARRAY_ITEM = "Array item ";
        static const std::string FIXED_ITEM = "Failed to parse element ";
        const std::string *marker = nullptr;
        if (starts_with_at(message, i, ARRAY_ITEM)) {
            marker = &ARRAY_ITEM;
        } else if (starts_with_at(message, i, FIXED_ITEM)) {
            marker = &FIXED_ITEM;
        }
        if (marker == nullptr) {
            continue;
        }
        std::optional<std::pair<size_t, size_t>> item =
            item_number_at(message, i + marker->size());
        if (item.has_value()) {
            pointer = item_pointer(pointer, item.value().first);
            i = item.value().second;
        }
    }
    return pointer;
}

// The JSON pointer `segment` as a member name: "~1" is "/" and "~0" is "~".
static std::optional<std::string> decode_pointer_segment(const std::string &segment) {
    std::string name;
    for (size_t i = 0; i < segment.size(); i++) {
        if (segment[i] != '~') {
            name += segment[i];
            continue;
        }
        if (i + 1 >= segment.size() || (segment[i + 1] != '0' && segment[i + 1] != '1')) {
            return std::nullopt;
        }
        name += segment[i + 1] == '0' ? '~' : '/';
        i = i + 1;
    }
    return name;
}

// The value at the JSON pointer `pointer` in `root`, if there is one.
static std::optional<ReflectInput> input_at_pointer(const ReflectReader &reader,
                                                    const ReflectInput &root,
                                                    const std::string &pointer) {
    ReflectInput current = root;
    if (pointer.empty()) {
        return current;
    }
    if (pointer[0] != '/') {
        return std::nullopt;
    }
    size_t start = 1;
    for (;;) {
        size_t slash = pointer.find('/', start);
        std::string segment =
            pointer.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
        std::optional<std::string> name = decode_pointer_segment(segment);
        if (!name.has_value()) {
            return std::nullopt;
        }
        std::optional<std::vector<ReflectInput>> items = items_of(reader, current);
        if (items.has_value()) {
            if (name.value().empty() ||
                name.value().find_first_not_of("0123456789") != std::string::npos) {
                return std::nullopt;
            }
            size_t index = 0;
            for (char character : name.value()) {
                index = index * 10 + static_cast<size_t>(character - '0');
            }
            if (index >= items.value().size()) {
                return std::nullopt;
            }
            current = items.value()[index];
        } else {
            std::optional<ReflectInput> member = member_of(reader, current, name.value());
            if (!member.has_value()) {
                return std::nullopt;
            }
            current = member.value();
        }
        if (slash == std::string::npos) {
            break;
        }
        start = slash + 1;
    }
    return current;
}

// The pointer of the first object of `value` that has the member `name` with the text
// `word`. A tagged union reports the tag and its word but not the object that has them.
static std::optional<std::string>
find_member_word(const ReflectReader &reader, const ReflectInput &value, const std::string &pointer,
                 const std::string &name, const std::string &word) {
    std::optional<std::vector<std::pair<std::string, ReflectInput>>> members =
        members_of(reader, value);
    if (members.has_value()) {
        std::optional<ReflectInput> member = member_of(reader, value, name);
        if (member.has_value() && text_of(reader, member.value()) == word) {
            return pointer;
        }
        for (const std::pair<std::string, ReflectInput> &item : members.value()) {
            std::optional<std::string> found = find_member_word(
                reader, item.second, member_pointer(pointer, item.first), name, word);
            if (found.has_value()) {
                return found;
            }
        }
        return std::nullopt;
    }
    std::optional<std::vector<ReflectInput>> items = items_of(reader, value);
    if (!items.has_value()) {
        return std::nullopt;
    }
    for (size_t index = 0; index < items.value().size(); index++) {
        std::optional<std::string> found = find_member_word(
            reader, items.value()[index], item_pointer(pointer, index), name, word);
        if (found.has_value()) {
            return found;
        }
    }
    return std::nullopt;
}

// The place of the union that the text of an error names: "could not match use 'other'". A
// union in a list reports no index, so the document gives the place.
static std::string placed_pointer_of(const ReflectReader &reader, const ReflectInput &root,
                                     const std::string &message) {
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
    // The object of the union is at the place that the message names. Search there, not in
    // the whole document: the same tag word can be at another place.
    std::optional<ReflectInput> object = input_at_pointer(reader, root, pointer);
    if (!object.has_value()) {
        return pointer;
    }
    return find_member_word(reader, object.value(), pointer, name, word).value_or(pointer);
}

// The error of the descriptor for the error of reflect-cpp.
static DescriptorError reflect_error(const ReflectReader &reader, const ReflectInput &root,
                                     const std::string &message) {
    return form_error(placed_pointer_of(reader, root, message), message);
}

// ---- The descriptor ----

// The SAML form of the descriptor: the form of the role that `root` has.
static SamlForm form_of(const ReflectReader &reader, const ReflectInput &root) {
    std::optional<ReflectInput> role = member_of(reader, root, "role");
    if (role.has_value() && text_of(reader, role.value()) == "sp") {
        rfl::Result<SpRootJson> read = read_sp_root(root);
        if (!read) {
            throw reflect_error(reader, root, read.error().what());
        }
        return SamlForm(read.value().form());
    }
    rfl::Result<IdpRootJson> read = read_idp_root(root);
    if (!read) {
        throw reflect_error(reader, root, read.error().what());
    }
    return SamlForm(read.value().form());
}

// The checks of the strict JSON of a descriptor and its SAML form, or the first problem.
// reflect-cpp reads the document; the checks read its values with the reader of
// reflect-cpp.
struct DescriptorDocumentJson {
    std::optional<SamlForm> form;
    std::optional<DescriptorError> error;
};

} // namespace json

namespace rfl::parsing {

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::DescriptorDocumentJson,
              ::json::ReflectProcessors> {
    // Always a DescriptorDocumentJson: a problem is its `error`, so that no exception leaves
    // the read of reflect-cpp.
    static Result<::json::DescriptorDocumentJson> read(const ::json::ReflectReader &reader,
                                                       const ::json::ReflectInput &root) {
        try {
            ::json::expect_no_duplicate_members(reader, root, "");
            if (!reader.to_object(root)) {
                throw ::json::form_error("", "the document is not an object");
            }
            ::json::expect_root_words(reader, root);
            ::json::expect_no_null(reader, root, "");
            return ::json::DescriptorDocumentJson{.form = ::json::form_of(reader, root)};
        } catch (const DescriptorError &error) {
            return ::json::DescriptorDocumentJson{.error = error};
        }
    }
};

} // namespace rfl::parsing

namespace json {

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
    // Strict JSON: no comment, no data after the value, UTF-8 only.
    rfl::Result<DescriptorDocumentJson> document = read_json<DescriptorDocumentJson>(text);
    if (!document) {
        throw strict_error("the descriptor is not strict JSON in UTF-8");
    }
    const std::optional<DescriptorError> &error = document.value().error;
    if (error.has_value()) {
        throw DescriptorError{error.value().problem};
    }
    const std::optional<SamlForm> &form = document.value().form;
    if (!form.has_value()) {
        throw strict_error("the descriptor is not strict JSON in UTF-8");
    }

    SamlDescriptor descriptor = {.form = form.value()};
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
