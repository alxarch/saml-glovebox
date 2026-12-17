// The JSON text of a descriptor to its structs, and the structs to JSON text.
// SPECIFICATION.md, section 13.1.1, and descriptor.schema.json.
//
// The read and write functions of descriptor_parts.hpp make the structs of
// descriptor_model.hpp: the members and their names, the required members, the closed
// objects, the words of the enums, the tag of each union, and the form of each value: a
// pattern, a length, a range and the number of items of a list. The rules with a code and
// the rules on more than one value are checks on the decoded structs
// (descriptor_checks.cpp). descriptor_sp.cpp and descriptor_idp.cpp read and write the
// members of a role.
//
// The rules on the whole document are here, in front of the read of the members:
// - strict JSON: UTF-8, no comment, no member two times in an object, no data after the
//   value, 64 levels and 1 MiB at most (descriptor-JSON-01);
// - `document`, `version` and `protocol`: their words have their own codes
//   (descriptor-VERSION-01 and descriptor-PROTOCOL-01);
// - no value is null: an absent member is the only way to leave a value out
//   (descriptor-JSON-02).
#include "descriptor.hpp"

#include <cstdint>
#include <cstdlib>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>

#include "descriptor_checks.hpp"
#include "descriptor_parts.hpp"
#include "levels.hpp"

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

// Throws descriptor-JSON-01 if an object of the value, at each level, has a member two
// times. A JSON library keeps one of two equal members and says nothing. The function
// calls itself for each level; json_depth limits the levels.
static void expect_no_duplicate_members(yyjson_val *value, const std::string &pointer) {
    if (yyjson_is_arr(value)) {
        size_t index = 0;
        for (yyjson_val *item : items_of(value)) {
            expect_no_duplicate_members(item, item_pointer(pointer, index));
            index = index + 1;
        }
        return;
    }
    std::set<std::string> names;
    for (const auto &[name, member] : members_of(value)) {
        std::string place = member_pointer(pointer, name);
        if (!names.insert(name).second) {
            throw DescriptorError{{.code = CODE_JSON_STRICT,
                                   .pointer = place,
                                   .message = "the member is there two times in one object"}};
        }
        expect_no_duplicate_members(member, place);
    }
}

// Throws descriptor-JSON-02 if a value of the document, at each level, is null. The
// descriptor has no null: an absent member is the only way to say that the XML has no such
// element.
static void expect_no_null(yyjson_val *value, const std::string &pointer) {
    if (yyjson_is_null(value)) {
        throw form_error(pointer, "the value is null");
    }
    if (yyjson_is_arr(value)) {
        size_t index = 0;
        for (yyjson_val *item : items_of(value)) {
            expect_no_null(item, item_pointer(pointer, index));
            index = index + 1;
        }
        return;
    }
    for (const auto &[name, member] : members_of(value)) {
        expect_no_null(member, member_pointer(pointer, name));
    }
}

// ---- The members of the root object ----

// True for a text of `minimum` to `maximum` characters.
static bool is_text_of(const std::string &text, size_t minimum, size_t maximum) {
    size_t count = text_characters(text);
    return count >= minimum && count <= maximum;
}

// The member `document`, `version` or `protocol` of the root object, with its own code.
static void expect_root_words(yyjson_val *root) {
    yyjson_val *document_word = member_of(root, "document");
    if (document_word == nullptr) {
        throw form_error("", "the member document is necessary");
    }
    std::optional<std::string> document_text = text_of(document_word);
    if (!document_text.has_value() || !is_text_of(document_text.value(), 1, 2048)) {
        throw form_error("/document", "the value is not a text");
    }
    if (document_text.value() != DOCUMENT_WORD) {
        throw DescriptorError{{.code = CODE_VERSION,
                               .pointer = "/document",
                               .message = "the document is not a saml-glovebox-descriptor"}};
    }
    yyjson_val *version = member_of(root, "version");
    if (version == nullptr) {
        throw form_error("", "the member version is necessary");
    }
    // A whole number that is not negative, or a negative one: the two are integers.
    if (!yyjson_is_int(version)) {
        throw form_error("/version", "the value is not an integer");
    }
    if (!yyjson_is_uint(version) ||
        yyjson_get_uint(version) != static_cast<uint64_t>(DESCRIPTOR_VERSION)) {
        throw DescriptorError{{.code = CODE_VERSION,
                               .pointer = "/version",
                               .message = "this executable reads the version 1 of the descriptor"}};
    }
    yyjson_val *protocol = member_of(root, "protocol");
    if (protocol == nullptr) {
        throw form_error("", "the member protocol is necessary");
    }
    std::optional<std::string> protocol_text = text_of(protocol);
    if (!protocol_text.has_value() || !is_text_of(protocol_text.value(), 1, 2048)) {
        throw form_error("/protocol", "the value is not a text");
    }
    if (protocol_text.value() != PROTOCOL_SAML) {
        throw DescriptorError{{.code = CODE_PROTOCOL,
                               .pointer = "/protocol",
                               .message = "this executable serves the protocol saml only"}};
    }
}

// ---- The place of a problem of the form ----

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
    if (end == position || end + 2 > text.size() || text[end] != ':' || text[end + 1] != ' ') {
        return std::nullopt;
    }
    return std::make_pair(number, end + 2);
}

// The JSON pointer of a problem from the text of its message. The message names the member
// of each level and the index of each list item.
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
        std::optional<std::pair<size_t, size_t>> item = item_number_at(message, i + marker->size());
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
static yyjson_val *input_at_pointer(yyjson_val *root, const std::string &pointer) {
    yyjson_val *current = root;
    if (pointer.empty()) {
        return current;
    }
    if (pointer[0] != '/') {
        return nullptr;
    }
    size_t start = 1;
    for (;;) {
        size_t slash = pointer.find('/', start);
        std::string segment =
            pointer.substr(start, slash == std::string::npos ? std::string::npos : slash - start);
        std::optional<std::string> name = decode_pointer_segment(segment);
        if (!name.has_value()) {
            return nullptr;
        }
        if (yyjson_is_arr(current)) {
            if (name.value().empty() ||
                name.value().find_first_not_of("0123456789") != std::string::npos) {
                return nullptr;
            }
            size_t index = 0;
            for (char character : name.value()) {
                index = index * 10 + static_cast<size_t>(character - '0');
            }
            const std::vector<yyjson_val *> items = items_of(current);
            if (index >= items.size()) {
                return nullptr;
            }
            current = items[index];
        } else {
            yyjson_val *member = member_of(current, name.value());
            if (member == nullptr) {
                return nullptr;
            }
            current = member;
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
static std::optional<std::string> find_member_word(yyjson_val *value, const std::string &pointer,
                                                   const std::string &name,
                                                   const std::string &word) {
    if (yyjson_is_obj(value)) {
        std::optional<std::string> text = text_of(member_of(value, name));
        if (text.has_value() && text.value() == word) {
            return pointer;
        }
        for (const std::pair<std::string, yyjson_val *> &member : members_of(value)) {
            std::optional<std::string> found =
                find_member_word(member.second, member_pointer(pointer, member.first), name, word);
            if (found.has_value()) {
                return found;
            }
        }
        return std::nullopt;
    }
    const std::vector<yyjson_val *> items = items_of(value);
    for (size_t index = 0; index < items.size(); index++) {
        std::optional<std::string> found =
            find_member_word(items[index], item_pointer(pointer, index), name, word);
        if (found.has_value()) {
            return found;
        }
    }
    return std::nullopt;
}

// The place of the union that the text of a message names: "could not match use 'other'". A
// union in a list has no index in the message, so the document gives the place.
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
    // The object of the union is at the place that the message names. Search there, not in
    // the whole document: the same tag word can be at another place.
    yyjson_val *object = input_at_pointer(root, pointer);
    if (object == nullptr) {
        return pointer;
    }
    return find_member_word(object, pointer, name, word).value_or(pointer);
}

// ---- The descriptor ----

// The SAML form of the descriptor: the form of the role that `root` has. A root object
// whose role is not "sp" is read as an identity provider, and that read refuses a role that
// is not "idp". Throws descriptor-JSON-02 for the first value that does not have its form.
static SamlForm form_of(yyjson_val *root) {
    try {
        if (text_of(member_of(root, "role")) == "sp") {
            return SamlForm(read_sp_descriptor(root));
        }
        return SamlForm(read_idp_descriptor(root));
    } catch (const FormProblem &problem) {
        throw form_error(placed_pointer_of(root, problem.message), problem.message);
    }
}

// The JSON text of `descriptor`, with two spaces for each level.
static std::string write_saml_descriptor(const SamlDescriptor &descriptor) {
    MutDoc doc = new_document();
    yyjson_mut_val *root = yyjson_mut_obj(doc.get());
    put_text(doc.get(), root, "document", DOCUMENT_WORD);
    put_integer(doc.get(), root, "version", DESCRIPTOR_VERSION);
    put_text(doc.get(), root, "protocol", PROTOCOL_SAML);
    switch (role_of(descriptor.form)) {
    case SpDescriptor::role:
        put_text(doc.get(), root, "role", "sp");
        put_sp_descriptor(doc.get(), root, std::get<SpDescriptor>(descriptor.form));
        break;
    case IdpDescriptor::role:
        put_text(doc.get(), root, "role", "idp");
        put_idp_descriptor(doc.get(), root, std::get<IdpDescriptor>(descriptor.form));
        break;
    }
    yyjson_mut_doc_set_root(doc.get(), root);
    yyjson_write_err error;
    size_t size = 0;
    char *bytes =
        yyjson_mut_write_opts(doc.get(), YYJSON_WRITE_PRETTY_TWO_SPACES, nullptr, &size, &error);
    if (bytes == nullptr) {
        // A text that is not UTF-8. A descriptor that the decoder or the XML reader made has
        // none.
        throw std::runtime_error(std::string("An error occured while writing to JSON: ") +
                                 error.msg);
    }
    std::string text(bytes, size);
    // yyjson made the text with malloc.
    std::free(bytes);
    return text + "\n";
}

Descriptor decode_descriptor(std::string_view text) {
    if (text.size() > MAX_METADATA_BYTES) {
        throw strict_error("the descriptor is more than 1 MiB");
    }
    if (json_depth(text) > MAX_JSON_DEPTH) {
        throw strict_error("the descriptor has more than 64 levels");
    }
    // Strict JSON: no comment, no data after the value, UTF-8 only.
    Doc document = read_document(text);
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
