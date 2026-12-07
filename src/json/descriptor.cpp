#include "descriptor.hpp"
#include "descriptor_members.hpp"
#include "descriptor_parts.hpp"

#include <cstdint>
#include <set>
#include <stdexcept>

#include <yyjson.h>

#include "../descriptor_forms.hpp"
#include "../handles.hpp"
#include "../limits.hpp"

namespace json {

static const char CODE_JSON_STRICT[] = "descriptor-JSON-01";
static const char CODE_VERSION[] = "descriptor-VERSION-01";
static const char CODE_PROTOCOL[] = "descriptor-PROTOCOL-01";

static const char DOCUMENT_WORD[] = "saml-glovebox-descriptor";
static const char PROTOCOL_SAML[] = "saml";

// ---- The descriptor ----

// The lists that conforms_to can be, in the order of the settings.
static std::vector<profiles::Profile> read_conforms_to(yyjson_val *value,
                                                       const std::string &pointer) {
    std::vector<std::vector<profiles::Profile>> permitted = {
        {profiles::Profile::WEB_SSO},
        {profiles::Profile::SAML2INT},
        {profiles::Profile::EIDAS},
        {profiles::Profile::SAML2INT, profiles::Profile::EIDAS},
    };
    if (!yyjson_is_arr(value)) {
        throw form_error(pointer, "the value is not a list");
    }
    std::vector<profiles::Profile> list;
    yyjson_arr_iter iterator = yyjson_arr_iter_with(value);
    for (yyjson_val *item = yyjson_arr_iter_next(&iterator); item != nullptr;
         item = yyjson_arr_iter_next(&iterator)) {
        std::optional<profiles::Profile> profile;
        if (yyjson_is_str(item)) {
            profile =
                profiles::from_text(std::string_view(yyjson_get_str(item), yyjson_get_len(item)));
        }
        if (!profile.has_value()) {
            throw form_error(pointer, "the list is not one of the lists of profiles");
        }
        list.push_back(profile.value());
    }
    for (const std::vector<profiles::Profile> &candidate : permitted) {
        if (candidate == list) {
            return list;
        }
    }
    throw form_error(pointer,
                     "the list is not [web_sso], [saml2int], [eidas] or [saml2int, eidas]");
}

// The entity ID. descriptor-ID-01 is the code of an entity ID of more than 1024 bytes
// that the schema accepts, because the schema counts characters.
static std::string read_entity_id(yyjson_val *value) {
    if (yyjson_is_str(value) && yyjson_get_len(value) > MAX_ENTITY_ID_BYTES &&
        character_count(std::string_view(yyjson_get_str(value), yyjson_get_len(value))) <=
            MAX_ENTITY_ID_BYTES) {
        throw DescriptorError{{.code = "descriptor-ID-01",
                               .pointer = "/entity_id",
                               .message = "the entity ID is more than 1024 bytes"}};
    }
    return read_uri(value, "/entity_id", MAX_ENTITY_ID_BYTES);
}

// The members that the two forms of the SAML descriptor have.
static const std::vector<std::string_view> COMMON_MEMBERS = {
    "document",
    "version",
    "protocol",
    "conforms_to",
    "role",
    "entity_id",
    "keys",
    "single_logout_services",
    "name_id_formats",
    "ui_info",
    "eidas",
    "role_extensions",
    "organization",
    "contacts",
    "registration",
    "entity_attributes",
    "algorithm_support",
    "entity_extensions",
};

static SpDescriptor with_tail(SpDescriptor sp, const CommonTail &tail) {
    sp.single_logout_services = tail.single_logout_services;
    sp.name_id_formats = tail.name_id_formats;
    sp.ui_info = tail.ui_info;
    sp.role_extensions = tail.role_extensions;
    sp.organization = tail.organization;
    sp.contacts = tail.contacts;
    sp.registration = tail.registration;
    sp.entity_attributes = tail.entity_attributes;
    sp.algorithm_support = tail.algorithm_support;
    sp.entity_extensions = tail.entity_extensions;
    return sp;
}

static IdpDescriptor with_tail(IdpDescriptor idp, const CommonTail &tail) {
    idp.single_logout_services = tail.single_logout_services;
    idp.name_id_formats = tail.name_id_formats;
    idp.ui_info = tail.ui_info;
    idp.role_extensions = tail.role_extensions;
    idp.organization = tail.organization;
    idp.contacts = tail.contacts;
    idp.registration = tail.registration;
    idp.entity_attributes = tail.entity_attributes;
    idp.algorithm_support = tail.algorithm_support;
    idp.entity_extensions = tail.entity_extensions;
    return idp;
}

// The SAML form of the descriptor, after the check of `document`, `version` and
// `protocol`.
static SamlDescriptor read_saml_descriptor(yyjson_val *root) {
    yyjson_val *role_value = yyjson_obj_get(root, "role");
    if (role_value == nullptr) {
        throw form_error("", "the member role is necessary");
    }
    std::optional<Role> role = role_from_text(read_string(role_value, "/role", 0, 64));
    if (!role.has_value()) {
        throw form_error("/role", "the role is not sp or idp");
    }
    std::vector<std::string_view> permitted = COMMON_MEMBERS;
    switch (role.value()) {
    case SpDescriptor::role:
        for (std::string_view name :
             {"authn_requests_signed", "want_assertions_signed", "assertion_consumer_services",
              "attribute_consuming_services", "discovery_responses"}) {
            permitted.push_back(name);
        }
        break;
    case IdpDescriptor::role:
        for (std::string_view name : {"want_authn_requests_signed", "single_sign_on_services",
                                      "attributes", "scopes", "disco_hints"}) {
            permitted.push_back(name);
        }
        break;
    }
    Members members = expect_object(root, "", permitted);

    std::vector<profiles::Profile> conforms_to =
        read_conforms_to(expect_member(members, "conforms_to"), "/conforms_to");
    std::string entity_id = read_entity_id(expect_member(members, "entity_id"));
    std::vector<DescriptorKey> keys = read_keys(expect_member(members, "keys"), "/keys");
    switch (role.value()) {
    case SpDescriptor::role: {
        SpDescriptor sp = read_sp_head(members, conforms_to, entity_id, keys);
        return SamlDescriptor{.form = with_tail(sp, read_common_tail(members))};
    }
    case IdpDescriptor::role: {
        IdpDescriptor idp = read_idp_head(members, conforms_to, entity_id, keys);
        return SamlDescriptor{.form = with_tail(idp, read_common_tail(members))};
    }
    }
}

// ---- Strict JSON ----

static DescriptorError strict_error(const std::string &message) {
    return DescriptorError{{.code = CODE_JSON_STRICT, .pointer = "", .message = message}};
}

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

    // `document`, `version` and `protocol`, in this order: each is one comparison.
    yyjson_val *document_word = yyjson_obj_get(root, "document");
    if (document_word == nullptr) {
        throw form_error("", "the member document is necessary");
    }
    if (read_string(document_word, "/document", 0, 2048) != DOCUMENT_WORD) {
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
    if (read_string(protocol, "/protocol", 0, 2048) != PROTOCOL_SAML) {
        throw DescriptorError{{.code = CODE_PROTOCOL,
                               .pointer = "/protocol",
                               .message = "this executable serves the protocol saml only"}};
    }
    return read_saml_descriptor(root);
}

// ---- Encoding ----

static void put_word(yyjson_mut_doc *doc, yyjson_mut_val *object, const char *name,
                     std::string_view word) {
    yyjson_mut_obj_add_strncpy(doc, object, name, word.data(), word.size());
}

static void append_text(yyjson_mut_doc *doc, yyjson_mut_val *array, std::string_view text) {
    yyjson_mut_arr_add_strncpy(doc, array, text.data(), text.size());
}

static yyjson_mut_val *encode_certificate(yyjson_mut_doc *doc,
                                          const DescriptorCertificate &certificate) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    switch (source_of(certificate)) {
    case CertificateFile::source: {
        const std::string &path = std::get<CertificateFile>(certificate).path;
        put_word(doc, object, "source", "file");
        yyjson_mut_obj_add_strncpy(doc, object, "path", path.data(), path.size());
        break;
    }
    case CertificateInline::source: {
        const std::string &text = std::get<CertificateInline>(certificate).der_base64;
        put_word(doc, object, "source", "inline");
        yyjson_mut_obj_add_strncpy(doc, object, "der_base64", text.data(), text.size());
        break;
    }
    }
    return object;
}

// The word of the use of a key.
static std::string_view use_word(const DescriptorKey &key) {
    switch (use_of(key)) {
    case SigningKey::use:
        return "signing";
    case EncryptionKey::use:
        return "encryption";
    case SigningAndEncryptionKey::use:
        return "signing_and_encryption";
    }
}

static yyjson_mut_val *encode_key(yyjson_mut_doc *doc, const DescriptorKey &key) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_word(doc, object, "use", use_word(key));
    yyjson_mut_obj_add_val(doc, object, "certificate",
                           encode_certificate(doc, key_certificate(key)));
    std::vector<EncryptionMethod> content = key_content_encryption_methods(key);
    if (!content.empty()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "content_encryption_methods");
        for (EncryptionMethod method : content) {
            append_text(doc, array, encryption_method_word(method));
        }
    }
    std::vector<KeyTransportAlgorithm> transport = key_transport_methods(key);
    if (!transport.empty()) {
        yyjson_mut_val *array = yyjson_mut_obj_add_arr(doc, object, "key_transport_methods");
        for (KeyTransportAlgorithm method : transport) {
            append_text(doc, array, key_transport_text(method));
        }
    }
    return object;
}

// The place of `keys` in the object of the descriptor: after `document`, `version`,
// `protocol`, `conforms_to`, `role`, `entity_id` and the flags of the role, as in the schema.
// Each form has a case that returns: the union rule of docs/code-style.md puts nothing after
// the switch.
static size_t keys_place(const SamlForm &form) {
    // cppcheck-suppress missingReturn
    switch (role_of(form)) {
    case SpDescriptor::role:
        // authn_requests_signed and want_assertions_signed.
        return 8;
    case IdpDescriptor::role:
        // want_authn_requests_signed.
        return 7;
    }
}

static std::string encode_saml_descriptor(const SamlDescriptor &descriptor) {
    JsonMutDoc document(yyjson_mut_doc_new(nullptr));
    yyjson_mut_doc *doc = document.get();
    yyjson_mut_val *root = yyjson_mut_obj(doc);
    yyjson_mut_doc_set_root(doc, root);

    put_word(doc, root, "document", DOCUMENT_WORD);
    yyjson_mut_obj_add_int(doc, root, "version", DESCRIPTOR_VERSION);
    put_word(doc, root, "protocol", PROTOCOL_SAML);
    yyjson_mut_val *conforms_to = yyjson_mut_obj_add_arr(doc, root, "conforms_to");
    for (profiles::Profile profile : conforms_to_of(descriptor.form)) {
        append_text(doc, conforms_to, profiles::name(profile));
    }
    put_saml_descriptor_members(doc, root, descriptor);
    yyjson_mut_val *keys = yyjson_mut_arr(doc);
    for (const DescriptorKey &key : keys_of(descriptor.form)) {
        yyjson_mut_arr_append(keys, encode_key(doc, key));
    }
    yyjson_mut_obj_insert(root, yyjson_mut_str(doc, "keys"), keys, keys_place(descriptor.form));

    MallocText text(yyjson_mut_write(doc, YYJSON_WRITE_PRETTY_TWO_SPACES, nullptr));
    if (text == nullptr) {
        throw std::runtime_error("the JSON of the descriptor cannot be written");
    }
    return std::string(text.get()) + "\n";
}

std::string encode_descriptor(const Descriptor &descriptor) {
    switch (protocol_of(descriptor)) {
    case SamlDescriptor::protocol:
        return encode_saml_descriptor(std::get<SamlDescriptor>(descriptor));
    }
}

} // namespace json
