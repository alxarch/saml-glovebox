// The keys of a role and their certificates, the sizes of the keys and the lists of the
// algorithms of the entity, and the scopes of an identity provider: their read and write
// functions (descriptor_parts.hpp).
#include "descriptor_parts.hpp"

#include <optional>

#include "../descriptor_forms.hpp"

namespace json {

// ---- The certificate of a key ----

// True for a character of base64.
static bool is_base64_character(char character) {
    return (character >= 'A' && character <= 'Z') || (character >= 'a' && character <= 'z') ||
           (character >= '0' && character <= '9') || character == '+' || character == '/';
}

// True for base64 text with no white space: one group of four characters at least, and
// then nothing, or a group of two characters and "==", or of three characters and "=".
static bool is_der_base64(std::string_view text) {
    if (text.size() % 4 != 0) {
        return false;
    }
    size_t padding = 0;
    if (text.ends_with("==")) {
        padding = 2;
    } else if (text.ends_with("=")) {
        padding = 1;
    }
    // A group with "=" at its end is not a full group: one full group is in front of it.
    size_t full_groups = text.size() / 4;
    if (padding > 0) {
        full_groups = full_groups - 1;
    }
    if (full_groups == 0) {
        return false;
    }
    for (char character : text.substr(0, text.size() - padding)) {
        if (!is_base64_character(character)) {
            return false;
        }
    }
    return true;
}

static CertificateFile read_certificate_file(yyjson_val *value, const std::string &context) {
    CertificateFile file;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "source") {
            // The tag: read_certificate read it.
        } else if (name == "path") {
            std::string inner = member_context(context, name);
            std::string text = read_string_of(member, 1, 4096, inner);
            if (!is_text(text)) {
                throw wrong_form(inner, text, "a path with no white space at its ends");
            }
            file.path = CertificatePath{.text = text};
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "path", context);
    return file;
}

static CertificateInline read_certificate_inline(yyjson_val *value, const std::string &context) {
    CertificateInline certificate;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "source") {
            // The tag: read_certificate read it.
        } else if (name == "der_base64") {
            std::string inner = member_context(context, name);
            std::string text = read_string_of(member, 1, 16384, inner);
            if (!is_der_base64(text)) {
                throw wrong_form(inner, text, "base64 text with no white space");
            }
            certificate.der_base64 = DerBase64{.text = text};
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "der_base64", context);
    return certificate;
}

static DescriptorCertificate read_certificate(yyjson_val *value, const std::string &context) {
    std::string source = read_union_tag(value, "source", context);
    if (source == "file") {
        return read_certificate_file(value, form_context(context, "source", source));
    }
    if (source == "inline") {
        return read_certificate_inline(value, form_context(context, "source", source));
    }
    throw unknown_form(context, "source", source, "file, inline");
}

static yyjson_mut_val *certificate_value(yyjson_mut_doc *doc,
                                         const DescriptorCertificate &certificate) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    switch (source_of(certificate)) {
    case CertificateFile::source:
        put_text(doc, object, "source", "file");
        put_text(doc, object, "path", std::get<CertificateFile>(certificate).path.text);
        break;
    case CertificateInline::source:
        put_text(doc, object, "source", "inline");
        put_text(doc, object, "der_base64",
                 std::get<CertificateInline>(certificate).der_base64.text);
        break;
    }
    return object;
}

// ---- The algorithms of a key that encrypts ----

static ContentEncryptionMethods read_content_encryption_methods(yyjson_val *value,
                                                                const std::string &context) {
    ContentEncryptionMethods methods;
    for (yyjson_val *item : expect_array(value, context)) {
        std::optional<EncryptionMethod> method =
            encryption_method_from_word(read_string(item, context));
        if (!method.has_value()) {
            throw not_a_word(context);
        }
        methods.items.push_back(method.value());
    }
    expect_item_count(methods.items.size(), ContentEncryptionMethods::min_items,
                      ContentEncryptionMethods::max_items, context);
    return methods;
}

static KeyTransportMethods read_key_transport_methods(yyjson_val *value,
                                                      const std::string &context) {
    KeyTransportMethods methods;
    for (yyjson_val *item : expect_array(value, context)) {
        std::optional<KeyTransportAlgorithm> method =
            key_transport_from_text(read_string(item, context));
        if (!method.has_value()) {
            throw not_a_word(context);
        }
        methods.items.push_back(method.value());
    }
    expect_item_count(methods.items.size(), KeyTransportMethods::min_items,
                      KeyTransportMethods::max_items, context);
    return methods;
}

// Adds the two lists of the algorithms of a key that encrypts at the end of `object`.
static void put_encryption_methods(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                   const std::optional<ContentEncryptionMethods> &content,
                                   const std::optional<KeyTransportMethods> &transport) {
    if (content.has_value()) {
        yyjson_mut_val *list = yyjson_mut_arr(doc);
        for (EncryptionMethod method : content.value().items) {
            yyjson_mut_arr_append(list, text_value(doc, encryption_method_word(method)));
        }
        put_list(doc, object, "content_encryption_methods", list);
    }
    if (transport.has_value()) {
        yyjson_mut_val *list = yyjson_mut_arr(doc);
        for (KeyTransportAlgorithm method : transport.value().items) {
            yyjson_mut_arr_append(list, text_value(doc, key_transport_text(method)));
        }
        put_list(doc, object, "key_transport_methods", list);
    }
}

// ---- The keys ----

static SigningKey read_signing_key(yyjson_val *value, const std::string &context) {
    SigningKey key;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "use") {
            // The tag: read_key read it.
        } else if (name == "certificate") {
            key.certificate = read_certificate(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "certificate", context);
    return key;
}

static EncryptionKey read_encryption_key(yyjson_val *value, const std::string &context) {
    EncryptionKey key;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "use") {
            // The tag: read_key read it.
        } else if (name == "certificate") {
            key.certificate = read_certificate(member, member_context(context, name));
        } else if (name == "content_encryption_methods") {
            key.content_encryption_methods =
                read_content_encryption_methods(member, member_context(context, name));
        } else if (name == "key_transport_methods") {
            key.key_transport_methods =
                read_key_transport_methods(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "certificate", context);
    return key;
}

static DescriptorKey read_key(yyjson_val *value, const std::string &context) {
    std::string use = read_union_tag(value, "use", context);
    if (use == "signing") {
        return read_signing_key(value, form_context(context, "use", use));
    }
    if (use == "encryption") {
        return read_encryption_key(value, form_context(context, "use", use));
    }
    if (use == "signing_and_encryption") {
        // The members of this form are those of an encryption key.
        EncryptionKey key = read_encryption_key(value, form_context(context, "use", use));
        return SigningAndEncryptionKey{
            .certificate = key.certificate,
            .content_encryption_methods = key.content_encryption_methods,
            .key_transport_methods = key.key_transport_methods,
        };
    }
    throw unknown_form(context, "use", use, "signing, encryption, signing_and_encryption");
}

DescriptorKeys read_keys(yyjson_val *value, const std::string &context) {
    DescriptorKeys keys;
    for (yyjson_val *item : expect_array(value, context)) {
        keys.items.push_back(read_key(item, context));
    }
    expect_item_count(keys.items.size(), DescriptorKeys::min_items, DescriptorKeys::max_items,
                      context);
    return keys;
}

static yyjson_mut_val *key_value(yyjson_mut_doc *doc, const DescriptorKey &key) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    switch (use_of(key)) {
    case SigningKey::use:
        put_text(doc, object, "use", "signing");
        put_value(doc, object, "certificate",
                  certificate_value(doc, std::get<SigningKey>(key).certificate));
        break;
    case EncryptionKey::use: {
        const EncryptionKey &encryption = std::get<EncryptionKey>(key);
        put_text(doc, object, "use", "encryption");
        put_value(doc, object, "certificate", certificate_value(doc, encryption.certificate));
        put_encryption_methods(doc, object, encryption.content_encryption_methods,
                               encryption.key_transport_methods);
        break;
    }
    case SigningAndEncryptionKey::use: {
        const SigningAndEncryptionKey &both = std::get<SigningAndEncryptionKey>(key);
        put_text(doc, object, "use", "signing_and_encryption");
        put_value(doc, object, "certificate", certificate_value(doc, both.certificate));
        put_encryption_methods(doc, object, both.content_encryption_methods,
                               both.key_transport_methods);
        break;
    }
    }
    return object;
}

yyjson_mut_val *keys_value(yyjson_mut_doc *doc, const DescriptorKeys &keys) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const DescriptorKey &key : keys.items) {
        yyjson_mut_arr_append(list, key_value(doc, key));
    }
    return list;
}

// ---- The algorithms of the entity ----

static DigestMethods read_digest_methods(yyjson_val *value, const std::string &context) {
    DigestMethods methods;
    for (yyjson_val *item : expect_array(value, context)) {
        std::optional<DigestMethod> method = digest_method_from_word(read_string(item, context));
        if (!method.has_value()) {
            throw not_a_word(context);
        }
        methods.items.push_back(method.value());
    }
    expect_item_count(methods.items.size(), DigestMethods::min_items, DigestMethods::max_items,
                      context);
    return methods;
}

static SignatureMethod read_signature_method(yyjson_val *value, const std::string &context) {
    std::optional<SignatureMethod> method = signature_method_from_word(read_string(value, context));
    if (!method.has_value()) {
        throw not_a_word(context);
    }
    return method.value();
}

static KeyBits read_key_bits(yyjson_val *value, const std::string &context) {
    return KeyBits{.number = read_number(value, 256, 16384, context)};
}

static SigningMethodSupport read_signing_method(yyjson_val *value, const std::string &context) {
    SigningMethodSupport support;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "method") {
            support.method = read_signature_method(member, member_context(context, name));
        } else if (name == "min_key_bits") {
            support.min_key_bits = read_key_bits(member, member_context(context, name));
        } else if (name == "max_key_bits") {
            support.max_key_bits = read_key_bits(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "method", context);
    return support;
}

static SigningMethods read_signing_methods(yyjson_val *value, const std::string &context) {
    SigningMethods methods;
    for (yyjson_val *item : expect_array(value, context)) {
        methods.items.push_back(read_signing_method(item, context));
    }
    expect_item_count(methods.items.size(), SigningMethods::min_items, SigningMethods::max_items,
                      context);
    return methods;
}

AlgorithmSupport read_algorithm_support(yyjson_val *value, const std::string &context) {
    AlgorithmSupport support;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "digest_methods") {
            support.digest_methods = read_digest_methods(member, member_context(context, name));
        } else if (name == "signing_methods") {
            support.signing_methods = read_signing_methods(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    return support;
}

yyjson_mut_val *algorithm_support_value(yyjson_mut_doc *doc, const AlgorithmSupport &support) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    if (support.digest_methods.has_value()) {
        yyjson_mut_val *list = yyjson_mut_arr(doc);
        for (DigestMethod method : support.digest_methods.value().items) {
            yyjson_mut_arr_append(list, text_value(doc, digest_method_word(method)));
        }
        put_list(doc, object, "digest_methods", list);
    }
    if (support.signing_methods.has_value()) {
        yyjson_mut_val *list = yyjson_mut_arr(doc);
        for (const SigningMethodSupport &method : support.signing_methods.value().items) {
            yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, list);
            put_text(doc, item, "method", signature_method_word(method.method));
            if (method.min_key_bits.has_value()) {
                put_integer(doc, item, "min_key_bits", method.min_key_bits.value().number);
            }
            if (method.max_key_bits.has_value()) {
                put_integer(doc, item, "max_key_bits", method.max_key_bits.value().number);
            }
        }
        put_list(doc, object, "signing_methods", list);
    }
    return object;
}

// ---- The scopes ----

static LiteralScope read_literal_scope(yyjson_val *value, const std::string &context) {
    LiteralScope scope;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "match") {
            // The tag: read_scope read it.
        } else if (name == "value") {
            std::string inner = member_context(context, name);
            std::string text = read_string_of(member, 1, 255, inner);
            if (!is_token(text)) {
                throw wrong_form(inner, text, "a text with no white space");
            }
            scope.value = ScopeText{.text = text};
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "value", context);
    return scope;
}

static RegexpScope read_regexp_scope(yyjson_val *value, const std::string &context) {
    RegexpScope scope;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "match") {
            // The tag: read_scope read it.
        } else if (name == "pattern") {
            std::string inner = member_context(context, name);
            std::string text = read_string_of(member, 1, 1024, inner);
            if (!is_token(text)) {
                throw wrong_form(inner, text, "a text with no white space");
            }
            scope.pattern = ScopeRegexp{.text = text};
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "pattern", context);
    return scope;
}

static Scope read_scope(yyjson_val *value, const std::string &context) {
    std::string match = read_union_tag(value, "match", context);
    if (match == "literal") {
        return read_literal_scope(value, form_context(context, "match", match));
    }
    if (match == "regexp") {
        return read_regexp_scope(value, form_context(context, "match", match));
    }
    throw unknown_form(context, "match", match, "literal, regexp");
}

Scopes read_scopes(yyjson_val *value, const std::string &context) {
    Scopes scopes;
    for (yyjson_val *item : expect_array(value, context)) {
        scopes.items.push_back(read_scope(item, context));
    }
    expect_item_count(scopes.items.size(), Scopes::min_items, Scopes::max_items, context);
    return scopes;
}

yyjson_mut_val *scopes_value(yyjson_mut_doc *doc, const Scopes &scopes) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const Scope &scope : scopes.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        switch (match_of(scope)) {
        case LiteralScope::match:
            put_text(doc, object, "match", "literal");
            put_text(doc, object, "value", std::get<LiteralScope>(scope).value.text);
            break;
        case RegexpScope::match:
            put_text(doc, object, "match", "regexp");
            put_text(doc, object, "pattern", std::get<RegexpScope>(scope).pattern.text);
            break;
        }
    }
    return list;
}

} // namespace json
