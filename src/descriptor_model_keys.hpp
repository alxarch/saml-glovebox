// The keys of a role and their certificates, the scopes of an identity provider, the sizes
// of the keys and the algorithms of the entity. A part of descriptor_model.hpp: the rules
// of the model are there.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "algorithms.hpp"
#include "items.hpp"
#include "words.hpp"


// ---- The tags of the unions ----

// The tag `use` of a key. SIGNING_AND_ENCRYPTION is an md:KeyDescriptor with no use.
enum class KeyUse {
    SIGNING,
    ENCRYPTION,
    SIGNING_AND_ENCRYPTION,
};

// The tag `source` of a certificate.
enum class CertificateSource {
    FILE,
    INLINE,
};

// The tag `match` of a scope.
enum class ScopeMatch {
    LITERAL,
    REGEXP,
};

// ---- Keys ----

// The path of a certificate file: 1 to 4096 characters, with no white space at the start
// or at the end.
struct CertificatePath {
    std::string text;
    bool operator==(const CertificatePath &other) const = default;
};

// The base64 text of the DER bytes of a certificate, with no white space: 1 to 16384
// characters.
struct DerBase64 {
    std::string text;
    bool operator==(const DerBase64 &other) const = default;
};

// A certificate in a file, PEM or DER. A relative path is relative to the directory of the
// descriptor file.
struct CertificateFile {
    static constexpr CertificateSource source = CertificateSource::FILE;
    CertificatePath path;
    bool operator==(const CertificateFile &other) const = default;
};

// A certificate in the descriptor.
struct CertificateInline {
    static constexpr CertificateSource source = CertificateSource::INLINE;
    DerBase64 der_base64;
    bool operator==(const CertificateInline &other) const = default;
};

// The certificate of a key.
using DescriptorCertificate = std::variant<CertificateFile, CertificateInline>;
inline CertificateSource source_of(const DescriptorCertificate &certificate) {
    return std::visit([](const auto &form) { return form.source; }, certificate);
}

// The md:EncryptionMethod elements of a key for the data, and for the key: 1 to 8 each,
// with the preferred one first. Two equal items are refused (descriptor_checks.cpp).
using ContentEncryptionMethods = Items<EncryptionMethod, 1, 8>;
using KeyTransportMethods = Items<KeyTransportAlgorithm, 1, 8>;

// An md:KeyDescriptor with use="signing".
struct SigningKey {
    static constexpr KeyUse use = KeyUse::SIGNING;
    DescriptorCertificate certificate;
    bool operator==(const SigningKey &other) const = default;
};

// An md:KeyDescriptor with use="encryption", with its md:EncryptionMethod elements.
struct EncryptionKey {
    static constexpr KeyUse use = KeyUse::ENCRYPTION;
    DescriptorCertificate certificate;
    std::optional<ContentEncryptionMethods> content_encryption_methods;
    std::optional<KeyTransportMethods> key_transport_methods;
    bool operator==(const EncryptionKey &other) const = default;
};

// An md:KeyDescriptor with no use: the key is for signatures and for encryption.
struct SigningAndEncryptionKey {
    static constexpr KeyUse use = KeyUse::SIGNING_AND_ENCRYPTION;
    DescriptorCertificate certificate;
    std::optional<ContentEncryptionMethods> content_encryption_methods;
    std::optional<KeyTransportMethods> key_transport_methods;
    bool operator==(const SigningAndEncryptionKey &other) const = default;
};

// An md:KeyDescriptor.
using DescriptorKey = std::variant<SigningKey, EncryptionKey, SigningAndEncryptionKey>;
inline KeyUse use_of(const DescriptorKey &key) {
    return std::visit([](const auto &form) { return form.use; }, key);
}

// The definition `keys`: 1 to 8 keys.
using DescriptorKeys = Items<DescriptorKey, 1, 8>;

// ---- Scopes ----

// The text of a literal scope: no white space, 1 to 255 characters.
struct ScopeText {
    std::string text;
    bool operator==(const ScopeText &other) const = default;
};

// The regular expression of a scope: no white space, 1 to 1024 characters.
struct ScopeRegexp {
    std::string text;
    bool operator==(const ScopeRegexp &other) const = default;
};

// shibmd:Scope with regexp="false": the scope is this text.
struct LiteralScope {
    static constexpr ScopeMatch match = ScopeMatch::LITERAL;
    ScopeText value;
    bool operator==(const LiteralScope &other) const = default;
};

// shibmd:Scope with regexp="true": the scope is each text that the expression agrees with.
struct RegexpScope {
    static constexpr ScopeMatch match = ScopeMatch::REGEXP;
    ScopeRegexp pattern;
    bool operator==(const RegexpScope &other) const = default;
};

// A shibmd:Scope.
using Scope = std::variant<LiteralScope, RegexpScope>;
inline ScopeMatch match_of(const Scope &scope) {
    return std::visit([](const auto &form) { return form.match; }, scope);
}

// The scopes of an identity provider: 1 to 64. Two equal scopes are refused
// (descriptor_checks.cpp).
using Scopes = Items<Scope, 1, 64>;

// ---- Algorithms ----

// The size of a key in bits: 256 to 16384.
struct KeyBits {
    int64_t number = 0;
    bool operator==(const KeyBits &other) const = default;
};

// alg:SigningMethod.
struct SigningMethodSupport {
    SignatureMethod method = SignatureMethod::RSA_SHA256;
    std::optional<KeyBits> min_key_bits;
    std::optional<KeyBits> max_key_bits;
    bool operator==(const SigningMethodSupport &other) const = default;
};

// The alg:DigestMethod elements: 1 to 8, with no two equal (descriptor_checks.cpp).
using DigestMethods = Items<DigestMethod, 1, 8>;

// The alg:SigningMethod elements: 1 to 16.
using SigningMethods = Items<SigningMethodSupport, 1, 16>;

// alg:DigestMethod and alg:SigningMethod of the entity. One list at least is there.
struct AlgorithmSupport {
    std::optional<DigestMethods> digest_methods;
    std::optional<SigningMethods> signing_methods;
    bool operator==(const AlgorithmSupport &other) const = default;
};

// ---- Keys ----

// The certificate of a key, of each form.
const DescriptorCertificate &key_certificate(const DescriptorKey &key);

// True for a key that signs: use "signing" or "signing_and_encryption".
bool key_signs(const DescriptorKey &key);

// True for a key that encrypts: use "encryption" or "signing_and_encryption".
bool key_encrypts(const DescriptorKey &key);

// The algorithms for the data of a key that encrypts. Nothing for a signing key, and for a
// key with no list.
std::vector<EncryptionMethod> key_content_encryption_methods(const DescriptorKey &key);

// The algorithms for the key of a key that encrypts. Nothing for a signing key, and for a
// key with no list.
std::vector<KeyTransportAlgorithm> key_transport_methods(const DescriptorKey &key);
