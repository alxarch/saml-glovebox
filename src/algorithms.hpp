// The algorithms that the process permits. SPECIFICATION.md, section 10.3.
#pragma once

#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The XML namespaces are in xml_names.hpp.
#include "xml/names.hpp"

// The signature algorithms that the process permits: the values of the Algorithm attribute
// of ds:SignatureMethod, and of SigAlg in a query string. An algorithm that is not in this
// list is not permitted. HMAC is never in the list: its "key" would be public data. SHA-1
// is in the list because identity providers use it.
enum class SignatureMethod {
    RSA_SHA1,
    RSA_SHA224,
    RSA_SHA256,
    RSA_SHA384,
    RSA_SHA512,
    RSA_PSS_SHA256,
    RSA_PSS_SHA384,
    RSA_PSS_SHA512,
    ECDSA_SHA1,
    ECDSA_SHA224,
    ECDSA_SHA256,
    ECDSA_SHA384,
    ECDSA_SHA512,
};

// Each signature algorithm, for a loop.
extern const std::vector<SignatureMethod> ALL_SIGNATURE_METHODS;

// The URI of a signature algorithm.
std::string_view signature_method_uri(SignatureMethod method);

// The signature algorithm of a URI, or nothing if the URI is not a permitted algorithm.
std::optional<SignatureMethod> signature_method_from_uri(std::string_view uri);

// The word of a signature algorithm in the descriptor: "rsa-sha256", "rsa-pss-sha256",
// "ecdsa-sha256" and the others.
std::string_view signature_method_word(SignatureMethod method);

// The signature algorithm of a word of the descriptor, or nothing.
std::optional<SignatureMethod> signature_method_from_word(std::string_view word);

// True for an algorithm with an elliptic curve key (ECDSA), false for one with an RSA key.
bool signature_method_is_elliptic(SignatureMethod method);

// True for an RSA-PSS algorithm: RSA with the PSS padding and MGF1, and a salt length that
// is the length of the digest. False for an RSA PKCS #1 v1.5 algorithm and for ECDSA.
bool signature_method_is_pss(SignatureMethod method);

// The digest algorithms that the process permits: the values of the Algorithm attribute
// of ds:DigestMethod.
enum class DigestMethod {
    SHA1,
    SHA224,
    SHA256,
    SHA384,
    SHA512,
};

// Each digest algorithm, for a loop.
extern const std::vector<DigestMethod> ALL_DIGEST_METHODS;

// The URI of a digest algorithm.
std::string_view digest_method_uri(DigestMethod method);

// The digest algorithm of a URI, or nothing if the URI is not a permitted algorithm.
std::optional<DigestMethod> digest_method_from_uri(std::string_view uri);

// The word of a digest algorithm in the descriptor: "sha1", "sha224", "sha256", "sha384"
// or "sha512".
std::string_view digest_method_word(DigestMethod method);

// The digest algorithm of a word of the descriptor, or nothing.
std::optional<DigestMethod> digest_method_from_word(std::string_view word);

// The canonicalization algorithms that the process permits: exclusive, with and without
// comments. Inclusive canonicalization is not in the list: its time increases with the
// namespace declarations in scope.
enum class CanonicalizationMethod {
    EXCLUSIVE,
    EXCLUSIVE_WITH_COMMENTS,
};

// The canonicalization algorithm of a URI, or nothing if the URI is not a permitted one.
std::optional<CanonicalizationMethod> canonicalization_method_from_uri(std::string_view uri);

// The transforms that the process permits in the reference of a signature: those that keep
// all the content of the signed element.
enum class ReferenceTransform {
    ENVELOPED_SIGNATURE,
    EXCLUSIVE_CANONICALIZATION,
    EXCLUSIVE_CANONICALIZATION_WITH_COMMENTS,
};

// The transform of a URI, or nothing if the URI is not a permitted transform.
std::optional<ReferenceTransform> reference_transform_from_uri(std::string_view uri);

// The algorithms that the process permits for encrypted data: the values of the Algorithm
// attribute of the xenc:EncryptionMethod of xenc:EncryptedData. Triple DES is in the list
// because pysaml2 makes it and identity providers use it.
enum class EncryptionMethod {
    AES128_CBC,
    AES192_CBC,
    AES256_CBC,
    AES128_GCM,
    AES192_GCM,
    AES256_GCM,
    TRIPLE_DES_CBC,
};

// Each data algorithm, for a loop.
extern const std::vector<EncryptionMethod> ALL_ENCRYPTION_METHODS;

// The URI of a data algorithm.
std::string_view encryption_method_uri(EncryptionMethod method);

// The data algorithm of a URI, or nothing if the URI is not a permitted algorithm.
std::optional<EncryptionMethod> encryption_method_from_uri(std::string_view uri);

// The word of a data algorithm in the descriptor: "aes128-cbc", "aes256-gcm",
// "tripledes-cbc" and the others.
std::string_view encryption_method_word(EncryptionMethod method);

// The data algorithm of a word of the descriptor, or nothing.
std::optional<EncryptionMethod> encryption_method_from_word(std::string_view word);

// The algorithms that the process permits for an encrypted key: the values of the Algorithm
// attribute of the xenc:EncryptionMethod of xenc:EncryptedKey.
enum class KeyTransportMethod {
    RSA_OAEP_MGF1P,
    RSA_OAEP,
    RSA_1_5,
};

// The key algorithm of a URI, or nothing if the URI is not a permitted algorithm.
std::optional<KeyTransportMethod> key_transport_method_from_uri(std::string_view uri);

// The key wrapping algorithms that the process permits with an ECDH-ES key agreement: the
// values of the Algorithm attribute of the xenc:EncryptionMethod of xenc:EncryptedKey. The
// eIDAS cryptographic profile permits AES-128 and AES-256 key wrapping.
enum class KeyWrapMethod {
    AES128,
    AES256,
};

// The key wrapping algorithm of a URI, or nothing if the URI is not a permitted algorithm.
std::optional<KeyWrapMethod> key_wrap_method_from_uri(std::string_view uri);

// The MGF1 hash algorithms that the process permits for RSA-OAEP: the values of the
// Algorithm attribute of xenc11:MGF.
enum class MGFMethod {
    SHA1,
    SHA224,
    SHA256,
    SHA384,
    SHA512,
};

// Each MGF algorithm, for a loop.
extern const std::vector<MGFMethod> ALL_MGF_METHODS;

// The URI of an MGF algorithm.
std::string_view mgf_method_uri(MGFMethod method);

// The MGF algorithm of a URI, or nothing if the URI is not a permitted algorithm.
std::optional<MGFMethod> mgf_method_from_uri(std::string_view uri);

// True if `list` has `value`.
bool has_text(const std::vector<std::string> &list, const std::string &value);
