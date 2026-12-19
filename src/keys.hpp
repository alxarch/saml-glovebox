// The private keys of the local entity. SPECIFICATION.md, sections 10.1 and 13.2.
#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "descriptor.hpp"
#include "handles.hpp"

// A private key. The text of the key file is not in it: the file is read and parsed one time,
// and its text is cleared. The struct cannot be copied, so the process has one copy of each
// key.
struct PrivateKey {
    // The path of the key file. It is only for messages at start: it is never in a result.
    std::filesystem::path path;
    // The key. xmlsec and OpenSSL use this one object (xmlsec_key).
    Pkey pkey;
    // The size of the key in bits. The eIDAS key transports have a minimum size.
    int32_t bits = 0;
};

// The private key and the certificate that sign: indexes of the lists that plan_keys got.
struct SigningPair {
    size_t key = 0;
    size_t certificate = 0;
};

// The active private keys of the local entity and the retired keys that only decrypt.
struct PrivateKeySet {
    std::vector<PrivateKey> keys;
    std::vector<PrivateKey> retired_keys;
};

// The roles of the local entity's keys after pairing them with its descriptor.
struct KeyPlan {
    SigningPair signing;
    // Indexes in `PrivateKeySet::keys` of the active keys that have an encryption certificate.
    std::vector<size_t> encryption_keys;
    // Indexes in `PrivateKeySet::retired_keys` of the retired keys that only decrypt.
    std::vector<size_t> retired_keys;
};

// A key file that cannot be opened or read.
struct KeyFileError {
    std::string message;
};

// Reads one private key file. Throws KeyFileError if the file cannot be read, and StartError
// if it is not a regular file with one PEM private key with no password, or if the key is not
// RSA of MIN_RSA_BITS or EC of MIN_EC_BITS at least. Writes the warning `key_permissions` to
// the log if the group or other users have a permission for the file.
PrivateKey load_private_key(const std::filesystem::path &path);

// The SHA-256 of the DER SubjectPublicKeyInfo of the public key of `key`, as 64 lowercase
// hexadecimal digits: the hash in the name of a key file of a key directory. "" if OpenSSL
// cannot encode the public key.
std::string public_key_sha256(const Pkey &key);

// The hash in `name` if it is the name of a key file of a key directory:
// `spki-sha256-` with 64 lowercase hexadecimal digits and `.pem`. SPECIFICATION.md,
// section 10.1.
std::optional<std::string> key_file_name_hash(std::string_view name);

// Reads the key files of a key directory (--active-keys, --retired-keys). Each entry of the
// directory, other than the names that start with "..", must be a key file of
// key_file_name_hash, a regular file or a symbolic link that resolves inside the directory,
// with the rules of load_private_key, and the hash of its name must be public_key_sha256 of
// its key. Throws StartError for each failure. The keys are in the order of their names.
std::vector<PrivateKey> load_key_directory(const std::filesystem::path &path);

// Reads the private key files with load_private_key. Throws StartError for each failure, and
// if one key is in the list two times.
std::vector<PrivateKey> load_private_keys(const std::vector<std::filesystem::path> &paths);

// True if `key` is the private key of the public key of `certificate`.
bool key_matches_certificate(const PrivateKey &key, const Certificate &certificate);

// A key of xmlsec that shares `key`: it holds a reference and makes no copy of the private
// key. nullptr if xmlsec cannot use the key.
XmlSecKey xmlsec_key(const Pkey &key);

// A keys manager of xmlsec with a store for keys and with no store of trusted
// certificates. nullptr if xmlsec cannot make it.
//
// xmlSecCryptoAppDefaultKeysMngrInit is not used: it also makes a store of trusted
// certificates with the default paths of OpenSSL, and OpenSSL then reads the file
// cert.pem of its build directory, or the file that the variable SSL_CERT_FILE of the
// environment names. The process trusts only the certificates of the metadata, and never
// verifies a chain of certificates.
KeysManager make_keys_manager();

// Puts `key` in the store for keys of a manager of make_keys_manager. The manager owns
// the key after a true result. xmlSecCryptoAppDefaultKeysMngrAdoptKey is not used: it
// needs the store of trusted certificates.
bool adopt_key(xmlSecKeysMngr *manager, xmlSecKey *key);

// The public key of a certificate, or nullptr if OpenSSL cannot read the certificate.
Pkey certificate_public_key(const Certificate &certificate);

// True if the key is an RSA key of MIN_RSA_BITS or an EC key of MIN_EC_BITS at least: the
// smallest keys that the process uses, under each profile.
bool public_key_is_large_enough(const EVP_PKEY *key);

// True if the public key of `certificate` is large enough, as public_key_is_large_enough
// tells. False if OpenSSL cannot read the certificate.
bool certificate_key_is_large_enough(const Certificate &certificate);

// True if the public key of `certificate` is an RSA key of `min_bits` bits at least.
bool certificate_has_rsa_key(const Certificate &certificate, int32_t min_bits);

// True if the public key of `certificate` is an elliptic curve key of the eIDAS profile: a
// named curve of 256 bits at least, from NIST P-256, P-384 or P-521.
bool certificate_suits_ecdh(const Certificate &certificate);

// True if the first signing certificate of the descriptor that has a key has an RSA public
// key. That is the certificate whose key signs a message (build.cpp).
bool signing_key_is_rsa(const RoleDescriptor &entity);

// True if the first signing certificate of the descriptor that has a key has an RSA public
// key of MIN_EIDAS_RSA_BITS bits at least: a key that can make an RSA-PSS signature of the
// eIDAS cryptographic profile. That is the certificate whose key signs a message
// (build.cpp). plan_keys has set has_key of each certificate before this function is called.
bool signing_key_suits_pss(const RoleDescriptor &entity);

// The first certificate of PEM text, as a signing certificate. Nothing if OpenSSL cannot
// read it. certificate_from_der refuses DER bytes that are not one certificate.
std::optional<Certificate> certificate_from_pem(const std::string &pem);

// Reads certificate files (PEM): the certificates that sign the metadata of peers. Each one
// is a signing certificate. Throws StartError if a file is not one PEM certificate, or if the
// key of the certificate is not large enough.
std::vector<Certificate> load_certificate_files(const std::vector<std::filesystem::path> &paths);

// Pairs the active and retired keys with the certificates of the local entity, and sets
// has_key of each certificate that has a key. Returns the first signing certificate that
// has a key, in document order, with its key, the active keys that decrypt, and the retired
// keys that decrypt. Throws StartError for each state that SPECIFICATION.md, section 13.2,
// refuses. The message starts with the code:
// - descriptor-PAIR-01: a key that no certificate of the descriptor has,
// - descriptor-PAIR-02: an encryption certificate with no key,
// - descriptor-PAIR-03: no signing certificate with a key,
// - descriptor-PAIR-04: a retired key that a certificate of the descriptor has.
// It also refuses a retired key that is an active key. Writes the log line
// certificate_without_key for each signing certificate that has no key.
KeyPlan plan_keys(RoleDescriptor &entity, const PrivateKeySet &private_keys);
