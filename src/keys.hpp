// The private keys of the local entity. SPECIFICATION.md, sections 10.1 and 13.2.
#pragma once

#include <optional>
#include <string>
#include <vector>

#include "descriptor.hpp"
#include "handles.hpp"

struct PrivateKey {
    // The path of the key file. It is only for messages at start: it is never in a result.
    std::string path;
    // The bytes of the file (PEM). They are never in a result or in a log.
    std::string pem;
    // The size of the key in bits. The eIDAS key transports have a minimum size.
    int32_t bits = 0;
};

// Reads the private key files. Throws StartError if a file is not one PEM private key with
// no password, if the key is not RSA of MIN_RSA_BITS or EC of MIN_EC_BITS at least, or if
// one key is in the list two times.
std::vector<PrivateKey> load_private_keys(const std::vector<std::string> &paths);

// True if `key` is the private key of the public key of `certificate`.
bool key_matches_certificate(const PrivateKey &key, const Certificate &certificate);

// The public key of a certificate, or nullptr if OpenSSL cannot read the certificate.
Pkey certificate_public_key(const Certificate &certificate);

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
// (build.cpp). pair_keys has set has_key of each certificate before this function is called.
bool signing_key_suits_pss(const RoleDescriptor &entity);

// The first certificate of PEM text, as a signing certificate. Nothing if OpenSSL cannot
// read it. certificate_from_der refuses DER bytes that are not one certificate.
std::optional<Certificate> certificate_from_pem(const std::string &pem);

// Reads certificate files (PEM): the certificates that sign the metadata of peers. Each one
// is a signing certificate. Throws StartError if a file is not one PEM certificate.
std::vector<Certificate> load_certificate_files(const std::vector<std::string> &paths);

// Pairs the keys with the certificates of the local entity, and sets has_key of each
// certificate that has a key. Throws StartError for each state that SPECIFICATION.md,
// section 13.2, refuses. The message starts with the code:
// - descriptor-PAIR-01: a key that no certificate of the descriptor has,
// - descriptor-PAIR-02: an encryption certificate with no key,
// - descriptor-PAIR-03: no signing certificate with a key,
// - descriptor-PAIR-04: a retired key that a certificate of the descriptor has.
void pair_keys(RoleDescriptor &entity, const std::vector<PrivateKey> &keys,
               const std::vector<PrivateKey> &retired_keys);
