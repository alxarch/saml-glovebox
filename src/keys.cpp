#include "keys.hpp"

#include <cstdint>
#include <string_view>

#include <openssl/pem.h>

#include "files.hpp"
#include "handles.hpp"
#include "limits.hpp"
#include "refusal.hpp"

// OpenSSL calls this function for the password of an encrypted key. It gives no password,
// so an encrypted key is an error and OpenSSL never asks on the terminal.
static int32_t no_password(char *buffer, int32_t size, int32_t writing, void *user_data) {
    (void)buffer;
    (void)size;
    (void)writing;
    (void)user_data;
    return -1;
}

// The private key of a PEM text as an OpenSSL key, or nullptr if the text is not one.
static Pkey parse_private_key(const std::string &pem) {
    Bio input(BIO_new_mem_buf(pem.data(), static_cast<int32_t>(pem.size())));
    if (input == nullptr) {
        return nullptr;
    }
    return Pkey(PEM_read_bio_PrivateKey(input.get(), nullptr, no_password, nullptr));
}

// The public key of a certificate as an OpenSSL key, or nullptr.
static Pkey public_key_of(const Certificate &certificate) {
    const uint8_t *position = reinterpret_cast<const uint8_t *>(certificate.der.data());
    X509Certificate parsed(
        d2i_X509(nullptr, &position, static_cast<int64_t>(certificate.der.size())));
    if (parsed == nullptr) {
        return nullptr;
    }
    return Pkey(X509_get_pubkey(parsed.get()));
}

std::vector<PrivateKey> load_private_keys(const std::vector<std::string> &paths) {
    std::vector<PrivateKey> keys;
    for (const std::string &path : paths) {
        PrivateKey key;
        key.path = path;
        key.pem = read_file(path, MAX_KEY_BYTES, "the key file");

        Pkey parsed = parse_private_key(key.pem);
        if (parsed == nullptr) {
            throw StartError{"the key file is not a PEM private key with no password: " + path};
        }
        int32_t type = EVP_PKEY_get_base_id(parsed.get());
        int32_t bits = EVP_PKEY_get_bits(parsed.get());
        if (type == EVP_PKEY_RSA) {
            if (bits < MIN_RSA_BITS) {
                throw StartError{"the RSA key is too small: " + path};
            }
        } else if (type == EVP_PKEY_EC) {
            if (bits < MIN_EC_BITS) {
                throw StartError{"the EC key is too small: " + path};
            }
        } else {
            throw StartError{"the key is not an RSA key or an EC key: " + path};
        }
        key.bits = bits;

        for (const PrivateKey &other : keys) {
            Pkey other_parsed = parse_private_key(other.pem);
            if (EVP_PKEY_eq(parsed.get(), other_parsed.get()) == 1) {
                throw StartError{"one key is given two times: " + path};
            }
        }
        keys.push_back(key);
    }
    return keys;
}

bool key_matches_certificate(const PrivateKey &key, const Certificate &certificate) {
    Pkey private_key = parse_private_key(key.pem);
    Pkey public_key = public_key_of(certificate);
    if (private_key == nullptr || public_key == nullptr) {
        return false;
    }
    return EVP_PKEY_eq(private_key.get(), public_key.get()) == 1;
}

Pkey certificate_public_key(const Certificate &certificate) {
    return public_key_of(certificate);
}

bool certificate_has_rsa_key(const Certificate &certificate, int32_t min_bits) {
    Pkey key = public_key_of(certificate);
    return key != nullptr && EVP_PKEY_get_base_id(key.get()) == EVP_PKEY_RSA &&
           EVP_PKEY_get_bits(key.get()) >= min_bits;
}

bool certificate_suits_ecdh(const Certificate &certificate) {
    Pkey key = public_key_of(certificate);
    if (key == nullptr || EVP_PKEY_get_base_id(key.get()) != EVP_PKEY_EC ||
        EVP_PKEY_get_bits(key.get()) < MIN_EC_BITS) {
        return false;
    }
    char group[64] = {};
    size_t length = 0;
    if (EVP_PKEY_get_group_name(key.get(), group, sizeof(group), &length) != 1) {
        return false;
    }
    for (const char *name : {"prime256v1", "secp256r1", "secp384r1", "secp521r1"}) {
        if (std::string_view(group) == name) {
            return true;
        }
    }
    return false;
}

bool signing_key_is_rsa(const RoleDescriptor &entity) {
    for (const Certificate &certificate : entity.certificates) {
        if (!certificate.for_signing || !certificate.has_key) {
            continue;
        }
        Pkey key = public_key_of(certificate);
        return key != nullptr && EVP_PKEY_get_base_id(key.get()) == EVP_PKEY_RSA;
    }
    return false;
}

bool signing_key_suits_pss(const RoleDescriptor &entity) {
    for (const Certificate &certificate : entity.certificates) {
        if (!certificate.for_signing || !certificate.has_key) {
            continue;
        }
        Pkey key = public_key_of(certificate);
        return key != nullptr && EVP_PKEY_get_base_id(key.get()) == EVP_PKEY_RSA &&
               EVP_PKEY_get_bits(key.get()) >= MIN_EIDAS_RSA_BITS;
    }
    return false;
}

void pair_keys(RoleDescriptor &entity, const std::vector<PrivateKey> &keys,
               const std::vector<PrivateKey> &retired_keys) {
    for (const PrivateKey &key : keys) {
        bool found = false;
        for (Certificate &certificate : entity.certificates) {
            if (key_matches_certificate(key, certificate)) {
                certificate.has_key = true;
                found = true;
            }
        }
        if (!found) {
            throw StartError{"descriptor-PAIR-01: no certificate of the descriptor has the public "
                             "key of the key: " +
                             key.path};
        }
    }

    for (const PrivateKey &key : retired_keys) {
        for (const Certificate &certificate : entity.certificates) {
            if (key_matches_certificate(key, certificate)) {
                throw StartError{
                    "descriptor-PAIR-04: a certificate of the descriptor has the retired "
                    "key: " +
                    key.path};
            }
        }
        for (const PrivateKey &other : keys) {
            if (other.pem == key.pem) {
                throw StartError{"a key is also a retired key: " + key.path};
            }
        }
    }

    bool can_sign = false;
    for (const Certificate &certificate : entity.certificates) {
        if (certificate.for_encryption && !certificate.has_key) {
            throw StartError{"descriptor-PAIR-02: the descriptor has an encryption certificate "
                             "with no key (SHA-256 " +
                             certificate.sha256 + ")"};
        }
        if (certificate.for_signing && certificate.has_key) {
            can_sign = true;
        }
    }
    if (!can_sign) {
        throw StartError{"descriptor-PAIR-03: no signing certificate of the descriptor has a key"};
    }
}

std::optional<Certificate> certificate_from_pem(const std::string &pem) {
    Bio input(BIO_new_mem_buf(pem.data(), static_cast<int32_t>(pem.size())));
    if (input == nullptr) {
        return std::nullopt;
    }
    X509Certificate parsed(PEM_read_bio_X509(input.get(), nullptr, no_password, nullptr));
    if (parsed == nullptr) {
        return std::nullopt;
    }
    // The DER bytes of the certificate. OpenSSL makes the buffer, and OPENSSL_free releases
    // it.
    uint8_t *der = nullptr;
    int32_t size = i2d_X509(parsed.get(), &der);
    if (size <= 0) {
        return std::nullopt;
    }
    std::string bytes(reinterpret_cast<char *>(der), static_cast<size_t>(size));
    OPENSSL_free(der);
    Certificate certificate = certificate_from_der(bytes);
    certificate.for_signing = true;
    return certificate;
}

std::vector<Certificate> load_certificate_files(const std::vector<std::string> &paths) {
    std::vector<Certificate> certificates;
    for (const std::string &path : paths) {
        std::string pem = read_file(path, MAX_KEY_BYTES, "the certificate file");
        std::optional<Certificate> certificate = certificate_from_pem(pem);
        if (!certificate.has_value()) {
            throw StartError{"the certificate file is not a PEM certificate: " + path};
        }
        certificates.push_back(certificate.value());
    }
    return certificates;
}
