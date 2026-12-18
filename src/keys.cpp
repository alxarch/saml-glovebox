#include "keys.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <string_view>
#include <utility>

#include <fcntl.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <xmlsec/openssl/evp.h>

#include "files.hpp"
#include "handles.hpp"
#include "limits.hpp"
#include "log.hpp"
#include "refusal.hpp"

// OpenSSL calls this function for the password of an encrypted key. It gives no password,
// so an encrypted key is an error and OpenSSL never asks on the terminal.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static int32_t no_password(char *buffer, int32_t size, int32_t writing, void *user_data) {
    (void)buffer;
    (void)size;
    (void)writing;
    (void)user_data;
    return -1;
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

// Reads the key file `path` into `text`, and returns the number of its bytes. `text` has one
// byte more than a key file can have. Throws as load_private_key does.
static size_t read_key_file(const std::filesystem::path &path, SecretBuffer &text) {
    const std::string path_text = path.string();
    // O_NONBLOCK: the open of a pipe with a name does not wait for a writer. A symbolic link
    // is followed: each file of a Kubernetes secret is one.
    FileDescriptor file(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (file.value < 0) {
        throw KeyFileError{"the key file cannot be read: " + path_text};
    }
    // The status of the open file, and not of the path: the path can name a different file
    // after the open.
    struct stat status = {};
    if (fstat(file.value, &status) != 0) {
        throw KeyFileError{"the key file cannot be read: " + path_text};
    }
    if (!S_ISREG(status.st_mode)) {
        throw StartError{"the key file is not a regular file: " + path_text};
    }
    if ((status.st_mode & (S_IRWXG | S_IRWXO)) != 0) {
        log_event(
            "warning", "key_permissions",
            {
                {.name = "path", .text = path_text},
                {.name = "message", .text = "the group or other users have access to the key file"},
            });
    }

    size_t size = 0;
    while (size < text.bytes.size()) {
        ssize_t count = read(file.value, &text.bytes[size], text.bytes.size() - size);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            throw KeyFileError{"the key file cannot be read: " + path_text};
        }
        if (count == 0) {
            break;
        }
        size = size + static_cast<size_t>(count);
    }
    if (size == text.bytes.size()) {
        throw StartError{"the key file is too large: " + path_text};
    }
    return size;
}

PrivateKey load_private_key(const std::filesystem::path &path) {
    SecretBuffer text(MAX_KEY_BYTES + 1);
    size_t size = read_key_file(path, text);
    const std::string path_text = path.string();

    // The BIO reads from `text` and makes no copy of it.
    Bio input(BIO_new_mem_buf(text.bytes.data(), static_cast<int32_t>(size)));
    if (input == nullptr) {
        throw StartError{"OpenSSL cannot read the key file: " + path_text};
    }
    Pkey parsed(PEM_read_bio_PrivateKey(input.get(), nullptr, no_password, nullptr));
    if (parsed == nullptr) {
        throw StartError{"the key file is not a PEM private key with no password: " + path_text};
    }
    int32_t type = EVP_PKEY_get_base_id(parsed.get());
    int32_t bits = EVP_PKEY_get_bits(parsed.get());
    if (type == EVP_PKEY_RSA) {
        if (bits < MIN_RSA_BITS) {
            throw StartError{"the RSA key is too small: " + path_text};
        }
    } else if (type == EVP_PKEY_EC) {
        if (bits < MIN_EC_BITS) {
            throw StartError{"the EC key is too small: " + path_text};
        }
    } else {
        throw StartError{"the key is not an RSA key or an EC key: " + path_text};
    }
    return {.path = path, .pkey = std::move(parsed), .bits = bits};
}

// True if the two are the same private key. The text of their files can be different.
static bool is_same_key(const PrivateKey &first, const PrivateKey &second) {
    return EVP_PKEY_eq(first.pkey.get(), second.pkey.get()) == 1;
}

std::vector<PrivateKey> load_private_keys(const std::vector<std::filesystem::path> &paths) {
    std::vector<PrivateKey> keys;
    for (const std::filesystem::path &path : paths) {
        PrivateKey key;
        try {
            key = load_private_key(path);
        } catch (const KeyFileError &error) {
            throw StartError{error.message};
        }
        for (const PrivateKey &other : keys) {
            if (is_same_key(key, other)) {
                throw StartError{"one key is given two times: " + path.string()};
            }
        }
        keys.push_back(std::move(key));
    }
    return keys;
}

bool key_matches_certificate(const PrivateKey &key, const Certificate &certificate) {
    Pkey public_key = public_key_of(certificate);
    if (public_key == nullptr) {
        return false;
    }
    return EVP_PKEY_eq(key.pkey.get(), public_key.get()) == 1;
}

XmlSecKey xmlsec_key(const Pkey &key) {
    // A second reference to the same key: EVP_PKEY_free releases the key with the last one.
    Pkey reference(xmlSecOpenSSLEvpKeyDup(key.get()));
    if (reference == nullptr) {
        return nullptr;
    }
    XmlSecKeyData value(xmlSecOpenSSLEvpKeyAdopt(reference.get()));
    if (value == nullptr) {
        return nullptr;
    }
    // The value owns the reference after this line.
    (void)reference.release();
    XmlSecKey result(xmlSecKeyCreate());
    if (result == nullptr || xmlSecKeySetValue(result.get(), value.get()) < 0) {
        return nullptr;
    }
    // The key owns its value after this line.
    (void)value.release();
    return result;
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
    std::array<char, 64> group = {};
    size_t length = 0;
    if (EVP_PKEY_get_group_name(key.get(), group.data(), group.size(), &length) != 1) {
        return false;
    }
    for (const char *name : {"prime256v1", "secp256r1", "secp384r1", "secp521r1"}) {
        if (std::string_view(group.data()) == name) {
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

// The index of the key of `certificate` in `keys`. Nothing if the certificate has no key.
static std::optional<size_t> key_of_certificate(const std::vector<PrivateKey> &keys,
                                                const Certificate &certificate) {
    for (size_t i = 0; i < keys.size(); i++) {
        if (key_matches_certificate(keys[i], certificate)) {
            return i;
        }
    }
    return std::nullopt;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
SigningPair pair_keys(RoleDescriptor &entity, const std::vector<PrivateKey> &keys,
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
                             key.path.string()};
        }
    }

    for (const PrivateKey &key : retired_keys) {
        for (const Certificate &certificate : entity.certificates) {
            if (key_matches_certificate(key, certificate)) {
                throw StartError{
                    "descriptor-PAIR-04: a certificate of the descriptor has the retired "
                    "key: " +
                    key.path.string()};
            }
        }
        for (const PrivateKey &other : keys) {
            if (is_same_key(key, other)) {
                throw StartError{"a key is also a retired key: " + key.path.string()};
            }
        }
    }

    std::optional<SigningPair> signing;
    for (size_t i = 0; i < entity.certificates.size(); i++) {
        const Certificate &certificate = entity.certificates[i];
        if (certificate.for_encryption && !certificate.has_key) {
            throw StartError{"descriptor-PAIR-02: the descriptor has an encryption certificate "
                             "with no key (SHA-256 " +
                             certificate.sha256 + ")"};
        }
        if (certificate.for_signing && !signing.has_value()) {
            std::optional<size_t> key = key_of_certificate(keys, certificate);
            if (key.has_value()) {
                signing = SigningPair{.key = key.value(), .certificate = i};
            }
        }
    }
    if (!signing.has_value()) {
        throw StartError{"descriptor-PAIR-03: no signing certificate of the descriptor has a key"};
    }
    return signing.value();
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

std::vector<Certificate> load_certificate_files(const std::vector<std::filesystem::path> &paths) {
    std::vector<Certificate> certificates;
    for (const std::filesystem::path &path : paths) {
        std::string pem = read_file(path, MAX_KEY_BYTES, "the certificate file");
        std::optional<Certificate> certificate = certificate_from_pem(pem);
        if (!certificate.has_value()) {
            throw StartError{"the certificate file is not a PEM certificate: " + path.string()};
        }
        certificates.push_back(certificate.value());
    }
    return certificates;
}
