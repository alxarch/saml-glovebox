#include "keys.hpp"

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string_view>
#include <utility>

#include <dirent.h>
#include <fcntl.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/openssl/evp.h>

#include "files.hpp"
#include "folder.hpp"
#include "handles.hpp"
#include "limits.hpp"
#include "log.hpp"
#include "refusal.hpp"

// OpenSSL calls this function for the password of an encrypted key. It gives no password,
// so an encrypted key is an error and OpenSSL never asks on the terminal.
static int32_t no_password(char * /*buffer*/, int32_t /*size*/, int32_t /*writing*/,
                           void * /*user_data*/) {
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

// Reads the open key file `file` into `text`, and returns the number of its bytes. `path_text`
// names the file in messages. `text` has one byte more than a key file can have. Throws as
// load_private_key does.
static size_t read_key_file(const FileDescriptor &file, const std::string &path_text,
                            SecretBuffer &text) {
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

// True if `text` has only white space.
static bool only_white_space(std::string_view text) {
    return std::ranges::all_of(
        text, [](char c) { return c == ' ' || c == '\t' || c == '\n' || c == '\r'; });
}

// Reads and parses the open key file `file`. Throws as load_private_key does.
static PrivateKey read_private_key(const FileDescriptor &file, const std::string &path_text) {
    SecretBuffer text(MAX_KEY_BYTES + 1);
    size_t size = read_key_file(file, path_text, text);

    // The BIO reads from `text` and makes no copy of it.
    Bio input(BIO_new_mem_buf(text.bytes.data(), static_cast<int32_t>(size)));
    if (input == nullptr) {
        throw StartError{"OpenSSL cannot read the key file: " + path_text};
    }
    Pkey parsed(PEM_read_bio_PrivateKey(input.get(), nullptr, no_password, nullptr));
    if (parsed == nullptr) {
        throw StartError{"the key file is not a PEM private key with no password: " + path_text};
    }
    // PEM_read_bio_PrivateKey skips other PEM blocks and text before the key, and stops
    // after it. The file holds one PEM block and white space only.
    std::string_view whole(reinterpret_cast<const char *>(text.bytes.data()), size);
    size_t rest = static_cast<size_t>(BIO_pending(input.get()));
    size_t begin = whole.find("-----BEGIN ");
    if (rest > size || begin == std::string_view::npos ||
        !only_white_space(whole.substr(0, begin)) ||
        whole.find("-----BEGIN ", begin + 1) != std::string_view::npos ||
        !only_white_space(whole.substr(size - rest))) {
        throw StartError{"the key file has data other than one PEM private key: " + path_text};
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
    return {.path = std::filesystem::path(path_text), .pkey = std::move(parsed), .bits = bits};
}

PrivateKey load_private_key(const std::filesystem::path &path) {
    // O_NONBLOCK: the open of a pipe with a name does not wait for a writer. A symbolic link
    // is followed: each file of a Kubernetes secret is one.
    FileDescriptor file(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK));
    if (file.value < 0) {
        throw KeyFileError{"the key file cannot be read: " + path.string()};
    }
    return read_private_key(file, path.string());
}

std::string public_key_sha256(const Pkey &key) {
    // The DER bytes of the SubjectPublicKeyInfo. OpenSSL makes the buffer, and OPENSSL_free
    // releases it.
    uint8_t *der = nullptr;
    int32_t size = i2d_PUBKEY(key.get(), &der);
    if (size <= 0) {
        return "";
    }
    std::string bytes(reinterpret_cast<char *>(der), static_cast<size_t>(size));
    OPENSSL_free(der);
    return sha256_hex(bytes);
}

std::optional<std::string> key_file_name_hash(std::string_view name) {
    constexpr std::string_view PREFIX = "spki-sha256-";
    constexpr std::string_view SUFFIX = ".pem";
    constexpr size_t HASH_DIGITS = 64;
    if (name.size() != PREFIX.size() + HASH_DIGITS + SUFFIX.size() || !name.starts_with(PREFIX) ||
        !name.ends_with(SUFFIX)) {
        return std::nullopt;
    }
    std::string_view hash = name.substr(PREFIX.size(), HASH_DIGITS);
    for (char digit : hash) {
        if ((digit < '0' || digit > '9') && (digit < 'a' || digit > 'f')) {
            return std::nullopt;
        }
    }
    return std::string(hash);
}

// The names of the entries of the open directory `directory`, without ".", and without the
// names that start with "..": a Kubernetes secret volume has the entries ..data and
// ..<time> of its present version. Sorted, so the start does not depend on the order of the
// file system. Throws StartError if the directory cannot be read.
static std::vector<std::string> key_directory_names(const FileDescriptor &directory,
                                                    const std::string &path) {
    // closedir closes the descriptor of fdopendir: it gets a copy.
    FileDescriptor copy(fcntl(directory.value, F_DUPFD_CLOEXEC, 0));
    if (copy.value < 0) {
        throw StartError{"the key directory cannot be read: " + path};
    }
    std::unique_ptr<DIR, decltype(&closedir)> stream(fdopendir(copy.value), closedir);
    if (stream == nullptr) {
        throw StartError{"the key directory cannot be read: " + path};
    }
    copy.value = -1;
    std::vector<std::string> names;
    for (;;) {
        errno = 0;
        const dirent *entry = readdir(stream.get());
        if (entry == nullptr) {
            if (errno != 0) {
                throw StartError{"the key directory cannot be read: " + path};
            }
            break;
        }
        std::string name(static_cast<const char *>(entry->d_name));
        if (name == "." || name.starts_with("..")) {
            continue;
        }
        names.push_back(std::move(name));
    }
    std::sort(names.begin(), names.end());
    return names;
}

std::vector<PrivateKey> load_key_directory(const std::filesystem::path &path) {
    FileDescriptor directory(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (directory.value < 0) {
        throw StartError{"the key directory cannot be opened: " + path.string()};
    }
    std::vector<PrivateKey> keys;
    for (const std::string &name : key_directory_names(directory, path.string())) {
        std::string file_path = (path / name).string();
        std::optional<std::string> hash = key_file_name_hash(name);
        if (!hash.has_value()) {
            throw StartError{"the name of the file is not spki-sha256-<64 lowercase hexadecimal "
                             "digits>.pem: " +
                             file_path};
        }
        FileDescriptor file;
        FolderOpen opened = open_file_beneath(directory.value, name, file);
        if (opened == FolderOpen::NOT_REGULAR) {
            throw StartError{"the key file is not a regular file: " + file_path};
        }
        if (opened != FolderOpen::OK) {
            throw StartError{"the key file cannot be read inside the key directory: " + file_path};
        }
        PrivateKey key;
        try {
            key = read_private_key(file, file_path);
        } catch (const KeyFileError &error) {
            throw StartError{error.message};
        }
        if (public_key_sha256(key.pkey) != hash.value()) {
            throw StartError{"the SHA-256 of the public key of the key is not the one of the file "
                             "name: " +
                             file_path};
        }
        keys.push_back(std::move(key));
    }
    return keys;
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

KeysManager make_keys_manager() {
    KeysManager manager(xmlSecKeysMngrCreate());
    if (manager == nullptr) {
        return nullptr;
    }
    xmlSecKeyStore *store = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreId);
    if (store == nullptr) {
        return nullptr;
    }
    if (xmlSecKeysMngrAdoptKeysStore(manager.get(), store) < 0) {
        xmlSecKeyStoreDestroy(store);
        return nullptr;
    }
    // The manager owns the store after this line. It finds a key in its store only.
    manager->getKey = xmlSecKeysMngrGetKey;
    return manager;
}

bool adopt_key(xmlSecKeysMngr *manager, xmlSecKey *key) {
    xmlSecKeyStore *store = xmlSecKeysMngrGetKeysStore(manager);
    return store != nullptr && xmlSecSimpleKeysStoreAdoptKey(store, key) >= 0;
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

bool public_key_is_large_enough(const EVP_PKEY *key) {
    const int32_t type = EVP_PKEY_get_base_id(key);
    const int32_t bits = EVP_PKEY_get_bits(key);
    return (type == EVP_PKEY_RSA && bits >= MIN_RSA_BITS) ||
           (type == EVP_PKEY_EC && bits >= MIN_EC_BITS);
}

bool certificate_key_is_large_enough(const Certificate &certificate) {
    Pkey key = public_key_of(certificate);
    return key != nullptr && public_key_is_large_enough(key.get());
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

KeyPlan plan_keys(RoleDescriptor &entity, const PrivateKeySet &private_keys) {
    std::vector<std::optional<size_t>> key_for_certificate(entity.certificates.size());
    std::vector<bool> encryption_key(private_keys.keys.size(), false);
    for (size_t key_index = 0; key_index < private_keys.keys.size(); key_index++) {
        const PrivateKey &key = private_keys.keys[key_index];
        bool found = false;
        for (size_t certificate_index = 0; certificate_index < entity.certificates.size();
             certificate_index++) {
            Certificate &certificate = entity.certificates[certificate_index];
            if (!key_matches_certificate(key, certificate)) {
                continue;
            }
            certificate.has_key = true;
            if (!key_for_certificate[certificate_index].has_value()) {
                key_for_certificate[certificate_index] = key_index;
            }
            if (certificate.for_encryption) {
                encryption_key[key_index] = true;
            }
            found = true;
        }
        if (!found) {
            throw StartError{"descriptor-PAIR-01: no certificate of the descriptor has the public "
                             "key of the key: " +
                             key.path.string()};
        }
    }

    for (const PrivateKey &key : private_keys.retired_keys) {
        for (const PrivateKey &other : private_keys.keys) {
            if (is_same_key(key, other)) {
                throw StartError{"a retired key is also an active key: " + key.path.string()};
            }
        }
        for (const Certificate &certificate : entity.certificates) {
            if (key_matches_certificate(key, certificate)) {
                throw StartError{
                    "descriptor-PAIR-04: a certificate of the descriptor has the retired "
                    "key: " +
                    key.path.string()};
            }
        }
    }

    std::optional<SigningPair> signing;
    for (size_t certificate_index = 0; certificate_index < entity.certificates.size();
         certificate_index++) {
        const Certificate &certificate = entity.certificates[certificate_index];
        const std::optional<size_t> &key_index = key_for_certificate[certificate_index];
        if (certificate.for_encryption && !key_index.has_value()) {
            throw StartError{"descriptor-PAIR-02: the descriptor has an encryption certificate "
                             "with no key (SHA-256 " +
                             certificate.sha256 + ")"};
        }
        if (certificate.for_signing && !signing.has_value() && key_index.has_value()) {
            signing = SigningPair{.key = key_index.value(), .certificate = certificate_index};
        }
    }
    if (!signing.has_value()) {
        throw StartError{"descriptor-PAIR-03: no signing certificate of the descriptor has a key"};
    }
    // The state at the start of a key rotation: the new certificate is in the metadata, and
    // its key is not yet deployed. An operator who forgets the key sees the line.
    for (const Certificate &certificate : entity.certificates) {
        if (certificate.for_signing && !certificate.has_key) {
            log_event("info", "certificate_without_key",
                      {
                          {.name = "certificate", .text = certificate.sha256},
                          {.name = "message",
                           .text = "a signing certificate of the descriptor has no key"},
                      });
        }
    }
    KeyPlan plan = {.signing = signing.value()};
    for (size_t i = 0; i < private_keys.keys.size(); i++) {
        if (encryption_key[i]) {
            plan.encryption_keys.push_back(i);
        }
    }
    for (size_t i = 0; i < private_keys.retired_keys.size(); i++) {
        plan.retired_keys.push_back(i);
    }
    return plan;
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
        if (!certificate_key_is_large_enough(certificate.value())) {
            throw StartError{"the key of the certificate is not an RSA key of 2048 bits or an EC "
                             "key of 256 bits at least: " +
                             path.string()};
        }
        certificates.push_back(certificate.value());
    }
    return certificates;
}
