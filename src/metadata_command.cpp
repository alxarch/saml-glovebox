#include "metadata_command.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include <fcntl.h>
#include <libxml/tree.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "algorithms.hpp"
#include "base64.hpp"
#include "build.hpp"
#include "create_metadata.hpp"
#include "descriptor.hpp"
#include "descriptor_file.hpp"
#include "descriptor_model.hpp"
#include "descriptor_rules.hpp"
#include "descriptor_xml.hpp"
#include "files.hpp"
#include "handles.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "log.hpp"
#include "profile_rules.hpp"
#include "profiles.hpp"
#include "refusal.hpp"
#include "times.hpp"
#include "xml/xml.hpp"

// A failure of a file operation: the command exits with status 1.
struct MetadataIoError {
    std::string message;
};

// ---- Files ----

static MetadataIoError io_error(const std::string &message) {
    return MetadataIoError{message};
}

// The bytes of the regular file `path`, and at most `max_bytes` + 1 bytes: the caller
// refuses a larger file. Throws StartError if the file is not a regular file, and
// MetadataIoError if it cannot be read. `what` names the file in the error.
static std::string read_input_file(const std::string &path, size_t max_bytes,
                                   const std::string &what) {
    int32_t handle = open(path.c_str(), O_RDONLY);
    if (handle < 0) {
        throw io_error(what + " cannot be read: " + path);
    }
    struct stat status;
    if (fstat(handle, &status) != 0) {
        close(handle);
        throw io_error(what + " cannot be read: " + path);
    }
    if (!S_ISREG(status.st_mode)) {
        close(handle);
        throw StartError{what + " is not a regular file: " + path};
    }
    std::string bytes;
    std::vector<char> buffer(65536);
    while (bytes.size() <= max_bytes) {
        ssize_t count = read(handle, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            close(handle);
            throw io_error(what + " cannot be read: " + path);
        }
        if (count == 0) {
            break;
        }
        bytes.append(buffer.data(), static_cast<size_t>(count));
    }
    if (close(handle) != 0) {
        throw io_error(what + " cannot be read: " + path);
    }
    if (bytes.size() > max_bytes + 1) {
        bytes.resize(max_bytes + 1);
    }
    return bytes;
}

// OpenSSL calls this function for the password of an encrypted key. It gives no password,
// so an encrypted key is an error and OpenSSL never asks on the terminal.
static int32_t no_password(char *buffer, int32_t size, int32_t writing, void *user_data) {
    (void)buffer;
    (void)size;
    (void)writing;
    (void)user_data;
    return -1;
}

// The private key of the key file `path`: one PEM private key with no password, RSA of
// MIN_RSA_BITS or EC of MIN_EC_BITS at least. Throws StartError if it is not, and
// MetadataIoError if the file cannot be read.
static PrivateKey load_key(const std::string &path) {
    std::string pem = read_input_file(path, MAX_KEY_BYTES, "the key file");
    if (pem.size() > MAX_KEY_BYTES) {
        throw StartError{"the key file is too large: " + path};
    }
    Bio input(BIO_new_mem_buf(pem.data(), static_cast<int32_t>(pem.size())));
    if (input == nullptr) {
        throw StartError{"the key file cannot be read: " + path};
    }
    Pkey parsed(PEM_read_bio_PrivateKey(input.get(), nullptr, no_password, nullptr));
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
    PrivateKey key;
    key.path = path;
    key.pem = pem;
    key.bits = bits;
    return key;
}

static std::string parent_directory(const std::string &path) {
    size_t slash = path.rfind('/');
    if (slash == std::string::npos) {
        return ".";
    }
    if (slash == 0) {
        return "/";
    }
    return path.substr(0, slash);
}

static std::string base_name(const std::string &path) {
    size_t slash = path.rfind('/');
    if (slash == std::string::npos) {
        return path;
    }
    return path.substr(slash + 1);
}

static std::string real_path(const std::string &path) {
    char *resolved = realpath(path.c_str(), nullptr);
    if (resolved == nullptr) {
        return "";
    }
    std::string text(resolved);
    std::free(resolved);
    return text;
}

static bool same_file(dev_t device_a, ino_t inode_a, dev_t device_b, ino_t inode_b) {
    return device_a == device_b && inode_a == inode_b;
}

static void write_all(int32_t handle, const std::string &bytes) {
    size_t written = 0;
    while (written < bytes.size()) {
        ssize_t count = write(handle, bytes.data() + written, bytes.size() - written);
        if (count < 0) {
            if (errno == EINTR) {
                continue;
            }
            throw io_error("the output file cannot be written");
        }
        if (count == 0) {
            throw io_error("the output file cannot be written");
        }
        written += static_cast<size_t>(count);
    }
}

// Writes `bytes` to `out`, atomically: a temporary file in the same directory, fsync, then
// rename (or link, when the file must not exist). On an error the temporary file is
// removed and the old output stays as it was.
static void write_atomic(const std::string &out, const std::string &bytes, ExistingOutput existing,
                         const std::vector<std::string> &inputs) {
    std::string directory = parent_directory(out);
    struct stat directory_status;
    if (stat(directory.c_str(), &directory_status) != 0 || !S_ISDIR(directory_status.st_mode)) {
        throw StartError{"the directory of the output file does not exist: " + directory};
    }
    struct stat out_status;
    bool exists = lstat(out.c_str(), &out_status) == 0;
    if (exists && S_ISLNK(out_status.st_mode)) {
        throw StartError{"the output file is a symbolic link: " + out};
    }
    if (exists && !S_ISREG(out_status.st_mode)) {
        throw StartError{"the output file is not a regular file: " + out};
    }
    if (exists && existing == ExistingOutput::REFUSE) {
        throw StartError{"the output file exists (give --existing replace to replace it): " + out};
    }
    std::string out_resolved;
    if (exists) {
        for (const std::string &input : inputs) {
            struct stat input_status;
            if (stat(input.c_str(), &input_status) == 0 &&
                same_file(out_status.st_dev, out_status.st_ino, input_status.st_dev,
                          input_status.st_ino)) {
                throw StartError{"the output file is an input file: " + out};
            }
        }
    } else {
        std::string resolved_directory = real_path(directory);
        if (resolved_directory.empty()) {
            throw StartError{"the directory of the output file cannot be resolved: " + directory};
        }
        out_resolved = resolved_directory + "/" + base_name(out);
        for (const std::string &input : inputs) {
            std::string input_resolved = real_path(input);
            if (!input_resolved.empty() && input_resolved == out_resolved) {
                throw StartError{"the output file is an input file: " + out};
            }
        }
    }

    std::string pattern = directory + "/.saml-glovebox-metadata.tmp.XXXXXX";
    std::vector<char> name(pattern.begin(), pattern.end());
    name.push_back('\0');
    int32_t handle = mkstemp(name.data());
    if (handle < 0) {
        throw io_error("the temporary output file cannot be made in " + directory);
    }
    std::string temporary(name.data());
    try {
        if (fchmod(handle, 0644) != 0) {
            throw io_error("the temporary output file cannot have its mode");
        }
        write_all(handle, bytes);
        if (fsync(handle) != 0) {
            throw io_error("the temporary output file cannot be flushed");
        }
        if (close(handle) != 0) {
            handle = -1;
            throw io_error("the temporary output file cannot be closed");
        }
        handle = -1;
        switch (existing) {
        case ExistingOutput::REPLACE:
            if (rename(temporary.c_str(), out.c_str()) != 0) {
                throw io_error("the output file cannot be replaced");
            }
            break;
        case ExistingOutput::REFUSE:
            if (link(temporary.c_str(), out.c_str()) != 0) {
                if (errno == EEXIST) {
                    throw StartError{"the output file exists (give --existing replace to replace "
                                     "it): " +
                                     out};
                }
                throw io_error("the output file cannot be made");
            }
            if (unlink(temporary.c_str()) != 0) {
                throw io_error("the temporary output file cannot be removed");
            }
            break;
        }
        int32_t directory_handle = open(directory.c_str(), O_RDONLY | O_DIRECTORY);
        if (directory_handle < 0) {
            throw io_error("the directory of the output file cannot be opened");
        }
        if (fsync(directory_handle) != 0) {
            close(directory_handle);
            throw io_error("the directory of the output file cannot be flushed");
        }
        if (close(directory_handle) != 0) {
            throw io_error("the directory of the output file cannot be closed");
        }
    } catch (...) {
        if (handle >= 0) {
            close(handle);
        }
        unlink(temporary.c_str());
        throw;
    }
}

// ---- The descriptor and the key ----

// The certificates of the keys of a resolved descriptor, in the order of `keys`, with the
// uses of each key.
static std::vector<Certificate> descriptor_certificates(const SamlDescriptor &resolved) {
    std::vector<Certificate> certificates;
    for (const DescriptorKey &key : keys_of(resolved.form)) {
        const CertificateInline *source = std::get_if<CertificateInline>(&key_certificate(key));
        if (source == nullptr) {
            throw std::logic_error("a certificate of the resolved descriptor is not inline");
        }
        std::optional<std::string> der = decode_base64(source->der_base64.text);
        if (!der.has_value()) {
            throw std::logic_error("a certificate of the resolved descriptor is not base64");
        }
        Certificate certificate = certificate_from_der(der.value());
        certificate.base64 = source->der_base64.text;
        certificate.for_signing = key_signs(key);
        certificate.for_encryption = key_encrypts(key);
        certificates.push_back(certificate);
    }
    return certificates;
}

// The paths of the certificate files of `descriptor`, the decoded descriptor of the file
// `path`, as resolve_descriptor opens them.
static std::vector<std::string> certificate_paths(const std::string &path,
                                                  const SamlDescriptor &descriptor) {
    std::vector<std::string> paths;
    for (const DescriptorKey &key : keys_of(descriptor.form)) {
        const CertificateFile *file = std::get_if<CertificateFile>(&key_certificate(key));
        if (file == nullptr) {
            continue;
        }
        if (file->path.text.starts_with("/")) {
            paths.push_back(file->path.text);
        } else {
            paths.push_back(directory_of(path) + "/" + file->path.text);
        }
    }
    return paths;
}

// descriptor-CERT-03: each certificate is valid at the present time, and its end is not
// before `valid_until`. Metadata must not publish a key whose certificate is not valid.
// Throws StartError.
static void expect_valid_certificates(const std::vector<Certificate> &certificates,
                                      int64_t valid_until) {
    int64_t now = now_seconds();
    for (const Certificate &certificate : certificates) {
        std::optional<int64_t> start = parse_utc_time(certificate.not_before);
        std::optional<int64_t> end = parse_utc_time(certificate.not_after);
        if (!start.has_value() || !end.has_value()) {
            throw StartError{"descriptor-CERT-03: the certificate with the SHA-256 " +
                             certificate.sha256 + " has no validity time"};
        }
        if (now < start.value() || now > end.value()) {
            throw StartError{"descriptor-CERT-03: the certificate with the SHA-256 " +
                             certificate.sha256 + " is not valid at this time"};
        }
        if (end.value() < valid_until) {
            throw StartError{"descriptor-CERT-03: the certificate with the SHA-256 " +
                             certificate.sha256 + " ends before --valid-until"};
        }
    }
}

// descriptor-PAIR-05: the certificate of the one key of the descriptor that signs and whose
// public key is the public key of `key`. Throws StartError if no such key, or more than one,
// is in the descriptor.
static Certificate paired_signing_certificate(const std::vector<Certificate> &certificates,
                                              const PrivateKey &key) {
    std::vector<Certificate> found;
    for (const Certificate &certificate : certificates) {
        if (certificate.for_signing && key_matches_certificate(key, certificate)) {
            found.push_back(certificate);
        }
    }
    if (found.size() != 1) {
        throw StartError{"descriptor-PAIR-05: --key must agree with exactly one certificate of a "
                         "key that signs; it agrees with " +
                         std::to_string(found.size())};
    }
    return found[0];
}

// The signature method of the metadata, from the key and conforms_to. SPECIFICATION.md,
// section 13.4: ECDSA-SHA256 for an EC key; for an RSA key, RSA-PSS-SHA256 if conforms_to
// has eidas, and RSA-SHA256 if not.
static SignatureMethod metadata_signature_method(const PrivateKey &key,
                                                 const SamlDescriptor &descriptor) {
    Bio input(BIO_new_mem_buf(key.pem.data(), static_cast<int32_t>(key.pem.size())));
    if (input == nullptr) {
        throw std::runtime_error("OpenSSL cannot read the key");
    }
    Pkey parsed(PEM_read_bio_PrivateKey(input.get(), nullptr, no_password, nullptr));
    if (parsed == nullptr) {
        throw std::runtime_error("OpenSSL cannot read the key");
    }
    if (EVP_PKEY_get_base_id(parsed.get()) == EVP_PKEY_EC) {
        return SignatureMethod::ECDSA_SHA256;
    }
    for (profiles::Profile profile : conforms_to_of(descriptor.form)) {
        if (profile == profiles::Profile::EIDAS) {
            return SignatureMethod::RSA_PSS_SHA256;
        }
    }
    return SignatureMethod::RSA_SHA256;
}

// The start rules of each profile of conforms_to that need the certificates: the XML of the
// descriptor, read with the reader of the metadata of peers, as the start reads it. Each
// certificate of a key that encrypts has a private key at the start (descriptor-PAIR-02),
// and the signing certificate is the certificate of `signing`. Throws StartError.
static void expect_profile_key_rules(const std::string &xml, const SamlDescriptor &descriptor,
                                     const Certificate &signing) {
    RoleDescriptor entity;
    try {
        xml::Doc document = xml::parse_own(xml, MAX_METADATA_BYTES);
        entity = read_role_descriptor(xml::root_of(document.get()), std::nullopt);
    } catch (const Refusal &refusal) {
        throw std::logic_error("descriptor-SELF-01: the reader of metadata refuses the XML of "
                               "the descriptor: " +
                               refusal.message);
    }
    for (Certificate &certificate : entity.certificates) {
        certificate.has_key = certificate.for_encryption || certificate.der == signing.der;
    }
    for (profiles::Profile profile : conforms_to_of(descriptor.form)) {
        profiles::check_local_entity(profile, entity);
    }
}

// The words of conforms_to, for the log line.
static std::vector<std::string> profile_words(const SamlDescriptor &descriptor) {
    std::vector<std::string> words;
    for (profiles::Profile profile : conforms_to_of(descriptor.form)) {
        words.push_back(std::string(profiles::name(profile)));
    }
    return words;
}

// ---- The command ----

// The work of run_metadata_sign. Throws MetadataIoError for a failure of a file operation.
static void sign_metadata(const MetadataSign &sign) {
    int64_t valid_until = sign.valid_until;

    // The descriptor, with the code that the start uses. One byte more than the decoder
    // accepts: the decoder refuses a larger file with descriptor-JSON-01.
    std::string text = read_input_file(sign.descriptor, MAX_METADATA_BYTES, "the descriptor");
    SamlDescriptor descriptor = checked_descriptor(sign.descriptor, text);
    SamlDescriptor resolved = resolved_descriptor(sign.descriptor, descriptor);
    std::vector<Certificate> certificates = descriptor_certificates(resolved);
    expect_valid_certificates(certificates, valid_until);

    PrivateKey key = load_key(sign.key);
    Certificate signing = paired_signing_certificate(certificates, key);
    SignatureMethod method = metadata_signature_method(key, resolved);
    std::vector<DescriptorProblem> problems =
        descriptor_signing_method_problems(resolved, method, key.bits);
    if (!problems.empty()) {
        throw StartError{descriptor_problems_text(sign.descriptor, problems)};
    }

    // The writer applies the default limits to the namespaces of the extension elements, as
    // the start does with the limits of the settings.
    DescriptorIssuance issuance = {.valid_until = utc_seconds_text(valid_until)};
    xml::Doc document;
    try {
        document = write_descriptor(resolved, issuance);
    } catch (const Refusal &refusal) {
        throw StartError{"the descriptor " + sign.descriptor +
                         " cannot be written as XML: " + refusal.message};
    }
    expect_profile_key_rules(serialize(document.get()), resolved, signing);

    std::string xml;
    try {
        sign_root_with_key(document.get(), method,
                           {
                               .key_pem = key.pem,
                               .certificate_der = signing.der,
                           });
        xml = serialize(document.get());
        issuance.signed_root = true;
        check_own_metadata(xml, resolved, issuance, signing);
    } catch (const Refusal &refusal) {
        // An internal error: the executable has a defect.
        throw std::logic_error(refusal.message);
    }

    std::vector<std::string> inputs = {sign.descriptor, sign.key};
    for (const std::string &path : certificate_paths(sign.descriptor, descriptor)) {
        inputs.push_back(path);
    }
    write_atomic(sign.out, xml, sign.existing, inputs);
    log_metadata_sign(sign.out, sha256_hex(xml), profile_words(resolved),
                      issuance.valid_until.value_or(""));
}

int32_t run_metadata_sign(const MetadataSign &sign) {
    try {
        sign_metadata(sign);
    } catch (const MetadataIoError &error) {
        std::fprintf(stderr, "saml-glovebox: %s\n", error.message.c_str());
        return 1;
    }
    return 0;
}
