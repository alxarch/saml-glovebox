#include "metadata_command.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include <fcntl.h>
#include <libxml/tree.h>
#include <openssl/evp.h>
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
#include "profiles/profile_rules.hpp"
#include "profiles/profiles.hpp"
#include "refusal.hpp"
#include "times.hpp"
#include "words.hpp"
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
static std::string read_input_file(const std::filesystem::path &path, size_t max_bytes,
                                   const std::string &what) {
    const std::string path_text = path.string();
    int32_t handle = open(path.c_str(), O_RDONLY);
    if (handle < 0) {
        throw io_error(what + " cannot be read: " + path_text);
    }
    struct stat status;
    if (fstat(handle, &status) != 0) {
        close(handle);
        throw io_error(what + " cannot be read: " + path_text);
    }
    if (!S_ISREG(status.st_mode)) {
        close(handle);
        throw StartError{what + " is not a regular file: " + path_text};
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
            throw io_error(what + " cannot be read: " + path_text);
        }
        if (count == 0) {
            break;
        }
        bytes.append(buffer.data(), static_cast<size_t>(count));
    }
    if (close(handle) != 0) {
        throw io_error(what + " cannot be read: " + path_text);
    }
    if (bytes.size() > max_bytes + 1) {
        bytes.resize(max_bytes + 1);
    }
    return bytes;
}

// ---- The descriptor and the key ----

// The inline certificate of a descriptor certificate, or nullptr for a certificate file.
static const CertificateInline *inline_certificate(const DescriptorCertificate &certificate) {
    return std::get_if<CertificateInline>(&certificate);
}

// The certificates of the keys of a resolved descriptor, in the order of `keys`, with the
// uses of each key.
static std::vector<Certificate> descriptor_certificates(const SamlDescriptor &resolved) {
    std::vector<Certificate> certificates;
    for (const DescriptorKey &key : keys_of(resolved.form)) {
        const CertificateInline *source = inline_certificate(key_certificate(key));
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

// descriptor-CERT-03: each certificate is valid at `now`, and its end is not before
// `valid_until`. Metadata must not publish a key whose certificate is not valid.
// Throws StartError.
static void expect_valid_certificates(const std::vector<Certificate> &certificates,
                                      const ModeSignMetadata &sign) {
    for (const Certificate &certificate : certificates) {
        std::optional<int64_t> start = parse_utc_time(certificate.not_before);
        std::optional<int64_t> end = parse_utc_time(certificate.not_after);
        if (!start.has_value() || !end.has_value()) {
            throw StartError{"descriptor-CERT-03: the certificate with the SHA-256 " +
                             certificate.sha256 + " has no validity time"};
        }
        if (sign.now < start.value() || sign.now > end.value()) {
            throw StartError{"descriptor-CERT-03: the certificate with the SHA-256 " +
                             certificate.sha256 + " is not valid at this time"};
        }
        if (end.value() < sign.valid_until) {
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
        throw StartError{"descriptor-PAIR-05: --signing-key must agree with exactly one certificate of a "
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
    if (EVP_PKEY_get_base_id(key.pkey.get()) == EVP_PKEY_EC) {
        return SignatureMethod::ECDSA_SHA256;
    }
    for (profiles::Profile profile : conforms_to_of(descriptor.form)) {
        if (profile == profiles::EIDAS) {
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

struct SignedMetadata {
    std::string xml;
    std::string sha256;
    std::string valid_until;
    std::vector<std::string> profiles;
};

// The signed metadata of the descriptor. Throws MetadataIoError for a failure of a file
// operation, and KeyFileError if the key file cannot be read.
static SignedMetadata sign_metadata(const ModeSignMetadata &sign) {
    int64_t valid_until = sign.valid_until;
    const std::filesystem::path descriptor_path = sign.descriptor;

    // The descriptor, with the code that the start uses. One byte more than the decoder
    // accepts: the decoder refuses a larger file with descriptor-JSON-01.
    std::string text = read_input_file(descriptor_path, MAX_METADATA_BYTES, "the descriptor");
    SamlDescriptor descriptor = checked_descriptor(descriptor_path, text);
    SamlDescriptor resolved = resolved_descriptor(descriptor_path, descriptor);
    Role expected_role = sign.mode == Mode::SP ? Role::SP : Role::IDP;
    if (role_of(resolved.form) != expected_role) {
        throw StartError{"the " + std::string(mode_text(sign.mode)) +
                         " mode needs a descriptor with the role " +
                         std::string(role_text(expected_role))};
    }
    std::vector<Certificate> certificates = descriptor_certificates(resolved);
    expect_valid_certificates(certificates, sign);

    PrivateKey key = load_private_key(std::filesystem::path(sign.key));
    Certificate signing = paired_signing_certificate(certificates, key);
    SignatureMethod method = metadata_signature_method(key, resolved);
    std::vector<DescriptorProblem> problems =
        descriptor_signing_method_problems(resolved, method, key.bits);
    if (!problems.empty()) {
        throw StartError{descriptor_problems_text(descriptor_path, problems)};
    }

    // The writer applies the default limits to the namespaces of the extension elements, as
    // the start does with the limits of the settings.
    DescriptorIssuance issuance = {.valid_until = utc_seconds_text(valid_until)};
    xml::Doc document;
    try {
        document = write_descriptor(resolved, issuance, Limits{});
    } catch (const Refusal &refusal) {
        throw StartError{"the descriptor " + sign.descriptor +
                         " cannot be written as XML: " + refusal.message};
    }
    expect_profile_key_rules(serialize(document.get()), resolved, signing);

    std::string xml;
    try {
        sign_root_with_key(document.get(), method, key, signing);
        xml = serialize(document.get());
        issuance.signed_root = true;
        check_own_metadata(xml, resolved, issuance, signing, Limits{});
    } catch (const Refusal &refusal) {
        // An internal error: the executable has a defect.
        throw std::logic_error(refusal.message);
    }
    std::string sha256 = sha256_hex(xml);
    return {
        .xml = std::move(xml),
        .sha256 = std::move(sha256),
        .valid_until = issuance.valid_until.value_or(""),
        .profiles = profile_words(resolved),
    };
}

int32_t run_sign_metadata(const ModeSignMetadata &sign) {
    try {
        SignedMetadata result = sign_metadata(sign);
        size_t written = std::fwrite(result.xml.data(), 1, result.xml.size(), stdout);
        if (written != result.xml.size() || std::fflush(stdout) != 0) {
            return 1;
        }
        log_metadata_sign(result.sha256, result.profiles, result.valid_until);
    } catch (const MetadataIoError &error) {
        std::fprintf(stderr, "saml-glovebox: %s\n", error.message.c_str());
        return 1;
    } catch (const KeyFileError &error) {
        std::fprintf(stderr, "saml-glovebox: %s\n", error.message.c_str());
        return 1;
    }
    return 0;
}
