#include "process.hpp"

#include <algorithm>
#include <filesystem>
#include <optional>
#include <stdexcept>

#include "build.hpp"
#include "checks.hpp"
#include "content.hpp"
#include "create.hpp"
#include "descriptor_file.hpp"
#include "descriptor_model.hpp"
#include "descriptor_rules.hpp"
#include "descriptor_xml.hpp"
#include "files.hpp"
#include "folder.hpp"
#include "limits.hpp"
#include "metadata.hpp"
#include "metadata_dir.hpp"
#include "metadata_file.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
#include "sandbox.hpp"
#include "times.hpp"
#include "verify.hpp"
#include "xml/xml.hpp"

static ProcessState state;

// The descriptor of the local entity: local_descriptor() gives it.
static SamlDescriptor local_entity_descriptor;

static std::vector<std::filesystem::path> paths_of(const std::vector<std::string> &values) {
    std::vector<std::filesystem::path> paths;
    for (const std::string &value : values) {
        paths.emplace_back(value);
    }
    return paths;
}

const ProcessState &process_state() {
    return state;
}

const SamlDescriptor &local_descriptor() {
    return local_entity_descriptor;
}

MetadataPolicy make_metadata_policy(int64_t now) {
    return {
        .limits = state.settings.limits,
        .profiles = state.settings.profile,
        .restrictions = state.settings.metadata_restrictions,
        .directory = state.metadata_dir,
        .directory_fd = state.metadata_directory,
        .trust = state.settings.metadata_trust,
        .trust_certificates = state.metadata_trust,
        .max_age_seconds = state.settings.metadata_max_age_seconds,
        .require_valid_until = state.settings.metadata_require_valid_until,
        .local_role = state.entity.role,
        .now = now,
    };
}

VerificationPolicy make_verification_policy(int64_t now) {
    return {
        .limits = state.settings.limits,
        .profiles = state.settings.profile,
        .restrictions = state.settings.restrictions,
        .decrypt_signed_only = state.settings.decrypt_signed_only,
        .decryption = state.decryption,
        .metadata = make_metadata_policy(now),
    };
}

CheckPolicy make_check_policy(int64_t now) {
    return {
        .local_entity = state.entity,
        .clock_skew_seconds = state.settings.clock_skew_seconds,
        .max_message_age_seconds = state.settings.max_message_age_seconds,
        .allow_unsolicited = state.settings.allow_unsolicited,
        .enforce_audience = state.settings.enforce_audience,
        .enforce_destination_when_signed = state.settings.enforce_destination_when_signed,
        .enforce_authn_statement = state.settings.enforce_authn_statement,
        .now = now,
    };
}

ContentPolicy make_content_policy() {
    return {
        .profiles = state.settings.profile,
        .local_role = state.entity.role,
        .clock_skew_seconds = state.settings.clock_skew_seconds,
    };
}

SigningContext make_signing_context(int64_t now) {
    if (!state.key_plan.has_value()) {
        throw internal_error(ErrorDetail::SIGNING_KEY, "the local entity has no signing key");
    }
    return {
        .local_entity = state.entity,
        .keys = state.private_keys.keys,
        .signing_pair = state.key_plan.value().signing,
        .rsa_padding = state.settings.signature_rsa_padding,
        .limits = state.settings.limits,
        .now = now,
    };
}

CreationContext make_creation_context(int64_t now) {
    return {
        .profiles = state.settings.profile,
        .metadata = make_metadata_policy(now),
        .signing = make_signing_context(now),
        .response_signing = state.settings.response_signing,
        .response_encryption = state.settings.response_encryption,
        .response_encryption_algorithm = state.settings.response_encryption_algorithm,
        .response_key_transport = state.settings.response_key_transport,
    };
}

// descriptor-CONFORM-01: each profile that the settings name, for the default or for a
// peer, is in `conforms_to`. web_sso is the base profile: each list has it.
static void expect_profiles_in_conforms_to(const profiles::Selection &selection,
                                           const SamlDescriptor &descriptor) {
    std::vector<profiles::Profile> named = {selection.default_profile};
    for (const auto &[entity_id, profile] : selection.peers) {
        (void)entity_id;
        named.push_back(profile);
    }
    for (profiles::Profile profile : named) {
        if (profile == profiles::WEB_SSO) {
            continue;
        }
        bool listed = false;
        for (profiles::Profile item : conforms_to_of(descriptor.form)) {
            if (item == profile) {
                listed = true;
            }
        }
        if (!listed) {
            throw StartError{"descriptor-CONFORM-01: the settings name the profile " +
                             std::string(profiles::name(profile)) +
                             ", and conforms_to of the descriptor does not have it"};
        }
    }
}

// True if the mode reads the metadata of peers from a folder.
static bool has_peer_metadata(Mode mode) {
    // The compiler stops if a mode has no `case` here.
    switch (mode) {
    case Mode::SP:
    case Mode::IDP:
    case Mode::PEERS:
        return true;
    case Mode::FEED:
    case Mode::PUBLISH:
        return false;
    }
    return false;
}

void restrict_start_files(const StartOptions &options, Mode mode) {
    std::vector<std::string> read = options.metadata_trust_certificates;
    // One rule for each key file, and none for its folder.
    read.insert(read.end(), options.active_keys.begin(), options.active_keys.end());
    for (const RetiredKeySetting &retired : options.retired_keys) {
        read.push_back(retired.path);
    }
    for (const std::string &path :
         {options.settings_file, options.certificates_dir, options.feed_input_dir,
          options.feed_certificates_dir, options.publisher_key, options.publisher_certificate}) {
        if (!path.empty()) {
            read.push_back(path);
        }
    }
    if (!options.descriptor.empty() && options.certificates_dir.empty()) {
        // The descriptor and the certificate files that it names: they are beneath its
        // directory (descriptor-CERT-01).
        read.push_back(directory_of(std::filesystem::path(options.descriptor)).string());
    } else if (!options.descriptor.empty()) {
        // The certificate files are beneath the folder of --certificates-dir.
        read.push_back(options.descriptor);
    }
    // With no folder option there is no rule for it: the check of the necessary settings
    // refuses the start after this, with the same message at each level of --sandbox.
    if (has_peer_metadata(mode) && !options.metadata_dir.empty()) {
        read.push_back(prepare_metadata_dir(std::filesystem::path(options.metadata_dir)).string());
    }
    std::vector<std::string> write;
    if (!options.store_dir.empty()) {
        write.push_back(options.store_dir);
    }
    restrict_files_of_start({.read = std::move(read), .write = std::move(write)});
}

// The path of the metadata folder of the peers.
static void prepare_peer_metadata() {
    state.metadata_dir = prepare_metadata_dir(std::filesystem::path(state.settings.metadata_dir));
}

// The metadata folder of the peers and its trust certificates: the start of sp, idp and
// peers.
static void start_peer_metadata() {
    state.metadata_directory = open_metadata_dir(state.metadata_dir);
    state.metadata_trust =
        load_certificate_files(paths_of(state.settings.metadata_trust_certificates));
}

// Reads the descriptor file: the JSON of descriptor.schema.json. Sets
// local_entity_descriptor (with each certificate inline), state.descriptor_sha256 and
// state.entity. Throws StartError with the code of the rule at the start of the message, and
// std::logic_error for descriptor-SELF-01: main() then stops with the status 133.
static void read_local_descriptor() {
    const std::filesystem::path path = state.settings.descriptor;
    // One byte more than the decoder accepts: the decoder refuses a larger file with
    // descriptor-JSON-01.
    std::string text = read_file(path, MAX_METADATA_BYTES + 1, "the descriptor");
    state.descriptor_sha256 = sha256_hex(text);

    SamlDescriptor descriptor = checked_descriptor(path, text);
    expect_profiles_in_conforms_to(state.settings.profile, descriptor);
    local_entity_descriptor =
        resolved_descriptor(path, descriptor, state.settings.certificates_dir);

    // The writer applies the limits of the settings to the namespaces of the extension
    // elements, as for the elements of a caller.
    std::string xml;
    try {
        xml = serialize(write_descriptor(local_entity_descriptor, {}, state.settings.limits).get());
    } catch (const Refusal &refusal) {
        throw StartError{"the descriptor " + path.string() +
                         " cannot be written as XML: " + refusal.message};
    }

    // descriptor-SELF-01: the XML of the descriptor gives the descriptor again.
    std::optional<std::string> self_problem =
        descriptor_self_problem(xml, local_entity_descriptor, {});
    if (self_problem.has_value()) {
        throw std::logic_error("descriptor-SELF-01: " + self_problem.value());
    }

    // The view of the local entity that the requests use: the XML of the descriptor, read
    // with the reader of the metadata of peers.
    try {
        xml::Doc document = xml::parse_own(xml, MAX_METADATA_BYTES);
        state.entity = read_role_descriptor(xml::root_of(document.get()), std::nullopt);
    } catch (const Refusal &refusal) {
        throw std::logic_error("descriptor-SELF-01: the reader of metadata refuses the XML of "
                               "the descriptor: " +
                               refusal.message);
    }
}

// The retired keys of the options. The hash of an option must be the hash of the public key
// of its file: a wrong file refuses the start, and not a later message that no key decrypts.
static std::vector<PrivateKey>
load_retired_keys(const std::vector<RetiredKeySetting> &retired_keys) {
    std::vector<std::filesystem::path> paths;
    for (const RetiredKeySetting &retired : retired_keys) {
        paths.emplace_back(retired.path);
    }
    std::vector<PrivateKey> keys = load_private_keys(paths);
    for (size_t i = 0; i < keys.size(); i++) {
        const std::string sha256 = public_key_sha256(keys[i].pkey);
        if (sha256 != retired_keys[i].sha256) {
            throw StartError{"the retired key file " + retired_keys[i].path +
                             " has a key with a different SHA-256 of its public key: " + sha256 +
                             ", and --retired-key has " + retired_keys[i].sha256};
        }
    }
    return keys;
}

// The start of a mode with a local entity: sp and idp.
static void start_entity(Mode mode) {
    read_local_descriptor();
    prepare_peer_metadata();
    if (mode == Mode::SP && state.entity.role != Role::SP) {
        throw StartError{"the sp mode needs a descriptor with the role sp"};
    }
    if (mode == Mode::IDP && state.entity.role != Role::IDP) {
        throw StartError{"the idp mode needs a descriptor with the role idp"};
    }
    if (state.entity.endpoints.empty()) {
        throw StartError{
            "the descriptor has no endpoint with the HTTP-POST or the HTTP-Redirect binding"};
    }

    // The two lists are assigned on each start, so that no key of an earlier start stays.
    state.private_keys.keys = load_private_keys(paths_of(state.settings.active_keys));
    state.private_keys.retired_keys = load_retired_keys(state.settings.retired_keys);
    state.key_plan = plan_keys(state.entity, state.private_keys);
    state.decryption = make_decryption_keys(state.private_keys, state.key_plan.value());
    profiles::check_start(state.settings, state.entity);
    if (state.settings.signature_rsa_padding == RsaPadding::PSS &&
        !signing_key_suits_pss(state.entity)) {
        throw StartError{"signature.rsa_padding is pss, but the signing key is not an RSA key "
                         "of 3072 bits at least"};
    }
    SigningContext signing = make_signing_context(now_seconds());
    std::vector<DescriptorProblem> problems = descriptor_signing_method_problems(
        local_entity_descriptor, signing_signature_method(signing), signing_key_bits(signing));
    if (state.settings.self_metadata_valid_for_seconds.has_value() && problems.empty()) {
        // metadata.sign signs with the method of the table of section 13.4.3: it must be in
        // algorithm_support too.
        bool eidas = false;
        for (profiles::Profile profile : conforms_to_of(local_entity_descriptor.form)) {
            eidas = eidas || profile == profiles::EIDAS;
        }
        const PrivateKey &key = state.private_keys.keys[state.key_plan.value().signing.key];
        problems = descriptor_signing_method_problems(
            local_entity_descriptor, descriptor_signature_method(key, eidas), key.bits);
    }
    if (!problems.empty()) {
        throw StartError{descriptor_problems_text(state.settings.descriptor, problems)};
    }
    start_peer_metadata();
}

// The pinned certificates of one feed source. Each file is beneath the folder of
// --feed-certificates-dir, and its certificate has the fingerprint of the settings file: an
// absent file, a file outside the folder and a different certificate refuse the start. The
// process reads no other file of the folder.
static std::vector<Certificate> pinned_certificates(const std::string &url,
                                                    const FeedSourceSetting &source,
                                                    const std::string &folder_path,
                                                    int32_t folder) {
    std::vector<Certificate> certificates;
    for (const FeedCertificateSetting &pinned : source.certificates) {
        const std::string what =
            "the certificate file " + pinned.path + " of the feed source " + url;
        std::optional<std::string> name = name_beneath(folder_path, pinned.path);
        if (!name.has_value()) {
            throw StartError{
                what + " is not beneath the folder of --feed-certificates-dir: " + folder_path};
        }
        // The open is beneath the folder too: a change between the check and the open
        // cannot give a file outside the folder.
        MetadataFile file = read_metadata_file(folder, name.value(), MAX_KEY_BYTES);
        if (file.status == MetadataFileStatus::MISSING) {
            throw StartError{what + " does not exist"};
        }
        if (file.status != MetadataFileStatus::OK) {
            throw StartError{what + " cannot be read"};
        }
        std::optional<Certificate> certificate = certificate_from_pem(file.bytes);
        if (!certificate.has_value()) {
            throw StartError{what + " is not one PEM certificate"};
        }
        if (!certificate_key_is_large_enough(certificate.value())) {
            throw StartError{what + " has a key that is not an RSA key of 2048 bits or an EC key "
                                    "of 256 bits at least"};
        }
        if (certificate.value().sha256 != pinned.sha256) {
            throw StartError{what + " has a certificate with a different SHA-256 fingerprint: " +
                             certificate.value().sha256 + ", and the settings file has " +
                             pinned.sha256};
        }
        certificates.push_back(certificate.value());
    }
    return certificates;
}

// The start of the feed mode: the certificates of each feed source, the input folder and the
// store.
static void start_feed() {
    FileDescriptor certificates_folder;
    if (!state.settings.feed_certificates_dir.empty()) {
        certificates_folder = open_start_folder(state.settings.feed_certificates_dir,
                                                "the folder of --feed-certificates-dir");
    }
    state.feed_sources.clear();
    for (const auto &[url, source] : state.settings.feed_sources) {
        PublicationTrust trust = {
            .signature = source.signature,
            .certificates = {},
            .certificate_sha256 = {},
            .require_valid_until = source.require_valid_until,
        };
        if (source.signature) {
            trust.certificates = pinned_certificates(
                url, source, state.settings.feed_certificates_dir, certificates_folder.value);
            for (const Certificate &certificate : trust.certificates) {
                trust.certificate_sha256.push_back(certificate.sha256);
            }
            std::sort(trust.certificate_sha256.begin(), trust.certificate_sha256.end());
        }
        state.feed_sources[url] = trust;
    }
    state.feed_input_dir = state.settings.feed_input_dir;
    state.feed_input_directory = open_start_folder(state.feed_input_dir, "the feed input folder");
    state.store_dir = state.settings.store_dir;
    state.store_directory = open_start_store(state.store_dir);
}

// The start of the publish mode: the publisher key and certificate, and the store.
static void start_publish() {
    std::vector<PrivateKey> keys = load_private_keys({state.settings.publisher_key});
    std::vector<Certificate> certificates =
        load_certificate_files({state.settings.publisher_certificate});
    if (keys.size() != 1 || certificates.size() != 1 ||
        !key_matches_certificate(keys[0], certificates[0])) {
        throw StartError{"the publisher key is not the key of the publisher certificate"};
    }
    state.publisher_key.emplace(std::move(keys[0]));
    state.publisher_certificate = std::move(certificates[0]);
    state.store_dir = state.settings.store_dir;
    state.store_directory = open_start_store(state.store_dir);
}

void start_process(const Settings &settings, Mode mode) {
    state.mode = mode;
    state.settings = settings;
    switch (mode) {
    case Mode::PEERS:
        prepare_peer_metadata();
        start_peer_metadata();
        return;
    case Mode::FEED:
        start_feed();
        return;
    case Mode::PUBLISH:
        start_publish();
        return;
    case Mode::SP:
    case Mode::IDP:
        start_entity(mode);
        return;
    }
}

FeedContext make_feed_context() {
    return {
        .sources = state.feed_sources,
        .input_dir = state.feed_input_directory.value,
        .store = state.store_directory.value,
        .limits = state.settings.limits,
    };
}

PublishContext make_publish_context() {
    return {
        .key = publisher_key(),
        .certificate = publisher_certificate(),
        .store = state.store_directory.value,
        .limits = state.settings.limits,
        .mdrpi_publisher = state.settings.mdrpi_publisher,
        .assets_base_url = state.settings.assets_base_url,
        .max_validity_seconds = state.settings.publish_max_validity_seconds,
    };
}

const PrivateKey &publisher_key() {
    if (!state.publisher_key.has_value()) {
        throw internal_error(ErrorDetail::SIGNING_KEY, "the process has no publisher key");
    }
    return state.publisher_key.value();
}

const Certificate &publisher_certificate() {
    if (!state.publisher_certificate.has_value()) {
        throw internal_error(ErrorDetail::SIGNING_KEY, "the process has no publisher certificate");
    }
    return state.publisher_certificate.value();
}
