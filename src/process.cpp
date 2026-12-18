#include "process.hpp"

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
#include "limits.hpp"
#include "metadata.hpp"
#include "metadata_dir.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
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

void expect_role(Role role) {
    if (process_state().entity.role != role) {
        throw Refusal{
            .reason = ErrorReason::METHOD_NOT_FOUND,
            .detail = ErrorDetail::ROLE,
            .message =
                "the method is for a local entity with the role " + std::string(role_text(role)),
        };
    }
}

MetadataPolicy make_metadata_policy(int64_t now) {
    return {
        .limits = state.settings.limits,
        .profiles = state.settings.profile,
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
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGNING_KEY,
            .message = "the local entity has no signing key",
        };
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

// The settings that only an identity provider uses. An sp process refuses them at start.
static bool is_idp_only_setting(const std::string &path) {
    return path == "response.signing" || path == "response.encryption" ||
           path == "response.encryption_algorithm" || path == "response.key_transport";
}

// Refuses a setting that the mode does not use.
static void check_settings_for_mode(const Settings &settings, Mode mode) {
    if (mode != Mode::SP) {
        return;
    }
    for (const std::string &path : settings.given_settings) {
        if (is_idp_only_setting(path)) {
            throw StartError{"the setting " + path + " is only for the idp mode"};
        }
    }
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
    local_entity_descriptor = resolved_descriptor(path, descriptor);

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

void start_process(const Settings &settings, Mode mode) {
    state.mode = mode;
    state.settings = settings;
    read_local_descriptor();
    if (mode == Mode::SP && state.entity.role != Role::SP) {
        throw StartError{"the sp mode needs a descriptor with the role sp"};
    }
    if (mode == Mode::IDP && state.entity.role != Role::IDP) {
        throw StartError{"the idp mode needs a descriptor with the role idp"};
    }
    check_settings_for_mode(state.settings, mode);
    if (state.entity.endpoints.empty()) {
        throw StartError{
            "the descriptor has no endpoint with the HTTP-POST or the HTTP-Redirect binding"};
    }

    state.private_keys.keys = load_key_directory(std::filesystem::path(state.settings.active_keys));
    if (state.private_keys.keys.empty()) {
        throw StartError{"the active key directory has no key file: " + state.settings.active_keys};
    }
    // Assigned on each start, so that no retired key of an earlier start stays.
    state.private_keys.retired_keys.clear();
    if (!state.settings.retired_keys.empty()) {
        state.private_keys.retired_keys =
            load_key_directory(std::filesystem::path(state.settings.retired_keys));
    }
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
    if (!problems.empty()) {
        throw StartError{descriptor_problems_text(state.settings.descriptor, problems)};
    }

    state.metadata_dir = prepare_metadata_dir(std::filesystem::path(state.settings.metadata_dir));
    state.metadata_directory = open_metadata_dir(state.metadata_dir);
    state.metadata_trust =
        load_certificate_files(paths_of(state.settings.metadata_trust_certificates));
}

void start_metadata_process(const Settings &settings) {
    state.mode = Mode::METADATA;
    state.settings = settings;
    state.metadata_dir = prepare_metadata_dir(std::filesystem::path(state.settings.metadata_dir));
    state.metadata_directory = open_metadata_dir(state.metadata_dir);
    state.metadata_trust =
        load_certificate_files(paths_of(state.settings.metadata_trust_certificates));
}

void start_publish_process(const PublisherPaths &paths) {
    state.mode = Mode::PUBLISH;
    state.settings = Settings{};
    state.settings.request_ms = DEFAULT_REQUEST_MS;
    state.settings.metadata_max_age_seconds = 3600;
    state.settings.metadata_trust = MetadataTrust::SOURCE;
    state.settings.clock_skew_seconds = 60;
    state.settings.max_message_age_seconds = 300;
    std::vector<PrivateKey> keys = load_private_keys({paths.key});
    std::vector<Certificate> certificates = load_certificate_files({paths.certificate});
    if (keys.size() != 1 || certificates.size() != 1 ||
        !key_matches_certificate(keys[0], certificates[0])) {
        throw StartError{"the publisher key is not the key of the publisher certificate"};
    }
    state.publisher_key.emplace(std::move(keys[0]));
    state.publisher_certificate = std::move(certificates[0]);
}

const PrivateKey &publisher_key() {
    if (!state.publisher_key.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGNING_KEY,
            .message = "the process has no publisher key",
        };
    }
    return state.publisher_key.value();
}

const Certificate &publisher_certificate() {
    if (!state.publisher_certificate.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::SIGNING_KEY,
            .message = "the process has no publisher certificate",
        };
    }
    return state.publisher_certificate.value();
}
