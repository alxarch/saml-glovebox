#include "process.hpp"

#include <optional>
#include <stdexcept>

#include "build.hpp"
#include "descriptor_model.hpp"
#include "descriptor_rules.hpp"
#include "descriptor_xml.hpp"
#include "files.hpp"
#include "limits.hpp"
#include "metadata_dir.hpp"
#include "profile_rules.hpp"
#include "refusal.hpp"
#include "xml/xml.hpp"
#include "json/descriptor.hpp"

static ProcessState state;

// The descriptor of the local entity: local_descriptor() gives it.
static SamlDescriptor local_entity_descriptor;

const ProcessState &process_state() {
    return state;
}

const SamlDescriptor &local_descriptor() {
    return local_entity_descriptor;
}

void expect_role(Role role) {
    if (process_state().entity.role != role) {
        throw method_not_for_role("the method is for a local entity with the role " +
                                  std::string(role_text(role)));
    }
}

const Limits &limits() {
    return state.settings.limits;
}

// The text of the problems of the descriptor in a start error. The message starts with the
// code of the first problem.
static std::string problems_text(const std::string &path,
                                 const std::vector<DescriptorProblem> &problems) {
    std::string text;
    for (const DescriptorProblem &problem : problems) {
        if (!text.empty()) {
            text += "; ";
        }
        text += problem.code + ": ";
        if (!problem.pointer.empty()) {
            text += "at " + problem.pointer + ": ";
        }
        text += problem.message;
    }
    return text + " (the descriptor " + path + ")";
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
        if (profile == profiles::Profile::WEB_SSO) {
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

// Reads the descriptor file: the JSON of descriptor.schema.json. Sets
// local_entity_descriptor (with each certificate inline), state.descriptor_sha256 and
// state.entity. Throws StartError with the code of the rule at the start of the message, and
// std::logic_error for descriptor-SELF-01: main() then stops with the status 133.
static void read_local_descriptor() {
    const std::string &path = state.settings.descriptor;
    // One byte more than the decoder accepts: the decoder refuses a larger file with
    // descriptor-JSON-01.
    std::string text = read_file(path, MAX_METADATA_BYTES + 1, "the descriptor");
    state.descriptor_sha256 = sha256_hex(text);

    Descriptor decoded;
    try {
        decoded = json::decode_descriptor(text);
    } catch (const DescriptorError &error) {
        throw StartError{problems_text(path, {error.problem})};
    }
    SamlDescriptor descriptor;
    switch (protocol_of(decoded)) {
    case SamlDescriptor::protocol:
        descriptor = std::get<SamlDescriptor>(decoded);
        break;
    }
    std::vector<DescriptorProblem> problems = descriptor_rule_problems(descriptor);
    for (const DescriptorProblem &problem : descriptor_profile_problems(descriptor)) {
        problems.push_back(problem);
    }
    if (!problems.empty()) {
        throw StartError{problems_text(path, problems)};
    }
    expect_profiles_in_conforms_to(state.settings.profile, descriptor);

    try {
        local_entity_descriptor = resolve_descriptor(descriptor, directory_of(path));
    } catch (const DescriptorError &error) {
        throw StartError{problems_text(path, {error.problem})};
    }
    problems = descriptor_certificate_problems(local_entity_descriptor);
    if (!problems.empty()) {
        throw StartError{problems_text(path, problems)};
    }

    // The writer applies the limits of the settings to the namespaces of the extension
    // elements, as for the elements of a caller.
    std::string xml;
    try {
        xml = serialize(write_descriptor(local_entity_descriptor, {}).get());
    } catch (const Refusal &refusal) {
        throw StartError{"the descriptor " + path +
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

void start_process(const std::vector<std::string> &options) {
    state.settings = read_settings(options);
    read_local_descriptor();
    if (state.entity.endpoints.empty()) {
        throw StartError{
            "the descriptor has no endpoint with the HTTP-POST or the HTTP-Redirect binding"};
    }

    state.keys = load_private_keys(state.settings.keys);
    state.retired_keys = load_private_keys(state.settings.retired_keys);
    pair_keys(state.entity, state.keys, state.retired_keys);
    profiles::check_start(state.settings, state.entity);
    if (state.settings.signature_rsa_padding == RsaPadding::PSS &&
        !signing_key_suits_pss(state.entity)) {
        throw StartError{"signature.rsa_padding is pss, but the signing key is not an RSA key "
                         "of 3072 bits at least"};
    }
    std::vector<DescriptorProblem> problems = descriptor_signing_method_problems(
        local_entity_descriptor, signing_signature_method(), signing_key_bits());
    if (!problems.empty()) {
        throw StartError{problems_text(state.settings.descriptor, problems)};
    }

    state.metadata_dir = prepare_metadata_dir(state.settings.metadata_dir);
    state.metadata_trust = load_certificate_files(state.settings.metadata_trust_certificates);
}
