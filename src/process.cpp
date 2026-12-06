#include "process.hpp"

#include "files.hpp"
#include "limits.hpp"
#include "metadata_dir.hpp"
#include "profile_rules.hpp"
#include "refusal.hpp"
#include "xml/xml.hpp"

static ProcessState state;

const ProcessState &process_state() {
    return state;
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

void start_process(const std::vector<std::string> &options) {
    state.settings = read_settings(options);

    // The descriptor: the same parser and the same rules as for the metadata of a peer.
    std::string descriptor =
        read_file(state.settings.descriptor, MAX_METADATA_BYTES, "the descriptor");
    state.descriptor_sha256 = sha256_hex(descriptor);
    try {
        xml::Doc document = xml::parse(descriptor, MAX_METADATA_BYTES);
        state.entity =
            read_role_descriptor(xmlDocGetRootElement(document.get()), state.settings.role);
    } catch (const Refusal &refusal) {
        throw StartError{"the descriptor " + state.settings.descriptor + ": " + refusal.message};
    }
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

    state.metadata_dir = prepare_metadata_dir(state.settings.metadata_dir);
    state.metadata_trust = load_certificate_files(state.settings.metadata_trust_certificates);
}
