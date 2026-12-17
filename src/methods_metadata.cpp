// metadata.describe of methods.hpp. Its result has the structs of descriptor_model.hpp, so
// it is in a file of its own: methods.cpp does not compile again when a struct of the
// descriptor changes.
#include "methods.hpp"

#include "content.hpp"
#include "metadata.hpp"
#include "metadata_description.hpp"
#include "process.hpp"
#include "refusal.hpp"
#include "times.hpp"

MetadataDescription metadata_describe(const MetadataDescribeParams &params) {
    const ProcessState &state = process_state();
    if (state.mode == Mode::METADATA && !params.role.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::MISSING_MEMBER,
            .message = "metadata.describe in the metadata mode needs the role",
        };
    }
    Role role = params.role.value_or(peer_role(state.entity.role));
    PeerDocument peer =
        load_peer_document(params.entity, role, make_metadata_policy(now_seconds()));
    try {
        return metadata_description(peer, params.extension_names);
    } catch (const Refusal &refusal) {
        // The file passed the role lookup but breaks a rule in an extension that
        // metadata.describe reads. It is a bad metadata file, not a bad request.
        throw Refusal{
            .reason = ErrorReason::METADATA,
            .detail = MetadataCause::INVALID,
            .message = refusal.message,
            .data = MetadataErrorData{.cause = MetadataCause::INVALID,
                                      .entity = params.entity,
                                      .path = peer.metadata.path},
        };
    }
}
