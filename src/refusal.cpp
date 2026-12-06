#include "refusal.hpp"

Refusal parse_error(const std::string &detail, const std::string &message) {
    return Refusal{CODE_PARSE_ERROR, "parse_error", detail, message};
}

Refusal invalid_request(const std::string &detail, const std::string &message) {
    return Refusal{CODE_INVALID_REQUEST, "invalid_request", detail, message};
}

Refusal method_not_found() {
    return Refusal{CODE_METHOD_NOT_FOUND, "method_not_found", "method_not_found",
                   "the method does not exist"};
}

Refusal method_not_for_role(const std::string &message) {
    return Refusal{CODE_METHOD_NOT_FOUND, "method_not_found", "role", message};
}

Refusal invalid_params(const std::string &detail, const std::string &message) {
    return Refusal{CODE_INVALID_PARAMS, "invalid_params", detail, message};
}

Refusal invalid_params(const std::string &detail, const std::string &rule,
                       const std::string &message) {
    Refusal refusal = invalid_params(detail, message);
    refusal.rule = rule;
    return refusal;
}

Refusal internal_error(const std::string &detail, const std::string &message) {
    return Refusal{CODE_INTERNAL_ERROR, "internal_error", detail, message};
}

Refusal limit_error(const std::string &detail, const std::string &message) {
    return Refusal{CODE_LIMIT, "limit", detail, message};
}

Refusal malformed(const std::string &detail, const std::string &message) {
    return Refusal{CODE_MALFORMED, "malformed", detail, message};
}

Refusal signature_error(const std::string &detail, const std::string &message) {
    return Refusal{CODE_SIGNATURE, "signature", detail, message};
}

Refusal signature_error(const std::string &detail, const std::string &rule,
                        const std::string &message) {
    Refusal refusal = signature_error(detail, message);
    refusal.rule = rule;
    return refusal;
}

Refusal issuer_error(const std::string &detail, const std::string &message,
                     const std::string &entity) {
    Refusal refusal = Refusal{CODE_ISSUER, "issuer", detail, message};
    refusal.data = IssuerErrorData{.entity = entity};
    return refusal;
}

Refusal unsupported(const std::string &detail, const std::string &message) {
    return Refusal{CODE_UNSUPPORTED, "unsupported", detail, message};
}

Refusal metadata_error(const std::string &cause, const std::string &message,
                       const std::string &entity, const std::string &path) {
    Refusal refusal = Refusal{CODE_METADATA, "metadata", cause, message};
    refusal.data = MetadataErrorData{.cause = cause, .entity = entity, .path = path};
    return refusal;
}

Refusal metadata_error(const std::string &cause, const std::string &rule,
                       const std::string &message, const std::string &entity,
                       const std::string &path) {
    Refusal refusal = metadata_error(cause, message, entity, path);
    refusal.rule = rule;
    return refusal;
}

Refusal condition_error(const std::string &check, const std::string &message) {
    Refusal refusal = Refusal{CODE_CONDITION, "condition", check, message};
    refusal.data = ConditionErrorData{.check = check};
    return refusal;
}

Refusal condition_error(const std::string &check, const std::string &rule,
                        const std::string &message) {
    Refusal refusal = condition_error(check, message);
    refusal.rule = rule;
    return refusal;
}
