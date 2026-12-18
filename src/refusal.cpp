#include "refusal.hpp"

#include <utility>

Refusal internal_error(ErrorDetail detail, std::string message) {
    return {
        .reason = ErrorReason::INTERNAL_ERROR,
        .detail = detail,
        .message = std::move(message),
    };
}

Refusal internal_error(ErrorDetail detail, std::optional<ErrorRule> rule, std::string message) {
    return {
        .reason = ErrorReason::INTERNAL_ERROR,
        .detail = detail,
        .message = std::move(message),
        .rule = rule,
    };
}

Refusal malformed_error(ErrorDetail detail, std::string message) {
    return {
        .reason = ErrorReason::MALFORMED,
        .detail = detail,
        .message = std::move(message),
    };
}

Refusal limit_error(ErrorDetail detail, std::string message) {
    return {
        .reason = ErrorReason::LIMIT,
        .detail = detail,
        .message = std::move(message),
    };
}

Refusal unsupported_error(ErrorDetail detail, std::string message) {
    return {
        .reason = ErrorReason::UNSUPPORTED,
        .detail = detail,
        .message = std::move(message),
    };
}

Refusal signature_error(ErrorDetail detail, std::string message) {
    return {
        .reason = ErrorReason::SIGNATURE,
        .detail = detail,
        .message = std::move(message),
    };
}

Refusal signature_error(ErrorDetail detail, std::optional<ErrorRule> rule, std::string message) {
    return {
        .reason = ErrorReason::SIGNATURE,
        .detail = detail,
        .message = std::move(message),
        .rule = rule,
    };
}

Refusal invalid_params(ErrorDetail detail, std::string message) {
    return {
        .reason = ErrorReason::INVALID_PARAMS,
        .detail = detail,
        .message = std::move(message),
    };
}

Refusal invalid_params(ErrorDetail detail, std::optional<ErrorRule> rule, std::string message) {
    return {
        .reason = ErrorReason::INVALID_PARAMS,
        .detail = detail,
        .message = std::move(message),
        .rule = rule,
    };
}

Refusal invalid_params_rule(ErrorRule rule, std::string message) {
    return {
        .reason = ErrorReason::INVALID_PARAMS,
        .detail = rule,
        .message = std::move(message),
        .rule = rule,
    };
}

Refusal condition_error(ConditionCheck check, std::string message) {
    return {
        .reason = ErrorReason::CONDITION,
        .detail = check,
        .message = std::move(message),
        .data = ConditionErrorData{.check = check},
    };
}

Refusal condition_error(ConditionCheck check, std::optional<ErrorRule> rule, std::string message) {
    Refusal refusal = condition_error(check, std::move(message));
    refusal.rule = rule;
    return refusal;
}

Refusal metadata_error(MetadataErrorData data, std::string message) {
    return {
        .reason = ErrorReason::METADATA,
        .detail = data.cause,
        .message = std::move(message),
        .data = std::move(data),
    };
}

Refusal metadata_error(MetadataErrorData data, std::optional<ErrorRule> rule, std::string message) {
    Refusal refusal = metadata_error(std::move(data), std::move(message));
    refusal.rule = rule;
    return refusal;
}

Refusal status_error(StatusErrorData data, std::string message) {
    return {
        .reason = ErrorReason::STATUS,
        .detail = ErrorDetail::NOT_SUCCESS,
        .message = std::move(message),
        .data = std::move(data),
    };
}

Refusal issuer_error(ErrorDetail detail, std::string entity, std::string message) {
    return {
        .reason = ErrorReason::ISSUER,
        .detail = detail,
        .message = std::move(message),
        .data = IssuerErrorData{.entity = std::move(entity)},
    };
}

std::string_view refusal_detail_text(const RefusalDetail &detail) {
    if (const ErrorDetail *value = std::get_if<ErrorDetail>(&detail)) {
        return error_detail_text(*value);
    }
    if (const MetadataCause *value = std::get_if<MetadataCause>(&detail)) {
        return metadata_cause_text(*value);
    }
    if (const ConditionCheck *value = std::get_if<ConditionCheck>(&detail)) {
        return condition_check_text(*value);
    }
    if (const ErrorRule *value = std::get_if<ErrorRule>(&detail)) {
        return error_rule_text(*value);
    }
    return "";
}

bool refusal_detail_is(const RefusalDetail &detail, ErrorDetail value) {
    const ErrorDetail *current = std::get_if<ErrorDetail>(&detail);
    return current != nullptr && *current == value;
}

ErrorDetail error_detail_from_signature_reason(SignatureReason reason) {
    switch (reason) {
    case SignatureReason::NOT_VERIFIED:
        return ErrorDetail::NOT_VERIFIED;
    case SignatureReason::WRONG_REFERENCE:
        return ErrorDetail::WRONG_REFERENCE;
    case SignatureReason::NO_ID:
        return ErrorDetail::NO_ID;
    case SignatureReason::TWO_SIGNATURES:
        return ErrorDetail::TWO_SIGNATURES;
    case SignatureReason::NOT_PERMITTED:
        return ErrorDetail::NOT_PERMITTED;
    case SignatureReason::NOT_SIGNED:
        return ErrorDetail::NOT_SIGNED;
    }
    return ErrorDetail::NOT_VERIFIED;
}
