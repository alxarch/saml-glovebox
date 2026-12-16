#include "refusal.hpp"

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
