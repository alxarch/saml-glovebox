// The one error type of the program. A function throws a Refusal when it cannot do a
// request. The request loop catches it and writes it as a JSON-RPC error. A Refusal is a
// struct literal: no position of one value can be mistaken for another, because the stable
// fields have their own types.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include "words.hpp"

// The JSON-RPC error codes. SPECIFICATION.md, section 12.1.
inline constexpr int32_t CODE_PARSE_ERROR = static_cast<int32_t>(ErrorCode::PARSE_ERROR);
inline constexpr int32_t CODE_INVALID_REQUEST = static_cast<int32_t>(ErrorCode::INVALID_REQUEST);
inline constexpr int32_t CODE_METHOD_NOT_FOUND = static_cast<int32_t>(ErrorCode::METHOD_NOT_FOUND);
inline constexpr int32_t CODE_INVALID_PARAMS = static_cast<int32_t>(ErrorCode::INVALID_PARAMS);
inline constexpr int32_t CODE_INTERNAL_ERROR = static_cast<int32_t>(ErrorCode::INTERNAL_ERROR);
inline constexpr int32_t CODE_LIMIT = static_cast<int32_t>(ErrorCode::LIMIT);
inline constexpr int32_t CODE_MALFORMED = static_cast<int32_t>(ErrorCode::MALFORMED);
inline constexpr int32_t CODE_SIGNATURE = static_cast<int32_t>(ErrorCode::SIGNATURE);
inline constexpr int32_t CODE_METADATA = static_cast<int32_t>(ErrorCode::METADATA);
inline constexpr int32_t CODE_CONDITION = static_cast<int32_t>(ErrorCode::CONDITION);
inline constexpr int32_t CODE_ISSUER = static_cast<int32_t>(ErrorCode::ISSUER);
inline constexpr int32_t CODE_UNSUPPORTED = static_cast<int32_t>(ErrorCode::UNSUPPORTED);

// The fields that only one kind of error has. NoErrorData is the common case.
struct NoErrorData {};

struct MetadataErrorData {
    MetadataCause cause;
    std::string entity;
    std::string path;
};

struct ConditionErrorData {
    ConditionCheck check;
};

struct IssuerErrorData {
    std::string entity;
};

using RefusalData =
    std::variant<NoErrorData, MetadataErrorData, ConditionErrorData, IssuerErrorData>;

// The stable detail of a refusal: a general detail word, a metadata cause, a condition
// check or a rule ID when the detail names the rule.
using RefusalDetail = std::variant<ErrorDetail, MetadataCause, ConditionCheck, ErrorRule>;

struct Refusal {
    // The reason of the refusal, for example ErrorReason::LIMIT. It is `data.reason` of the
    // error, and it gives the JSON-RPC code.
    ErrorReason reason;
    // A stable word for the exact cause. It is `data.detail` of the error.
    RefusalDetail detail;
    // English text for the operator. It can name the element or rule that failed, but it
    // must not contain a private key or decrypted data, and the caller must not show it to
    // the user. It is not the machine contract; reason, detail and rule are.
    std::string message;
    // The stable rule, for example ErrorRule::SAML2INT_SDP_IDP09. Nothing when no rule is
    // responsible. It is `data.rule` of the error.
    std::optional<ErrorRule> rule = std::nullopt;
    // The fields of the error kind: nothing, metadata, condition or issuer.
    RefusalData data = NoErrorData{};
};

// The word of the detail in data.detail.
std::string_view refusal_detail_text(const RefusalDetail &detail);

// True if the detail is the given detail word.
bool refusal_detail_is(const RefusalDetail &detail, ErrorDetail value);

// The detail of a signature reason, for an error that a signature examination causes.
ErrorDetail error_detail_from_signature_reason(SignatureReason reason);

// An error at the start of the process: a setting, the descriptor or a key is not correct.
// main() writes the message to stderr and stops with the status 2.
struct StartError {
    std::string message;
};
