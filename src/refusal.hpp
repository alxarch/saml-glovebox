// The one error type of the program. A function throws a Refusal when it cannot do a
// request. The request loop catches it and writes it as a JSON-RPC error.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <variant>

// The JSON-RPC error codes. SPECIFICATION.md, section 12.1.
const int32_t CODE_PARSE_ERROR = -32700;
const int32_t CODE_INVALID_REQUEST = -32600;
const int32_t CODE_METHOD_NOT_FOUND = -32601;
const int32_t CODE_INVALID_PARAMS = -32602;
const int32_t CODE_INTERNAL_ERROR = -32603;
const int32_t CODE_LIMIT = -32001;
const int32_t CODE_MALFORMED = -32002;
const int32_t CODE_SIGNATURE = -32003;
const int32_t CODE_METADATA = -32004;
const int32_t CODE_CONDITION = -32005;
const int32_t CODE_ISSUER = -32006;
const int32_t CODE_UNSUPPORTED = -32007;

// The fields that only one kind of error has. NoErrorData is the common case.
struct NoErrorData {};

struct MetadataErrorData {
    std::string cause;
    std::string entity;
    std::string path;
};

struct ConditionErrorData {
    std::string check;
};

struct IssuerErrorData {
    std::string entity;
};

using RefusalData =
    std::variant<NoErrorData, MetadataErrorData, ConditionErrorData, IssuerErrorData>;

struct Refusal {
    int32_t code;
    // The name of the code, for example "limit". It is `data.reason` of the error.
    std::string reason;
    // A stable word for the exact cause, for example "request_too_large". It is
    // `data.detail` of the error.
    std::string detail;
    // English text for the operator. It can name the element or rule that failed, but it
    // must not contain a private key or decrypted data, and the caller must not show it to
    // the user. It is not the machine contract; code, reason and detail are.
    std::string message;
    // The stable profile rule, for example "saml2int-SDP-IDP09". Nothing when no profile
    // rule is responsible. It is `data.rule` of the error.
    std::optional<std::string> rule = std::nullopt;
    // The fields of the error kind: nothing, metadata, condition or issuer.
    RefusalData data = NoErrorData{};
};

// Each function makes the Refusal of one code.
Refusal parse_error(const std::string &detail, const std::string &message);
Refusal invalid_request(const std::string &detail, const std::string &message);
Refusal method_not_found();
// A method that is not for the role of the local entity: a fault of the deployment, which
// process.info shows. The code is that of method_not_found, with the detail "role".
Refusal method_not_for_role(const std::string &message);
Refusal invalid_params(const std::string &detail, const std::string &message);
Refusal invalid_params(const std::string &detail, const std::string &rule,
                       const std::string &message);
Refusal internal_error(const std::string &detail, const std::string &message);
Refusal limit_error(const std::string &detail, const std::string &message);
Refusal malformed(const std::string &detail, const std::string &message);
Refusal signature_error(const std::string &detail, const std::string &message);
Refusal signature_error(const std::string &detail, const std::string &rule,
                        const std::string &message);
Refusal issuer_error(const std::string &detail, const std::string &message,
                     const std::string &entity);
Refusal unsupported(const std::string &detail, const std::string &message);
// `check` is one of the checks of SPECIFICATION.md, section 6.6. The overload with `rule`
// also sets the stable profile rule of `data.rule`.
Refusal condition_error(const std::string &check, const std::string &message);
Refusal condition_error(const std::string &check, const std::string &rule,
                        const std::string &message);
// `cause` is one of the causes of SPECIFICATION.md, section 9.7.
Refusal metadata_error(const std::string &cause, const std::string &message,
                       const std::string &entity, const std::string &path);
Refusal metadata_error(const std::string &cause, const std::string &rule,
                       const std::string &message, const std::string &entity,
                       const std::string &path);

// An error at the start of the process: a setting, the descriptor or a key is not correct.
// main() writes the message to stderr and stops with the status 2.
struct StartError {
    std::string message;
};
