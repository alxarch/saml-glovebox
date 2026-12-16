// The parameters of the verify methods, of metadata.describe, and of the methods with no
// parameters (decode.hpp).
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "../times.hpp"
#include "decode.hpp"
#include "params_reflect.hpp"

namespace json {

// ---- The parameter `require` ----

// `require.authn_context`: the level of assurance that the response must prove.
struct AuthnContextRequirementJson {
    std::optional<ParamWord<Comparison, comparison_from_text, "authn_context",
                            "the comparison must be exact or minimum">>
        comparison;
    std::optional<std::vector<Text>> class_refs;
};

struct SolicitedJson {
    rfl::Literal<"solicited"> mode;
    MessageIdText request_id;
    EntityText issuer;
    Text recipient;
    std::optional<Text> force_authn_since;
    std::optional<AuthnContextRequirementJson> authn_context;
    std::optional<std::vector<Text>> required_attributes;
};

struct UnsolicitedJson {
    rfl::Literal<"unsolicited"> mode;
    std::optional<EntityText> issuer;
    Text recipient;
    std::optional<AuthnContextRequirementJson> authn_context;
    std::optional<std::vector<Text>> required_attributes;
};

// The member `mode` selects the form, and each form has only its own members. A missing
// mode never selects the weaker check.
struct RequirementJson {
    std::variant<SolicitedJson, UnsolicitedJson> form;
};

} // namespace json

namespace rfl::parsing {

// The member `authn_context` must be an object; each problem of it has its own detail.
template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::AuthnContextRequirementJson,
              ::json::ReflectProcessors> {
    static Result<::json::AuthnContextRequirementJson> read(const ::json::ReflectReader &reader,
                                                            const ::json::ReflectInput &var) {
        if (!reader.to_object(var)) {
            return error("authn_context: authn_context must be an object");
        }
        return ::json::StructPart<::json::AuthnContextRequirementJson>::read(reader, var);
    }
};

template <>
struct Parser<::json::ReflectReader, ::json::ReflectWriter, ::json::RequirementJson,
              ::json::ReflectProcessors> {
    static Result<::json::RequirementJson> read(const ::json::ReflectReader &reader,
                                                const ::json::ReflectInput &var) {
        Result<::json::ReflectReader::InputObjectType> object = reader.to_object(var);
        if (!object) {
            return error("wrong_type: the parameter must be an object: require");
        }
        Result<::json::ReflectInput> mode = reader.get_field_from_object("mode", object.value());
        if (!mode) {
            return error("missing_parameter: a necessary parameter is missing: mode");
        }
        Result<std::string> word = reader.to_basic_type<std::string>(mode.value());
        if (!word) {
            return error("wrong_type: the parameter must be text: mode");
        }
        if (word.value().empty() || word.value().size() > 16) {
            return error("out_of_range: the length of the parameter is not permitted: mode");
        }
        if (word.value() == "solicited") {
            return ::json::StructPart<::json::SolicitedJson>::read(reader, var)
                .transform([](::json::SolicitedJson &&form) {
                    return ::json::RequirementJson{.form = std::move(form)};
                });
        }
        if (word.value() == "unsolicited") {
            return ::json::StructPart<::json::UnsolicitedJson>::read(reader, var)
                .transform([](::json::UnsolicitedJson &&form) {
                    return ::json::RequirementJson{.form = std::move(form)};
                });
        }
        return error("mode: the mode of require must be solicited or unsolicited");
    }
};

} // namespace rfl::parsing

namespace json {

static AuthnContextRequirement to_params(const AuthnContextRequirementJson &value) {
    AuthnContextRequirement result;
    if (value.comparison.has_value()) {
        result.comparison = value.comparison.value().value;
    }
    result.class_refs = texts_of(value.class_refs);
    if (result.class_refs.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::AUTHN_CONTEXT,
            .message = "class_refs is necessary",
        };
    }
    return result;
}

static std::optional<AuthnContextRequirement>
to_params(const std::optional<AuthnContextRequirementJson> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    return to_params(value.value());
}

// `required_attributes`: nothing, or a list that is not empty.
static std::optional<std::vector<std::string>>
required_attributes_of(const std::optional<std::vector<Text>> &value) {
    if (!value.has_value()) {
        return std::nullopt;
    }
    std::vector<std::string> names = texts_of(value);
    if (names.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::REQUIRED_ATTRIBUTES,
            .message = "required_attributes is not empty",
        };
    }
    return names;
}

static Requirement to_params(const RequirementJson &value) {
    if (const SolicitedJson *solicited = std::get_if<SolicitedJson>(&value.form)) {
        std::optional<std::string> force_authn_since = text_of(solicited->force_authn_since);
        if (force_authn_since.has_value() &&
            !parse_utc_time(force_authn_since.value()).has_value()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::FORCE_AUTHN_SINCE,
                .message = "force_authn_since is not a time in UTC",
            };
        }
        return Solicited{
            .request_id = solicited->request_id.text,
            .issuer = solicited->issuer.text,
            .recipient = solicited->recipient.text,
            .force_authn_since = force_authn_since,
            .authn_context = to_params(solicited->authn_context),
            .required_attributes = required_attributes_of(solicited->required_attributes),
        };
    }
    const UnsolicitedJson &unsolicited = std::get<UnsolicitedJson>(value.form);
    return Unsolicited{
        .issuer = text_of(unsolicited.issuer).value_or(""),
        .recipient = unsolicited.recipient.text,
        .authn_context = to_params(unsolicited.authn_context),
        .required_attributes = required_attributes_of(unsolicited.required_attributes),
    };
}

// ---- The verify methods ----

struct ResponseVerifyParamsJson {
    PostInput message;
    RequirementJson require;
};

struct AuthnRequestDecodeParamsJson {
    MessageInput message;
};

struct LogoutRequestVerifyParamsJson {
    MessageInput message;
    EntityText issuer;
};

struct LogoutResponseVerifyParamsJson {
    MessageInput message;
    MessageIdText request_id;
    EntityText issuer;
};

ResponseVerifyParams decode_response_verify_params(const std::string &line) {
    ResponseVerifyParamsJson params = read_params<ResponseVerifyParamsJson>(line);
    return ResponseVerifyParams{
        .message = params.message,
        .requirement = to_params(params.require),
    };
}

AuthnRequestDecodeParams decode_authn_request_decode_params(const std::string &line) {
    AuthnRequestDecodeParamsJson params = read_params<AuthnRequestDecodeParamsJson>(line);
    return AuthnRequestDecodeParams{.message = params.message};
}

LogoutRequestVerifyParams decode_logout_request_verify_params(const std::string &line) {
    LogoutRequestVerifyParamsJson params = read_params<LogoutRequestVerifyParamsJson>(line);
    return LogoutRequestVerifyParams{.message = params.message, .issuer = params.issuer.text};
}

LogoutResponseVerifyParams decode_logout_response_verify_params(const std::string &line) {
    LogoutResponseVerifyParamsJson params = read_params<LogoutResponseVerifyParamsJson>(line);
    return LogoutResponseVerifyParams{
        .message = params.message,
        .request_id = params.request_id.text,
        .issuer = params.issuer.text,
    };
}

// ---- metadata.describe ----

struct ExtensionNameJson {
    // "" is the name of an element with no namespace.
    rfl::Rename<"namespace", ParamText<0, MAX_PARAM_TEXT_BYTES>> namespace_uri;
    Text name;
};

struct MetadataDescribeParamsJson {
    EntityText entity;
    std::optional<ParamWord<Role, role_from_text, "role", "the role must be sp or idp">> role;
    std::optional<ParamList<ExtensionNameJson, MAX_EXTENSION_NAMES>> extension_names;
};

MetadataDescribeParams decode_metadata_describe_params(const std::string &line) {
    MetadataDescribeParamsJson params = read_params<MetadataDescribeParamsJson>(line);
    MetadataDescribeParams result = {.entity = params.entity.text};
    if (params.role.has_value()) {
        result.role = params.role.value().value;
    }
    if (params.extension_names.has_value()) {
        for (const ExtensionNameJson &name : params.extension_names.value().items) {
            result.extension_names.push_back(ExtensionName{
                .namespace_uri = name.namespace_uri.get().text,
                .name = name.name.text,
            });
        }
    }
    return result;
}

// ---- The methods with no parameters ----

struct NoParamsJson {};

void decode_no_params(const std::string &line) {
    read_params<NoParamsJson>(line);
}

} // namespace json
