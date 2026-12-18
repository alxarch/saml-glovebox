// The parameters of the verify methods, of metadata.describe, and of the methods with no
// parameters (decode.hpp).
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "../limits.hpp"
#include "../times.hpp"
#include "../words.hpp"
#include "decode.hpp"
#include "params.hpp"

namespace json {

// ---- The parameter `require` ----

// `require.authn_context`: the level of assurance that the response must prove. The
// member must be an object; each problem of it has its own detail.
static AuthnContextRequirement read_authn_context_requirement(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw invalid_params(ErrorDetail::AUTHN_CONTEXT, "authn_context must be an object");
    }
    AuthnContextRequirement requirement;
    Members members = expect_members(value, "authn_context");
    while (members.next()) {
        if (members.take("comparison")) {
            // SAML also has `maximum` and `better`, and the result of authn_request.verify
            // can have them. A requirement has no check for them: the process refuses them here,
            // and does not read them as `exact`.
            std::optional<Comparison> comparison =
                comparison_from_text(expect_word(members.value, members.name));
            if (comparison != Comparison::EXACT && comparison != Comparison::MINIMUM) {
                throw invalid_params(ErrorDetail::AUTHN_CONTEXT,
                                     "the comparison must be exact or minimum");
            }
            requirement.comparison = comparison.value();
        } else if (members.take("class_refs")) {
            requirement.class_refs =
                expect_texts(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    return requirement;
}

// `require` with the mode "solicited". read_requirement checked the member `mode`.
static Solicited read_solicited(yyjson_val *value) {
    Solicited solicited;
    Members members = expect_members(value, "require");
    while (members.next()) {
        if (members.take("mode")) {
            continue;
        }
        if (members.take("request_id")) {
            solicited.request_id = expect_text(members.value, members.name, MAX_SIGNED_ID_BYTES);
        } else if (members.take("issuer")) {
            solicited.issuer = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else if (members.take("recipient")) {
            solicited.recipient = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("force_authn_since")) {
            solicited.force_authn_since =
                expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("authn_context")) {
            solicited.authn_context = read_authn_context_requirement(members.value);
        } else if (members.take("required_attributes")) {
            solicited.required_attributes =
                expect_texts(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("request_id");
    members.expect("issuer");
    members.expect("recipient");
    return solicited;
}

// `require` with the mode "unsolicited". read_requirement checked the member `mode`.
static Unsolicited read_unsolicited(yyjson_val *value) {
    Unsolicited unsolicited;
    Members members = expect_members(value, "require");
    while (members.next()) {
        if (members.take("mode")) {
            continue;
        }
        if (members.take("issuer")) {
            unsolicited.issuer = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else if (members.take("recipient")) {
            unsolicited.recipient = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("authn_context")) {
            unsolicited.authn_context = read_authn_context_requirement(members.value);
        } else if (members.take("required_attributes")) {
            unsolicited.required_attributes =
                expect_texts(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("recipient");
    return unsolicited;
}

// The member `mode` selects the form, and each form has only its own members. A missing
// mode never selects the weaker check.
static Requirement read_requirement(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw wrong_type("an object", "require");
    }
    yyjson_val *mode = member_of(value, "mode");
    if (mode == nullptr) {
        throw missing_parameter("mode");
    }
    std::string word = expect_word(mode, "mode");
    if (word == "solicited") {
        return read_solicited(value);
    }
    if (word == "unsolicited") {
        return read_unsolicited(value);
    }
    throw invalid_params(ErrorDetail::MODE, "the mode of require must be solicited or unsolicited");
}

// The checks below need more than one value: they are made after the read of all the
// parameters.

// `authn_context`, if it is there, has a class.
static void check_authn_context(const std::optional<AuthnContextRequirement> &value) {
    if (value.has_value() && value.value().class_refs.empty()) {
        throw invalid_params(ErrorDetail::AUTHN_CONTEXT, "class_refs is necessary");
    }
}

// `required_attributes`: nothing, or a list that is not empty.
static void check_required_attributes(const std::optional<std::vector<std::string>> &value) {
    if (value.has_value() && value.value().empty()) {
        throw invalid_params(ErrorDetail::REQUIRED_ATTRIBUTES, "required_attributes is not empty");
    }
}

static void check_requirement(const Requirement &requirement) {
    if (const Solicited *solicited = std::get_if<Solicited>(&requirement)) {
        if (solicited->force_authn_since.has_value() &&
            !parse_utc_time(solicited->force_authn_since.value()).has_value()) {
            throw invalid_params(ErrorDetail::FORCE_AUTHN_SINCE,
                                 "force_authn_since is not a time in UTC");
        }
        check_authn_context(solicited->authn_context);
        check_required_attributes(solicited->required_attributes);
        return;
    }
    const Unsolicited &unsolicited = std::get<Unsolicited>(requirement);
    check_authn_context(unsolicited.authn_context);
    check_required_attributes(unsolicited.required_attributes);
}

// ---- The verify methods ----

ResponseVerifyParams decode_response_verify_params(const std::string &line) {
    Params params = read_params(line);
    ResponseVerifyParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("message")) {
            result.message = read_post_message(members.value);
        } else if (members.take("require")) {
            result.requirement = read_requirement(members.value);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("message");
    members.expect("require");
    check_requirement(result.requirement);
    return result;
}

AuthnRequestDecodeParams decode_authn_request_decode_params(const std::string &line) {
    Params params = read_params(line);
    AuthnRequestDecodeParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("message")) {
            result.message = read_message(members.value);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("message");
    return result;
}

LogoutRequestVerifyParams decode_logout_request_verify_params(const std::string &line) {
    Params params = read_params(line);
    LogoutRequestVerifyParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("message")) {
            result.message = read_message(members.value);
        } else if (members.take("issuer")) {
            result.issuer = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("message");
    members.expect("issuer");
    return result;
}

LogoutResponseVerifyParams decode_logout_response_verify_params(const std::string &line) {
    Params params = read_params(line);
    LogoutResponseVerifyParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("message")) {
            result.message = read_message(members.value);
        } else if (members.take("request_id")) {
            result.request_id = expect_text(members.value, members.name, MAX_SIGNED_ID_BYTES);
        } else if (members.take("issuer")) {
            result.issuer = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("message");
    members.expect("request_id");
    members.expect("issuer");
    return result;
}

// ---- metadata.describe ----

// An item of `extension_names`. "" is the namespace of an element with no namespace.
static ExtensionName read_extension_name(yyjson_val *value) {
    ExtensionName name;
    Members members = expect_members(value, "extension_names");
    while (members.next()) {
        if (members.take("namespace")) {
            name.namespace_uri = expect_any_text(members.value, members.name);
            if (name.namespace_uri.size() > MAX_PARAM_TEXT_BYTES) {
                throw wrong_length("namespace");
            }
        } else if (members.take("name")) {
            name.name = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("namespace");
    members.expect("name");
    return name;
}

MetadataDescribeParams decode_metadata_describe_params(const std::string &line) {
    Params params = read_params(line);
    MetadataDescribeParams result;
    Members members = members_of_params(params);
    while (members.next()) {
        if (members.take("entity")) {
            result.entity = expect_text(members.value, members.name, MAX_ENTITY_ID_BYTES);
        } else if (members.take("role")) {
            result.role = role_from_text(expect_word(members.value, members.name));
            if (!result.role.has_value()) {
                throw invalid_params(ErrorDetail::ROLE, "the role must be sp or idp");
            }
        } else if (members.take("extension_names")) {
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                result.extension_names.push_back(read_extension_name(item));
            }
            if (result.extension_names.size() > MAX_EXTENSION_NAMES) {
                throw too_many_items("extension_names");
            }
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("entity");
    return result;
}

// ---- The methods with no parameters ----

void decode_no_params(const std::string &line) {
    Params params = read_params(line);
    Members members = members_of_params(params);
    if (members.next()) {
        throw unknown_parameter();
    }
}

} // namespace json
