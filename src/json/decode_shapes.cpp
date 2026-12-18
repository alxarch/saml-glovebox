// The shapes of the parameters that more than one method has (params.hpp): a name ID, an
// attribute, a status, an element, a value of an attribute and a message.
//
// An element, a value of an attribute and a message have checks in a fixed order, each
// with its own detail, as SPECIFICATION.md, section 7, tells.
#include <algorithm>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../limits.hpp"
#include "params.hpp"

namespace json {

// ---- The shapes that are plain objects ----

NameId read_name_id(yyjson_val *value, std::string_view name) {
    NameId name_id;
    Members members = expect_members(value, name);
    while (members.next()) {
        if (members.take("value")) {
            name_id.value = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("format")) {
            name_id.format = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("name_qualifier")) {
            name_id.name_qualifier = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("sp_name_qualifier")) {
            name_id.sp_name_qualifier =
                expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("sp_provided_id")) {
            name_id.sp_provided_id = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("value");
    return name_id;
}

Attribute read_attribute(yyjson_val *value) {
    Attribute attribute;
    Members members = expect_members(value, "attributes");
    while (members.next()) {
        if (members.take("name")) {
            attribute.name = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("name_format")) {
            attribute.name_format = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("friendly_name")) {
            attribute.friendly_name =
                expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("values")) {
            for (yyjson_val *item : expect_items(members.value, members.name)) {
                attribute.values.push_back(read_attribute_value(item));
            }
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("name");
    members.expect("values");
    return attribute;
}

Status read_status(yyjson_val *value) {
    Status status;
    Members members = expect_members(value, "status");
    while (members.next()) {
        if (members.take("code")) {
            status.code = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("sub_codes")) {
            status.sub_codes = expect_texts(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("message")) {
            status.message = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("detail")) {
            std::vector<CallerElement> detail = read_elements(members.value, members.name);
            // An empty list is no StatusDetail.
            if (!detail.empty()) {
                status.detail = detail;
            }
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("code");
    return status;
}

// ---- The shape `Element` ----

// True if each member of the object has a name of `allowed`, and no name is there two
// times.
static bool has_only(yyjson_val *object, const std::vector<std::string_view> &allowed) {
    std::set<std::string> names;
    for (const std::pair<std::string, yyjson_val *> &member : members_of(object)) {
        if (!names.insert(member.first).second) {
            return false;
        }
        if (!std::ranges::contains(allowed, std::string_view(member.first))) {
            return false;
        }
    }
    return true;
}

// The text of a necessary member of an element object.
static std::string element_member(yyjson_val *object, std::string_view name) {
    yyjson_val *value = member_of(object, name);
    if (value == nullptr) {
        throw missing_parameter(name);
    }
    std::optional<std::string> text = text_of(value);
    if (!text.has_value()) {
        throw wrong_type("text", name);
    }
    return text.value();
}

// An attribute of an element.
static ElementAttribute read_element_attribute(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw invalid_params(ErrorDetail::ELEMENT, "an attribute must be a JSON object");
    }
    if (!has_only(value, {"namespace", "name", "value"})) {
        throw unknown_parameter();
    }
    std::string name = element_member(value, "name");
    if (name.empty()) {
        throw wrong_length("name");
    }
    std::string attribute_value = element_member(value, "value");
    std::string namespace_uri = element_member(value, "namespace");
    ElementAttribute attribute = {.name = name, .value = attribute_value};
    if (!namespace_uri.empty()) {
        attribute.namespace_uri = namespace_uri;
    }
    return attribute;
}

// The function calls itself for each level: the depth of the JSON of a request has a
// limit.
CallerElement read_element(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw invalid_params(ErrorDetail::ELEMENT, "an element must be a JSON object");
    }
    if (!has_only(value, {"namespace", "name", "attributes", "children"})) {
        throw unknown_parameter();
    }
    CallerElement element = {
        .namespace_uri = element_member(value, "namespace"),
        .name = element_member(value, "name"),
    };
    if (element.name.empty()) {
        throw wrong_length("name");
    }

    yyjson_val *attributes = member_of(value, "attributes");
    if (attributes != nullptr) {
        if (!yyjson_is_arr(attributes)) {
            throw invalid_params(ErrorDetail::ELEMENT,
                                 "the attributes of an element must be a list");
        }
        std::vector<yyjson_val *> items = items_of(attributes);
        if (items.size() > MAX_PARAM_ITEMS) {
            throw too_many_items("attributes");
        }
        for (yyjson_val *item : items) {
            element.attributes.push_back(read_element_attribute(item));
        }
    }

    yyjson_val *children = member_of(value, "children");
    if (children != nullptr) {
        if (!yyjson_is_arr(children)) {
            throw invalid_params(ErrorDetail::ELEMENT, "the children of an element must be a list");
        }
        std::vector<yyjson_val *> items = items_of(children);
        if (items.size() > MAX_PARAM_ITEMS) {
            throw too_many_items("children");
        }
        for (yyjson_val *item : items) {
            std::optional<std::string> text = text_of(item);
            if (text.has_value()) {
                element.children.push_back(CallerText{.text = text.value()});
            } else {
                element.children.push_back(std::make_shared<CallerElement>(read_element(item)));
            }
        }
    }
    return element;
}

std::vector<CallerElement> read_elements(yyjson_val *value, std::string_view name) {
    std::vector<CallerElement> elements;
    for (yyjson_val *item : expect_items(value, name)) {
        elements.push_back(read_element(item));
    }
    return elements;
}

// ---- The shape `AttributeValue`: text, null, or an object with one of three forms ----

static Refusal unknown_value() {
    return invalid_params(ErrorDetail::ATTRIBUTE_VALUE,
                          "a value of an attribute has a form that is not known");
}

// The member `name` of a value object, or nullptr. Throws if it is there and is not an
// object.
static yyjson_val *value_object_member(yyjson_val *object, std::string_view name) {
    yyjson_val *value = member_of(object, name);
    if (value != nullptr && !yyjson_is_obj(value)) {
        throw wrong_type("an object", name);
    }
    return value;
}

// The member `type` of a typed value.
static TypeName read_type_name(yyjson_val *value) {
    TypeName type;
    Members members = expect_members(value, "type");
    while (members.next()) {
        if (members.take("namespace")) {
            type.namespace_uri = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else if (members.take("name")) {
            type.name = expect_text(members.value, members.name, MAX_PARAM_TEXT_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("namespace");
    members.expect("name");
    return type;
}

AttributeValue read_attribute_value(yyjson_val *value) {
    std::optional<std::string> text = text_of(value);
    if (text.has_value()) {
        return AttributeText{.text = text.value()};
    }
    if (yyjson_is_null(value)) {
        return AttributeNil{};
    }
    if (!yyjson_is_obj(value)) {
        throw unknown_value();
    }
    yyjson_val *name_id = value_object_member(value, "name_id");
    yyjson_val *element = value_object_member(value, "element");
    yyjson_val *type = value_object_member(value, "type");
    if (name_id != nullptr) {
        if (!has_only(value, {"name_id"})) {
            throw unknown_parameter();
        }
        return AttributeNameId{.name_id = read_name_id(name_id, "name_id")};
    }
    if (element != nullptr) {
        if (!has_only(value, {"element"})) {
            throw unknown_parameter();
        }
        return AttributeElement{.element = read_element(element)};
    }
    if (type != nullptr) {
        if (!has_only(value, {"type", "text"})) {
            throw unknown_parameter();
        }
        TypeName type_name = read_type_name(type);
        yyjson_val *typed_text = member_of(value, "text");
        if (typed_text == nullptr) {
            throw missing_parameter("text");
        }
        return AttributeTyped{.type = type_name, .text = expect_any_text(typed_text, "text")};
    }
    throw unknown_value();
}

// ---- The member `message` of a verify method ----

// The word of the member `binding` of a message object.
static std::string message_binding(yyjson_val *value) {
    if (!yyjson_is_obj(value)) {
        throw wrong_type("an object", "message");
    }
    yyjson_val *binding = member_of(value, "binding");
    if (binding == nullptr) {
        throw missing_parameter("binding");
    }
    return expect_word(binding, "binding");
}

static Refusal other_binding() {
    return invalid_params(ErrorDetail::BINDING,
                          "the method does not accept a message with this binding");
}

// A message with the binding "post". message_binding checked the member `binding`.
static PostInput read_post_form(yyjson_val *value) {
    PostInput input;
    Members members = expect_members(value, "message");
    while (members.next()) {
        if (members.take("binding")) {
            continue;
        }
        if (members.take("encoded")) {
            input.encoded = expect_text(members.value, members.name, MAX_REQUEST_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("encoded");
    return input;
}

// A message with the binding "redirect". message_binding checked the member `binding`.
static RedirectInput read_redirect_form(yyjson_val *value) {
    RedirectInput input;
    Members members = expect_members(value, "message");
    while (members.next()) {
        if (members.take("binding")) {
            continue;
        }
        if (members.take("query")) {
            input.query = expect_text(members.value, members.name, MAX_REQUEST_BYTES);
        } else {
            throw unknown_parameter();
        }
    }
    members.expect("query");
    return input;
}

PostInput read_post_message(yyjson_val *value) {
    if (message_binding(value) != "post") {
        throw other_binding();
    }
    return read_post_form(value);
}

MessageInput read_message(yyjson_val *value) {
    std::string binding = message_binding(value);
    if (binding == "post") {
        return read_post_form(value);
    }
    if (binding == "redirect") {
        return read_redirect_form(value);
    }
    throw other_binding();
}

} // namespace json
