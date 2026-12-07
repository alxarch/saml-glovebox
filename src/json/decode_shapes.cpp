// The shapes of the parameters that more than one method has, the parsers of the shapes
// that a struct cannot state, and the refusal for an error of reflect-cpp
// (params_reflect.hpp).
//
// An element, a value of an attribute and a message have a parser of their own: their
// checks are in a fixed order, each with its own detail, as SPECIFICATION.md, section 7,
// tells. The parsers read the JSON values with the reader of reflect-cpp.
#include <cstddef>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "params_reflect.hpp"

namespace json {

template struct ReadPart<NameIdJson>;
template struct ReadPart<AttributeJson>;
template struct ReadPart<StatusJson>;
template struct ReadPart<TypeNameJson>;

// ---- The refusal for an error of reflect-cpp ----

// The kind of value that a "Could not cast" error of reflect-cpp names, as the message of a
// refusal says it.
static std::string kind_of_cast(const std::string &error) {
    if (error.starts_with("Could not cast to string")) {
        return "text";
    }
    if (error.starts_with("Could not cast to boolean")) {
        return "true or false";
    }
    if (error.starts_with("Could not cast to object")) {
        return "an object";
    }
    if (error.starts_with("Could not cast to array")) {
        return "a list";
    }
    if (error.starts_with("Could not cast to int") || error.starts_with("Could not cast to uint")) {
        return "an integer";
    }
    return "of a different type";
}

// True for a detail word: lower-case letters and "_".
static bool is_detail_word(std::string_view text) {
    if (text.empty()) {
        return false;
    }
    for (char character : text) {
        if ((character < 'a' || character > 'z') && character != '_') {
            return false;
        }
    }
    return true;
}

Refusal params_refusal(const std::string &message) {
    // reflect-cpp puts "Failed to parse field 'name': " in front of the error of a member,
    // one time for each level. The last name is the member with the problem.
    static const std::string FIELD = "Failed to parse field '";
    std::string name = "params";
    size_t at = 0;
    while (message.compare(at, FIELD.size(), FIELD) == 0) {
        size_t end = message.find("': ", at + FIELD.size());
        if (end == std::string::npos) {
            break;
        }
        name = message.substr(at + FIELD.size(), end - at - FIELD.size());
        at = end + 3;
    }
    std::string error = message.substr(at);

    // The text of the request is not in the message: a name that the object has and the
    // method does not have is not repeated.
    if (error.starts_with("Value named '")) {
        return invalid_params("unknown_parameter", "the method does not have this parameter");
    }
    static const std::string MISSING = "Field named '";
    if (error.starts_with(MISSING)) {
        size_t end = error.find('\'', MISSING.size());
        return invalid_params("missing_parameter",
                              "a necessary parameter is missing: " +
                                  error.substr(MISSING.size(), end - MISSING.size()));
    }
    size_t colon = error.find(": ");
    if (colon != std::string::npos && is_detail_word(std::string_view(error).substr(0, colon))) {
        std::string text = error.substr(colon + 2);
        if (text.ends_with(":")) {
            text = text + " " + name;
        }
        return invalid_params(error.substr(0, colon), text);
    }
    return invalid_params("wrong_type",
                          "the parameter must be " + kind_of_cast(error) + ": " + name);
}

// ---- The conversions ----

NameId to_params(const NameIdJson &value) {
    return NameId{
        .value = value.value.text,
        .format = text_of(value.format),
        .name_qualifier = text_of(value.name_qualifier),
        .sp_name_qualifier = text_of(value.sp_name_qualifier),
        .sp_provided_id = text_of(value.sp_provided_id),
    };
}

Attribute to_params(const AttributeJson &value) {
    return Attribute{
        .name = value.name.text,
        .name_format = text_of(value.name_format),
        .friendly_name = text_of(value.friendly_name),
        .values = value.values.value_or(std::vector<AttributeValue>{}),
    };
}

Status to_params(const StatusJson &value) {
    Status status = {
        .code = value.code.text,
        .sub_codes = texts_of(value.sub_codes),
        .message = text_of(value.message),
    };
    // An empty list is no StatusDetail.
    if (value.detail.has_value() && !value.detail.value().empty()) {
        status.detail = value.detail.value();
    }
    return status;
}

Status status_of(const std::optional<StatusJson> &status) {
    if (!status.has_value()) {
        return Status{.code = STATUS_SUCCESS};
    }
    return to_params(status.value());
}

// ---- The values of an array and the names of an object ----

// The values of a JSON array, in order.
struct ArrayValues {
    std::vector<ReflectInput> *values;
    std::optional<rfl::Error> read(const ReflectInput &value) const {
        values->push_back(value);
        return std::nullopt;
    }
};

// The names of the members of a JSON object, in order.
struct ObjectNames {
    std::vector<std::string> *names;
    void read(std::string_view name, const ReflectInput & /*value*/) const {
        names->push_back(std::string(name));
    }
};

static std::vector<ReflectInput> array_values(const ReflectReader &reader,
                                              const ReflectReader::InputArrayType &array) {
    std::vector<ReflectInput> values;
    reader.read_array(ArrayValues{.values = &values}, array);
    return values;
}

// True if each member of the object has a name of `allowed`.
static bool has_only(const ReflectReader &reader, const ReflectReader::InputObjectType &object,
                     const std::vector<std::string> &allowed) {
    std::vector<std::string> names;
    reader.read_object(ObjectNames{.names = &names}, object);
    for (const std::string &name : names) {
        bool known = false;
        for (const std::string &other : allowed) {
            if (name == other) {
                known = true;
            }
        }
        if (!known) {
            return false;
        }
    }
    return true;
}

// The member `name` of the object if it is there.
static std::optional<ReflectInput> member_of(const ReflectReader &reader,
                                             const ReflectReader::InputObjectType &object,
                                             const std::string &name) {
    rfl::Result<ReflectInput> value = reader.get_field_from_object(name, object);
    if (!value) {
        return std::nullopt;
    }
    return value.value();
}

// ---- The shape `Element` ----

// The text of a member of an element object, or "" if the object does not have the member.
static rfl::Result<std::string> element_member(const ReflectReader &reader,
                                               const ReflectReader::InputObjectType &object,
                                               const std::string &name) {
    std::optional<ReflectInput> value = member_of(reader, object, name);
    if (!value.has_value()) {
        return std::string();
    }
    rfl::Result<std::string> text = reader.to_basic_type<std::string>(value.value());
    if (!text) {
        return rfl::error("wrong_type: a member of an element must be text: " + name);
    }
    return text;
}

// An attribute of an element.
static rfl::Result<ElementAttribute> read_element_attribute(const ReflectReader &reader,
                                                            const ReflectInput &var) {
    rfl::Result<ReflectReader::InputObjectType> object = reader.to_object(var);
    if (!object) {
        return rfl::error("element: an attribute must be a JSON object");
    }
    // The namespace is necessary, "" for none, as the result gives it.
    if (!member_of(reader, object.value(), "namespace").has_value()) {
        return rfl::error("missing_parameter: an attribute of an element must have a namespace");
    }
    rfl::Result<std::string> name = element_member(reader, object.value(), "name");
    if (!name) {
        return rfl::error(name.error().what());
    }
    rfl::Result<std::string> value = element_member(reader, object.value(), "value");
    if (!value) {
        return rfl::error(value.error().what());
    }
    rfl::Result<std::string> namespace_uri = element_member(reader, object.value(), "namespace");
    if (!namespace_uri) {
        return rfl::error(namespace_uri.error().what());
    }
    ElementAttribute attribute = {.name = name.value(), .value = value.value()};
    if (!namespace_uri.value().empty()) {
        attribute.namespace_uri = namespace_uri.value();
    }
    return attribute;
}

// The shape `Element` of the API. The function calls itself for each level: the depth of
// the JSON of a request has a limit.
static rfl::Result<CallerElement> read_element(const ReflectReader &reader,
                                               const ReflectInput &var) {
    rfl::Result<ReflectReader::InputObjectType> object = reader.to_object(var);
    if (!object) {
        return rfl::error("element: an element must be a JSON object");
    }
    if (!has_only(reader, object.value(), {"namespace", "name", "attributes", "children"})) {
        return rfl::error("element: an element has a member that is not known");
    }
    rfl::Result<std::string> namespace_uri = element_member(reader, object.value(), "namespace");
    if (!namespace_uri) {
        return rfl::error(namespace_uri.error().what());
    }
    rfl::Result<std::string> name = element_member(reader, object.value(), "name");
    if (!name) {
        return rfl::error(name.error().what());
    }
    CallerElement element = {.namespace_uri = namespace_uri.value(), .name = name.value()};

    std::optional<ReflectInput> attributes = member_of(reader, object.value(), "attributes");
    if (attributes.has_value()) {
        rfl::Result<ReflectReader::InputArrayType> array = reader.to_array(attributes.value());
        if (!array) {
            return rfl::error("element: the attributes of an element must be a list");
        }
        for (const ReflectInput &item : array_values(reader, array.value())) {
            rfl::Result<ElementAttribute> attribute = read_element_attribute(reader, item);
            if (!attribute) {
                return rfl::error(attribute.error().what());
            }
            element.attributes.push_back(attribute.value());
        }
    }

    std::optional<ReflectInput> children = member_of(reader, object.value(), "children");
    if (children.has_value()) {
        rfl::Result<ReflectReader::InputArrayType> array = reader.to_array(children.value());
        if (!array) {
            return rfl::error("element: the children of an element must be a list");
        }
        for (const ReflectInput &item : array_values(reader, array.value())) {
            rfl::Result<std::string> text = reader.to_basic_type<std::string>(item);
            if (text) {
                element.children.push_back(CallerText{.text = text.value()});
                continue;
            }
            rfl::Result<CallerElement> child = read_element(reader, item);
            if (!child) {
                return rfl::error(child.error().what());
            }
            element.children.push_back(std::make_shared<CallerElement>(child.value()));
        }
    }
    return element;
}

// ---- The shape `AttributeValue`: text, null, or an object with one of three forms ----

static const char UNKNOWN_VALUE[] =
    "attribute_value: a value of an attribute has a form that is not known";

// The member `name` of a value object, if it is there and is an object.
static rfl::Result<std::optional<ReflectInput>>
value_object_member(const ReflectReader &reader, const ReflectReader::InputObjectType &object,
                    const std::string &name) {
    std::optional<ReflectInput> value = member_of(reader, object, name);
    if (value.has_value() && !reader.to_object(value.value())) {
        return rfl::error("wrong_type: the parameter must be an object: " + name);
    }
    return value;
}

static rfl::Result<AttributeValue> read_attribute_value(const ReflectReader &reader,
                                                        const ReflectInput &var) {
    rfl::Result<std::string> text = reader.to_basic_type<std::string>(var);
    if (text) {
        return AttributeValue(AttributeText{.text = text.value()});
    }
    if (reader.is_empty(var)) {
        return AttributeValue(AttributeNil{});
    }
    rfl::Result<ReflectReader::InputObjectType> object = reader.to_object(var);
    if (!object) {
        return rfl::error(UNKNOWN_VALUE);
    }
    rfl::Result<std::optional<ReflectInput>> name_id =
        value_object_member(reader, object.value(), "name_id");
    if (!name_id) {
        return rfl::error(name_id.error().what());
    }
    rfl::Result<std::optional<ReflectInput>> element =
        value_object_member(reader, object.value(), "element");
    if (!element) {
        return rfl::error(element.error().what());
    }
    rfl::Result<std::optional<ReflectInput>> type =
        value_object_member(reader, object.value(), "type");
    if (!type) {
        return rfl::error(type.error().what());
    }
    static const char UNKNOWN_MEMBER[] =
        "unknown_parameter: the method does not have this parameter";
    if (name_id.value().has_value()) {
        if (!has_only(reader, object.value(), {"name_id"})) {
            return rfl::error(UNKNOWN_MEMBER);
        }
        return ReflectParser<NameIdJson>::read(reader, name_id.value().value())
            .transform([](const NameIdJson &value) {
                return AttributeValue(AttributeNameId{.name_id = to_params(value)});
            });
    }
    if (element.value().has_value()) {
        if (!has_only(reader, object.value(), {"element"})) {
            return rfl::error(UNKNOWN_MEMBER);
        }
        return read_element(reader, element.value().value())
            .transform([](const CallerElement &value) {
                return AttributeValue(AttributeElement{.element = value});
            });
    }
    if (type.value().has_value()) {
        if (!has_only(reader, object.value(), {"type", "text"})) {
            return rfl::error(UNKNOWN_MEMBER);
        }
        rfl::Result<TypeNameJson> type_name =
            ReflectParser<TypeNameJson>::read(reader, type.value().value());
        if (!type_name) {
            return rfl::error(type_name.error().what());
        }
        std::optional<ReflectInput> typed_text = member_of(reader, object.value(), "text");
        if (!typed_text.has_value()) {
            return rfl::error("missing_parameter: a necessary parameter is missing: text");
        }
        rfl::Result<std::string> text_value = reader.to_basic_type<std::string>(typed_text.value());
        if (!text_value) {
            return rfl::error("wrong_type: the parameter must be text: text");
        }
        return AttributeValue(AttributeTyped{
            .type = {.namespace_uri = type_name.value().namespace_uri.get().text,
                     .name = type_name.value().name.text},
            .text = text_value.value(),
        });
    }
    return rfl::error(UNKNOWN_VALUE);
}

// ---- The member `message` of a verify method ----

// The word of the member `binding` of a message object.
static rfl::Result<std::string> message_binding(const ReflectReader &reader,
                                                const ReflectInput &var) {
    rfl::Result<ReflectReader::InputObjectType> object = reader.to_object(var);
    if (!object) {
        return rfl::error("wrong_type: the parameter must be an object: message");
    }
    std::optional<ReflectInput> binding = member_of(reader, object.value(), "binding");
    if (!binding.has_value()) {
        return rfl::error("missing_parameter: a necessary parameter is missing: binding");
    }
    rfl::Result<std::string> word = reader.to_basic_type<std::string>(binding.value());
    if (!word) {
        return rfl::error("wrong_type: the parameter must be text: binding");
    }
    if (word.value().empty() || word.value().size() > 16) {
        return rfl::error("out_of_range: the length of the parameter is not permitted: binding");
    }
    return word;
}

static const char OTHER_BINDING[] =
    "binding: the method does not accept a message with this binding";

static rfl::Result<PostInput> read_post_message(const ReflectReader &reader,
                                                const ReflectInput &var) {
    return ReflectParser<PostMessageJson>::read(reader, var)
        .transform(
            [](const PostMessageJson &value) { return PostInput{.encoded = value.encoded}; });
}

static rfl::Result<RedirectInput> read_redirect_message(const ReflectReader &reader,
                                                        const ReflectInput &var) {
    return ReflectParser<RedirectMessageJson>::read(reader, var)
        .transform(
            [](const RedirectMessageJson &value) { return RedirectInput{.query = value.query}; });
}

} // namespace json

namespace rfl::parsing {

Result<CallerElement> Parser<::json::ReflectReader, ::json::ReflectWriter, CallerElement,
                             ::json::ReflectProcessors>::read(const ::json::ReflectReader &reader,
                                                              const ::json::ReflectInput &var) {
    return ::json::read_element(reader, var);
}

Result<AttributeValue> Parser<::json::ReflectReader, ::json::ReflectWriter, AttributeValue,
                              ::json::ReflectProcessors>::read(const ::json::ReflectReader &reader,
                                                               const ::json::ReflectInput &var) {
    return ::json::read_attribute_value(reader, var);
}

Result<PostInput>
Parser<::json::ReflectReader, ::json::ReflectWriter, PostInput, ::json::ReflectProcessors>::read(
    const ::json::ReflectReader &reader, const ::json::ReflectInput &var) {
    Result<std::string> binding = ::json::message_binding(reader, var);
    if (!binding) {
        return error(binding.error().what());
    }
    if (binding.value() != "post") {
        return error(::json::OTHER_BINDING);
    }
    return ::json::read_post_message(reader, var);
}

Result<MessageInput>
Parser<::json::ReflectReader, ::json::ReflectWriter, MessageInput, ::json::ReflectProcessors>::read(
    const ::json::ReflectReader &reader, const ::json::ReflectInput &var) {
    Result<std::string> binding = ::json::message_binding(reader, var);
    if (!binding) {
        return error(binding.error().what());
    }
    if (binding.value() == "post") {
        return ::json::read_post_message(reader, var).transform([](const PostInput &value) {
            return MessageInput(value);
        });
    }
    if (binding.value() == "redirect") {
        return ::json::read_redirect_message(reader, var).transform([](const RedirectInput &value) {
            return MessageInput(value);
        });
    }
    return error(::json::OTHER_BINDING);
}

} // namespace rfl::parsing
