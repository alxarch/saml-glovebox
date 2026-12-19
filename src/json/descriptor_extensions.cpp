// The extension elements with no type, four levels of them: their read and write functions
// (descriptor_parts.hpp). The model has one union for each level, because the level 4 has
// no form with child elements, so each level has its functions here.
//
// The JSON has the member `namespace`: the model calls it `namespace_uri`, because
// `namespace` is a keyword of C++.
#include "descriptor_parts.hpp"

#include <optional>

#include "../descriptor_forms.hpp"

namespace json {

// ---- The values of an extension element ----

static ExtensionNamespace read_extension_namespace(yyjson_val *value, const Context &context) {
    std::string text = read_string_of(value, 1, 2048, context);
    if (!is_uri(text)) {
        throw wrong_form(context, text, "an absolute URI");
    }
    return ExtensionNamespace{.text = text};
}

static ExtensionLocalName read_extension_local_name(yyjson_val *value, const Context &context) {
    std::string text = read_string_of(value, 1, 256, context);
    if (!is_extension_name(text)) {
        throw wrong_form(context, text, "an XML name with no prefix");
    }
    return ExtensionLocalName{.text = text};
}

// The value of an attribute: 0 to 4096 characters.
static ExtensionValue read_extension_value(yyjson_val *value, const Context &context) {
    std::string text = read_string_of(value, 0, 4096, context);
    if (!is_extension_value(text)) {
        throw wrong_form(context, text, "a value of an extension");
    }
    return ExtensionValue{.text = text};
}

// The text of an element: 1 to 4096 characters.
static ExtensionTextValue read_extension_text_value(yyjson_val *value, const Context &context) {
    std::string text = read_string_of(value, 1, 4096, context);
    if (!is_extension_value(text)) {
        throw wrong_form(context, text, "a value of an extension");
    }
    return ExtensionTextValue{.text = text};
}

// `text` with four spaces after each line feed: the lines of one problem in a list of
// problems.
static std::string indented(const std::string &text) {
    std::string result;
    for (char character : text) {
        result += character;
        if (character == '\n') {
            result += "    ";
        }
    }
    return result;
}

// The attributes of an extension element: a JSON object with a value for each name. The
// names are examined later (descriptor_checks.cpp). This is the one place where the read
// does not stop at the first problem: the message has the problem of each attribute, ten at
// most. The pointer of more than one problem is that of the object with the attributes.
static ExtensionAttributes read_extension_attributes(yyjson_val *value, const Context &context) {
    const size_t MAX_PROBLEMS = 10;
    ExtensionAttributes attributes;
    // The message names each attribute with no text of the levels above it.
    const Context own = {.text = "", .pointer = context.pointer};
    std::vector<FormProblem> problems;
    for (const auto &[name, member] : expect_object(value, context)) {
        try {
            attributes.emplace(name, read_extension_value(member, member_context(own, name)));
        } catch (const FormProblem &problem) {
            problems.push_back(problem);
        }
    }
    if (problems.empty()) {
        return attributes;
    }
    if (problems.size() == 1) {
        throw FormProblem{.message = context.text + problems[0].message,
                          .pointer = problems[0].pointer};
    }
    std::string message = "Found " + std::to_string(problems.size()) + " errors:";
    for (size_t i = 0; i < problems.size() && i < MAX_PROBLEMS; i++) {
        message += "\n" + std::to_string(i + 1) + ") " + indented(problems[i].message);
    }
    if (problems.size() > MAX_PROBLEMS) {
        message += "\n...\nMore than 10 errors occurred, but I am only showing the first 10.";
    }
    throw problem_at(context, message);
}

static void put_extension_attributes(yyjson_mut_doc *doc, yyjson_mut_val *object,
                                     const std::optional<ExtensionAttributes> &attributes) {
    if (!attributes.has_value()) {
        return;
    }
    yyjson_mut_val *map = yyjson_mut_obj(doc);
    for (const auto &[name, value] : attributes.value()) {
        yyjson_mut_obj_add(map, text_value(doc, name), text_value(doc, value.text));
    }
    put_value(doc, object, "attributes", map);
}

// ---- The forms with no child element ----

// Reads the member `name` into `element` if it is a member that each form has: the tag
// `content`, `namespace`, `name` or `attributes`. False for a different member.
static bool read_common_member(ExtensionEmpty *element, const std::string &name, yyjson_val *member,
                               const Context &context) {
    if (name == "content") {
        // The tag: the function of the level read it.
        return true;
    }
    if (name == "namespace") {
        element->namespace_uri = read_extension_namespace(member, member_context(context, name));
        return true;
    }
    if (name == "name") {
        element->name = read_extension_local_name(member, member_context(context, name));
        return true;
    }
    if (name == "attributes") {
        element->attributes = read_extension_attributes(member, member_context(context, name));
        return true;
    }
    return false;
}

static ExtensionEmpty read_extension_empty(yyjson_val *value, const Context &context) {
    ExtensionEmpty element;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (!read_common_member(&element, name, member, context)) {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "namespace", context);
    expect_member(value, "name", context);
    return element;
}

static ExtensionText read_extension_text(yyjson_val *value, const Context &context) {
    ExtensionEmpty common;
    ExtensionTextValue text;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "text") {
            text = read_extension_text_value(member, member_context(context, name));
        } else if (!read_common_member(&common, name, member, context)) {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "namespace", context);
    expect_member(value, "name", context);
    expect_member(value, "text", context);
    return ExtensionText{
        .namespace_uri = common.namespace_uri,
        .name = common.name,
        .attributes = common.attributes,
        .text = text,
    };
}

static yyjson_mut_val *extension_empty_value(yyjson_mut_doc *doc, const ExtensionEmpty &element) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "content", "empty");
    put_text(doc, object, "namespace", element.namespace_uri.text);
    put_text(doc, object, "name", element.name.text);
    put_extension_attributes(doc, object, element.attributes);
    return object;
}

static yyjson_mut_val *extension_text_value(yyjson_mut_doc *doc, const ExtensionText &element) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "content", "text");
    put_text(doc, object, "namespace", element.namespace_uri.text);
    put_text(doc, object, "name", element.name.text);
    put_extension_attributes(doc, object, element.attributes);
    put_text(doc, object, "text", element.text.text);
    return object;
}

// ---- The level 4: no child elements ----

static ExtensionElement4 read_extension_4(yyjson_val *value, const Context &context) {
    std::string content = read_union_tag(value, "content", context);
    if (content == "empty") {
        ExtensionEmpty element =
            read_extension_empty(value, form_context(context, "content", content));
        return ExtensionLeafEmpty{
            .namespace_uri = element.namespace_uri,
            .name = element.name,
            .attributes = element.attributes,
        };
    }
    if (content == "text") {
        ExtensionText element =
            read_extension_text(value, form_context(context, "content", content));
        return ExtensionLeafText{
            .namespace_uri = element.namespace_uri,
            .name = element.name,
            .attributes = element.attributes,
            .text = element.text,
        };
    }
    throw unknown_form(context, "content", content, "empty, text");
}

static ExtensionList4 read_extension_list_4(yyjson_val *value, const Context &context) {
    ExtensionList4 list;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        list.items.push_back(read_extension_4(items[index], item_context(context, index)));
    }
    expect_item_count(list.items.size(), ExtensionList4::min_items, ExtensionList4::max_items,
                      context);
    return list;
}

static yyjson_mut_val *extension_list_4_value(yyjson_mut_doc *doc, const ExtensionList4 &list) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const ExtensionElement4 &element : list.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, array);
        switch (content_of_4(element)) {
        case ExtensionLeafEmpty::content: {
            const ExtensionLeafEmpty &empty = std::get<ExtensionLeafEmpty>(element);
            put_text(doc, object, "content", "empty");
            put_text(doc, object, "namespace", empty.namespace_uri.text);
            put_text(doc, object, "name", empty.name.text);
            put_extension_attributes(doc, object, empty.attributes);
            break;
        }
        case ExtensionLeafText::content: {
            const ExtensionLeafText &text = std::get<ExtensionLeafText>(element);
            put_text(doc, object, "content", "text");
            put_text(doc, object, "namespace", text.namespace_uri.text);
            put_text(doc, object, "name", text.name.text);
            put_extension_attributes(doc, object, text.attributes);
            put_text(doc, object, "text", text.text.text);
            break;
        }
        }
    }
    return array;
}

// ---- The level 3 ----

static ExtensionElements3 read_extension_elements_3(yyjson_val *value, const Context &context) {
    ExtensionEmpty common;
    ExtensionList4 elements;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "elements") {
            elements = read_extension_list_4(member, member_context(context, name));
        } else if (!read_common_member(&common, name, member, context)) {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "namespace", context);
    expect_member(value, "name", context);
    expect_member(value, "elements", context);
    return ExtensionElements3{
        .namespace_uri = common.namespace_uri,
        .name = common.name,
        .attributes = common.attributes,
        .elements = elements,
    };
}

static ExtensionElement3 read_extension_3(yyjson_val *value, const Context &context) {
    std::string content = read_union_tag(value, "content", context);
    if (content == "empty") {
        return read_extension_empty(value, form_context(context, "content", content));
    }
    if (content == "text") {
        return read_extension_text(value, form_context(context, "content", content));
    }
    if (content == "elements") {
        return read_extension_elements_3(value, form_context(context, "content", content));
    }
    throw unknown_form(context, "content", content, "empty, text, elements");
}

static ExtensionList3 read_extension_list_3(yyjson_val *value, const Context &context) {
    ExtensionList3 list;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        list.items.push_back(read_extension_3(items[index], item_context(context, index)));
    }
    expect_item_count(list.items.size(), ExtensionList3::min_items, ExtensionList3::max_items,
                      context);
    return list;
}

static yyjson_mut_val *extension_list_3_value(yyjson_mut_doc *doc, const ExtensionList3 &list) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const ExtensionElement3 &element : list.items) {
        switch (content_of_3(element)) {
        case ExtensionEmpty::content:
            yyjson_mut_arr_append(array,
                                  extension_empty_value(doc, std::get<ExtensionEmpty>(element)));
            break;
        case ExtensionText::content:
            yyjson_mut_arr_append(array,
                                  extension_text_value(doc, std::get<ExtensionText>(element)));
            break;
        case ExtensionElements3::content: {
            const ExtensionElements3 &parent = std::get<ExtensionElements3>(element);
            yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, array);
            put_text(doc, object, "content", "elements");
            put_text(doc, object, "namespace", parent.namespace_uri.text);
            put_text(doc, object, "name", parent.name.text);
            put_extension_attributes(doc, object, parent.attributes);
            put_list(doc, object, "elements", extension_list_4_value(doc, parent.elements));
            break;
        }
        }
    }
    return array;
}

// ---- The level 2 ----

static ExtensionElements2 read_extension_elements_2(yyjson_val *value, const Context &context) {
    ExtensionEmpty common;
    ExtensionList3 elements;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "elements") {
            elements = read_extension_list_3(member, member_context(context, name));
        } else if (!read_common_member(&common, name, member, context)) {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "namespace", context);
    expect_member(value, "name", context);
    expect_member(value, "elements", context);
    return ExtensionElements2{
        .namespace_uri = common.namespace_uri,
        .name = common.name,
        .attributes = common.attributes,
        .elements = elements,
    };
}

static ExtensionElement2 read_extension_2(yyjson_val *value, const Context &context) {
    std::string content = read_union_tag(value, "content", context);
    if (content == "empty") {
        return read_extension_empty(value, form_context(context, "content", content));
    }
    if (content == "text") {
        return read_extension_text(value, form_context(context, "content", content));
    }
    if (content == "elements") {
        return read_extension_elements_2(value, form_context(context, "content", content));
    }
    throw unknown_form(context, "content", content, "empty, text, elements");
}

static ExtensionList2 read_extension_list_2(yyjson_val *value, const Context &context) {
    ExtensionList2 list;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        list.items.push_back(read_extension_2(items[index], item_context(context, index)));
    }
    expect_item_count(list.items.size(), ExtensionList2::min_items, ExtensionList2::max_items,
                      context);
    return list;
}

static yyjson_mut_val *extension_list_2_value(yyjson_mut_doc *doc, const ExtensionList2 &list) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const ExtensionElement2 &element : list.items) {
        switch (content_of_2(element)) {
        case ExtensionEmpty::content:
            yyjson_mut_arr_append(array,
                                  extension_empty_value(doc, std::get<ExtensionEmpty>(element)));
            break;
        case ExtensionText::content:
            yyjson_mut_arr_append(array,
                                  extension_text_value(doc, std::get<ExtensionText>(element)));
            break;
        case ExtensionElements2::content: {
            const ExtensionElements2 &parent = std::get<ExtensionElements2>(element);
            yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, array);
            put_text(doc, object, "content", "elements");
            put_text(doc, object, "namespace", parent.namespace_uri.text);
            put_text(doc, object, "name", parent.name.text);
            put_extension_attributes(doc, object, parent.attributes);
            put_list(doc, object, "elements", extension_list_3_value(doc, parent.elements));
            break;
        }
        }
    }
    return array;
}

// ---- The level 1: the items of role_extensions and entity_extensions ----

static ExtensionElements1 read_extension_elements_1(yyjson_val *value, const Context &context) {
    ExtensionEmpty common;
    ExtensionList2 elements;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "elements") {
            elements = read_extension_list_2(member, member_context(context, name));
        } else if (!read_common_member(&common, name, member, context)) {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "namespace", context);
    expect_member(value, "name", context);
    expect_member(value, "elements", context);
    return ExtensionElements1{
        .namespace_uri = common.namespace_uri,
        .name = common.name,
        .attributes = common.attributes,
        .elements = elements,
    };
}

static ExtensionElement1 read_extension_1(yyjson_val *value, const Context &context) {
    std::string content = read_union_tag(value, "content", context);
    if (content == "empty") {
        return read_extension_empty(value, form_context(context, "content", content));
    }
    if (content == "text") {
        return read_extension_text(value, form_context(context, "content", content));
    }
    if (content == "elements") {
        return read_extension_elements_1(value, form_context(context, "content", content));
    }
    throw unknown_form(context, "content", content, "empty, text, elements");
}

ExtensionList1 read_extensions(yyjson_val *value, const Context &context) {
    ExtensionList1 list;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        list.items.push_back(read_extension_1(items[index], item_context(context, index)));
    }
    expect_item_count(list.items.size(), ExtensionList1::min_items, ExtensionList1::max_items,
                      context);
    return list;
}

yyjson_mut_val *extensions_value(yyjson_mut_doc *doc, const ExtensionList1 &extensions) {
    yyjson_mut_val *array = yyjson_mut_arr(doc);
    for (const ExtensionElement1 &element : extensions.items) {
        switch (content_of_1(element)) {
        case ExtensionEmpty::content:
            yyjson_mut_arr_append(array,
                                  extension_empty_value(doc, std::get<ExtensionEmpty>(element)));
            break;
        case ExtensionText::content:
            yyjson_mut_arr_append(array,
                                  extension_text_value(doc, std::get<ExtensionText>(element)));
            break;
        case ExtensionElements1::content: {
            const ExtensionElements1 &parent = std::get<ExtensionElements1>(element);
            yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, array);
            put_text(doc, object, "content", "elements");
            put_text(doc, object, "namespace", parent.namespace_uri.text);
            put_text(doc, object, "name", parent.name.text);
            put_extension_attributes(doc, object, parent.attributes);
            put_list(doc, object, "elements", extension_list_2_value(doc, parent.elements));
            break;
        }
        }
    }
    return array;
}

} // namespace json
