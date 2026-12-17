// The texts and the URLs with a language, the organization, the contacts, the registration
// and the attributes of the entity: their read and write functions (descriptor_parts.hpp).
#include "descriptor_parts.hpp"

#include <optional>

#include "../descriptor_forms.hpp"

namespace json {

static const char NS_XML_SCHEMA[] = "http://www.w3.org/2001/XMLSchema";

// ---- Texts and URLs with a language ----

static LocalizedText read_localized_text(yyjson_val *value, const std::string &context) {
    LocalizedText text;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "lang") {
            text.lang = read_lang(member, member_context(context, name));
        } else if (name == "text") {
            text.text = read_text(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "lang", context);
    expect_member(value, "text", context);
    return text;
}

LocalizedTexts read_localized_texts(yyjson_val *value, const std::string &context) {
    LocalizedTexts texts;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        texts.items.push_back(read_localized_text(items[index], item_context(context, index)));
    }
    expect_item_count(texts.items.size(), LocalizedTexts::min_items, LocalizedTexts::max_items,
                      context);
    return texts;
}

yyjson_mut_val *localized_texts_value(yyjson_mut_doc *doc, const LocalizedTexts &texts) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const LocalizedText &text : texts.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, object, "lang", text.lang.text);
        put_text(doc, object, "text", text.text.text);
    }
    return list;
}

static LocalizedUrl read_localized_url(yyjson_val *value, const std::string &context) {
    LocalizedUrl url;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "lang") {
            url.lang = read_lang(member, member_context(context, name));
        } else if (name == "url") {
            url.url = read_http_url(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "lang", context);
    expect_member(value, "url", context);
    return url;
}

LocalizedUrls read_localized_urls(yyjson_val *value, const std::string &context) {
    LocalizedUrls urls;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        urls.items.push_back(read_localized_url(items[index], item_context(context, index)));
    }
    expect_item_count(urls.items.size(), LocalizedUrls::min_items, LocalizedUrls::max_items,
                      context);
    return urls;
}

yyjson_mut_val *localized_urls_value(yyjson_mut_doc *doc, const LocalizedUrls &urls) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const LocalizedUrl &url : urls.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, object, "lang", url.lang.text);
        put_text(doc, object, "url", url.url.text);
    }
    return list;
}

// ---- The organization ----

Organization read_organization(yyjson_val *value, const std::string &context) {
    Organization organization;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "names") {
            organization.names = read_localized_texts(member, member_context(context, name));
        } else if (name == "display_names") {
            organization.display_names =
                read_localized_texts(member, member_context(context, name));
        } else if (name == "urls") {
            organization.urls = read_localized_urls(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "names", context);
    expect_member(value, "display_names", context);
    expect_member(value, "urls", context);
    return organization;
}

yyjson_mut_val *organization_value(yyjson_mut_doc *doc, const Organization &organization) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_list(doc, object, "names", localized_texts_value(doc, organization.names));
    put_list(doc, object, "display_names", localized_texts_value(doc, organization.display_names));
    put_list(doc, object, "urls", localized_urls_value(doc, organization.urls));
    return object;
}

// ---- The contacts ----

static ContactType read_contact_type(yyjson_val *value, const std::string &context) {
    std::optional<ContactType> type = contact_type_from_text(read_string(value, context));
    if (!type.has_value()) {
        throw not_a_word(context);
    }
    return type.value();
}

static EmailAddresses read_email_addresses(yyjson_val *value, const std::string &context) {
    EmailAddresses addresses;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        const std::string inner = item_context(context, index);
        std::string text = read_string_of(items[index], 1, 1024, inner);
        if (!is_mailto(text)) {
            throw wrong_form(inner, text, "a mailto: URI");
        }
        addresses.items.push_back(EmailAddress{.text = text});
    }
    expect_item_count(addresses.items.size(), EmailAddresses::min_items, EmailAddresses::max_items,
                      context);
    return addresses;
}

static TelephoneNumbers read_telephone_numbers(yyjson_val *value, const std::string &context) {
    TelephoneNumbers numbers;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        numbers.items.push_back(read_text(items[index], item_context(context, index)));
    }
    expect_item_count(numbers.items.size(), TelephoneNumbers::min_items,
                      TelephoneNumbers::max_items, context);
    return numbers;
}

static Contact read_contact(yyjson_val *value, const std::string &context) {
    Contact contact;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "type") {
            contact.type = read_contact_type(member, member_context(context, name));
        } else if (name == "company") {
            contact.company = read_text(member, member_context(context, name));
        } else if (name == "given_name") {
            contact.given_name = read_text(member, member_context(context, name));
        } else if (name == "sur_name") {
            contact.sur_name = read_text(member, member_context(context, name));
        } else if (name == "email_addresses") {
            contact.email_addresses = read_email_addresses(member, member_context(context, name));
        } else if (name == "telephone_numbers") {
            contact.telephone_numbers =
                read_telephone_numbers(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "type", context);
    return contact;
}

Contacts read_contacts(yyjson_val *value, const std::string &context) {
    Contacts contacts;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        contacts.items.push_back(read_contact(items[index], item_context(context, index)));
    }
    expect_item_count(contacts.items.size(), Contacts::min_items, Contacts::max_items, context);
    return contacts;
}

static yyjson_mut_val *contact_value(yyjson_mut_doc *doc, const Contact &contact) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "type", contact_type_text(contact.type));
    if (contact.company.has_value()) {
        put_text(doc, object, "company", contact.company.value().text);
    }
    if (contact.given_name.has_value()) {
        put_text(doc, object, "given_name", contact.given_name.value().text);
    }
    if (contact.sur_name.has_value()) {
        put_text(doc, object, "sur_name", contact.sur_name.value().text);
    }
    if (contact.email_addresses.has_value()) {
        yyjson_mut_val *addresses = yyjson_mut_arr(doc);
        for (const EmailAddress &address : contact.email_addresses.value().items) {
            yyjson_mut_arr_append(addresses, text_value(doc, address.text));
        }
        put_list(doc, object, "email_addresses", addresses);
    }
    if (contact.telephone_numbers.has_value()) {
        yyjson_mut_val *numbers = yyjson_mut_arr(doc);
        for (const Text &number : contact.telephone_numbers.value().items) {
            yyjson_mut_arr_append(numbers, text_value(doc, number.text));
        }
        put_list(doc, object, "telephone_numbers", numbers);
    }
    return object;
}

yyjson_mut_val *contacts_value(yyjson_mut_doc *doc, const Contacts &contacts) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const Contact &contact : contacts.items) {
        yyjson_mut_arr_append(list, contact_value(doc, contact));
    }
    return list;
}

// ---- The registration ----

static UtcTime read_utc_time(yyjson_val *value, const std::string &context) {
    std::string text = read_string_of(value, 1, 20, context);
    if (!is_utc_time(text)) {
        throw wrong_form(context, text, "a UTC time");
    }
    return UtcTime{.text = text};
}

Registration read_registration(yyjson_val *value, const std::string &context) {
    Registration registration;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "authority") {
            registration.authority = read_uri(member, member_context(context, name));
        } else if (name == "instant") {
            registration.instant = read_utc_time(member, member_context(context, name));
        } else if (name == "policies") {
            registration.policies = read_localized_urls(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "authority", context);
    return registration;
}

yyjson_mut_val *registration_value(yyjson_mut_doc *doc, const Registration &registration) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_text(doc, object, "authority", registration.authority.text);
    if (registration.instant.has_value()) {
        put_text(doc, object, "instant", registration.instant.value().text);
    }
    if (registration.policies.has_value()) {
        put_list(doc, object, "policies", localized_urls_value(doc, registration.policies.value()));
    }
    return object;
}

// ---- The values of an attribute ----

// The namespace of an xsi:type: one word, so the read has no list to compare with.
static XsiNamespace read_xsi_namespace(yyjson_val *value, const std::string &context) {
    if (read_string(value, context) != NS_XML_SCHEMA) {
        throw FormProblem{context + "the namespace is not http://www.w3.org/2001/XMLSchema"};
    }
    return XsiNamespace::XML_SCHEMA;
}

static std::string_view xsi_namespace_text(XsiNamespace namespace_uri) {
    switch (namespace_uri) {
    case XsiNamespace::XML_SCHEMA:
        return NS_XML_SCHEMA;
    }
}

static XsiType read_xsi_type_name(yyjson_val *value, const std::string &context) {
    std::optional<XsiType> type = xsi_type_from_name(read_string(value, context));
    if (!type.has_value()) {
        throw not_a_word(context);
    }
    return type.value();
}

// The JSON has the member `namespace`: the model calls it `namespace_uri`, because
// `namespace` is a keyword of C++.
static DescriptorXsiType read_xsi_type(yyjson_val *value, const std::string &context) {
    DescriptorXsiType type;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "namespace") {
            type.namespace_uri = read_xsi_namespace(member, member_context(context, name));
        } else if (name == "name") {
            type.name = read_xsi_type_name(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "namespace", context);
    expect_member(value, "name", context);
    return type;
}

static AttributeValueText read_attribute_value_text(yyjson_val *value, const std::string &context) {
    std::string text = read_string_of(value, 0, 4096, context);
    if (!is_text(text)) {
        throw wrong_form(context, text, "a text with no white space at its ends");
    }
    return AttributeValueText{.text = text};
}

static TextValue read_text_value(yyjson_val *value, const std::string &context) {
    TextValue form;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "type") {
            // The tag: read_attribute_value read it.
        } else if (name == "text") {
            form.text = read_attribute_value_text(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "text", context);
    return form;
}

static TypedTextValue read_typed_text_value(yyjson_val *value, const std::string &context) {
    TypedTextValue form;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "type") {
            // The tag: read_attribute_value read it.
        } else if (name == "xsi_type") {
            form.xsi_type = read_xsi_type(member, member_context(context, name));
        } else if (name == "text") {
            form.text = read_attribute_value_text(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "xsi_type", context);
    expect_member(value, "text", context);
    return form;
}

static DescriptorAttributeValue read_attribute_value(yyjson_val *value,
                                                     const std::string &context) {
    std::string type = read_union_tag(value, "type", context);
    if (type == "text") {
        return read_text_value(value, form_context(context, "type", type));
    }
    if (type == "typed_text") {
        return read_typed_text_value(value, form_context(context, "type", type));
    }
    throw unknown_form(context, "type", type, "text, typed_text");
}

AttributeValues read_attribute_values(yyjson_val *value, const std::string &context) {
    AttributeValues values;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        values.items.push_back(read_attribute_value(items[index], item_context(context, index)));
    }
    expect_item_count(values.items.size(), AttributeValues::min_items, AttributeValues::max_items,
                      context);
    return values;
}

static yyjson_mut_val *attribute_value_value(yyjson_mut_doc *doc,
                                             const DescriptorAttributeValue &value) {
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    switch (type_of(value)) {
    case TextValue::type:
        put_text(doc, object, "type", "text");
        put_text(doc, object, "text", std::get<TextValue>(value).text.text);
        break;
    case TypedTextValue::type: {
        const TypedTextValue &typed = std::get<TypedTextValue>(value);
        put_text(doc, object, "type", "typed_text");
        yyjson_mut_val *xsi_type = yyjson_mut_obj(doc);
        put_text(doc, xsi_type, "namespace", xsi_namespace_text(typed.xsi_type.namespace_uri));
        put_text(doc, xsi_type, "name", xsi_type_name(typed.xsi_type.name));
        put_value(doc, object, "xsi_type", xsi_type);
        put_text(doc, object, "text", typed.text.text);
        break;
    }
    }
    return object;
}

yyjson_mut_val *attribute_values_value(yyjson_mut_doc *doc, const AttributeValues &values) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const DescriptorAttributeValue &value : values.items) {
        yyjson_mut_arr_append(list, attribute_value_value(doc, value));
    }
    return list;
}

// ---- The attributes of the entity and of an identity provider ----

// An item of entity_attributes: the values are necessary.
static DescriptorAttribute read_entity_attribute(yyjson_val *value, const std::string &context) {
    DescriptorAttribute attribute;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "name") {
            attribute.name = read_text(member, member_context(context, name));
        } else if (name == "name_format") {
            attribute.name_format = read_uri(member, member_context(context, name));
        } else if (name == "friendly_name") {
            attribute.friendly_name = read_text(member, member_context(context, name));
        } else if (name == "values") {
            attribute.values = read_attribute_values(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "name", context);
    expect_member(value, "values", context);
    return attribute;
}

EntityAttributes read_entity_attributes(yyjson_val *value, const std::string &context) {
    EntityAttributes attributes;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        attributes.items.push_back(
            read_entity_attribute(items[index], item_context(context, index)));
    }
    expect_item_count(attributes.items.size(), EntityAttributes::min_items,
                      EntityAttributes::max_items, context);
    return attributes;
}

yyjson_mut_val *entity_attributes_value(yyjson_mut_doc *doc, const EntityAttributes &attributes) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const DescriptorAttribute &attribute : attributes.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, object, "name", attribute.name.text);
        if (attribute.name_format.has_value()) {
            put_text(doc, object, "name_format", attribute.name_format.value().text);
        }
        if (attribute.friendly_name.has_value()) {
            put_text(doc, object, "friendly_name", attribute.friendly_name.value().text);
        }
        put_list(doc, object, "values", attribute_values_value(doc, attribute.values));
    }
    return list;
}

// An item of `attributes` of an identity provider: the values are optional.
static AttributeDeclaration read_attribute_declaration(yyjson_val *value,
                                                       const std::string &context) {
    AttributeDeclaration attribute;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "name") {
            attribute.name = read_text(member, member_context(context, name));
        } else if (name == "name_format") {
            attribute.name_format = read_uri(member, member_context(context, name));
        } else if (name == "friendly_name") {
            attribute.friendly_name = read_text(member, member_context(context, name));
        } else if (name == "values") {
            attribute.values = read_attribute_values(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "name", context);
    return attribute;
}

AttributeDeclarations read_attribute_declarations(yyjson_val *value, const std::string &context) {
    AttributeDeclarations attributes;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        attributes.items.push_back(
            read_attribute_declaration(items[index], item_context(context, index)));
    }
    expect_item_count(attributes.items.size(), AttributeDeclarations::min_items,
                      AttributeDeclarations::max_items, context);
    return attributes;
}

yyjson_mut_val *attribute_declarations_value(yyjson_mut_doc *doc,
                                             const AttributeDeclarations &attributes) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const AttributeDeclaration &attribute : attributes.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, object, "name", attribute.name.text);
        if (attribute.name_format.has_value()) {
            put_text(doc, object, "name_format", attribute.name_format.value().text);
        }
        if (attribute.friendly_name.has_value()) {
            put_text(doc, object, "friendly_name", attribute.friendly_name.value().text);
        }
        if (attribute.values.has_value()) {
            put_list(doc, object, "values", attribute_values_value(doc, attribute.values.value()));
        }
    }
    return list;
}

} // namespace json
