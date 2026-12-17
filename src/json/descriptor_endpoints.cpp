// The endpoints of a role, and the attribute consuming services of a service provider:
// their read and write functions (descriptor_parts.hpp).
#include "descriptor_parts.hpp"

#include <optional>

namespace json {

// ---- The words ----

static Binding read_binding(yyjson_val *value, const std::string &context) {
    std::optional<Binding> binding = binding_from_text(read_string(value, context));
    if (!binding.has_value()) {
        throw not_a_word(context);
    }
    return binding.value();
}

// The binding of an assertion consumer service: one word, so the read has no list to
// compare with.
static AssertionConsumerBinding read_assertion_consumer_binding(yyjson_val *value,
                                                                const std::string &context) {
    if (read_string(value, context) != "post") {
        throw FormProblem{context + "the binding is not post"};
    }
    return AssertionConsumerBinding::POST;
}

static std::string_view assertion_consumer_binding_text(AssertionConsumerBinding binding) {
    switch (binding) {
    case AssertionConsumerBinding::POST:
        return "post";
    }
}

// ---- The assertion consumer services ----

static AssertionConsumerService read_assertion_consumer_service(yyjson_val *value,
                                                                const std::string &context) {
    AssertionConsumerService service;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "index") {
            service.index = read_endpoint_index(member, member_context(context, name));
        } else if (name == "binding") {
            service.binding =
                read_assertion_consumer_binding(member, member_context(context, name));
        } else if (name == "location") {
            service.location = read_http_url(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "index", context);
    expect_member(value, "binding", context);
    expect_member(value, "location", context);
    return service;
}

static AssertionConsumerServiceList
read_assertion_consumer_service_list(yyjson_val *value, const std::string &context) {
    AssertionConsumerServiceList list;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        list.items.push_back(
            read_assertion_consumer_service(items[index], item_context(context, index)));
    }
    expect_item_count(list.items.size(), AssertionConsumerServiceList::min_items,
                      AssertionConsumerServiceList::max_items, context);
    return list;
}

AssertionConsumerServices read_assertion_consumer_services(yyjson_val *value,
                                                           const std::string &context) {
    AssertionConsumerServices services;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "default_index") {
            services.default_index = read_endpoint_index(member, member_context(context, name));
        } else if (name == "endpoints") {
            services.endpoints =
                read_assertion_consumer_service_list(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "default_index", context);
    expect_member(value, "endpoints", context);
    return services;
}

yyjson_mut_val *assertion_consumer_services_value(yyjson_mut_doc *doc,
                                                  const AssertionConsumerServices &services) {
    yyjson_mut_val *endpoints = yyjson_mut_arr(doc);
    for (const AssertionConsumerService &service : services.endpoints.items) {
        yyjson_mut_val *endpoint = yyjson_mut_arr_add_obj(doc, endpoints);
        put_integer(doc, endpoint, "index", service.index.number);
        put_text(doc, endpoint, "binding", assertion_consumer_binding_text(service.binding));
        put_text(doc, endpoint, "location", service.location.text);
    }
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_integer(doc, object, "default_index", services.default_index.number);
    put_list(doc, object, "endpoints", endpoints);
    return object;
}

// ---- The attribute consuming services ----

static RequestedAttribute read_requested_attribute(yyjson_val *value, const std::string &context) {
    RequestedAttribute attribute;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "name") {
            attribute.name = read_text(member, member_context(context, name));
        } else if (name == "name_format") {
            attribute.name_format = read_uri(member, member_context(context, name));
        } else if (name == "friendly_name") {
            attribute.friendly_name = read_text(member, member_context(context, name));
        } else if (name == "is_required") {
            attribute.is_required = read_bool(member, member_context(context, name));
        } else if (name == "values") {
            attribute.values = read_attribute_values(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "name", context);
    expect_member(value, "is_required", context);
    return attribute;
}

static RequestedAttributes read_requested_attributes(yyjson_val *value,
                                                     const std::string &context) {
    RequestedAttributes attributes;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        attributes.items.push_back(
            read_requested_attribute(items[index], item_context(context, index)));
    }
    expect_item_count(attributes.items.size(), RequestedAttributes::min_items,
                      RequestedAttributes::max_items, context);
    return attributes;
}

static yyjson_mut_val *requested_attributes_value(yyjson_mut_doc *doc,
                                                  const RequestedAttributes &attributes) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const RequestedAttribute &attribute : attributes.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, object, "name", attribute.name.text);
        if (attribute.name_format.has_value()) {
            put_text(doc, object, "name_format", attribute.name_format.value().text);
        }
        if (attribute.friendly_name.has_value()) {
            put_text(doc, object, "friendly_name", attribute.friendly_name.value().text);
        }
        put_bool(doc, object, "is_required", attribute.is_required);
        if (attribute.values.has_value()) {
            put_list(doc, object, "values", attribute_values_value(doc, attribute.values.value()));
        }
    }
    return list;
}

static AttributeConsumingService read_attribute_consuming_service(yyjson_val *value,
                                                                  const std::string &context) {
    AttributeConsumingService service;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "index") {
            service.index = read_endpoint_index(member, member_context(context, name));
        } else if (name == "names") {
            service.names = read_localized_texts(member, member_context(context, name));
        } else if (name == "descriptions") {
            service.descriptions = read_localized_texts(member, member_context(context, name));
        } else if (name == "requested_attributes") {
            service.requested_attributes =
                read_requested_attributes(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "index", context);
    expect_member(value, "names", context);
    expect_member(value, "requested_attributes", context);
    return service;
}

static AttributeConsumingServiceList
read_attribute_consuming_service_list(yyjson_val *value, const std::string &context) {
    AttributeConsumingServiceList list;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        list.items.push_back(
            read_attribute_consuming_service(items[index], item_context(context, index)));
    }
    expect_item_count(list.items.size(), AttributeConsumingServiceList::min_items,
                      AttributeConsumingServiceList::max_items, context);
    return list;
}

AttributeConsumingServices read_attribute_consuming_services(yyjson_val *value,
                                                             const std::string &context) {
    AttributeConsumingServices services;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "default_index") {
            services.default_index = read_endpoint_index(member, member_context(context, name));
        } else if (name == "services") {
            services.services =
                read_attribute_consuming_service_list(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "default_index", context);
    expect_member(value, "services", context);
    return services;
}

yyjson_mut_val *attribute_consuming_services_value(yyjson_mut_doc *doc,
                                                   const AttributeConsumingServices &services) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const AttributeConsumingService &service : services.services.items) {
        yyjson_mut_val *item = yyjson_mut_arr_add_obj(doc, list);
        put_integer(doc, item, "index", service.index.number);
        put_list(doc, item, "names", localized_texts_value(doc, service.names));
        if (service.descriptions.has_value()) {
            put_list(doc, item, "descriptions",
                     localized_texts_value(doc, service.descriptions.value()));
        }
        put_list(doc, item, "requested_attributes",
                 requested_attributes_value(doc, service.requested_attributes));
    }
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_integer(doc, object, "default_index", services.default_index.number);
    put_list(doc, object, "services", list);
    return object;
}

// ---- The discovery responses ----

static DiscoveryResponse read_discovery_response(yyjson_val *value, const std::string &context) {
    DiscoveryResponse response;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "index") {
            response.index = read_endpoint_index(member, member_context(context, name));
        } else if (name == "location") {
            response.location = read_http_url(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "index", context);
    expect_member(value, "location", context);
    return response;
}

static DiscoveryResponseList read_discovery_response_list(yyjson_val *value,
                                                          const std::string &context) {
    DiscoveryResponseList list;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        list.items.push_back(read_discovery_response(items[index], item_context(context, index)));
    }
    expect_item_count(list.items.size(), DiscoveryResponseList::min_items,
                      DiscoveryResponseList::max_items, context);
    return list;
}

DiscoveryResponses read_discovery_responses(yyjson_val *value, const std::string &context) {
    DiscoveryResponses responses;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "default_index") {
            responses.default_index = read_endpoint_index(member, member_context(context, name));
        } else if (name == "endpoints") {
            responses.endpoints =
                read_discovery_response_list(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "default_index", context);
    expect_member(value, "endpoints", context);
    return responses;
}

yyjson_mut_val *discovery_responses_value(yyjson_mut_doc *doc,
                                          const DiscoveryResponses &responses) {
    yyjson_mut_val *endpoints = yyjson_mut_arr(doc);
    for (const DiscoveryResponse &response : responses.endpoints.items) {
        yyjson_mut_val *endpoint = yyjson_mut_arr_add_obj(doc, endpoints);
        put_integer(doc, endpoint, "index", response.index.number);
        put_text(doc, endpoint, "location", response.location.text);
    }
    yyjson_mut_val *object = yyjson_mut_obj(doc);
    put_integer(doc, object, "default_index", responses.default_index.number);
    put_list(doc, object, "endpoints", endpoints);
    return object;
}

// ---- The single sign-on services and the single logout services ----

static SingleSignOnService read_single_sign_on_service(yyjson_val *value,
                                                       const std::string &context) {
    SingleSignOnService service;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "binding") {
            service.binding = read_binding(member, member_context(context, name));
        } else if (name == "location") {
            service.location = read_http_url(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "binding", context);
    expect_member(value, "location", context);
    return service;
}

SingleSignOnServices read_single_sign_on_services(yyjson_val *value, const std::string &context) {
    SingleSignOnServices services;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        services.items.push_back(
            read_single_sign_on_service(items[index], item_context(context, index)));
    }
    expect_item_count(services.items.size(), SingleSignOnServices::min_items,
                      SingleSignOnServices::max_items, context);
    return services;
}

yyjson_mut_val *single_sign_on_services_value(yyjson_mut_doc *doc,
                                              const SingleSignOnServices &services) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const SingleSignOnService &service : services.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, object, "binding", binding_text(service.binding));
        put_text(doc, object, "location", service.location.text);
    }
    return list;
}

static SingleLogoutService read_single_logout_service(yyjson_val *value,
                                                      const std::string &context) {
    SingleLogoutService service;
    for (const auto &[name, member] : expect_object(value, context)) {
        if (name == "binding") {
            service.binding = read_binding(member, member_context(context, name));
        } else if (name == "location") {
            service.location = read_http_url(member, member_context(context, name));
        } else if (name == "response_location") {
            service.response_location = read_http_url(member, member_context(context, name));
        } else {
            throw unused_member(context, name);
        }
    }
    expect_member(value, "binding", context);
    expect_member(value, "location", context);
    return service;
}

SingleLogoutServices read_single_logout_services(yyjson_val *value, const std::string &context) {
    SingleLogoutServices services;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        services.items.push_back(
            read_single_logout_service(items[index], item_context(context, index)));
    }
    expect_item_count(services.items.size(), SingleLogoutServices::min_items,
                      SingleLogoutServices::max_items, context);
    return services;
}

yyjson_mut_val *single_logout_services_value(yyjson_mut_doc *doc,
                                             const SingleLogoutServices &services) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const SingleLogoutService &service : services.items) {
        yyjson_mut_val *object = yyjson_mut_arr_add_obj(doc, list);
        put_text(doc, object, "binding", binding_text(service.binding));
        put_text(doc, object, "location", service.location.text);
        if (service.response_location.has_value()) {
            put_text(doc, object, "response_location", service.response_location.value().text);
        }
    }
    return list;
}

// ---- The name ID formats ----

NameIdFormats read_name_id_formats(yyjson_val *value, const std::string &context) {
    NameIdFormats formats;
    const std::vector<yyjson_val *> items = expect_array(value, context);
    for (size_t index = 0; index < items.size(); index++) {
        formats.items.push_back(read_uri(items[index], item_context(context, index)));
    }
    expect_item_count(formats.items.size(), NameIdFormats::min_items, NameIdFormats::max_items,
                      context);
    return formats;
}

yyjson_mut_val *name_id_formats_value(yyjson_mut_doc *doc, const NameIdFormats &formats) {
    yyjson_mut_val *list = yyjson_mut_arr(doc);
    for (const Uri &format : formats.items) {
        yyjson_mut_arr_append(list, text_value(doc, format.text));
    }
    return list;
}

} // namespace json
