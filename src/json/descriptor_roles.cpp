// The members of the JSON of the descriptor that only one role has: the endpoints, the
// attribute consuming services, the scopes, the hints and eIDAS.
#include "descriptor_parts.hpp"

#include "../descriptor_forms.hpp"

namespace json {

static int64_t read_index(yyjson_val *value, const std::string &pointer) {
    return read_integer(value, pointer, 0, 65535);
}

static AttributeConsumingService read_attribute_consuming_service(yyjson_val *value,
                                                                  const std::string &pointer) {
    Members members =
        expect_object(value, pointer, {"index", "names", "descriptions", "requested_attributes"});
    AttributeConsumingService service = {
        .index = read_index(expect_member(members, "index"), member_pointer(pointer, "index")),
        .names =
            read_localized_texts(expect_member(members, "names"), member_pointer(pointer, "names")),
    };
    if (yyjson_val *member = find_member(members, "descriptions")) {
        service.descriptions =
            read_localized_texts(member, member_pointer(pointer, "descriptions"));
    }
    std::string list_pointer = member_pointer(pointer, "requested_attributes");
    std::vector<yyjson_val *> items =
        read_array(expect_member(members, "requested_attributes"), list_pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        service.requested_attributes.push_back(
            read_requested_attribute(items[i], item_pointer(list_pointer, i)));
    }
    return service;
}

static AttributeConsumingServices read_attribute_consuming_services(yyjson_val *value,
                                                                    const std::string &pointer) {
    Members members = expect_object(value, pointer, {"default_index", "services"});
    AttributeConsumingServices services = {
        .default_index = read_index(expect_member(members, "default_index"),
                                    member_pointer(pointer, "default_index")),
    };
    std::string list_pointer = member_pointer(pointer, "services");
    std::vector<yyjson_val *> items =
        read_array(expect_member(members, "services"), list_pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        services.services.push_back(
            read_attribute_consuming_service(items[i], item_pointer(list_pointer, i)));
    }
    return services;
}

// The word of a binding: "post" or "redirect".
static Binding read_binding(yyjson_val *value, const std::string &pointer) {
    std::optional<Binding> binding = binding_from_text(read_string(value, pointer, 1, 64));
    if (!binding.has_value()) {
        throw form_error(pointer, "the binding is not post or redirect");
    }
    return binding.value();
}

// The binding of an assertion consumer service: the schema has "post" only.
static AssertionConsumerBinding read_post_binding(yyjson_val *value, const std::string &pointer) {
    if (read_binding(value, pointer) != Binding::POST) {
        throw form_error(pointer, "the binding is not post");
    }
    return AssertionConsumerBinding::POST;
}

static AssertionConsumerServices read_assertion_consumer_services(yyjson_val *value,
                                                                  const std::string &pointer) {
    Members members = expect_object(value, pointer, {"default_index", "endpoints"});
    AssertionConsumerServices services = {
        .default_index = read_index(expect_member(members, "default_index"),
                                    member_pointer(pointer, "default_index")),
    };
    std::string list_pointer = member_pointer(pointer, "endpoints");
    std::vector<yyjson_val *> items =
        read_array(expect_member(members, "endpoints"), list_pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(list_pointer, i);
        Members endpoint = expect_object(items[i], item, {"index", "binding", "location"});
        AssertionConsumerBinding binding =
            read_post_binding(expect_member(endpoint, "binding"), member_pointer(item, "binding"));
        services.endpoints.push_back({
            .index = read_index(expect_member(endpoint, "index"), member_pointer(item, "index")),
            .binding = binding,
            .location = read_http_url(expect_member(endpoint, "location"),
                                      member_pointer(item, "location")),
        });
    }
    return services;
}

static std::vector<SingleSignOnService> read_single_sign_on_services(yyjson_val *value,
                                                                     const std::string &pointer) {
    std::vector<SingleSignOnService> services;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 16);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        Members endpoint = expect_object(items[i], item, {"binding", "location"});
        services.push_back({
            .binding =
                read_binding(expect_member(endpoint, "binding"), member_pointer(item, "binding")),
            .location = read_http_url(expect_member(endpoint, "location"),
                                      member_pointer(item, "location")),
        });
    }
    return services;
}

std::vector<SingleLogoutService> read_single_logout_services(yyjson_val *value,
                                                             const std::string &pointer) {
    std::vector<SingleLogoutService> services;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 16);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        Members endpoint =
            expect_object(items[i], item, {"binding", "location", "response_location"});
        SingleLogoutService service = {
            .binding =
                read_binding(expect_member(endpoint, "binding"), member_pointer(item, "binding")),
            .location = read_http_url(expect_member(endpoint, "location"),
                                      member_pointer(item, "location")),
        };
        if (yyjson_val *member = find_member(endpoint, "response_location")) {
            service.response_location =
                read_http_url(member, member_pointer(item, "response_location"));
        }
        services.push_back(service);
    }
    return services;
}

static DiscoveryResponses read_discovery_responses(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"default_index", "endpoints"});
    DiscoveryResponses responses = {
        .default_index = read_index(expect_member(members, "default_index"),
                                    member_pointer(pointer, "default_index")),
    };
    std::string list_pointer = member_pointer(pointer, "endpoints");
    std::vector<yyjson_val *> items =
        read_array(expect_member(members, "endpoints"), list_pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(list_pointer, i);
        Members endpoint = expect_object(items[i], item, {"index", "location"});
        responses.endpoints.push_back({
            .index = read_index(expect_member(endpoint, "index"), member_pointer(item, "index")),
            .location = read_http_url(expect_member(endpoint, "location"),
                                      member_pointer(item, "location")),
        });
    }
    return responses;
}
// The form of a hint: a text with no white space, or an absolute URI.
enum class HintForm : std::uint8_t {
    TOKEN,
    URI,
};

// A list of hints: each one of 1 to `maximum_length` characters, with the form `form`.
static std::vector<std::string> read_hints(yyjson_val *value, const std::string &pointer,
                                           size_t maximum_length, HintForm form) {
    std::vector<std::string> hints;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        std::string item = item_pointer(pointer, i);
        std::string hint = read_string(items[i], item, 1, maximum_length);
        switch (form) {
        case HintForm::TOKEN:
            expect_form(is_token(hint), item, "a text with no white space");
            break;
        case HintForm::URI:
            expect_form(is_uri(hint), item, "an absolute URI");
            break;
        }
        hints.push_back(hint);
    }
    expect_unique_texts(hints, pointer);
    return hints;
}

static DiscoHints read_disco_hints(yyjson_val *value, const std::string &pointer) {
    Members members =
        expect_object(value, pointer, {"ip_hints", "domain_hints", "geolocation_hints"});
    if (yyjson_obj_size(value) == 0) {
        throw form_error(pointer, "the object has no member");
    }
    DiscoHints hints;
    if (yyjson_val *member = find_member(members, "ip_hints")) {
        hints.ip_hints =
            read_hints(member, member_pointer(pointer, "ip_hints"), 64, HintForm::TOKEN);
    }
    if (yyjson_val *member = find_member(members, "domain_hints")) {
        hints.domain_hints =
            read_hints(member, member_pointer(pointer, "domain_hints"), 255, HintForm::TOKEN);
    }
    if (yyjson_val *member = find_member(members, "geolocation_hints")) {
        hints.geolocation_hints =
            read_hints(member, member_pointer(pointer, "geolocation_hints"), 255, HintForm::URI);
    }
    return hints;
}

static Scope read_scope(yyjson_val *value, const std::string &pointer) {
    if (!yyjson_is_obj(value)) {
        throw form_error(pointer, "the value is not an object");
    }
    yyjson_val *tag = yyjson_obj_get(value, "match");
    std::string tag_pointer = member_pointer(pointer, "match");
    if (tag == nullptr) {
        throw form_error(pointer, "the member match is necessary");
    }
    std::string word = read_string(tag, tag_pointer, 0, 64);
    if (word == "literal") {
        Members members = expect_object(value, pointer, {"match", "value"});
        std::string text_pointer = member_pointer(pointer, "value");
        std::string text = read_string(expect_member(members, "value"), text_pointer, 1, 255);
        expect_form(is_token(text), text_pointer, "a text with no white space");
        return LiteralScope{.value = text};
    }
    if (word == "regexp") {
        Members members = expect_object(value, pointer, {"match", "pattern"});
        std::string text_pointer = member_pointer(pointer, "pattern");
        std::string text = read_string(expect_member(members, "pattern"), text_pointer, 1, 1024);
        expect_form(is_token(text), text_pointer, "a text with no white space");
        return RegexpScope{.pattern = text};
    }
    throw form_error(tag_pointer, "the match is not literal or regexp");
}

static std::vector<Scope> read_scopes(yyjson_val *value, const std::string &pointer) {
    std::vector<Scope> scopes;
    std::vector<yyjson_val *> items = read_array(value, pointer, 1, 64);
    for (size_t i = 0; i < items.size(); i++) {
        Scope scope = read_scope(items[i], item_pointer(pointer, i));
        for (const Scope &other : scopes) {
            if (other == scope) {
                throw form_error(pointer, "the list has two equal items");
            }
        }
        scopes.push_back(scope);
    }
    return scopes;
}

static std::string read_node_country(yyjson_val *value, const std::string &pointer) {
    std::string text = read_string(value, pointer, 1, 2);
    bool correct =
        text.size() == 2 && text[0] >= 'A' && text[0] <= 'Z' && text[1] >= 'A' && text[1] <= 'Z';
    expect_form(correct, pointer, "an ISO 3166-1 alpha-2 code");
    return text;
}

static SpEidas read_sp_eidas(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"node_country", "sp_type"});
    if (yyjson_obj_size(value) == 0) {
        throw form_error(pointer, "the object has no member");
    }
    SpEidas eidas;
    if (yyjson_val *member = find_member(members, "node_country")) {
        eidas.node_country = read_node_country(member, member_pointer(pointer, "node_country"));
    }
    if (yyjson_val *member = find_member(members, "sp_type")) {
        std::string type_pointer = member_pointer(pointer, "sp_type");
        eidas.sp_type = sp_type_from_text(read_string(member, type_pointer, 1, 64));
        if (!eidas.sp_type.has_value()) {
            throw form_error(type_pointer, "the SP type is not public or private");
        }
    }
    return eidas;
}

static IdpEidas read_idp_eidas(yyjson_val *value, const std::string &pointer) {
    Members members = expect_object(value, pointer, {"node_country"});
    return {
        .node_country = read_node_country(expect_member(members, "node_country"),
                                          member_pointer(pointer, "node_country")),
    };
}

// Throws if the descriptor has the member eidas and conforms_to does not name eidas.
static void expect_eidas_named(const std::vector<profiles::Profile> &conforms_to) {
    for (profiles::Profile profile : conforms_to) {
        if (profile == profiles::Profile::EIDAS) {
            return;
        }
    }
    throw form_error("/eidas", "a descriptor with the eidas member names eidas in conforms_to");
}

SpDescriptor read_sp_head(const Members &members, const std::vector<profiles::Profile> &conforms_to,
                          const std::string &entity_id, const std::vector<DescriptorKey> &keys) {
    SpDescriptor sp = {
        .conforms_to = conforms_to,
        .entity_id = entity_id,
        .authn_requests_signed =
            read_bool(expect_member(members, "authn_requests_signed"), "/authn_requests_signed"),
        .want_assertions_signed =
            read_bool(expect_member(members, "want_assertions_signed"), "/want_assertions_signed"),
        .keys = keys,
        .assertion_consumer_services = read_assertion_consumer_services(
            expect_member(members, "assertion_consumer_services"), "/assertion_consumer_services"),
    };
    if (yyjson_val *member = find_member(members, "attribute_consuming_services")) {
        sp.attribute_consuming_services =
            read_attribute_consuming_services(member, "/attribute_consuming_services");
    }
    if (yyjson_val *member = find_member(members, "discovery_responses")) {
        sp.discovery_responses = read_discovery_responses(member, "/discovery_responses");
    }
    if (yyjson_val *member = find_member(members, "eidas")) {
        sp.eidas = read_sp_eidas(member, "/eidas");
        expect_eidas_named(conforms_to);
    }
    return sp;
}

IdpDescriptor read_idp_head(const Members &members,
                            const std::vector<profiles::Profile> &conforms_to,
                            const std::string &entity_id, const std::vector<DescriptorKey> &keys) {
    IdpDescriptor idp = {
        .conforms_to = conforms_to,
        .entity_id = entity_id,
        .want_authn_requests_signed = read_bool(
            expect_member(members, "want_authn_requests_signed"), "/want_authn_requests_signed"),
        .keys = keys,
        .single_sign_on_services = read_single_sign_on_services(
            expect_member(members, "single_sign_on_services"), "/single_sign_on_services"),
    };
    if (yyjson_val *member = find_member(members, "attributes")) {
        idp.attributes = read_attribute_declarations(member, "/attributes");
    }
    if (yyjson_val *member = find_member(members, "scopes")) {
        idp.scopes = read_scopes(member, "/scopes");
    }
    if (yyjson_val *member = find_member(members, "disco_hints")) {
        idp.disco_hints = read_disco_hints(member, "/disco_hints");
    }
    if (yyjson_val *member = find_member(members, "eidas")) {
        idp.eidas = read_idp_eidas(member, "/eidas");
        expect_eidas_named(conforms_to);
    }
    return idp;
}

} // namespace json
