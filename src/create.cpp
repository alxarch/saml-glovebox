#include <cstdint>

#include "create.hpp"

#include "build.hpp"
#include "files.hpp"
#include "keys.hpp"
#include "metadata.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
#include "signature.hpp"
#include "times.hpp"
#include "words.hpp"
#include "xml/xml.hpp"

// ---- Small helpers ----

// The local entity must have the role `role`.
static void expect_local_role(const RoleDescriptor &entity, Role role) {
    if (entity.role != role) {
        throw Refusal{
            .reason = ErrorReason::METHOD_NOT_FOUND,
            .detail = ErrorDetail::ROLE,
            .message =
                "the method is for a local entity with the role " + std::string(role_text(role)),
        };
    }
}

// "true" or "false": the text of an xs:boolean attribute.
static std::string bool_text(bool value) {
    if (value) {
        return "true";
    }
    return "false";
}

// The NameFormat of every eIDAS requested attribute.
static constexpr char ATTRNAME_URI[] = "urn:oasis:names:tc:SAML:2.0:attrname-format:uri";

// The text of a whole number. std::to_string has more than one form, so `.transform()`
// cannot call it.
static std::string number_text(int64_t value) {
    return std::to_string(value);
}

// `text`, or nothing if `text` is "": for an attribute that is not written for "".
static std::optional<std::string> text_if_not_empty(const std::string &text) {
    if (text.empty()) {
        return std::nullopt;
    }
    return text;
}

// The content of an element that the caller gave: each element becomes an element child.
static std::vector<CallerElementChild>
caller_content_of(const std::vector<CallerElement> &elements) {
    std::vector<CallerElementChild> content;
    for (const CallerElement &element : elements) {
        content.push_back(std::make_shared<CallerElement>(element));
    }
    return content;
}

// The endpoint of the peer of the kind `kind` with the binding `wanted`. With no binding in
// the request: the redirect endpoint if the metadata has one, and the post endpoint if not.
// The result has its binding. Throws the Refusal "metadata" with the cause "no_endpoint" if
// the metadata has no such endpoint.
static Endpoint peer_endpoint(const PeerMetadata &metadata, EndpointKind kind,
                              std::optional<Binding> wanted, const std::string &entity_id) {
    std::vector<Binding> order = {Binding::REDIRECT, Binding::POST};
    if (wanted.has_value()) {
        order = {wanted.value()};
    }
    for (Binding candidate : order) {
        for (const Endpoint &endpoint : metadata.role.endpoints) {
            if (endpoint.kind == kind && endpoint.binding == candidate) {
                return endpoint;
            }
        }
    }
    throw Refusal{
        .reason = ErrorReason::METADATA,
        .detail = MetadataCause::NO_ENDPOINT,
        .message = "the metadata of the entity has no endpoint for the binding",
        .data = MetadataErrorData{.cause = MetadataCause::NO_ENDPOINT,
                                  .entity = entity_id,
                                  .path = metadata.path},
    };
}

// ---- Elements that more than one message has ----

// saml:Issuer with the entity ID of the local entity.
static xml::Element issuer_element(const CreationContext &context) {
    return {.name = xml::SAML.Issuer, .text = context.signing.local_entity.entity_id};
}

static xml::Element name_id_element(const NameId &value) {
    return {
        .name = xml::SAML.NameID,
        .attributes =
            {
                {{"Format"}, value.format},
                {{"NameQualifier"}, value.name_qualifier},
                {{"SPNameQualifier"}, value.sp_name_qualifier},
                {{"SPProvidedID"}, value.sp_provided_id},
            },
        .text = value.value,
    };
}

// samlp:Status.
static xml::Element status_element(const Status &status) {
    xml::Element element = {.name = xml::SAMLP.Status};

    // The codes are one in the other: the code of the status has the first of sub_codes in
    // it, which has the second in it. The loop starts at the last code, which has no code
    // in it.
    std::vector<std::string> values = {status.code};
    for (const std::string &sub_code : status.sub_codes) {
        values.push_back(sub_code);
    }
    xml::Element code = {
        .name = xml::SAMLP.StatusCode,
        .attributes = {{{"Value"}, values[values.size() - 1]}},
    };
    for (size_t i = values.size() - 1; i > 0; i--) {
        xml::Element outer = {
            .name = xml::SAMLP.StatusCode,
            .attributes = {{{"Value"}, values[i - 1]}},
            .children = {code},
        };
        code = outer;
    }
    element.children.push_back(code);

    if (status.message.has_value()) {
        element.children.push_back({.name = xml::SAMLP.StatusMessage, .text = status.message});
    }
    if (status.detail.has_value()) {
        element.children.push_back({.name = xml::SAMLP.StatusDetail,
                                    .caller_content = caller_content_of(status.detail.value())});
    }
    return element;
}

// What encode_message gets: a message that is complete, and how to send it.
struct MessageToEncode {
    xmlDoc *document = nullptr;
    // The ID and the issue time of the root.
    std::string id;
    std::string issue_instant;
    Binding binding = Binding::POST;
    std::string destination;
    // "SAMLRequest" or "SAMLResponse".
    std::string form_field;
    // Only for the binding "redirect". "" for no relay state.
    std::string relay_state = "";
    // True if the message gets a signature.
    bool sign = false;
};

// Signs the message if `sign` is true, checks the XML with the rules of the process, and
// encodes it for the binding. For POST the XML signature is self-verified; for redirect
// the query signature is made by encode_redirect and is not re-verified here.
static EncodedMessage encode_message(const MessageToEncode &message,
                                     const SigningContext &signing) {
    EncodedMessage result = {
        .id = message.id,
        .issue_instant = message.issue_instant,
        .binding = message.binding,
        .destination = message.destination,
        .form_field = message.form_field,
    };

    RootSignature root_signature = RootSignature::ALLOW_ABSENT;
    QuerySignature query_signature = QuerySignature::NONE;
    if (message.sign) {
        root_signature = RootSignature::REQUIRED;
        query_signature = QuerySignature::SIGNED;
    }
    if (message.binding == Binding::POST) {
        // The signature of this binding is in the XML.
        if (message.sign) {
            sign_element(message.document, message.id, signing);
        }
        std::string xml = serialize(message.document);
        check_own_message(xml, root_signature, signing);
        result.encoded = encode_post(xml);
    } else {
        // The signature of this binding is for the query string. The XML has none.
        std::string xml = serialize(message.document);
        check_own_message(xml, RootSignature::ALLOW_ABSENT, signing);
        result.query =
            encode_redirect(xml, message.form_field, message.relay_state, query_signature, signing);
    }
    return result;
}

// ---- authn_request.create ----

// The location of the assertion consumer service of the local entity that gets the
// response: the one with the index `index`, or the default one. The response comes with
// HTTP-POST.
static std::string local_consumer_service(const std::optional<int64_t> &index,
                                          const CreationContext &context) {
    std::vector<Endpoint> services;
    for (const Endpoint &endpoint : context.signing.local_entity.endpoints) {
        if (endpoint.kind == EndpointKind::ASSERTION_CONSUMER_SERVICE &&
            endpoint.binding == Binding::POST) {
            services.push_back(endpoint);
        }
    }
    std::string consumer;
    if (index.has_value()) {
        for (const Endpoint &endpoint : services) {
            if (endpoint.index == index.value()) {
                consumer = endpoint.location;
            }
        }
    } else {
        std::optional<Endpoint> service = default_endpoint(services);
        if (service.has_value()) {
            consumer = service.value().location;
        }
    }
    if (consumer.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::ASSERTION_CONSUMER_SERVICE,
            .message = "the descriptor has no such assertion consumer service with HTTP-POST",
        };
    }
    return consumer;
}

static xml::Element name_id_policy_element(const NameIdPolicy &policy) {
    return {
        .name = xml::SAMLP.NameIDPolicy,
        .attributes =
            {
                {{"Format"}, policy.format},
                {{"SPNameQualifier"}, policy.sp_name_qualifier},
                {{"AllowCreate"}, policy.allow_create.transform(bool_text)},
            },
    };
}

static xml::Element requested_authn_context_element(const RequestedAuthnContext &context) {
    if (context.class_refs.empty() == context.decl_refs.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::REQUESTED_AUTHN_CONTEXT,
            .message = "the requested context must have class_refs or decl_refs, and not the two",
        };
    }
    xml::Element element = {
        .name = xml::SAMLP.RequestedAuthnContext,
        .attributes = {{{"Comparison"},
                        context.comparison.transform(comparison_text).transform(copy_text)}},
    };
    for (const std::string &reference : context.class_refs) {
        element.children.push_back({.name = xml::SAML.AuthnContextClassRef, .text = reference});
    }
    for (const std::string &reference : context.decl_refs) {
        element.children.push_back({.name = xml::SAML.AuthnContextDeclRef, .text = reference});
    }
    return element;
}

static xml::Element scoping_element(const Scoping &scoping) {
    xml::Element element = {
        .name = xml::SAMLP.Scoping,
        .attributes = {{{"ProxyCount"}, scoping.proxy_count.transform(number_text)}},
    };
    if (!scoping.idp_list.empty()) {
        xml::Element list = {.name = xml::SAMLP.IDPList};
        for (const IdpEntry &provider : scoping.idp_list) {
            list.children.push_back({
                .name = xml::SAMLP.IDPEntry,
                .attributes =
                    {
                        {{"ProviderID"}, provider.provider_id},
                        {{"Name"}, provider.name},
                        {{"Loc"}, provider.loc},
                    },
            });
        }
        element.children.push_back(list);
    }
    for (const std::string &requester : scoping.requester_ids) {
        element.children.push_back({.name = xml::SAMLP.RequesterID, .text = requester});
    }
    return element;
}

EncodedMessage authn_request_create(const AuthnRequestCreateParams &params,
                                    const CreationContext &context) {
    expect_local_role(context.signing.local_entity, Role::SP);
    const AuthnRequestDetails &options = params.options;

    // The destination is the single sign-on service of the metadata of the identity
    // provider: the caller cannot send a request to a URL that the metadata does not have.
    const profiles::Profile peer_profile = profiles::for_peer(context.profiles, params.idp);
    if (params.binding.has_value()) {
        profiles::check_authn_request_create(params, peer_profile, params.binding.value(),
                                             context.signing.local_entity);
    }
    PeerMetadata metadata = load_peer_metadata(params.idp, context.metadata);
    Endpoint destination =
        peer_endpoint(metadata, EndpointKind::SINGLE_SIGN_ON_SERVICE, params.binding, params.idp);
    profiles::check_authn_request_create(params, peer_profile, destination.binding,
                                         context.signing.local_entity);
    bool sign = context.signing.local_entity.authn_requests_signed ||
                metadata.role.want_authn_requests_signed;
    std::string consumer =
        local_consumer_service(options.assertion_consumer_service_index, context);
    const bool eidas = peer_profile == profiles::EIDAS;

    std::optional<std::string> protocol_binding;
    std::optional<std::string> consumer_url;
    std::optional<std::string> force_authn;
    std::optional<std::string> is_passive;
    if (eidas) {
        force_authn = "true";
        is_passive = "false";
    } else {
        protocol_binding = std::string(binding_uri(Binding::POST));
        consumer_url = consumer;
        force_authn = options.force_authn.transform(bool_text);
        is_passive = options.is_passive.transform(bool_text);
    }

    std::string id = new_id();
    std::string issue_instant = utc_text(context.signing.now, 0);
    xml::Element request = {
        .name = xml::SAMLP.AuthnRequest,
        .attributes =
            {
                {{"ID"}, id},
                {{"Version"}, "2.0"},
                {{"IssueInstant"}, issue_instant},
                {{"Destination"}, destination.location},
                {{"ProtocolBinding"}, protocol_binding},
                {{"AssertionConsumerServiceURL"}, consumer_url},
                {{"ForceAuthn"}, force_authn},
                {{"IsPassive"}, is_passive},
                {{"ProviderName"}, options.provider_name},
                {{"AttributeConsumingServiceIndex"},
                 options.attribute_consuming_service_index.transform(number_text)},
            },
        .namespaces = MESSAGE_NAMESPACES,
        .children = {issuer_element(context)},
    };
    // The other children, in the order of the SAML schema: Extensions, Subject,
    // NameIDPolicy, RequestedAuthnContext, Scoping.
    if (eidas) {
        if (!options.eidas.has_value()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::EIDAS,
                .message = "an eidas AuthnRequest needs the eidas member",
                .rule = ErrorRule::EIDAS_REQ_07,
            };
        }
        const EidasRequest &eidas_request = options.eidas.value();
        std::optional<SpType> sp_type = context.signing.local_entity.sp_type.has_value()
                                            ? context.signing.local_entity.sp_type
                                            : eidas_request.sp_type;
        if (!sp_type.has_value()) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::SP_TYPE,
                .message = "the metadata or the request must give SPType",
                .rule = ErrorRule::EIDAS_REQ_07,
            };
        }
        xml::Element extensions = {
            .name = xml::SAMLP.Extensions,
            .namespaces = {{"eidas", xml::NS_EIDAS}},
        };
        extensions.children.push_back(
            {.name = xml::EIDAS.SPType, .text = std::string(sp_type_text(sp_type.value()))});
        xml::Element attributes = {.name = xml::EIDAS.RequestedAttributes};
        for (const EidasRequestedAttribute &attribute : eidas_request.requested_attributes) {
            attributes.children.push_back({
                .name = xml::EIDAS.RequestedAttribute,
                .attributes =
                    {
                        {{"Name"}, attribute.name},
                        {{"NameFormat"}, std::string(ATTRNAME_URI)},
                        {{"isRequired"}, bool_text(attribute.is_required)},
                    },
            });
        }
        extensions.children.push_back(std::move(attributes));
        extensions.caller_content = caller_content_of(options.extensions);
        request.children.push_back(std::move(extensions));
    } else if (!options.extensions.empty()) {
        request.children.push_back({.name = xml::SAMLP.Extensions,
                                    .caller_content = caller_content_of(options.extensions)});
    }
    if (options.subject_name_id.has_value()) {
        request.children.push_back({
            .name = xml::SAML.Subject,
            .children = {name_id_element(options.subject_name_id.value())},
        });
    }
    if (options.name_id_policy.has_value()) {
        request.children.push_back(name_id_policy_element(options.name_id_policy.value()));
    }
    if (options.requested_authn_context.has_value()) {
        request.children.push_back(
            requested_authn_context_element(options.requested_authn_context.value()));
    }
    if (options.scoping.has_value()) {
        request.children.push_back(scoping_element(options.scoping.value()));
    }

    xml::Doc document = xml::build_document(request, context.signing.limits);
    return encode_message(
        {
            .document = document.get(),
            .id = id,
            .issue_instant = issue_instant,
            .binding = destination.binding,
            .destination = destination.location,
            .form_field = "SAMLRequest",
            .relay_state = params.relay_state,
            .sign = sign,
        },
        context.signing);
}

// ---- response.create ----

// One overload for each alternative of AttributeValue. A new alternative is a compile
// error here until it has an XML form.
struct AttributeValueElement {
    xml::Element operator()(const AttributeText &value) const {
        return {.name = xml::SAML.AttributeValue, .text = value.text};
    }
    xml::Element operator()(const AttributeNil &) const {
        return {
            .name = xml::SAML.AttributeValue,
            .attributes = {{xml::XSI.nil, "true"}},
            .namespaces = {{"xsi", xml::NS_XSI}},
        };
    }
    xml::Element operator()(const AttributeNameId &value) const {
        return {
            .name = xml::SAML.AttributeValue,
            .children = {name_id_element(value.name_id)},
        };
    }
    xml::Element operator()(const AttributeElement &value) const {
        xml::Element element = {.name = xml::SAML.AttributeValue};
        // response.verify gives the saml:AttributeValue itself as the element. Its content
        // is the content of the new value. A different element is the content.
        bool is_value =
            value.element.name == "AttributeValue" && value.element.namespace_uri == xml::NS_SAML;
        if (is_value) {
            element.caller_attributes = value.element.attributes;
            element.caller_content = value.element.children;
        } else {
            element.caller_content = {std::make_shared<CallerElement>(value.element)};
        }
        return element;
    }
    xml::Element operator()(const AttributeTyped &value) const {
        // xsi:type is a prefix and a name. The namespace of the type gets the prefix "xs".
        // pysaml2 writes the value again with only the declaration of "xs", so a different
        // prefix is not declared in the result.
        xml::check_xml_text(value.type.name, "type");
        if (value.type.namespace_uri.empty() || value.type.name.empty() ||
            value.type.name.find(':') != std::string::npos) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::ATTRIBUTE_VALUE,
                .message = "the type of a value is not correct",
            };
        }
        xml::Element element = {.name = xml::SAML.AttributeValue};
        element.attributes = {{xml::XSI.type, "xs:" + value.type.name}};
        element.namespaces = {{"xs", value.type.namespace_uri}, {"xsi", xml::NS_XSI}};
        element.text = value.text;
        return element;
    }
};

static xml::Element attribute_value_element(const AttributeValue &value) {
    return std::visit(AttributeValueElement{}, value);
}

// saml:Subject: the name ID, and one bearer confirmation for the destination.
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
static xml::Element subject_element(const SubjectInput &subject, const std::string &destination,
                                    const std::string &in_response_to, int64_t now) {
    std::string recipient = subject.confirmation.recipient;
    if (recipient.empty()) {
        recipient = destination;
    }
    xml::Element data = {
        .name = xml::SAML.SubjectConfirmationData,
        .attributes =
            {
                {{"Recipient"}, recipient},
                {{"NotOnOrAfter"}, utc_text(now, subject.confirmation.lifetime_seconds)},
                {{"InResponseTo"}, text_if_not_empty(in_response_to)},
                {{"Address"}, subject.confirmation.address},
            },
    };
    xml::Element confirmation = {
        .name = xml::SAML.SubjectConfirmation,
        .attributes = {{{"Method"}, METHOD_BEARER}},
        .children = {data},
    };
    return {
        .name = xml::SAML.Subject,
        .children = {name_id_element(subject.name_id), confirmation},
    };
}

// One saml:AudienceRestriction with the audiences.
static xml::Element audience_restriction_element(const std::vector<std::string> &audiences) {
    xml::Element restriction = {.name = xml::SAML.AudienceRestriction};
    for (const std::string &audience : audiences) {
        restriction.children.push_back({.name = xml::SAML.Audience, .text = audience});
    }
    return restriction;
}

// saml:Conditions: the times, and the audiences.
static xml::Element conditions_element(const ConditionsInput &conditions, int64_t now) {
    xml::Element element = {
        .name = xml::SAML.Conditions,
        .attributes =
            {
                {{"NotBefore"}, utc_text(now, -conditions.not_before_skew_seconds)},
                {{"NotOnOrAfter"}, utc_text(now, conditions.lifetime_seconds)},
            },
    };
    for (const std::vector<std::string> &audiences : conditions.audiences) {
        element.children.push_back(audience_restriction_element(audiences));
    }
    if (conditions.one_time_use) {
        element.children.push_back({.name = xml::SAML.OneTimeUse});
    }
    if (conditions.proxy_restriction.has_value()) {
        xml::Element proxy = {
            .name = xml::SAML.ProxyRestriction,
            .attributes = {{{"Count"},
                            conditions.proxy_restriction.value().count.transform(number_text)}},
        };
        for (const std::string &audience : conditions.proxy_restriction.value().audiences) {
            proxy.children.push_back({.name = xml::SAML.Audience, .text = audience});
        }
        element.children.push_back(proxy);
    }
    return element;
}

static xml::Element authn_statement_element(const AuthnStatementInput &statement, int64_t now) {
    // The caller gives the time: it has the time that its identity provider gave, and the
    // rules to decide if that time shows a new login. No default is correct, because the
    // present time can tell that an old login is new.
    const std::string &instant = statement.authn_instant;
    if (!parse_utc_time(instant).has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::TIME,
            .message = "authn_instant is not a time in UTC",
        };
    }
    std::string session_index = statement.session_index;
    if (session_index.empty()) {
        session_index = new_id();
    }
    xml::Element element = {
        .name = xml::SAML.AuthnStatement,
        .attributes =
            {
                {{"AuthnInstant"}, instant},
                {{"SessionIndex"}, session_index},
                {{"SessionNotOnOrAfter"},
                 statement.session_lifetime_seconds.transform(
                     [now](int64_t lifetime) { return utc_text(now, lifetime); })},
            },
    };
    // SAML: the locality is before the context.
    if (statement.subject_locality.has_value()) {
        element.children.push_back({
            .name = xml::SAML.SubjectLocality,
            .attributes =
                {
                    {{"Address"}, statement.subject_locality.value().address},
                    {{"DNSName"}, statement.subject_locality.value().dns_name},
                },
        });
    }

    xml::Element context = {.name = xml::SAML.AuthnContext};
    if (statement.context.class_ref.has_value() == statement.context.decl_ref.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::AUTHN_CONTEXT,
            .message = "an authentication context must have a class_ref or a decl_ref, "
                       "and not the two",
        };
    }
    if (statement.context.class_ref.has_value()) {
        context.children.push_back(
            {.name = xml::SAML.AuthnContextClassRef, .text = statement.context.class_ref});
    }
    if (statement.context.decl_ref.has_value()) {
        context.children.push_back(
            {.name = xml::SAML.AuthnContextDeclRef, .text = statement.context.decl_ref});
    }
    for (const std::string &authority : statement.context.authenticating_authorities) {
        context.children.push_back({.name = xml::SAML.AuthenticatingAuthority, .text = authority});
    }
    element.children.push_back(context);
    return element;
}

// One saml:Assertion with the ID `id`.
static xml::Element assertion_element(const AssertionInput &input, const std::string &id,
                                      const std::string &destination,
                                      const std::string &in_response_to,
                                      const CreationContext &context) {
    xml::Element assertion = {
        .name = xml::SAML.Assertion,
        .attributes =
            {
                {{"ID"}, id},
                {{"Version"}, "2.0"},
                {{"IssueInstant"}, utc_text(context.signing.now, 0)},
            },
        .children =
            {
                issuer_element(context),
                subject_element(input.subject, destination, in_response_to, context.signing.now),
                conditions_element(input.conditions, context.signing.now),
            },
    };
    for (const AuthnStatementInput &statement : input.authn_statements) {
        assertion.children.push_back(authn_statement_element(statement, context.signing.now));
    }
    // The attributes, in one statement.
    if (!input.attributes.empty()) {
        xml::Element statement = {.name = xml::SAML.AttributeStatement};
        for (const Attribute &attribute : input.attributes) {
            xml::Element element = {
                .name = xml::SAML.Attribute,
                .attributes =
                    {
                        {{"Name"}, attribute.name},
                        {{"NameFormat"}, attribute.name_format},
                        {{"FriendlyName"}, attribute.friendly_name},
                    },
            };
            for (const AttributeValue &value : attribute.values) {
                element.children.push_back(attribute_value_element(value));
            }
            statement.children.push_back(element);
        }
        assertion.children.push_back(statement);
    }
    return assertion;
}

// The assertion consumer service with HTTP-POST in the metadata of the service provider
// that gets the response: the one with the location `destination`, or the default one if
// `destination` is "".
static std::string
peer_consumer_service(const PeerMetadata &metadata,
                      // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
                      const std::string &destination, const std::string &sp) {
    std::vector<Endpoint> services;
    for (const Endpoint &endpoint : metadata.role.endpoints) {
        if (endpoint.kind == EndpointKind::ASSERTION_CONSUMER_SERVICE &&
            endpoint.binding == Binding::POST) {
            services.push_back(endpoint);
        }
    }
    std::string location;
    if (destination.empty()) {
        std::optional<Endpoint> service = default_endpoint(services);
        if (service.has_value()) {
            location = service.value().location;
        }
    } else {
        for (const Endpoint &endpoint : services) {
            if (endpoint.location == destination) {
                location = endpoint.location;
            }
        }
    }
    if (location.empty()) {
        throw Refusal{
            .reason = ErrorReason::METADATA,
            .detail = MetadataCause::NO_ENDPOINT,
            .message = "the destination is not an assertion consumer service of the entity",
            .data = MetadataErrorData{.cause = MetadataCause::NO_ENDPOINT,
                                      .entity = sp,
                                      .path = metadata.path},
        };
    }
    return location;
}

// True if the public key of `certificate` can transport a key for `transport`. The eIDAS
// form needs an RSA key of 3072 bits at least.
static bool certificate_suits_key_transport(const Certificate &certificate,
                                            KeyTransportAlgorithm transport) {
    switch (transport) {
    case KeyTransportAlgorithm::RSA_OAEP_MGF1P:
        return certificate_has_rsa_key(certificate, MIN_RSA_BITS);
    case KeyTransportAlgorithm::RSA_OAEP_SHA256:
        return certificate_has_rsa_key(certificate, MIN_EIDAS_RSA_BITS);
    case KeyTransportAlgorithm::ECDH_ES:
        return certificate_suits_ecdh(certificate);
    }
    return false;
}

EncodedMessage response_create(const ResponseCreateParams &params, const CreationContext &context) {
    expect_local_role(context.signing.local_entity, Role::IDP);

    // A response with the status "success" has assertions, and a different status has none.
    // A service provider must not get a success with no assertion from a mistake of the
    // caller.
    bool success = params.status.code == STATUS_SUCCESS;
    if (success && params.assertions.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::STATUS,
            .message = "a response with the status success must have assertions",
        };
    }
    if (!success && !params.assertions.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::STATUS,
            .message = "a response with a status that is not success cannot have assertions",
        };
    }
    // Web SSO 4.1.4.2: the set of assertions of a success response has at least one
    // AuthnStatement.
    if (success) {
        bool has_authn_statement = false;
        for (const AssertionInput &input : params.assertions) {
            if (!input.authn_statements.empty()) {
                has_authn_statement = true;
            }
        }
        if (!has_authn_statement) {
            throw Refusal{
                .reason = ErrorReason::INVALID_PARAMS,
                .detail = ErrorDetail::AUTHN_STATEMENT,
                .message = "a success response needs an assertion with an AuthnStatement",
            };
        }
    }

    profiles::check_response_create(params, profiles::for_peer(context.profiles, params.sp),
                                    context.signing.local_entity);

    // The destination must be an assertion consumer service of the metadata of the service
    // provider: the caller cannot send a response to a different URL.
    PeerMetadata metadata = load_peer_metadata(params.sp, context.metadata);
    std::string location = peer_consumer_service(metadata, params.destination, params.sp);

    // What to sign and if to encrypt, from the settings and the metadata.
    // A response with no assertion has no assertion to sign: sign the root with each
    // setting, so that no response is unsigned.
    bool sign_response =
        context.response_signing != ResponseSign::ASSERTIONS || params.assertions.empty();
    // A POST response always signs its assertions: the Web SSO profile requires it.
    bool sign_assertions = true;
    KeyTransportAlgorithm transport = context.response_key_transport;
    Certificate encryption_certificate;
    bool has_encryption_certificate = false;
    bool can_encrypt = false;
    for (const Certificate &certificate : metadata.role.certificates) {
        if (!certificate.for_encryption) {
            continue;
        }
        has_encryption_certificate = true;
        if (!can_encrypt && certificate_suits_key_transport(certificate, transport)) {
            encryption_certificate = certificate;
            can_encrypt = true;
        }
    }
    bool encrypt = context.response_encryption != EncryptAssertions::NEVER;
    if (encrypt && !can_encrypt) {
        // A certificate that the key transport cannot use is not a reason to send the
        // assertion unencrypted: the operator selected the transport explicitly.
        if (has_encryption_certificate ||
            context.response_encryption == EncryptAssertions::REQUIRED) {
            throw Refusal{
                .reason = ErrorReason::METADATA,
                .detail = MetadataCause::NO_CERTIFICATE,
                .message = "the metadata of the entity has no encryption certificate for the "
                           "configured key transport",
                .data = MetadataErrorData{.cause = MetadataCause::NO_CERTIFICATE,
                                          .entity = params.sp,
                                          .path = metadata.path},
            };
        }
        encrypt = false;
    }

    std::string id = new_id();
    std::string issue_instant = utc_text(context.signing.now, 0);
    xml::Element response = {
        .name = xml::SAMLP.Response,
        .attributes =
            {
                {{"ID"}, id},
                {{"Version"}, "2.0"},
                {{"IssueInstant"}, issue_instant},
                {{"Destination"}, location},
                {{"InResponseTo"}, text_if_not_empty(params.in_response_to)},
            },
        .namespaces = MESSAGE_NAMESPACES,
        .children = {issuer_element(context)},
    };
    if (!params.extensions.empty()) {
        response.children.push_back({.name = xml::SAMLP.Extensions,
                                     .caller_content = caller_content_of(params.extensions)});
    }
    response.children.push_back(status_element(params.status));
    std::vector<std::string> assertion_ids;
    for (const AssertionInput &input : params.assertions) {
        std::string assertion_id = new_id();
        assertion_ids.push_back(assertion_id);
        response.children.push_back(
            assertion_element(input, assertion_id, location, params.in_response_to, context));
    }
    xml::Doc document = xml::build_document(response, context.signing.limits);

    // Order of the work: sign each assertion, encrypt it, sign the response.
    if (sign_assertions) {
        for (const std::string &assertion_id : assertion_ids) {
            sign_element(document.get(), assertion_id, context.signing);
        }
    }
    size_t encrypted_count = 0;
    if (encrypt) {
        // The signatures of the assertions cannot be examined after the encryption.
        check_own_message(serialize(document.get()), RootSignature::ALLOW_ABSENT, context.signing);
        for (xml::Node assertion : xml::root_of(document.get()).children(xml::SAML.Assertion)) {
            encrypt_element({
                .element = assertion.raw,
                .wrapper_name = "EncryptedAssertion",
                .certificate = encryption_certificate,
                .data_algorithm = context.response_encryption_algorithm,
                .key_transport = transport,
            });
            encrypted_count++;
        }
    }

    EncodedMessage result = encode_message(
        {
            .document = document.get(),
            .id = id,
            .issue_instant = issue_instant,
            .binding = Binding::POST,
            .destination = location,
            .form_field = "SAMLResponse",
            .sign = sign_response,
        },
        context.signing);
    result.assertion_ids = assertion_ids;
    result.encrypted = encrypted_count > 0;
    return result;
}

// ---- The logout create methods ----

EncodedMessage logout_request_create(const LogoutRequestCreateParams &params,
                                     const CreationContext &context) {
    const profiles::Profile &profile = profiles::for_peer(context.profiles, params.peer);
    if (profiles::logout_needs_session_index(profile, context.signing.local_entity.role) &&
        params.session_indexes.empty()) {
        throw Refusal{
            .reason = ErrorReason::INVALID_PARAMS,
            .detail = ErrorDetail::SESSION_INDEX,
            .message = "a logout request of a session participant needs at least one SessionIndex",
        };
    }
    if (params.binding.has_value()) {
        profiles::check_logout_create(profile, params.binding.value(), profiles::LOGOUT_REQUEST);
    }
    PeerMetadata metadata = load_peer_metadata(params.peer, context.metadata);
    Endpoint service =
        peer_endpoint(metadata, EndpointKind::SINGLE_LOGOUT_SERVICE, params.binding, params.peer);
    profiles::check_logout_create(profile, service.binding, profiles::LOGOUT_REQUEST);
    std::string destination = service.location;

    std::string id = new_id();
    std::string issue_instant = utc_text(context.signing.now, 0);
    xml::Element request = {
        .name = xml::SAMLP.LogoutRequest,
        .attributes =
            {
                {{"ID"}, id},
                {{"Version"}, "2.0"},
                {{"IssueInstant"}, issue_instant},
                {{"Destination"}, destination},
                {{"NotOnOrAfter"}, utc_text(context.signing.now, 300)},
                {{"Reason"}, params.reason},
            },
        .namespaces = MESSAGE_NAMESPACES,
        .children = {issuer_element(context), name_id_element(params.name_id)},
    };
    for (const std::string &session_index : params.session_indexes) {
        request.children.push_back({.name = xml::SAMLP.SessionIndex, .text = session_index});
    }
    xml::Doc document = xml::build_document(request, context.signing.limits);
    return encode_message(
        {
            .document = document.get(),
            .id = id,
            .issue_instant = issue_instant,
            .binding = service.binding,
            .destination = destination,
            .form_field = "SAMLRequest",
            .relay_state = params.relay_state,
            // A logout message is always signed.
            .sign = true,
        },
        context.signing);
}

EncodedMessage logout_response_create(const LogoutResponseCreateParams &params,
                                      const CreationContext &context) {
    const profiles::Profile peer_profile = profiles::for_peer(context.profiles, params.peer);
    if (params.binding.has_value()) {
        profiles::check_logout_create(peer_profile, params.binding.value(),
                                      profiles::LOGOUT_RESPONSE);
    }
    PeerMetadata metadata = load_peer_metadata(params.peer, context.metadata);
    Endpoint service =
        peer_endpoint(metadata, EndpointKind::SINGLE_LOGOUT_SERVICE, params.binding, params.peer);
    profiles::check_logout_create(peer_profile, service.binding, profiles::LOGOUT_RESPONSE);
    // The endpoint can have a different location for responses.
    std::string destination = service.response_location.value_or(service.location);

    std::string id = new_id();
    std::string issue_instant = utc_text(context.signing.now, 0);
    xml::Element response = {
        .name = xml::SAMLP.LogoutResponse,
        .attributes =
            {
                {{"ID"}, id},
                {{"Version"}, "2.0"},
                {{"IssueInstant"}, issue_instant},
                {{"Destination"}, destination},
                {{"InResponseTo"}, params.in_response_to},
            },
        .namespaces = MESSAGE_NAMESPACES,
        .children = {issuer_element(context), status_element(params.status)},
    };
    xml::Doc document = xml::build_document(response, context.signing.limits);
    return encode_message(
        {
            .document = document.get(),
            .id = id,
            .issue_instant = issue_instant,
            .binding = service.binding,
            .destination = destination,
            .form_field = "SAMLResponse",
            .relay_state = params.relay_state,
            // A logout message is always signed.
            .sign = true,
        },
        context.signing);
}
