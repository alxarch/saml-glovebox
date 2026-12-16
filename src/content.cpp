#include "content.hpp"

#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <utility>

#include "algorithms.hpp"
#include "checks.hpp"
#include "limits.hpp"
#include "profiles/profile_rules.hpp"
#include "refusal.hpp"
#include "replay.hpp"
#include "times.hpp"
#include "xml/xml.hpp"

static const char NS_XS[] = "http://www.w3.org/2001/XMLSchema";

// ---- Small helpers: one step of a chain on an attribute value ----
//
//     .attr("NotBefore").transform(trim).transform(expect_utc_text)
//     .attr("Count").transform(trim).transform(expect_whole_number)
//     .attr("ForceAuthn").transform(expect_boolean)

// The time of a text, to the second, as a result gives it. A fraction of a second is
// removed: a caller can parse each time of a result with one format. Throws a Refusal if
// the text is not a time in UTC.
static std::string expect_utc_text(std::string_view text) {
    return utc_seconds_text(expect_unix_seconds(text));
}

// The number that the text is. Throws a Refusal ("malformed") if the text is not a whole
// number of 1 to 9 digits.
static int64_t expect_whole_number(std::string_view text) {
    if (text.empty() || text.size() > 9 ||
        text.find_first_not_of("0123456789") != std::string::npos) {
        throw malformed("number", "an attribute is not a whole number");
    }
    return std::stoll(std::string(text));
}

// The xs:boolean lexical space: "true", "false", "1" and "0", with or without white space
// around the value. Another value is malformed; it is not silently false.
static bool expect_boolean(std::string_view text) {
    std::string_view value = trim(text);
    if (value == "true" || value == "1") {
        return true;
    }
    if (value == "false" || value == "0") {
        return false;
    }
    throw malformed("boolean", "an xs:boolean attribute is not true, false, 1 or 0");
}

// Refuses an attribute of a SAML core element that the process does not read. The JSON
// has no field for it: silently dropping it could change the meaning of the message.
// `allowed` are the unqualified attributes that the schema names and the process uses.
static void expect_attributes(xml::Node element, std::initializer_list<std::string_view> allowed,
                              const char *detail) {
    for (const ElementAttribute &attribute : element.attributes()) {
        const bool unqualified =
            !attribute.namespace_uri.has_value() || attribute.namespace_uri.value().empty();
        bool known = false;
        if (unqualified) {
            for (std::string_view name : allowed) {
                if (attribute.name == name) {
                    known = true;
                }
            }
        }
        if (!known) {
            throw malformed(detail, "an element has an attribute that the process does not read");
        }
    }
}

// The text of the first child element with this name, or nothing if there is none. Each
// child with the name must have only text.
static std::optional<std::string> expect_first_text(xml::Node parent, const xml::Name &name,
                                                    const char *reason) {
    std::optional<xml::Node> child = parent.expect_at_most_one_child(name, reason);
    if (!child.has_value()) {
        return std::nullopt;
    }
    if (name == xml::SAML.Issuer) {
        expect_attributes(child.value(), {"Format"}, reason);
    } else {
        expect_attributes(child.value(), {}, reason);
    }
    return std::string(trim(child.value().expect_text()));
}

// The text of each child with this name, which is an entity ID: not empty and within the
// limit of openrpc.json.
static std::vector<std::string> expect_entity_ids(xml::Node parent, const xml::Name &name,
                                                  const char *reason) {
    std::vector<std::string> ids = parent.expect_texts(name);
    for (const std::string &id : ids) {
        if (id.empty() || id.size() > MAX_ENTITY_ID_BYTES) {
            throw malformed(reason, "an entity ID is empty or too long");
        }
    }
    return ids;
}

// ---- The shapes of SAML data ----

// An element that is not SAML core, in the shape `Element` of the API: its namespace and name, its
// attributes, and its content in document order. Comments and processing instructions are
// not in the result, and the text around a comment is one text. The function calls itself
// for each level: the depth of the document has a limit.
// Converts one element. `json_bytes` is a lower bound of the JSON that the element adds;
// a limit of SIZE_MAX means no early check. The bound is raised before the child objects
// are allocated, so an element that cannot fit in a response is refused early.
static std::optional<CallerElement> convert_element(xml::Node element, size_t &json_bytes,
                                                    size_t limit) {
    if (element.name().namespace_uri == xml::NS_DSIG ||
        element.name().namespace_uri == xml::NS_XENC ||
        element.name().namespace_uri == xml::NS_XENC11 ||
        element.name() == xml::SAML.EncryptedAssertion || element.name() == xml::SAML.EncryptedID ||
        element.name() == xml::SAML.EncryptedAttribute ||
        element.name() == xml::SAMLP.NewEncryptedID) {
        return std::nullopt;
    }
    xml::Name name = element.name();
    json_bytes = json_bytes + name.local_name.size() + name.namespace_uri.size();
    if (json_bytes > limit) {
        throw limit_error("response_too_large", "the Element result is too large");
    }
    CallerElement result = {
        .namespace_uri = std::string(name.namespace_uri),
        .name = std::string(name.local_name),
        .attributes = element.attributes(),
    };
    for (const ElementAttribute &attribute : result.attributes) {
        json_bytes = json_bytes + attribute.name.size() + attribute.value.size() +
                     attribute.namespace_uri.value_or("").size();
    }
    if (json_bytes > limit) {
        throw limit_error("response_too_large", "the Element result is too large");
    }
    // One slot for each direct child element; the content loop can add text too.
    result.children.reserve(element.count());
    for (const xml::NodeContent &item : element.content()) {
        if (item.element.exists()) {
            std::optional<CallerElement> child = convert_element(item.element, json_bytes, limit);
            if (child.has_value()) {
                result.children.push_back(
                    std::make_shared<CallerElement>(std::move(child.value())));
            }
        } else {
            json_bytes = json_bytes + item.text.size();
            if (json_bytes > limit) {
                throw limit_error("response_too_large", "the Element result is too large");
            }
            result.children.push_back(CallerText{.text = item.text});
        }
    }
    return result;
}

std::optional<CallerElement> CallerElement::from_element(xml::Node element) {
    size_t json_bytes = 0;
    return convert_element(element, json_bytes, MAX_RESPONSE_BYTES);
}

// The child elements of `parent` in the shape `Element` of the API.
static std::vector<CallerElement> read_elements(xml::Node parent) {
    std::vector<CallerElement> elements;
    for (xml::Node child : parent.children()) {
        std::optional<CallerElement> element = CallerElement::from_element(child);
        if (element.has_value()) {
            elements.push_back(std::move(element.value()));
        }
    }
    return elements;
}

// The content of the samlp:Extensions child of the root, or nothing if the root has none.
static std::optional<std::vector<CallerElement>> read_extensions(xml::Node root) {
    return root.expect_at_most_one_child(xml::SAMLP.Extensions, "extensions")
        .transform(read_elements);
}

// A saml:NameID in the shape `NameId`.
NameId NameId::from_element(xml::Node element) {
    expect_attributes(element, {"Format", "NameQualifier", "SPNameQualifier", "SPProvidedID"},
                      "name_id");
    NameId name_id = {
        // expect_text() gives all the text of the element. A comment in the text does not cut it.
        .value = std::string(trim(element.expect_text())),
        .format = element.attr("Format").transform(trim).transform(copy_text),
        .name_qualifier = element.attr("NameQualifier").transform(trim).transform(copy_text),
        .sp_name_qualifier = element.attr("SPNameQualifier").transform(trim).transform(copy_text),
        .sp_provided_id = element.attr("SPProvidedID").transform(trim).transform(copy_text),
    };
    if (name_id.value.empty()) {
        throw malformed("name_id", "a name ID has no value");
    }
    return name_id;
}

// The decrypted element of an encrypted element, or nothing if the process did not decrypt
// it. `name` is the name of the decrypted element.
static std::optional<xml::Node> decrypted_child(const VerifiedMessage &message, xml::Node encrypted,
                                                const xml::Name &name) {
    for (xmlNode *element : message.decrypted_elements) {
        if (element == encrypted.raw && encrypted.count(name) == 1) {
            return encrypted.find_child(name);
        }
    }
    return std::nullopt;
}

// The identifier children of an element: NameID, EncryptedID, and BaseID. More than one is
// refused: a reader could take a different one than the one that was examined. A BaseID has
// no shape in the JSON: its abstract type is an extension point, and the derived type is
// not the same for two deployments.
struct Identifier {
    std::optional<NameId> name_id;
    // True if the identifier is an EncryptedID that the process did not decrypt.
    bool not_decrypted = false;
};

// The direct identifier children of `parent`. `detail` is the error detail. A BaseID is
// refused as malformed: the JSON has no field that tells the caller the identifier is of
// another type.
static Identifier identifier_of(const VerifiedMessage &message, xml::Node parent,
                                const char *detail) {
    Identifier result;
    if (parent.count(xml::SAML.NameID) + parent.count(xml::SAML.EncryptedID) +
            parent.count(xml::SAML.BaseID) >
        1) {
        throw malformed(detail, "an element has two name IDs");
    }
    if (parent.count(xml::SAML.BaseID) > 0) {
        throw malformed(detail, "an element has a BaseID");
    }
    for (xml::Node child : parent.children()) {
        if (child.name() == xml::SAML.NameID) {
            result.name_id = NameId::from_element(child);
        } else if (child.name() == xml::SAML.EncryptedID) {
            std::optional<xml::Node> name_id = decrypted_child(message, child, xml::SAML.NameID);
            if (name_id.has_value()) {
                result.name_id = NameId::from_element(name_id.value());
            } else {
                result.not_decrypted = true;
            }
        }
    }
    return result;
}

// The identifier of a saml:Subject. A Subject needs an identifier or a confirmation, and
// its direct children are only the identifiers and confirmations of the SAML schema.
static Identifier subject_identifier(const VerifiedMessage &message, xml::Node subject) {
    if (!subject.exists()) {
        return Identifier{};
    }
    expect_attributes(subject, {}, "subject");
    Identifier result = identifier_of(message, subject, "subject");
    bool confirmation = false;
    for (xml::Node child : subject.children()) {
        if (child.name() == xml::SAML.SubjectConfirmation) {
            confirmation = true;
        } else if (child.name() != xml::SAML.NameID && child.name() != xml::SAML.EncryptedID) {
            throw malformed("subject",
                            "a subject has an element that is not an identifier or confirmation");
        }
    }
    if (subject.count(xml::SAML.NameID) + subject.count(xml::SAML.EncryptedID) == 0 &&
        !confirmation) {
        throw malformed("subject", "a subject has no identifier and no confirmation");
    }
    return result;
}

// One saml:AttributeValue in the shape `AttributeValue`.
static void expect_value_attributes(xml::Node value, bool allow_type) {
    for (const ElementAttribute &attribute : value.attributes()) {
        const bool xsi =
            attribute.namespace_uri.has_value() && attribute.namespace_uri.value() == xml::NS_XSI;
        if (xsi && attribute.name == "nil") {
            continue;
        }
        if (allow_type && xsi && attribute.name == "type") {
            continue;
        }
        throw malformed("attribute_value",
                        "an attribute value has an attribute that the process does not read");
    }
}

AttributeValue attribute_value_from_element(const VerifiedMessage &message, xml::Node value) {
    const std::optional<std::string_view> nil = value.attr(xml::XSI.nil);
    if (nil.has_value() && expect_boolean(nil.value())) {
        expect_value_attributes(value, false);
        return AttributeNil{};
    }

    if (value.count() > 0) {
        // One NameID and no text, as in eduPersonTargetedID.
        std::optional<xml::Node> name_id = value.find_child(xml::SAML.NameID);
        if (value.count() == 1 && name_id.has_value() && trim(value.own_text()).empty()) {
            expect_value_attributes(value, false);
            return AttributeNameId{.name_id = NameId::from_element(name_id.value())};
        }
        std::optional<CallerElement> element = CallerElement::from_element(value);
        if (!element.has_value()) {
            throw internal_error("element", "an attribute value is a security element");
        }
        return AttributeElement{.element = std::move(element.value())};
    }

    std::string text = value.expect_text();
    expect_value_attributes(value, true);
    // xsi:type is a qualified name: a prefix and a name. The prefix is resolved to its
    // namespace with the declarations that are in scope for the value.
    std::optional<std::string_view> type = value.attr(xml::XSI.type);
    bool typed = false;
    TypeName type_name;
    if (type.has_value()) {
        std::string qualified = std::string(trim(type.value()));
        std::string prefix;
        std::string name = qualified;
        size_t colon = qualified.find(':');
        if (colon != std::string::npos) {
            prefix = qualified.substr(0, colon);
            name = qualified.substr(colon + 1);
        }
        // Exclusive canonicalization does not write a namespace declaration that only an
        // attribute value uses, also in the signed element, if the PrefixList does not
        // have the prefix. An attacker could then give the prefix a different namespace,
        // and the signature stays valid. A type with such a prefix is not given: the value
        // is text.
        if (signature_covers_value_prefix(message, value, prefix)) {
            std::optional<std::string> declared = value.namespace_of_prefix(prefix);
            // A value of the type xs:string is plain text.
            if (declared.has_value() && !(declared.value() == NS_XS && name == "string")) {
                type_name = {.namespace_uri = declared.value(), .name = name};
                typed = true;
            }
        }
    }
    if (!typed) {
        return AttributeText{.text = text};
    }
    return AttributeTyped{.type = type_name, .text = text};
}

// A saml:Attribute in the shape `Attribute`.
Attribute Attribute::from_element(const VerifiedMessage &message, xml::Node element) {
    expect_attributes(element, {"Name", "NameFormat", "FriendlyName"}, "attribute");
    Attribute result = {
        .name = element.attr("Name").transform(trim).transform(copy_text).value_or(""),
        .name_format = element.attr("NameFormat").transform(trim).transform(copy_text),
        .friendly_name = element.attr("FriendlyName").transform(trim).transform(copy_text),
    };
    if (result.name.empty()) {
        throw malformed("attribute", "an attribute has no Name");
    }
    for (xml::Node child : element.children()) {
        if (child.name() != xml::SAML.AttributeValue) {
            throw malformed("attribute", "an attribute has an element that is not a value");
        }
        result.values.push_back(attribute_value_from_element(message, child));
    }
    return result;
}

// A saml:Subject. `not_decrypted` counts an encrypted name ID that stays encrypted.
Subject Subject::from_element(const VerifiedMessage &message, xml::Node subject,
                              xml::Node confirmation, int64_t &not_decrypted) {
    Subject result;
    Identifier identifier = subject_identifier(message, subject);
    result.name_id = std::move(identifier.name_id);
    if (identifier.not_decrypted) {
        not_decrypted = not_decrypted + 1;
    }
    // Only the confirmation that passed the checks: an other one was not examined.
    if (confirmation.exists()) {
        expect_attributes(confirmation, {"Method"}, "subject_confirmation");
        for (xml::Node child : confirmation.children()) {
            if (child.name() == xml::SAML.SubjectConfirmationData ||
                child.name() == xml::SAML.BaseID || child.name() == xml::SAML.NameID ||
                child.name() == xml::SAML.EncryptedID) {
                continue;
            }
            throw malformed("subject_confirmation",
                            "a subject confirmation has an element that the process does not "
                            "read");
        }
        SubjectConfirmation entry = {
            .method =
                confirmation.attr("Method").transform(trim).transform(copy_text).value_or("")};
        for (xml::Node data : confirmation.children(xml::SAML.SubjectConfirmationData)) {
            expect_attributes(data,
                              {"Recipient", "NotOnOrAfter", "NotBefore", "InResponseTo", "Address"},
                              "subject_confirmation");
            entry.recipient = data.attr("Recipient").transform(trim).transform(copy_text);
            entry.not_on_or_after =
                data.attr("NotOnOrAfter").transform(trim).transform(expect_utc_text);
            entry.not_before = data.attr("NotBefore").transform(trim).transform(expect_utc_text);
            entry.in_response_to = data.attr("InResponseTo").transform(trim).transform(copy_text);
            entry.address = data.attr("Address").transform(trim).transform(copy_text);
        }
        result.confirmation = entry;
    }
    return result;
}

// A saml:ProxyRestriction in the shape `ProxyRestriction`.
ProxyRestriction ProxyRestriction::from_element(xml::Node proxy) {
    expect_attributes(proxy, {"Count"}, "proxy_restriction");
    for (xml::Node child : proxy.children()) {
        if (child.name() != xml::SAML.Audience) {
            throw malformed("proxy_restriction",
                            "a proxy restriction has an element that is not an audience");
        }
        expect_attributes(child, {}, "proxy_restriction");
    }
    ProxyRestriction result = {
        .count = proxy.attr("Count").transform(trim).transform(expect_whole_number),
        .audiences = expect_entity_ids(proxy, xml::SAML.Audience, "proxy_restriction"),
    };
    return result;
}

// A saml:Conditions in the shape `Conditions`.
Conditions Conditions::from_element(xml::Node conditions) {
    expect_attributes(conditions, {"NotBefore", "NotOnOrAfter"}, "conditions");
    for (xml::Node child : conditions.children()) {
        if (child.name() != xml::SAML.AudienceRestriction && child.name() != xml::SAML.OneTimeUse &&
            child.name() != xml::SAML.ProxyRestriction) {
            throw malformed("conditions", "a condition is not one that the process reads");
        }
    }
    Conditions result = {
        .not_before = conditions.attr("NotBefore").transform(trim).transform(expect_utc_text),
        .not_on_or_after =
            conditions.attr("NotOnOrAfter").transform(trim).transform(expect_utc_text),
        .one_time_use = conditions.expect_at_most_one_child(xml::SAML.OneTimeUse, "conditions")
                            .has_value(),
    };
    for (xml::Node restriction : conditions.children(xml::SAML.AudienceRestriction)) {
        expect_attributes(restriction, {}, "conditions");
        for (xml::Node child : restriction.children()) {
            if (child.name() != xml::SAML.Audience) {
                throw malformed("conditions",
                                "an audience restriction has an element that is not an audience");
            }
            expect_attributes(child, {}, "conditions");
        }
        result.audiences.push_back(
            expect_entity_ids(restriction, xml::SAML.Audience, "conditions"));
    }
    result.proxy_restriction =
        conditions.expect_at_most_one_child(xml::SAML.ProxyRestriction, "conditions")
            .transform(ProxyRestriction::from_element);
    return result;
}

// A saml:AuthnContext in the shape `AuthnContext`.
AuthnContext AuthnContext::from_element(xml::Node context) {
    expect_attributes(context, {}, "authn_context");
    for (xml::Node child : context.children()) {
        if (child.name() == xml::SAML.AuthnContextDecl) {
            throw unsupported("authn_context", "an AuthnContextDecl is not supported");
        }
        if (child.name() != xml::SAML.AuthnContextClassRef &&
            child.name() != xml::SAML.AuthnContextDeclRef &&
            child.name() != xml::SAML.AuthenticatingAuthority) {
            throw malformed("authn_context",
                            "an authentication context has an element that the process does "
                            "not read");
        }
        expect_attributes(child, {}, "authn_context");
    }
    // SAML gives the context one choice: a class reference or a declaration reference.
    // The JSON has a field for each, so a message that has both is refused rather than
    // kept as two alternatives that no peer can order.
    if (context.count(xml::SAML.AuthnContextClassRef) > 0 &&
        context.count(xml::SAML.AuthnContextDeclRef) > 0) {
        throw malformed("authn_context",
                        "an authentication context has a class reference and a declaration "
                        "reference");
    }
    AuthnContext result = {
        .class_ref = expect_first_text(context, xml::SAML.AuthnContextClassRef, "authn_context"),
        .decl_ref = expect_first_text(context, xml::SAML.AuthnContextDeclRef, "authn_context"),
        .authenticating_authorities =
            expect_entity_ids(context, xml::SAML.AuthenticatingAuthority, "authn_context"),
    };
    return result;
}

// A saml:SubjectLocality in the shape `SubjectLocality`.
SubjectLocality SubjectLocality::from_element(xml::Node locality) {
    expect_attributes(locality, {"Address", "DNSName"}, "subject_locality");
    if (locality.count() > 0) {
        throw malformed("subject_locality",
                        "a subject locality has an element that the process does not read");
    }
    SubjectLocality result = {
        .address = locality.attr("Address").transform(trim).transform(copy_text),
        .dns_name = locality.attr("DNSName").transform(trim).transform(copy_text),
    };
    return result;
}

// A saml:AuthnStatement in the shape `AuthnStatement`.
AuthnStatement AuthnStatement::from_element(xml::Node statement) {
    expect_attributes(statement, {"AuthnInstant", "SessionIndex", "SessionNotOnOrAfter"},
                      "authn_statement");
    for (xml::Node child : statement.children()) {
        if (child.name() != xml::SAML.AuthnContext && child.name() != xml::SAML.SubjectLocality) {
            throw malformed("authn_statement",
                            "an authentication statement has an element that the process does "
                            "not read");
        }
    }
    std::optional<std::string> instant =
        statement.attr("AuthnInstant").transform(trim).transform(expect_utc_text);
    if (!instant.has_value()) {
        throw condition_error("time", "an authentication statement has no AuthnInstant");
    }
    AuthnStatement result = {
        .authn_instant = instant.value(),
        .session_index = statement.attr("SessionIndex").transform(trim).transform(copy_text),
        .session_not_on_or_after =
            statement.attr("SessionNotOnOrAfter").transform(trim).transform(expect_utc_text),
        .context = statement.expect_at_most_one_child(xml::SAML.AuthnContext, "authn_statement")
                       .transform(AuthnContext::from_element),
        .subject_locality =
            statement.expect_at_most_one_child(xml::SAML.SubjectLocality, "authn_statement")
                .transform(SubjectLocality::from_element),
    };
    return result;
}

// A saml:Advice.
Advice Advice::from_element(const VerifiedMessage &message, xml::Node advice) {
    expect_attributes(advice, {}, "advice");
    Advice result = {
        .assertion_id_refs = advice.expect_texts(xml::SAML.AssertionIDRef),
        .assertion_uri_refs = advice.expect_texts(xml::SAML.AssertionURIRef),
    };
    for (xml::Node child : advice.children()) {
        // The assertion of this child: the child itself, the decrypted assertion of an
        // encrypted assertion, or xml::MISSING for each other element.
        xml::Node inner = xml::MISSING;
        if (child.name() == xml::SAML.Assertion) {
            inner = child;
        } else if (child.name() == xml::SAML.EncryptedAssertion) {
            inner = decrypted_child(message, child, xml::SAML.Assertion).value_or(xml::MISSING);
            if (!inner.exists()) {
                throw unsupported("advice",
                                  "an encrypted assertion in the advice was not decrypted");
            }
        }
        if (inner.exists()) {
            // An assertion in the advice is covered by the signature of the assertion
            // around it, or by its own verified signature.
            CoveredBy covered_by = CoveredBy::ENCLOSING_ASSERTION;
            if (has_verified_signature(message, inner)) {
                covered_by = CoveredBy::OWN_SIGNATURE;
            }
            // The checks do not examine an assertion in the advice: it has no confirmation.
            result.assertions.push_back(
                Assertion::from_element(message, inner, covered_by, xml::MISSING));
        } else if (child.name() == xml::SAML.AssertionIDRef ||
                   child.name() == xml::SAML.AssertionURIRef) {
            expect_attributes(child, {}, "advice");
        } else {
            std::optional<CallerElement> element = CallerElement::from_element(child);
            if (!element.has_value()) {
                throw unsupported("advice", "an element of the advice has no shape in the JSON");
            }
            result.elements.push_back(std::move(element.value()));
        }
    }
    return result;
}

// True if a refusal about the advice says that a part of it has no shape in the JSON. The
// advice is optional: such a refusal omits the advice, not the assertion (SAML core 2.6.1).
static bool advice_has_no_shape(const Refusal &refusal) {
    return refusal.code == CODE_MALFORMED || refusal.code == CODE_UNSUPPORTED ||
           refusal.code == CODE_CONDITION;
}

// A saml:Assertion in the shape `Assertion`. The function calls itself for an assertion in
// the advice: the depth of the document has a limit.
Assertion Assertion::from_element(const VerifiedMessage &message, xml::Node assertion,
                                  CoveredBy covered_by, xml::Node confirmation) {
    expect_attributes(assertion, {"ID", "Version", "IssueInstant"}, "assertion");
    std::optional<std::string> id = assertion.attr("ID").transform(trim).transform(copy_text);
    std::optional<std::string> issuer = expect_first_text(assertion, xml::SAML.Issuer, "issuer");
    std::optional<std::string> issue_instant =
        assertion.attr("IssueInstant").transform(trim).transform(expect_utc_text);
    if (!id.has_value() || !issuer.has_value() || !issue_instant.has_value()) {
        throw malformed("assertion", "an assertion has no ID, no issuer or no issue time");
    }
    Assertion result = {
        .id = id.value(),
        .issuer = issuer.value(),
        .issue_instant = issue_instant.value(),
        .covered_by = covered_by,
        .encrypted = assertion.parent().name() == xml::SAML.EncryptedAssertion,
    };

    // The struct has one place for the subject, the conditions and the advice.
    assertion.expect_at_most_one_child(xml::SAML.Subject, "assertion");
    assertion.expect_at_most_one_child(xml::SAML.Conditions, "assertion");
    assertion.expect_at_most_one_child(xml::SAML.Advice, "assertion");

    for (xml::Node child : assertion.children()) {
        if (child.name() == xml::SAML.Issuer || child.name() == xml::DSIG.Signature) {
            continue;
        }
        if (child.name() == xml::SAML.Subject) {
            int64_t before = result.not_decrypted;
            result.subject =
                Subject::from_element(message, child, confirmation, result.not_decrypted);
            // A verified assertion is for the local entity: the audience check passed. An
            // identifier of the subject that stays encrypted is a fault of the keys, and a
            // login with no subject would continue with a different identity.
            if (result.not_decrypted > before) {
                throw malformed("subject",
                                "the name ID of the subject is encrypted and no key decrypts it");
            }
        } else if (child.name() == xml::SAML.Conditions) {
            result.conditions = Conditions::from_element(child);
        } else if (child.name() == xml::SAML.AuthnStatement) {
            result.authn_statements.push_back(AuthnStatement::from_element(child));
        } else if (child.name() == xml::SAML.AttributeStatement) {
            expect_attributes(child, {}, "attribute_statement");
            // The attributes of all the attribute statements are one list.
            for (xml::Node item : child.children()) {
                if (item.name() == xml::SAML.Attribute) {
                    result.attributes.push_back(Attribute::from_element(message, item));
                } else if (item.name() == xml::SAML.EncryptedAttribute) {
                    std::optional<xml::Node> decrypted =
                        decrypted_child(message, item, xml::SAML.Attribute);
                    if (decrypted.has_value()) {
                        result.attributes.push_back(
                            Attribute::from_element(message, decrypted.value()));
                    } else {
                        result.not_decrypted = result.not_decrypted + 1;
                    }
                } else {
                    throw malformed(
                        "attribute_statement",
                        "an attribute statement has an element that is not an attribute");
                }
            }
        } else if (child.name() == xml::SAML.Advice) {
            try {
                result.advice = Advice::from_element(message, child);
            } catch (const Refusal &refusal) {
                // SAML core 2.6.1: advice MAY be ignored without affecting the semantics
                // or validity of the assertion. Omit the whole advice when a part of it
                // has no shape in the JSON. A limit or an internal fault is not a gap in
                // the advice and still refuses the message.
                if (!advice_has_no_shape(refusal)) {
                    throw;
                }
            }
        } else {
            // The JSON has no shape for this element. Omitting it would change the
            // meaning of the assertion, so the message is refused.
            if (child.name() == xml::SAML.AuthzDecisionStatement) {
                throw unsupported("assertion", "an assertion has an AuthzDecisionStatement");
            }
            throw malformed("assertion", "an assertion has an element that is not SAML core");
        }
    }
    return result;
}

// A samlp:Status in the shape `Status`.
static std::string status_code_value(xml::Node code) {
    std::optional<std::string> value =
        code.attr("Value").transform(trim).transform(copy_text);
    if (!value.has_value() || value.value().empty()) {
        throw malformed("status", "a status code has no Value");
    }
    return value.value();
}

Status Status::from_element(xml::Node status) {
    expect_attributes(status, {}, "status");
    for (xml::Node child : status.children()) {
        if (child.name() != xml::SAMLP.StatusCode && child.name() != xml::SAMLP.StatusMessage &&
            child.name() != xml::SAMLP.StatusDetail) {
            throw malformed("status", "a status has an element that the process does not read");
        }
    }
    // The status codes are one in the other: the first is the code, the others are the
    // codes in it.
    xml::Node code =
        status.expect_at_most_one_child(xml::SAMLP.StatusCode, "status").value_or(xml::MISSING);
    expect_attributes(code, {"Value"}, "status");
    Status result = {.code = status_code_value(code)};
    for (xml::Node inner =
             code.expect_at_most_one_child(xml::SAMLP.StatusCode, "status").value_or(xml::MISSING);
         inner.exists(); inner = inner.expect_at_most_one_child(xml::SAMLP.StatusCode, "status")
                                     .value_or(xml::MISSING)) {
        expect_attributes(inner, {"Value"}, "status");
        result.sub_codes.push_back(status_code_value(inner));
    }
    std::optional<xml::Node> message =
        status.expect_at_most_one_child(xml::SAMLP.StatusMessage, "status");
    if (message.has_value()) {
        expect_attributes(message.value(), {}, "status");
        result.message = message.value().expect_text();
    }
    std::optional<xml::Node> detail =
        status.expect_at_most_one_child(xml::SAMLP.StatusDetail, "status");
    if (detail.has_value()) {
        expect_attributes(detail.value(), {}, "status");
        std::vector<CallerElement> elements = read_elements(detail.value());
        if (!elements.empty()) {
            result.detail = std::move(elements);
        }
    }
    return result;
}

// The samlp:Status child of the root, or nothing if the root has none.
static std::optional<Status> read_root_status(xml::Node root) {
    return root.expect_at_most_one_child(xml::SAMLP.Status, "status")
        .transform(Status::from_element);
}

// What each verified message has at its end: the signatures, the removed elements and the
// metadata file.
Verification Verification::from_message(const VerifiedMessage &message) {
    Verification result = {
        .signatures = message.signatures,
        .removed = message.removed,
    };
    result.metadata.path = message.metadata.path;
    result.metadata.valid_until = message.metadata.valid_until;
    result.metadata.age_seconds = message.metadata.age_seconds;
    return result;
}

// True if the bytes are correct UTF-8 text. JSON text must be UTF-8.
static bool is_utf8(const std::string &text) {
    size_t i = 0;
    while (i < text.size()) {
        uint8_t first = static_cast<uint8_t>(text[i]);
        // The number of bytes that follow the first byte of a character.
        size_t more = 0;
        if (first < 0x80) {
            more = 0;
        } else if (first >= 0xC2 && first <= 0xDF) {
            more = 1;
        } else if (first >= 0xE0 && first <= 0xEF) {
            more = 2;
        } else if (first >= 0xF0 && first <= 0xF4) {
            more = 3;
        } else {
            return false;
        }
        if (i + more >= text.size()) {
            if (more > 0) {
                return false;
            }
        }
        for (size_t k = 1; k <= more; k++) {
            uint8_t next = static_cast<uint8_t>(text[i + k]);
            if (next < 0x80 || next > 0xBF) {
                return false;
            }
        }
        // The forms that are too long for their character, the surrogates, and the values
        // over the last character of Unicode.
        if (more > 0) {
            uint8_t second = static_cast<uint8_t>(text[i + 1]);
            if ((first == 0xE0 && second < 0xA0) || (first == 0xED && second > 0x9F) ||
                (first == 0xF0 && second < 0x90) || (first == 0xF4 && second > 0x8F)) {
                return false;
            }
        }
        i = i + more + 1;
    }
    return true;
}

// RelayState of the redirect binding, or nothing for a message with none. Text that is
// not UTF-8 cannot be in JSON: it refuses the message.
static std::optional<std::string> read_relay_state(const VerifiedMessage &message) {
    if (!message.redirect.has_value() || !message.redirect.value().has_relay_state) {
        return std::nullopt;
    }
    if (!is_utf8(message.redirect.value().relay_state)) {
        throw malformed("relay_state", "the relay state is not UTF-8 text");
    }
    return message.redirect.value().relay_state;
}

// ---- The content of each message type ----

ResponseFields ResponseFields::from_element(xml::Node root) {
    expect_attributes(root, {"ID", "Version", "IssueInstant", "Destination", "InResponseTo"},
                      "response");
    ResponseFields result = {
        .id = root.attr("ID").transform(trim).transform(copy_text),
        .issuer = expect_first_text(root, xml::SAML.Issuer, "issuer"),
        .issue_instant = root.attr("IssueInstant").transform(trim).transform(expect_utc_text),
        .destination = root.attr("Destination").transform(trim).transform(copy_text),
        .in_response_to = root.attr("InResponseTo").transform(trim).transform(copy_text),
        .status = read_root_status(root),
        .extensions = read_extensions(root),
    };
    return result;
}

VerifiedResponse response_content(const VerifiedMessage &message,
                                  const std::vector<CheckedAssertion> &checked,
                                  const ContentPolicy &policy) {
    xml::Node root = xml::root_of(message.document.get());
    expect_attributes(root, {"ID", "Version", "IssueInstant", "Destination", "InResponseTo"},
                      "response");
    for (xml::Node child : root.children()) {
        if (child.name() == xml::SAML.Issuer) {
            expect_attributes(child, {"Format"}, "issuer");
            continue;
        }
        if (child.name() == xml::DSIG.Signature || child.name() == xml::SAMLP.Extensions ||
            child.name() == xml::SAMLP.Status || child.name() == xml::SAML.Assertion ||
            child.name() == xml::SAML.EncryptedAssertion) {
            continue;
        }
        throw malformed("response", "a response has an element that the process does not read");
    }
    // message.issuer only selected the metadata file. The issuer is in the fields of the
    // root and in each assertion, with the signature that covers it.
    VerifiedResponse result;

    // The fields of a root with no signature can come from an attacker that puts a signed
    // assertion of a different response in its own response. A root whose signature is not
    // valid refused the message. A root with no signature has no fields in this result:
    // the signed assertions are the content.
    if (message.root_signed) {
        result.signed_response = ResponseFields::from_element(root);
    }

    // A response that is not a success gives no assertions.
    // A response that is not a success has no assertions: check_response gives none.
    for (const CheckedAssertion &item : checked) {
        CoveredBy covered_by = CoveredBy::RESPONSE_SIGNATURE;
        if (has_verified_signature(message, item.assertion)) {
            covered_by = CoveredBy::OWN_SIGNATURE;
        }
        Assertion assertion =
            Assertion::from_element(message, item.assertion, covered_by, item.confirmation);
        if (result.replay.size() >= REPLAY_MAX_ENTRIES) {
            throw limit_error("replay_entries", "the response has too many accepted assertions");
        }
        std::optional<std::string> conditions_not_on_or_after;
        if (assertion.conditions.has_value()) {
            conditions_not_on_or_after = assertion.conditions->not_on_or_after;
        }
        std::optional<std::string> confirmation_not_on_or_after;
        if (assertion.subject.has_value() && assertion.subject->confirmation.has_value()) {
            confirmation_not_on_or_after = assertion.subject->confirmation->not_on_or_after;
        }
        ReplayEntry entry = make_replay_entry({
            .issuer = assertion.issuer,
            .assertion_id = assertion.id,
            .conditions_not_on_or_after = conditions_not_on_or_after,
            .confirmation_not_on_or_after = confirmation_not_on_or_after,
            .clock_skew_seconds = policy.clock_skew_seconds,
        });
        // The gate refuses a duplicate key as malformed. Two accepted assertions with the
        // same key are a defect of the message or of the process: stop before the array
        // exists, rather than emit one that the gate must reject.
        for (const ReplayEntry &existing : result.replay) {
            if (existing.replay_key == entry.replay_key) {
                throw internal_error("replay", "two accepted assertions have the same replay key");
            }
        }
        result.replay.push_back(std::move(entry));
        result.assertions.push_back(std::move(assertion));
    }
    result.replay_contract = postgres_replay_contract();

    result.not_decrypted = message.not_decrypted;
    result.verification = Verification::from_message(message);
    return result;
}

// A samlp:NameIDPolicy in the shape `NameIdPolicy`.
NameIdPolicy NameIdPolicy::from_element(xml::Node policy) {
    expect_attributes(policy, {"Format", "SPNameQualifier", "AllowCreate"}, "name_id_policy");
    NameIdPolicy result = {
        .format = policy.attr("Format").transform(trim).transform(copy_text),
        .sp_name_qualifier = policy.attr("SPNameQualifier").transform(trim).transform(copy_text),
        .allow_create = policy.attr("AllowCreate").transform(expect_boolean),
    };
    return result;
}

// A samlp:RequestedAuthnContext in the shape `RequestedAuthnContext`.
RequestedAuthnContext RequestedAuthnContext::from_element(xml::Node context) {
    expect_attributes(context, {"Comparison"}, "requested_authn_context");
    for (xml::Node child : context.children()) {
        if (child.name() != xml::SAML.AuthnContextClassRef &&
            child.name() != xml::SAML.AuthnContextDeclRef) {
            throw malformed("requested_authn_context",
                            "a requested context has an element that the process does not read");
        }
        expect_attributes(child, {}, "requested_authn_context");
    }
    // Nothing if the element has no Comparison. json/encode.cpp gives the SAML default.
    std::optional<std::string_view> word = context.attr("Comparison").transform(trim);
    std::optional<Comparison> comparison = word.and_then(comparison_from_text);
    if (word.has_value() && !comparison.has_value()) {
        throw malformed("comparison", "the comparison of the requested context is not known");
    }
    RequestedAuthnContext result = {
        .comparison = comparison,
        .class_refs = context.expect_texts(xml::SAML.AuthnContextClassRef),
        .decl_refs = context.expect_texts(xml::SAML.AuthnContextDeclRef),
    };
    return result;
}

// A samlp:Scoping in the shape `Scoping`.
Scoping Scoping::from_element(xml::Node scoping) {
    expect_attributes(scoping, {"ProxyCount"}, "scoping");
    for (xml::Node child : scoping.children()) {
        if (child.name() != xml::SAMLP.IDPList && child.name() != xml::SAMLP.RequesterID) {
            throw malformed("scoping", "a scoping has an element that the process does not read");
        }
    }
    Scoping result = {
        .proxy_count = scoping.attr("ProxyCount").transform(trim).transform(expect_whole_number)};
    std::optional<xml::Node> idp_list =
        scoping.expect_at_most_one_child(xml::SAMLP.IDPList, "scoping");
    if (idp_list.has_value()) {
        xml::Node list = idp_list.value();
        expect_attributes(list, {}, "scoping");
        for (xml::Node child : list.children()) {
            if (child.name() != xml::SAMLP.IDPEntry) {
                throw malformed("scoping",
                                "an IDPList has an element that the process does not read");
            }
        }
        for (xml::Node provider : list.children(xml::SAMLP.IDPEntry)) {
            expect_attributes(provider, {"ProviderID", "Name", "Loc"}, "idp_entry");
            if (provider.count() > 0) {
                throw malformed("idp_entry",
                                "an IDPEntry has an element that the process does not read");
            }
            std::optional<std::string> provider_id =
                provider.attr("ProviderID").transform(trim).transform(copy_text);
            if (!provider_id.has_value()) {
                throw malformed("idp_entry", "an IDPEntry has no ProviderID");
            }
            if (provider_id.value().empty() || provider_id.value().size() > MAX_ENTITY_ID_BYTES) {
                throw malformed("idp_entry",
                                "an IDPEntry ProviderID is empty or too long");
            }
            std::optional<std::string> loc =
                provider.attr("Loc").transform(trim).transform(copy_text);
            if (loc.has_value() &&
                (loc.value().empty() || loc.value().size() > MAX_PARAM_TEXT_BYTES)) {
                throw malformed("idp_entry", "an IDPEntry Loc is empty or too long");
            }
            IdpEntry entry = {
                .provider_id = provider_id.value(),
                .name = provider.attr("Name").transform(trim).transform(copy_text),
                .loc = loc,
            };
            result.idp_list.push_back(entry);
        }
    }
    for (xml::Node requester : scoping.children(xml::SAMLP.RequesterID)) {
        expect_attributes(requester, {}, "scoping");
    }
    result.requester_ids = expect_entity_ids(scoping, xml::SAMLP.RequesterID, "scoping");
    return result;
}

// The content of the AuthnRequest element `root`.
AuthnRequestDetails AuthnRequestDetails::from_element(const VerifiedMessage &message,
                                                      xml::Node root) {
    expect_attributes(root,
                      {"ID", "Version", "IssueInstant", "Destination", "ForceAuthn", "IsPassive",
                       "ProtocolBinding", "AssertionConsumerServiceIndex",
                       "AssertionConsumerServiceURL", "AttributeConsumingServiceIndex",
                       "ProviderName"},
                      "authn_request");
    for (xml::Node child : root.children()) {
        if (child.name() == xml::SAML.Issuer) {
            expect_attributes(child, {"Format"}, "issuer");
            continue;
        }
        if (child.name() == xml::DSIG.Signature || child.name() == xml::SAMLP.Extensions ||
            child.name() == xml::SAML.Subject || child.name() == xml::SAMLP.NameIDPolicy ||
            child.name() == xml::SAMLP.RequestedAuthnContext ||
            child.name() == xml::SAMLP.Scoping) {
            continue;
        }
        if (child.name() == xml::SAML.Conditions) {
            throw unsupported("conditions", "an AuthnRequest with Conditions is not supported");
        }
        throw malformed("authn_request",
                        "an AuthnRequest has an element that the process does not read");
    }
    AuthnRequestDetails request = {
        .force_authn = root.attr("ForceAuthn").transform(expect_boolean),
        .is_passive = root.attr("IsPassive").transform(expect_boolean),
        .provider_name = root.attr("ProviderName").transform(trim).transform(copy_text),
        .assertion_consumer_service_index = root.attr("AssertionConsumerServiceIndex")
                                                .transform(trim)
                                                .transform(expect_whole_number),
        .attribute_consuming_service_index = root.attr("AttributeConsumingServiceIndex")
                                                 .transform(trim)
                                                 .transform(expect_whole_number),
        .protocol_binding = root.attr("ProtocolBinding").transform(trim).transform(copy_text),
        .assertion_consumer_service_url =
            root.attr("AssertionConsumerServiceURL").transform(trim).transform(copy_text),
    };

    request.name_id_policy =
        root.expect_at_most_one_child(xml::SAMLP.NameIDPolicy, "name_id_policy")
            .transform(NameIdPolicy::from_element);
    request.requested_authn_context =
        root.expect_at_most_one_child(xml::SAMLP.RequestedAuthnContext, "requested_authn_context")
            .transform(RequestedAuthnContext::from_element);
    request.scoping = root.expect_at_most_one_child(xml::SAMLP.Scoping, "scoping")
                          .transform(Scoping::from_element);
    xml::Node subject =
        root.expect_at_most_one_child(xml::SAML.Subject, "subject").value_or(xml::MISSING);
    // Web SSO 4.1.4.1: the Subject of an AuthnRequest has no SubjectConfirmation. A subject
    // confirmation belongs to a response, not to a request for authentication.
    if (subject.count(xml::SAML.SubjectConfirmation) > 0) {
        throw malformed("subject_confirmation",
                        "an AuthnRequest must not have a SubjectConfirmation");
    }
    Identifier identifier = subject_identifier(message, subject);
    // A signed request has every field of its subject. The JSON cannot read an encrypted
    // identifier that no key decrypts; refuse the subject rather than return the request
    // without the constraint of the requester.
    if (message.root_signed && identifier.not_decrypted) {
        throw malformed("subject",
                        "the name ID of the subject is encrypted and no key decrypts it");
    }
    request.subject_name_id = identifier.name_id;
    return request;
}

DecodedAuthnRequest authn_request_content(const VerifiedMessage &message,
                                          const Endpoint &endpoint) {
    xml::Node root = xml::root_of(message.document.get());
    AuthnRequestDetails details = AuthnRequestDetails::from_element(message, root);
    AuthnRequestFacts facts = {
        .issuer = message.issuer,
        .id = root.attr("ID").transform(trim).transform(copy_text),
        .issue_instant = root.attr("IssueInstant").transform(trim).transform(expect_utc_text),
        .destination = root.attr("Destination").transform(trim).transform(copy_text),
        .extensions = read_extensions(root),
        .relay_state = read_relay_state(message),
        .force_authn = details.force_authn,
        .is_passive = details.is_passive,
        .provider_name = details.provider_name,
        .assertion_consumer_service_index = details.assertion_consumer_service_index,
        .attribute_consuming_service_index = details.attribute_consuming_service_index,
        .name_id_policy = details.name_id_policy,
        .requested_authn_context = details.requested_authn_context,
        .scoping = details.scoping,
        .protocol_binding = details.protocol_binding,
        .assertion_consumer_service_url = details.assertion_consumer_service_url,
    };
    DecodedAuthnRequest result = {
        .response_endpoint = endpoint,
        .verification = Verification::from_message(message),
    };
    // A request with no signature is the usual case. Each shape has only the fields that
    // are safe for it; only the signed shape has an identity field. A verified query
    // signature counts as a signature of the root.
    if (message.root_signed) {
        result.request =
            SignedAuthnRequest{.facts = facts, .subject_name_id = details.subject_name_id};
    } else {
        result.request = UnsignedAuthnRequest{.facts = facts};
    }
    return result;
}

// The content of the LogoutRequest element `root`.
LogoutRequestDetails LogoutRequestDetails::from_element(const VerifiedMessage &message,
                                                        xml::Node root,
                                                        const ContentPolicy &policy) {
    for (xml::Node child : root.children()) {
        if (child.name() == xml::SAML.Issuer) {
            expect_attributes(child, {"Format"}, "issuer");
            continue;
        }
        if (child.name() == xml::DSIG.Signature || child.name() == xml::SAMLP.Extensions ||
            child.name() == xml::SAML.NameID || child.name() == xml::SAML.EncryptedID ||
            child.name() == xml::SAML.BaseID || child.name() == xml::SAMLP.SessionIndex) {
            if (child.name() == xml::SAMLP.SessionIndex) {
                expect_attributes(child, {}, "logout_request");
            }
            continue;
        }
        throw malformed("logout_request",
                        "a LogoutRequest has an element that the process does not read");
    }
    Identifier identifier = identifier_of(message, root, "name_id");
    // A logout request with no name ID that the process can read cannot be done.
    if (!identifier.name_id.has_value()) {
        throw malformed("name_id", "the logout request has no name ID that the process can read");
    }
    LogoutRequestDetails request = {
        .name_id = identifier.name_id.value(),
        .session_indexes = root.expect_texts(xml::SAMLP.SessionIndex),
        .reason = root.attr("Reason").transform(trim).transform(copy_text),
        .not_on_or_after = root.attr("NotOnOrAfter").transform(trim).transform(expect_utc_text),
    };
    Role requester = policy.local_role == Role::IDP ? Role::SP : Role::IDP;
    const profiles::Profile &profile = profiles::for_peer(policy.profiles, message.issuer);
    if (profiles::logout_needs_session_index(profile, requester) &&
        request.session_indexes.empty()) {
        throw malformed(
            "session_index",
            "a logout request of a session participant needs at least one SessionIndex");
    }
    return request;
}

// The fields that a LogoutRequest and a LogoutResponse both have.
static LogoutFields logout_fields(const VerifiedMessage &message, xml::Node root) {
    if (root.name() == xml::SAMLP.LogoutRequest) {
        expect_attributes(
            root, {"ID", "Version", "IssueInstant", "Destination", "NotOnOrAfter", "Reason"},
            "logout_request");
    } else {
        expect_attributes(root, {"ID", "Version", "IssueInstant", "Destination", "InResponseTo"},
                          "logout_response");
    }
    LogoutFields fields = {
        .id = root.attr("ID").transform(trim).transform(copy_text),
        .issue_instant = root.attr("IssueInstant").transform(trim).transform(expect_utc_text),
        .issuer = message.issuer,
        .destination = root.attr("Destination").transform(trim).transform(copy_text),
        .extensions = read_extensions(root),
        .relay_state = read_relay_state(message),
    };
    return fields;
}

VerifiedLogoutRequest logout_request_content(const VerifiedMessage &message,
                                             const ContentPolicy &policy) {
    xml::Node root = xml::root_of(message.document.get());
    VerifiedLogoutRequest result = {
        .fields = logout_fields(message, root),
        .request = LogoutRequestDetails::from_element(message, root, policy),
        .verification = Verification::from_message(message),
    };
    return result;
}

VerifiedLogoutResponse logout_response_content(const VerifiedMessage &message) {
    xml::Node root = xml::root_of(message.document.get());
    for (xml::Node child : root.children()) {
        if (child.name() == xml::SAML.Issuer) {
            expect_attributes(child, {"Format"}, "issuer");
            continue;
        }
        if (child.name() == xml::DSIG.Signature || child.name() == xml::SAMLP.Extensions ||
            child.name() == xml::SAMLP.Status) {
            continue;
        }
        throw malformed("logout_response",
                        "a LogoutResponse has an element that the process does not read");
    }
    // check_logout refused a response with no status.
    std::optional<Status> status = read_root_status(root);
    if (!status.has_value()) {
        throw internal_error("status", "a checked logout response has no status");
    }
    VerifiedLogoutResponse result = {
        .fields = logout_fields(message, root),
        .in_response_to = root.attr("InResponseTo").transform(trim).transform(copy_text),
        .status = status.value(),
        .verification = Verification::from_message(message),
    };
    return result;
}
