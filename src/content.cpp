#include "content.hpp"

#include <cstdint>
#include <string>
#include <utility>

#include "algorithms.hpp"
#include "checks.hpp"
#include "descriptor_forms.hpp"
#include "limits.hpp"
#include "process.hpp"
#include "profile_rules.hpp"
#include "refusal.hpp"
#include "times.hpp"
#include "xml/parts.hpp"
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

// The text of the first child element with this name, or nothing if there is none. Each
// child with the name must have only text.
static std::optional<std::string> expect_first_text(xml::Node parent, const xml::Name &name,
                                                    const char *reason) {
    std::optional<xml::Node> child = parent.expect_at_most_one_child(name, reason);
    if (!child.has_value()) {
        return std::nullopt;
    }
    return std::string(trim(child.value().expect_text()));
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

// One saml:AttributeValue in the shape `AttributeValue`.
AttributeValue attribute_value_from_element(const VerifiedMessage &message, xml::Node value) {
    const std::optional<std::string_view> nil = value.attr(xml::XSI.nil);
    if (nil.has_value() && expect_boolean(nil.value())) {
        return AttributeNil{};
    }

    if (value.count() > 0) {
        // One NameID and no text, as in eduPersonTargetedID.
        std::optional<xml::Node> name_id = value.find_child(xml::SAML.NameID);
        if (value.count() == 1 && name_id.has_value() && trim(value.own_text()).empty()) {
            return AttributeNameId{.name_id = NameId::from_element(name_id.value())};
        }
        std::optional<CallerElement> element = CallerElement::from_element(value);
        if (!element.has_value()) {
            throw internal_error("element", "an attribute value is a security element");
        }
        return AttributeElement{.element = std::move(element.value())};
    }

    std::string text = value.expect_text();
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
    Attribute result = {
        .name = element.attr("Name").transform(trim).transform(copy_text).value_or(""),
        .name_format = element.attr("NameFormat").transform(trim).transform(copy_text),
        .friendly_name = element.attr("FriendlyName").transform(trim).transform(copy_text),
    };
    if (result.name.empty()) {
        throw malformed("attribute", "an attribute has no Name");
    }
    for (xml::Node value : element.children(xml::SAML.AttributeValue)) {
        result.values.push_back(attribute_value_from_element(message, value));
    }
    return result;
}

// A saml:Subject. `not_decrypted` counts an encrypted name ID that stays encrypted.
Subject Subject::from_element(const VerifiedMessage &message, xml::Node subject,
                              xml::Node confirmation, int64_t &not_decrypted) {
    Subject result;
    // One subject has one identifier. With two, a reader could take a different one than
    // the one that was examined.
    if (subject.count(xml::SAML.NameID) + subject.count(xml::SAML.EncryptedID) +
            subject.count(xml::SAML.BaseID) >
        1) {
        throw malformed("subject", "a subject has two name IDs");
    }
    for (xml::Node child : subject.children()) {
        if (child.name() == xml::SAML.NameID) {
            result.name_id = NameId::from_element(child);
        } else if (child.name() == xml::SAML.EncryptedID) {
            std::optional<xml::Node> name_id = decrypted_child(message, child, xml::SAML.NameID);
            if (name_id.has_value()) {
                result.name_id = NameId::from_element(name_id.value());
            } else {
                not_decrypted = not_decrypted + 1;
            }
        }
    }
    // Only the confirmation that passed the checks: an other one was not examined.
    if (confirmation.exists()) {
        SubjectConfirmation entry = {
            .method =
                confirmation.attr("Method").transform(trim).transform(copy_text).value_or("")};
        for (xml::Node data : confirmation.children(xml::SAML.SubjectConfirmationData)) {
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
    ProxyRestriction result = {
        .count = proxy.attr("Count").transform(trim).transform(expect_whole_number),
        .audiences = proxy.expect_texts(xml::SAML.Audience),
    };
    return result;
}

// A saml:Conditions in the shape `Conditions`.
Conditions Conditions::from_element(xml::Node conditions) {
    Conditions result = {
        .not_before = conditions.attr("NotBefore").transform(trim).transform(expect_utc_text),
        .not_on_or_after =
            conditions.attr("NotOnOrAfter").transform(trim).transform(expect_utc_text),
        .one_time_use = conditions.count(xml::SAML.OneTimeUse) > 0,
    };
    for (xml::Node restriction : conditions.children(xml::SAML.AudienceRestriction)) {
        result.audiences.push_back(restriction.expect_texts(xml::SAML.Audience));
    }
    result.proxy_restriction =
        conditions.find_child(xml::SAML.ProxyRestriction).transform(ProxyRestriction::from_element);
    return result;
}

// A saml:AuthnContext in the shape `AuthnContext`.
AuthnContext AuthnContext::from_element(xml::Node context) {
    AuthnContext result = {
        .class_ref = expect_first_text(context, xml::SAML.AuthnContextClassRef, "authn_context"),
        .decl_ref = expect_first_text(context, xml::SAML.AuthnContextDeclRef, "authn_context"),
        .authenticating_authorities = context.expect_texts(xml::SAML.AuthenticatingAuthority),
    };
    return result;
}

// A saml:SubjectLocality in the shape `SubjectLocality`.
SubjectLocality SubjectLocality::from_element(xml::Node locality) {
    SubjectLocality result = {
        .address = locality.attr("Address").transform(trim).transform(copy_text),
        .dns_name = locality.attr("DNSName").transform(trim).transform(copy_text),
    };
    return result;
}

// A saml:AuthnStatement in the shape `AuthnStatement`.
AuthnStatement AuthnStatement::from_element(xml::Node statement) {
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
        .context =
            statement.find_child(xml::SAML.AuthnContext).transform(AuthnContext::from_element),
        .subject_locality = statement.find_child(xml::SAML.SubjectLocality)
                                .transform(SubjectLocality::from_element),
    };
    return result;
}

// A saml:Advice.
Advice Advice::from_element(const VerifiedMessage &message, xml::Node advice) {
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
            // An encrypted assertion that stays encrypted is not in the result.
            inner = decrypted_child(message, child, xml::SAML.Assertion).value_or(xml::MISSING);
            if (!inner.exists()) {
                continue;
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
        } else if (child.name() != xml::SAML.AssertionIDRef &&
                   child.name() != xml::SAML.AssertionURIRef) {
            std::optional<CallerElement> element = CallerElement::from_element(child);
            if (element.has_value()) {
                result.elements.push_back(std::move(element.value()));
            }
        }
    }
    return result;
}

// A saml:Assertion in the shape `Assertion`. The function calls itself for an assertion in
// the advice: the depth of the document has a limit.
Assertion Assertion::from_element(const VerifiedMessage &message, xml::Node assertion,
                                  CoveredBy covered_by, xml::Node confirmation) {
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
            // The struct has no BaseID: the caller must know that the identifier is not in
            // the result.
            if (child.count(xml::SAML.BaseID) > 0) {
                result.dropped.push_back("BaseID");
            }
        } else if (child.name() == xml::SAML.Conditions) {
            result.conditions = Conditions::from_element(child);
        } else if (child.name() == xml::SAML.AuthnStatement) {
            result.authn_statements.push_back(AuthnStatement::from_element(child));
        } else if (child.name() == xml::SAML.AttributeStatement) {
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
                }
            }
        } else if (child.name() == xml::SAML.Advice) {
            result.advice = Advice::from_element(message, child);
        } else {
            // An element that the struct cannot hold, for example an authorization
            // decision statement. The caller must know that the result is not all the
            // assertion.
            result.dropped.push_back(child.local_name());
        }
    }
    return result;
}

// A samlp:Status in the shape `Status`.
Status Status::from_element(xml::Node status) {
    // The status codes are one in the other: the first is the code, the others are the
    // codes in it.
    xml::Node code =
        status.expect_at_most_one_child(xml::SAMLP.StatusCode, "status").value_or(xml::MISSING);
    Status result = {.code = code.attr("Value").transform(trim).transform(copy_text).value_or("")};
    for (xml::Node inner =
             code.expect_at_most_one_child(xml::SAMLP.StatusCode, "status").value_or(xml::MISSING);
         inner.exists(); inner = inner.expect_at_most_one_child(xml::SAMLP.StatusCode, "status")
                                     .value_or(xml::MISSING)) {
        result.sub_codes.push_back(
            inner.attr("Value").transform(trim).transform(copy_text).value_or(""));
    }
    std::optional<xml::Node> message =
        status.expect_at_most_one_child(xml::SAMLP.StatusMessage, "status");
    if (message.has_value()) {
        result.message = message.value().expect_text();
    }
    result.detail =
        status.expect_at_most_one_child(xml::SAMLP.StatusDetail, "status").transform(read_elements);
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
                                  const std::vector<CheckedAssertion> &checked) {
    xml::Node root = xml::root_of(message.document.get());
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
        result.assertions.push_back(
            Assertion::from_element(message, item.assertion, covered_by, item.confirmation));
    }

    result.not_decrypted = message.not_decrypted;
    result.verification = Verification::from_message(message);
    return result;
}

// A samlp:NameIDPolicy in the shape `NameIdPolicy`.
NameIdPolicy NameIdPolicy::from_element(xml::Node policy) {
    NameIdPolicy result = {
        .format = policy.attr("Format").transform(trim).transform(copy_text),
        .sp_name_qualifier = policy.attr("SPNameQualifier").transform(trim).transform(copy_text),
        .allow_create = policy.attr("AllowCreate").transform(expect_boolean),
    };
    return result;
}

// A samlp:RequestedAuthnContext in the shape `RequestedAuthnContext`.
RequestedAuthnContext RequestedAuthnContext::from_element(xml::Node context) {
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
    Scoping result = {
        .proxy_count = scoping.attr("ProxyCount").transform(trim).transform(expect_whole_number)};
    for (xml::Node list : scoping.children(xml::SAMLP.IDPList)) {
        for (xml::Node provider : list.children(xml::SAMLP.IDPEntry)) {
            std::optional<std::string> provider_id =
                provider.attr("ProviderID").transform(trim).transform(copy_text);
            if (!provider_id.has_value()) {
                throw malformed("idp_entry", "an IDPEntry has no ProviderID");
            }
            IdpEntry entry = {
                .provider_id = provider_id.value(),
                .name = provider.attr("Name").transform(trim).transform(copy_text),
                .loc = provider.attr("Loc").transform(trim).transform(copy_text),
            };
            result.idp_list.push_back(entry);
        }
    }
    result.requester_ids = scoping.expect_texts(xml::SAMLP.RequesterID);
    return result;
}

// The content of the AuthnRequest element `root`.
AuthnRequestDetails AuthnRequestDetails::from_element(xml::Node root) {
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
    // Web SSO 4.1.4.1: the Subject of an AuthnRequest is only a name identifier. A subject
    // confirmation belongs to a response, not to a request for authentication.
    if (subject.count(xml::SAML.SubjectConfirmation) > 0) {
        throw malformed("subject_confirmation",
                        "an AuthnRequest must not have a SubjectConfirmation");
    }
    request.subject_name_id = subject.expect_at_most_one_child(xml::SAML.NameID, "name_id")
                                  .transform(NameId::from_element);
    return request;
}

DecodedAuthnRequest authn_request_content(const VerifiedMessage &message,
                                          const Endpoint &endpoint) {
    xml::Node root = xml::root_of(message.document.get());
    AuthnRequestDetails details = AuthnRequestDetails::from_element(root);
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
                                                        xml::Node root) {
    if (root.count(xml::SAML.NameID) + root.count(xml::SAML.EncryptedID) > 1) {
        throw malformed("name_id", "the logout request has two name IDs");
    }
    std::optional<xml::Node> name_id;
    for (xml::Node child : root.children()) {
        if (child.name() == xml::SAML.NameID) {
            name_id = child;
        } else if (child.name() == xml::SAML.EncryptedID) {
            name_id = decrypted_child(message, child, xml::SAML.NameID);
        }
    }
    // A logout request with no name ID that the process can read cannot be done.
    if (!name_id.has_value()) {
        throw malformed("name_id", "the logout request has no name ID that the process can read");
    }
    LogoutRequestDetails request = {
        .name_id = NameId::from_element(name_id.value()),
        .session_indexes = root.expect_texts(xml::SAMLP.SessionIndex),
        .reason = root.attr("Reason").transform(trim).transform(copy_text),
        .not_on_or_after = root.attr("NotOnOrAfter").transform(trim).transform(expect_utc_text),
    };
    const ProcessState &state = process_state();
    Role requester = state.entity.role == Role::IDP ? Role::SP : Role::IDP;
    const profiles::Profile &profile = profiles::for_peer(state.settings.profile, message.issuer);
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

VerifiedLogoutRequest logout_request_content(const VerifiedMessage &message) {
    xml::Node root = xml::root_of(message.document.get());
    VerifiedLogoutRequest result = {
        .fields = logout_fields(message, root),
        .request = LogoutRequestDetails::from_element(message, root),
        .verification = Verification::from_message(message),
    };
    return result;
}

VerifiedLogoutResponse logout_response_content(const VerifiedMessage &message) {
    xml::Node root = xml::root_of(message.document.get());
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

// ---- The description of a metadata document ----
//
// The description has the names and the forms of the descriptor (descriptor_model.hpp).
// A metadata file that the verification accepts must also give a description: the
// functions below refuse nothing. The rules for each value (SPECIFICATION.md, section 9.8):
// - A text has no white space at its start and its end.
// - A value that does not have its form in descriptor.schema.json is not in the result.
//   descriptor_forms.hpp has the forms, which the decoder of the descriptor also uses.
// - An object that then does not have a necessary member is not in the result.
// - A list with no item is not in the result. An item after the maximum of a list is not
//   in it, and an item that is equal to an earlier item of a list of unique items is not
//   in it.

// The binding of idpdisc:DiscoveryResponse.
static const char DISCOVERY_BINDING[] =
    "urn:oasis:names:tc:SAML:profiles:SSO:idp-discovery-protocol";

// The limits of extension elements: SPECIFICATION.md, section 13.1.4.
static const int64_t MAX_EXTENSION_LEVELS = 4;
static const size_t MAX_EXTENSION_CHILDREN = 32;
static const size_t MAX_EXTENSION_ATTRIBUTES = 16;
static const size_t MAX_EXTENSION_ELEMENTS = 256;

// The definition `text` of the descriptor: 1 to 2048 characters. Nothing if the text does
// not have that form.
static std::optional<std::string> text_value(std::string_view text) {
    if (text.empty() || !is_xml_text_within(text, 2048) || !is_text(text)) {
        return std::nullopt;
    }
    return std::string(text);
}

// The definition `uri`: an absolute URI of 2048 characters at most.
static std::optional<std::string> uri_value(std::string_view text) {
    if (!is_xml_text_within(text, 2048) || !is_uri(text)) {
        return std::nullopt;
    }
    return std::string(text);
}

// The definition `http_url`: an http or https URL of 2048 characters at most.
static std::optional<std::string> http_url_value(std::string_view text) {
    if (!is_xml_text_within(text, 2048) || !is_http_url(text)) {
        return std::nullopt;
    }
    return std::string(text);
}

// The definition `lang`: a language tag. It is never "".
static std::optional<std::string> lang_value(std::string_view text) {
    if (!is_xml_text_within(text, 64) || !is_lang(text)) {
        return std::nullopt;
    }
    return std::string(text);
}

// A token of `maximum` characters at most: text with no white space.
static bool is_token_within(std::string_view text, size_t maximum) {
    return is_xml_text_within(text, maximum) && is_token(text);
}

// The xs:boolean lexical space: "true", "false", "1" and "0", with or without white space
// around the value. Nothing for another value.
static std::optional<bool> boolean_value(std::string_view text) {
    std::string_view value = trim(text);
    if (value == "true" || value == "1") {
        return true;
    }
    if (value == "false" || value == "0") {
        return false;
    }
    return std::nullopt;
}

// A whole number of `minimum` to `maximum`, with or without white space around it.
static std::optional<int64_t> number_in_range(std::string_view text, int64_t minimum,
                                              int64_t maximum) {
    std::string_view value = trim(text);
    if (value.empty() || value.size() > 9 ||
        value.find_first_not_of("0123456789") != std::string::npos) {
        return std::nullopt;
    }
    int64_t number = std::stoll(std::string(value));
    if (number < minimum || number > maximum) {
        return std::nullopt;
    }
    return number;
}

// An index of an indexed endpoint or service: xs:unsignedShort, 0 to 65535.
static std::optional<int64_t> index_value(std::string_view text) {
    return number_in_range(text, 0, 65535);
}

// MinKeySize or MaxKeySize of alg:SigningMethod: 256 to 16384 bits.
static std::optional<int64_t> key_bits_value(std::string_view text) {
    return number_in_range(text, 256, 16384);
}

// The text that is directly in the element, with no white space at its start and its end.
// The text of a child element is not in it.
static std::string own_trimmed_text(xml::Node element) {
    return std::string(trim(element.own_text()));
}

// Adds `text` to `list` if the list does not have it and has less than `maximum` items.
static void add_unique(std::vector<std::string> &list, const std::string &text, size_t maximum) {
    if (list.size() >= maximum) {
        return;
    }
    for (const std::string &item : list) {
        if (item == text) {
            return;
        }
    }
    list.push_back(text);
}

// The text and the xml:lang of an element. Nothing if one of the two does not have its
// form: so a text with no xml:lang is not in the result.
static std::optional<LocalizedText> localized_text(xml::Node element) {
    std::optional<std::string> lang = element.attr(xml::XML.lang).and_then(lang_value);
    std::optional<std::string> text = text_value(own_trimmed_text(element));
    if (!lang.has_value() || !text.has_value()) {
        return std::nullopt;
    }
    LocalizedText result = {.lang = lang.value(), .text = text.value()};
    return result;
}

// The URL and the xml:lang of an element. Nothing if one of the two does not have its form.
static std::optional<LocalizedUrl> localized_url(xml::Node element) {
    std::optional<std::string> lang = element.attr(xml::XML.lang).and_then(lang_value);
    std::optional<std::string> url = http_url_value(own_trimmed_text(element));
    if (!lang.has_value() || !url.has_value()) {
        return std::nullopt;
    }
    LocalizedUrl result = {.lang = lang.value(), .url = url.value()};
    return result;
}

// The localized texts of the children with this name: 32 at most.
static std::vector<LocalizedText> localized_texts(xml::Node parent, const xml::Name &name) {
    std::vector<LocalizedText> texts;
    for (xml::Node child : parent.children(name)) {
        std::optional<LocalizedText> text = localized_text(child);
        if (text.has_value() && texts.size() < 32) {
            texts.push_back(text.value());
        }
    }
    return texts;
}

// The localized URLs of the children with this name: 32 at most.
static std::vector<LocalizedUrl> localized_urls(xml::Node parent, const xml::Name &name) {
    std::vector<LocalizedUrl> urls;
    for (xml::Node child : parent.children(name)) {
        std::optional<LocalizedUrl> url = localized_url(child);
        if (url.has_value() && urls.size() < 32) {
            urls.push_back(url.value());
        }
    }
    return urls;
}

// ---- Attributes ----

// A saml:AttributeValue: text with no xsi:type, or with the xsi:type xs:string or
// xs:anyURI. Nothing for a value with a child element, with xsi:nil, or with another type.
static std::optional<DescriptorAttributeValue> describe_attribute_value(xml::Node element) {
    xml::ElementParts parts = xml::element_parts(element);
    if (!parts.elements.empty() || element.attr(xml::XSI.nil).has_value()) {
        return std::nullopt;
    }
    std::string text(trim(parts.text));
    if (!is_xml_text_within(text, 4096) || !is_text(text)) {
        return std::nullopt;
    }
    std::optional<std::string_view> type = element.attr(xml::XSI.type);
    if (!type.has_value()) {
        return TextValue{.text = text};
    }
    std::string qname(trim(type.value()));
    std::string prefix;
    std::string local = qname;
    size_t colon = qname.find(':');
    if (colon != std::string::npos) {
        prefix = qname.substr(0, colon);
        local = qname.substr(colon + 1);
    }
    std::optional<std::string> uri = xml::prefix_namespace(element, prefix);
    std::optional<XsiType> xsi_type = xsi_type_from_name(local);
    if (uri != NS_XS || !xsi_type.has_value()) {
        return std::nullopt;
    }
    return TypedTextValue{
        .xsi_type = {.namespace_uri = XsiNamespace::XML_SCHEMA, .name = xsi_type.value()},
        .text = text,
    };
}

// The saml:AttributeValue children of an element: 64 at most.
static std::vector<DescriptorAttributeValue> describe_attribute_values(xml::Node element) {
    std::vector<DescriptorAttributeValue> values;
    for (xml::Node child : element.children(xml::SAML.AttributeValue)) {
        std::optional<DescriptorAttributeValue> value = describe_attribute_value(child);
        if (value.has_value() && values.size() < 64) {
            values.push_back(value.value());
        }
    }
    return values;
}

// A saml:Attribute. Nothing if it has no Name of the form `text`.
static std::optional<DescriptorAttribute> describe_attribute(xml::Node element) {
    std::optional<std::string> name = element.attr("Name").transform(trim).and_then(text_value);
    if (!name.has_value()) {
        return std::nullopt;
    }
    DescriptorAttribute attribute = {
        .name = name.value(),
        .name_format = element.attr("NameFormat").transform(trim).and_then(uri_value),
        .friendly_name = element.attr("FriendlyName").transform(trim).and_then(text_value),
        .values = describe_attribute_values(element),
    };
    return attribute;
}

// The saml:Attribute children of `parent` that have a value: 64 at most. An item of
// entity_attributes needs a value.
static std::vector<DescriptorAttribute> describe_entity_attributes(xml::Node parent) {
    std::vector<DescriptorAttribute> attributes;
    for (xml::Node child : parent.children(xml::SAML.Attribute)) {
        std::optional<DescriptorAttribute> attribute = describe_attribute(child);
        if (!attribute.has_value() || attributes.size() >= 64) {
            continue;
        }
        if (attribute.value().values.empty()) {
            continue;
        }
        attributes.push_back(attribute.value());
    }
    return attributes;
}

// The saml:Attribute children of an identity provider: 64 at most. The values are
// optional.
static std::vector<AttributeDeclaration> describe_attribute_declarations(xml::Node parent) {
    std::vector<AttributeDeclaration> attributes;
    for (xml::Node child : parent.children(xml::SAML.Attribute)) {
        std::optional<DescriptorAttribute> attribute = describe_attribute(child);
        if (!attribute.has_value() || attributes.size() >= 64) {
            continue;
        }
        AttributeDeclaration declaration = {
            .name = attribute.value().name,
            .name_format = attribute.value().name_format,
            .friendly_name = attribute.value().friendly_name,
        };
        if (!attribute.value().values.empty()) {
            declaration.values = attribute.value().values;
        }
        attributes.push_back(declaration);
    }
    return attributes;
}

// An md:RequestedAttribute. Nothing if it has no Name of the form `text`, or if its
// isRequired is not a boolean. An element with no isRequired has false, the default of
// the XML schema.
static std::optional<RequestedAttribute> describe_requested_attribute(xml::Node element) {
    std::optional<std::string> name = element.attr("Name").transform(trim).and_then(text_value);
    std::optional<bool> is_required = false;
    std::optional<std::string_view> required_text = element.attr("isRequired");
    if (required_text.has_value()) {
        is_required = boolean_value(required_text.value());
    }
    if (!name.has_value() || !is_required.has_value()) {
        return std::nullopt;
    }
    RequestedAttribute attribute = {
        .name = name.value(),
        .name_format = element.attr("NameFormat").transform(trim).and_then(uri_value),
        .friendly_name = element.attr("FriendlyName").transform(trim).and_then(text_value),
        .is_required = is_required.value(),
    };
    std::vector<DescriptorAttributeValue> values = describe_attribute_values(element);
    if (!values.empty()) {
        attribute.values = values;
    }
    return attribute;
}

// ---- Endpoints and services ----

// The isDefault attribute of an indexed item: nothing if the element has none. A value
// that is not a boolean gives the error: the caller leaves the item out.
struct DefaultFlag {
    std::optional<bool> is_default;
    bool correct = true;
};

static DefaultFlag default_flag(xml::Node element) {
    std::optional<std::string_view> text = element.attr("isDefault");
    if (!text.has_value()) {
        return {};
    }
    std::optional<bool> value = boolean_value(text.value());
    DefaultFlag flag = {.is_default = value, .correct = value.has_value()};
    return flag;
}

// The index in `indexes` at the default position of `defaults` (SAML Metadata 2.2.3, with
// default_position of descriptor.hpp). `indexes` is not empty.
static int64_t default_index(const std::vector<int64_t> &indexes,
                             const std::vector<std::optional<bool>> &defaults) {
    return indexes[default_position(defaults).value_or(0)];
}

// The assertion consumer services of the process: the endpoints of the kind with the
// binding HTTP-POST. An endpoint with no index is not in the list: the model needs one.
static AssertionConsumerServices describe_assertion_consumer_services(const RoleDescriptor &role) {
    AssertionConsumerServices services;
    std::vector<int64_t> indexes;
    std::vector<std::optional<bool>> defaults;
    for (const Endpoint &endpoint : role.endpoints) {
        if (endpoint.kind != EndpointKind::ASSERTION_CONSUMER_SERVICE ||
            endpoint.binding != Binding::POST) {
            continue;
        }
        std::optional<std::string> location = http_url_value(endpoint.location);
        bool has_index = endpoint.index.has_value() && endpoint.index.value() <= 65535;
        if (!location.has_value() || !has_index || services.endpoints.size() >= 64) {
            continue;
        }
        services.endpoints.push_back({
            .index = endpoint.index.value(),
            .binding = AssertionConsumerBinding::POST,
            .location = location.value(),
        });
        indexes.push_back(endpoint.index.value());
        defaults.push_back(endpoint.is_default);
    }
    if (!indexes.empty()) {
        services.default_index = default_index(indexes, defaults);
    }
    return services;
}

// The single sign-on services of the process: 16 at most.
static std::vector<SingleSignOnService>
describe_single_sign_on_services(const RoleDescriptor &role) {
    std::vector<SingleSignOnService> services;
    for (const Endpoint &endpoint : role.endpoints) {
        if (endpoint.kind != EndpointKind::SINGLE_SIGN_ON_SERVICE) {
            continue;
        }
        std::optional<std::string> location = http_url_value(endpoint.location);
        if (location.has_value() && services.size() < 16) {
            services.push_back({.binding = endpoint.binding, .location = location.value()});
        }
    }
    return services;
}

// The single logout services of the process: 16 at most.
static std::vector<SingleLogoutService>
describe_single_logout_services(const RoleDescriptor &role) {
    std::vector<SingleLogoutService> services;
    for (const Endpoint &endpoint : role.endpoints) {
        if (endpoint.kind != EndpointKind::SINGLE_LOGOUT_SERVICE) {
            continue;
        }
        std::optional<std::string> location = http_url_value(endpoint.location);
        if (!location.has_value() || services.size() >= 16) {
            continue;
        }
        SingleLogoutService service = {
            .binding = endpoint.binding,
            .location = location.value(),
            .response_location = endpoint.response_location.and_then(http_url_value),
        };
        services.push_back(service);
    }
    return services;
}

// An md:AttributeConsumingService. Nothing if it has no index, no name or no requested
// attribute.
static std::optional<AttributeConsumingService>
describe_attribute_consuming_service(xml::Node element) {
    std::optional<int64_t> index = element.attr("index").and_then(index_value);
    if (!index.has_value()) {
        return std::nullopt;
    }
    AttributeConsumingService service = {
        .index = index.value(),
        .names = localized_texts(element, xml::MD.ServiceName),
    };
    std::vector<LocalizedText> descriptions = localized_texts(element, xml::MD.ServiceDescription);
    if (!descriptions.empty()) {
        service.descriptions = descriptions;
    }
    for (xml::Node child : element.children(xml::MD.RequestedAttribute)) {
        std::optional<RequestedAttribute> attribute = describe_requested_attribute(child);
        if (attribute.has_value() && service.requested_attributes.size() < 64) {
            service.requested_attributes.push_back(attribute.value());
        }
    }
    if (service.names.empty() || service.requested_attributes.empty()) {
        return std::nullopt;
    }
    return service;
}

// The md:AttributeConsumingService elements of a service provider: 64 at most. Nothing if
// none has its form.
static std::optional<AttributeConsumingServices>
describe_attribute_consuming_services(xml::Node role_element) {
    AttributeConsumingServices services;
    std::vector<int64_t> indexes;
    std::vector<std::optional<bool>> defaults;
    for (xml::Node child : role_element.children(xml::MD.AttributeConsumingService)) {
        std::optional<AttributeConsumingService> service =
            describe_attribute_consuming_service(child);
        DefaultFlag flag = default_flag(child);
        if (!service.has_value() || !flag.correct || services.services.size() >= 64) {
            continue;
        }
        services.services.push_back(service.value());
        indexes.push_back(service.value().index);
        defaults.push_back(flag.is_default);
    }
    if (services.services.empty()) {
        return std::nullopt;
    }
    services.default_index = default_index(indexes, defaults);
    return services;
}

// The idpdisc:DiscoveryResponse elements of md:Extensions of a service provider: 64 at
// most. Nothing if none has its form.
static std::optional<DiscoveryResponses> describe_discovery_responses(xml::Node extensions) {
    DiscoveryResponses responses;
    std::vector<int64_t> indexes;
    std::vector<std::optional<bool>> defaults;
    for (xml::Node child : extensions.children(xml::IDPDISC.DiscoveryResponse)) {
        bool binding = child.attr("Binding").transform(trim) == DISCOVERY_BINDING;
        std::optional<int64_t> index = child.attr("index").and_then(index_value);
        std::optional<std::string> location =
            child.attr("Location").transform(trim).and_then(http_url_value);
        DefaultFlag flag = default_flag(child);
        bool correct = binding && index.has_value() && location.has_value() && flag.correct;
        if (!correct || responses.endpoints.size() >= 64) {
            continue;
        }
        responses.endpoints.push_back({.index = index.value(), .location = location.value()});
        indexes.push_back(index.value());
        defaults.push_back(flag.is_default);
    }
    if (responses.endpoints.empty()) {
        return std::nullopt;
    }
    responses.default_index = default_index(indexes, defaults);
    return responses;
}

// ---- mdui, shibmd ----

// An mdui:Keywords. A '+' in a keyword of the XML is a space in the JSON. Nothing if it has
// no xml:lang or no keyword of its form.
static std::optional<Keywords> describe_keywords(xml::Node element) {
    std::optional<std::string> lang = element.attr(xml::XML.lang).and_then(lang_value);
    if (!lang.has_value()) {
        return std::nullopt;
    }
    Keywords keywords = {.lang = lang.value()};
    for (const std::string &word : split_words(element.own_text())) {
        std::string keyword;
        for (char character : word) {
            if (character == '+') {
                keyword += ' ';
            } else {
                keyword += character;
            }
        }
        if (is_xml_text_within(keyword, 256) && is_keyword(keyword)) {
            add_unique(keywords.words, keyword, 64);
        }
    }
    if (keywords.words.empty()) {
        return std::nullopt;
    }
    return keywords;
}

// The width or the height of a logo, in pixels: 1 to 100000.
static std::optional<int64_t> pixels_value(std::string_view text) {
    return number_in_range(text, 1, 100000);
}

// An mdui:Logo. Nothing if its URL, its width or its height does not have its form. An
// xml:lang that does not have its form is not in the result.
static std::optional<Logo> describe_logo(xml::Node element) {
    std::string url = own_trimmed_text(element);
    std::optional<int64_t> width = element.attr("width").and_then(pixels_value);
    std::optional<int64_t> height = element.attr("height").and_then(pixels_value);
    bool correct_url = is_xml_text_within(url, 65536) && is_logo_url(url);
    if (!correct_url || !width.has_value() || !height.has_value()) {
        return std::nullopt;
    }
    Logo logo = {
        .url = url,
        .width_pixels = width.value(),
        .height_pixels = height.value(),
        .lang = element.attr(xml::XML.lang).and_then(lang_value),
    };
    return logo;
}

// The mdui:UIInfo of a role. Nothing if no list has an item.
static std::optional<UiInfo> describe_ui_info(xml::Node element) {
    std::vector<LocalizedText> display_names = localized_texts(element, xml::MDUI.DisplayName);
    std::vector<LocalizedText> descriptions = localized_texts(element, xml::MDUI.Description);
    std::vector<LocalizedUrl> information_urls = localized_urls(element, xml::MDUI.InformationURL);
    std::vector<LocalizedUrl> privacy_statement_urls =
        localized_urls(element, xml::MDUI.PrivacyStatementURL);
    std::vector<Keywords> keywords;
    for (xml::Node child : element.children(xml::MDUI.Keywords)) {
        std::optional<Keywords> item = describe_keywords(child);
        if (item.has_value() && keywords.size() < 32) {
            keywords.push_back(item.value());
        }
    }
    std::vector<Logo> logos;
    for (xml::Node child : element.children(xml::MDUI.Logo)) {
        std::optional<Logo> logo = describe_logo(child);
        if (logo.has_value() && logos.size() < 16) {
            logos.push_back(logo.value());
        }
    }
    UiInfo info;
    if (!display_names.empty()) {
        info.display_names = display_names;
    }
    if (!descriptions.empty()) {
        info.descriptions = descriptions;
    }
    if (!keywords.empty()) {
        info.keywords = keywords;
    }
    if (!information_urls.empty()) {
        info.information_urls = information_urls;
    }
    if (!privacy_statement_urls.empty()) {
        info.privacy_statement_urls = privacy_statement_urls;
    }
    if (!logos.empty()) {
        info.logos = logos;
    }
    if (info == UiInfo{}) {
        return std::nullopt;
    }
    return info;
}

// The mdui:DiscoHints of an identity provider. Nothing if no list has an item.
static std::optional<DiscoHints> describe_disco_hints(xml::Node element) {
    std::vector<std::string> ip_hints;
    for (xml::Node child : element.children(xml::MDUI.IPHint)) {
        std::string hint = own_trimmed_text(child);
        if (is_token_within(hint, 64)) {
            add_unique(ip_hints, hint, 64);
        }
    }
    std::vector<std::string> domain_hints;
    for (xml::Node child : element.children(xml::MDUI.DomainHint)) {
        std::string hint = own_trimmed_text(child);
        if (is_token_within(hint, 255)) {
            add_unique(domain_hints, hint, 64);
        }
    }
    std::vector<std::string> geolocation_hints;
    for (xml::Node child : element.children(xml::MDUI.GeolocationHint)) {
        std::string hint = own_trimmed_text(child);
        if (is_xml_text_within(hint, 255) && is_uri(hint)) {
            add_unique(geolocation_hints, hint, 64);
        }
    }
    DiscoHints hints;
    if (!ip_hints.empty()) {
        hints.ip_hints = ip_hints;
    }
    if (!domain_hints.empty()) {
        hints.domain_hints = domain_hints;
    }
    if (!geolocation_hints.empty()) {
        hints.geolocation_hints = geolocation_hints;
    }
    if (hints == DiscoHints{}) {
        return std::nullopt;
    }
    return hints;
}

// The shibmd:Scope elements of md:Extensions of an identity provider: 64 at most, each one
// time. Nothing for a scope whose regexp is not a boolean.
static std::vector<Scope> describe_scopes(xml::Node extensions) {
    std::vector<Scope> scopes;
    for (xml::Node child : extensions.children(xml::SHIBMD.Scope)) {
        std::optional<bool> regexp = false;
        std::optional<std::string_view> regexp_text = child.attr("regexp");
        if (regexp_text.has_value()) {
            regexp = boolean_value(regexp_text.value());
        }
        std::string text = own_trimmed_text(child);
        if (!regexp.has_value() || scopes.size() >= 64) {
            continue;
        }
        Scope scope = LiteralScope{.value = text};
        bool correct = is_token_within(text, 255);
        if (regexp.value()) {
            scope = RegexpScope{.pattern = text};
            correct = is_token_within(text, 1024);
        }
        bool known = false;
        for (const Scope &other : scopes) {
            if (other == scope) {
                known = true;
            }
        }
        if (correct && !known) {
            scopes.push_back(scope);
        }
    }
    return scopes;
}

// ---- The entity descriptor ----

// An md:Organization. Nothing if one of its three lists has no item: the model needs them.
static std::optional<Organization> describe_organization(xml::Node element) {
    Organization organization = {
        .names = localized_texts(element, xml::MD.OrganizationName),
        .display_names = localized_texts(element, xml::MD.OrganizationDisplayName),
        .urls = localized_urls(element, xml::MD.OrganizationURL),
    };
    if (organization.names.empty() || organization.display_names.empty() ||
        organization.urls.empty()) {
        return std::nullopt;
    }
    return organization;
}

// An md:ContactPerson. Nothing if its contactType is not a word of the model.
static std::optional<Contact> describe_contact(xml::Node element) {
    std::optional<ContactType> type =
        element.attr("contactType").transform(trim).and_then(contact_type_from_text);
    if (!type.has_value()) {
        return std::nullopt;
    }
    Contact contact = {
        .type = type.value(),
        .company =
            element.find_child(xml::MD.Company).transform(own_trimmed_text).and_then(text_value),
        .given_name =
            element.find_child(xml::MD.GivenName).transform(own_trimmed_text).and_then(text_value),
        .sur_name =
            element.find_child(xml::MD.SurName).transform(own_trimmed_text).and_then(text_value),
    };
    std::vector<std::string> email_addresses;
    for (xml::Node child : element.children(xml::MD.EmailAddress)) {
        std::string address = own_trimmed_text(child);
        if (is_xml_text_within(address, 1024) && is_mailto(address)) {
            add_unique(email_addresses, address, 8);
        }
    }
    if (!email_addresses.empty()) {
        contact.email_addresses = email_addresses;
    }
    std::vector<std::string> telephone_numbers;
    for (xml::Node child : element.children(xml::MD.TelephoneNumber)) {
        std::optional<std::string> number = text_value(own_trimmed_text(child));
        if (number.has_value()) {
            add_unique(telephone_numbers, number.value(), 8);
        }
    }
    if (!telephone_numbers.empty()) {
        contact.telephone_numbers = telephone_numbers;
    }
    return contact;
}

// An mdrpi:RegistrationInfo. Nothing if it has no registrationAuthority of its form. A
// registrationInstant that is not a UTC time with seconds and "Z" is not in the result.
static std::optional<Registration> describe_registration(xml::Node element) {
    std::optional<std::string> authority =
        element.attr("registrationAuthority").transform(trim).and_then(uri_value);
    if (!authority.has_value()) {
        return std::nullopt;
    }
    Registration registration = {.authority = authority.value()};
    std::vector<LocalizedUrl> policies = localized_urls(element, xml::MDRPI.RegistrationPolicy);
    if (!policies.empty()) {
        registration.policies = policies;
    }
    std::optional<std::string_view> instant = element.attr("registrationInstant").transform(trim);
    if (instant.has_value() && is_utc_time(instant.value())) {
        registration.instant = std::string(instant.value());
    }
    return registration;
}

// The alg:DigestMethod and alg:SigningMethod elements of md:Extensions of the entity. An
// algorithm that the process does not permit is not in the result. Nothing if no list has
// an item.
static std::optional<AlgorithmSupport> describe_algorithm_support(xml::Node extensions) {
    std::vector<DigestMethod> digest_methods;
    for (xml::Node child : extensions.children(xml::ALG.DigestMethod)) {
        std::optional<DigestMethod> method =
            child.attr("Algorithm").transform(trim).and_then(digest_method_from_uri);
        bool known = false;
        for (DigestMethod other : digest_methods) {
            if (method == other) {
                known = true;
            }
        }
        if (method.has_value() && !known && digest_methods.size() < 8) {
            digest_methods.push_back(method.value());
        }
    }
    std::vector<SigningMethodSupport> signing_methods;
    for (xml::Node child : extensions.children(xml::ALG.SigningMethod)) {
        std::optional<SignatureMethod> method =
            child.attr("Algorithm").transform(trim).and_then(signature_method_from_uri);
        if (!method.has_value() || signing_methods.size() >= 16) {
            continue;
        }
        SigningMethodSupport entry = {
            .method = method.value(),
            .min_key_bits = child.attr("MinKeySize").and_then(key_bits_value),
            .max_key_bits = child.attr("MaxKeySize").and_then(key_bits_value),
        };
        signing_methods.push_back(entry);
    }
    if (digest_methods.empty() && signing_methods.empty()) {
        return std::nullopt;
    }
    AlgorithmSupport support;
    if (!digest_methods.empty()) {
        support.digest_methods = digest_methods;
    }
    if (!signing_methods.empty()) {
        support.signing_methods = signing_methods;
    }
    return support;
}

// ---- Extension elements ----

// True if the name of the element is one of `names`.
static bool is_selected(const xml::Name &name, const std::vector<ExtensionName> &names) {
    for (const ExtensionName &item : names) {
        if (item.namespace_uri == name.namespace_uri && item.name == name.local_name) {
            return true;
        }
    }
    return false;
}

// The parts of an element of md:Extensions with no type that each level of the extension
// element of the model has (SPECIFICATION.md, section 13.1.4): the name, the attributes,
// and the content.
struct DescribedExtension {
    std::string namespace_uri;
    std::string name;
    std::optional<ExtensionAttributes> attributes;
    // The child elements whose names are in `names`.
    std::vector<xml::Node> elements;
    // True if the element has child elements: an element whose child elements are all
    // left out has no content.
    bool has_elements = false;
    std::string text;
};

// The parts of an element of md:Extensions with no type at `level` (1 to 4). `count` is
// the number of elements of the list in all its levels: 256 at most. Nothing if the element
// does not have the form: a namespace that the model reserves, text and child elements
// together, a level over 4. An attribute that does not have its form is not in the result.
static std::optional<DescribedExtension>
describe_extension_parts(xml::Node element, const std::vector<ExtensionName> &names, int64_t level,
                         size_t &count) {
    xml::Name name = element.name();
    bool correct_name = is_xml_text_within(name.namespace_uri, 2048) &&
                        is_uri(name.namespace_uri) && !is_reserved_namespace(name.namespace_uri) &&
                        is_xml_text_within(name.local_name, 256) &&
                        is_extension_name(name.local_name);
    if (!correct_name || level > MAX_EXTENSION_LEVELS || count >= MAX_EXTENSION_ELEMENTS) {
        return std::nullopt;
    }
    xml::ElementParts parts = xml::element_parts(element);
    if (parts.processing_instruction || parts.other_node) {
        return std::nullopt;
    }
    if (!parts.elements.empty() && !trim(parts.text).empty()) {
        return std::nullopt;
    }
    count = count + 1;
    if (parts.elements.empty() && !parts.text.empty() &&
        (!is_xml_text_within(parts.text, 4096) || !is_extension_value(parts.text))) {
        return std::nullopt;
    }
    DescribedExtension result = {
        .namespace_uri = std::string(name.namespace_uri),
        .name = std::string(name.local_name),
        .has_elements = !parts.elements.empty(),
    };
    ExtensionAttributes attributes;
    for (const xml::AttributeItem &attribute : parts.attributes) {
        std::string member(attribute.name.local_name);
        if (!attribute.name.namespace_uri.empty()) {
            member = "{" + std::string(attribute.name.namespace_uri) + "}" + member;
        }
        bool correct = is_xml_text_within(member, 2400) && is_extension_attribute_name(member) &&
                       is_xml_text_within(attribute.value, 4096) &&
                       is_extension_value(attribute.value);
        if (correct && attributes.size() < MAX_EXTENSION_ATTRIBUTES) {
            attributes[member] = attribute.value;
        }
    }
    if (!attributes.empty()) {
        result.attributes = attributes;
    }
    for (xml::Node child : parts.elements) {
        if (is_selected(child.name(), names)) {
            result.elements.push_back(child);
        }
    }
    if (parts.elements.empty()) {
        result.text = parts.text;
    }
    return result;
}

// One function for each level of the extension element of the model: the schema has four
// levels. The function of a level gives nothing if the element does not have the form, and
// leaves out each child element that does not have the form: 32 child elements at most.
static std::optional<ExtensionElement4>
describe_extension_element_4(xml::Node element, const std::vector<ExtensionName> &names,
                             size_t &count) {
    std::optional<DescribedExtension> parts = describe_extension_parts(element, names, 4, count);
    if (!parts.has_value()) {
        return std::nullopt;
    }
    // A child element would be a level over 4: it is left out.
    if (parts.value().has_elements || parts.value().text.empty()) {
        return ExtensionLeafEmpty{
            .namespace_uri = parts.value().namespace_uri,
            .name = parts.value().name,
            .attributes = parts.value().attributes,
        };
    }
    return ExtensionLeafText{
        .namespace_uri = parts.value().namespace_uri,
        .name = parts.value().name,
        .attributes = parts.value().attributes,
        .text = parts.value().text,
    };
}

static std::optional<ExtensionElement3>
describe_extension_element_3(xml::Node element, const std::vector<ExtensionName> &names,
                             size_t &count) {
    std::optional<DescribedExtension> parts = describe_extension_parts(element, names, 3, count);
    if (!parts.has_value()) {
        return std::nullopt;
    }
    const DescribedExtension &value = parts.value();
    ExtensionElements3 parent = {
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
    };
    for (xml::Node child : value.elements) {
        if (parent.elements.size() >= MAX_EXTENSION_CHILDREN) {
            continue;
        }
        std::optional<ExtensionElement4> item = describe_extension_element_4(child, names, count);
        if (item.has_value()) {
            parent.elements.push_back(item.value());
        }
    }
    if (!parent.elements.empty()) {
        return parent;
    }
    if (value.has_elements || value.text.empty()) {
        return ExtensionEmpty{
            .namespace_uri = value.namespace_uri,
            .name = value.name,
            .attributes = value.attributes,
        };
    }
    return ExtensionText{
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
        .text = value.text,
    };
}

static std::optional<ExtensionElement2>
describe_extension_element_2(xml::Node element, const std::vector<ExtensionName> &names,
                             size_t &count) {
    std::optional<DescribedExtension> parts = describe_extension_parts(element, names, 2, count);
    if (!parts.has_value()) {
        return std::nullopt;
    }
    const DescribedExtension &value = parts.value();
    ExtensionElements2 parent = {
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
    };
    for (xml::Node child : value.elements) {
        if (parent.elements.size() >= MAX_EXTENSION_CHILDREN) {
            continue;
        }
        std::optional<ExtensionElement3> item = describe_extension_element_3(child, names, count);
        if (item.has_value()) {
            parent.elements.push_back(item.value());
        }
    }
    if (!parent.elements.empty()) {
        return parent;
    }
    if (value.has_elements || value.text.empty()) {
        return ExtensionEmpty{
            .namespace_uri = value.namespace_uri,
            .name = value.name,
            .attributes = value.attributes,
        };
    }
    return ExtensionText{
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
        .text = value.text,
    };
}

static std::optional<ExtensionElement1>
describe_extension_element_1(xml::Node element, const std::vector<ExtensionName> &names,
                             size_t &count) {
    std::optional<DescribedExtension> parts = describe_extension_parts(element, names, 1, count);
    if (!parts.has_value()) {
        return std::nullopt;
    }
    const DescribedExtension &value = parts.value();
    ExtensionElements1 parent = {
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
    };
    for (xml::Node child : value.elements) {
        if (parent.elements.size() >= MAX_EXTENSION_CHILDREN) {
            continue;
        }
        std::optional<ExtensionElement2> item = describe_extension_element_2(child, names, count);
        if (item.has_value()) {
            parent.elements.push_back(item.value());
        }
    }
    if (!parent.elements.empty()) {
        return parent;
    }
    if (value.has_elements || value.text.empty()) {
        return ExtensionEmpty{
            .namespace_uri = value.namespace_uri,
            .name = value.name,
            .attributes = value.attributes,
        };
    }
    return ExtensionText{
        .namespace_uri = value.namespace_uri,
        .name = value.name,
        .attributes = value.attributes,
        .text = value.text,
    };
}

// The elements of md:Extensions `extensions` whose names are in `names`, with the same
// selection at each level: 32 at most. An element of a namespace that the model has a
// type for is not in the result, because the result has it as a typed member. Nothing if
// no element is selected.
static std::optional<std::vector<ExtensionElement1>>
selected_extensions(xml::Node extensions, const std::vector<ExtensionName> &names) {
    std::vector<ExtensionElement1> elements;
    size_t count = 0;
    for (xml::Node child : extensions.children()) {
        if (!is_selected(child.name(), names) || elements.size() >= MAX_EXTENSION_CHILDREN) {
            continue;
        }
        std::optional<ExtensionElement1> element =
            describe_extension_element_1(child, names, count);
        if (element.has_value()) {
            elements.push_back(element.value());
        }
    }
    if (elements.empty()) {
        return std::nullopt;
    }
    return elements;
}

// ---- The roles ----

// The members of a projection that the two roles have.
struct DescribedCommon {
    std::string entity_id;
    std::vector<SingleLogoutService> single_logout_services;
    std::vector<std::string> name_id_formats;
    std::optional<UiInfo> ui_info;
    std::optional<std::vector<ExtensionElement1>> role_extensions;
    std::optional<Organization> organization;
    std::vector<Contact> contacts;
    std::optional<Registration> registration;
    std::vector<DescriptorAttribute> entity_attributes;
    std::optional<AlgorithmSupport> algorithm_support;
    std::optional<std::vector<ExtensionElement1>> entity_extensions;
};

static SpDescriptor describe_sp(const DescribedCommon &common, const RoleDescriptor &role,
                                xml::Node role_element, xml::Node extensions) {
    SpDescriptor sp = {
        .entity_id = common.entity_id,
        .authn_requests_signed = role.authn_requests_signed,
        .want_assertions_signed = role.want_assertions_signed,
        .assertion_consumer_services = describe_assertion_consumer_services(role),
        .ui_info = common.ui_info,
        .attribute_consuming_services = describe_attribute_consuming_services(role_element),
        .discovery_responses = describe_discovery_responses(extensions),
        .role_extensions = common.role_extensions,
        .organization = common.organization,
        .registration = common.registration,
        .algorithm_support = common.algorithm_support,
        .entity_extensions = common.entity_extensions,
    };
    if (!common.single_logout_services.empty()) {
        sp.single_logout_services = common.single_logout_services;
    }
    if (!common.name_id_formats.empty()) {
        sp.name_id_formats = common.name_id_formats;
    }
    if (role.node_country.has_value() || role.sp_type.has_value()) {
        sp.eidas = SpEidas{.node_country = role.node_country, .sp_type = role.sp_type};
    }
    if (!common.contacts.empty()) {
        sp.contacts = common.contacts;
    }
    if (!common.entity_attributes.empty()) {
        sp.entity_attributes = common.entity_attributes;
    }
    return sp;
}

static IdpDescriptor describe_idp(const DescribedCommon &common, const RoleDescriptor &role,
                                  xml::Node role_element, xml::Node extensions) {
    IdpDescriptor idp = {
        .entity_id = common.entity_id,
        .want_authn_requests_signed = role.want_authn_requests_signed,
        .single_sign_on_services = describe_single_sign_on_services(role),
        .ui_info = common.ui_info,
        .disco_hints = extensions.find_child(xml::MDUI.DiscoHints).and_then(describe_disco_hints),
        .role_extensions = common.role_extensions,
        .organization = common.organization,
        .registration = common.registration,
        .algorithm_support = common.algorithm_support,
        .entity_extensions = common.entity_extensions,
    };
    if (!common.single_logout_services.empty()) {
        idp.single_logout_services = common.single_logout_services;
    }
    if (!common.name_id_formats.empty()) {
        idp.name_id_formats = common.name_id_formats;
    }
    std::vector<AttributeDeclaration> attributes = describe_attribute_declarations(role_element);
    if (!attributes.empty()) {
        idp.attributes = attributes;
    }
    std::vector<Scope> scopes = describe_scopes(extensions);
    if (!scopes.empty()) {
        idp.scopes = scopes;
    }
    if (role.node_country.has_value()) {
        idp.eidas = IdpEidas{.node_country = role.node_country.value()};
    }
    if (!common.contacts.empty()) {
        idp.contacts = common.contacts;
    }
    if (!common.entity_attributes.empty()) {
        idp.entity_attributes = common.entity_attributes;
    }
    return idp;
}

MetadataDescription metadata_description(const PeerDocument &peer,
                                         const std::vector<ExtensionName> &extension_names) {
    const RoleDescriptor &role = peer.metadata.role;
    xml::Node root = xml::root_of(peer.document.get());
    xml::Node role_element = expect_role_element(root, role.role);
    // The first md:Extensions of each level: the schema permits one. No md:Extensions is
    // correct: MISSING has no child.
    xml::Node entity_extensions = root.find_child(xml::MD.Extensions).value_or(xml::MISSING);
    xml::Node role_extensions = role_element.find_child(xml::MD.Extensions).value_or(xml::MISSING);
    std::vector<std::string> name_id_formats;
    for (xml::Node child : role_element.children(xml::MD.NameIDFormat)) {
        std::optional<std::string> format = uri_value(own_trimmed_text(child));
        if (format.has_value()) {
            add_unique(name_id_formats, format.value(), 16);
        }
    }
    std::vector<Contact> contacts;
    for (xml::Node child : root.children(xml::MD.ContactPerson)) {
        std::optional<Contact> contact = describe_contact(child);
        if (contact.has_value() && contacts.size() < 32) {
            contacts.push_back(contact.value());
        }
    }
    std::vector<DescriptorAttribute> entity_attributes;
    std::optional<xml::Node> attributes =
        entity_extensions.find_child(xml::MDATTR.EntityAttributes);
    if (attributes.has_value()) {
        entity_attributes = describe_entity_attributes(attributes.value());
    }
    DescribedCommon common = {
        .entity_id = role.entity_id,
        .single_logout_services = describe_single_logout_services(role),
        .name_id_formats = name_id_formats,
        .ui_info = role_extensions.find_child(xml::MDUI.UIInfo).and_then(describe_ui_info),
        .role_extensions = selected_extensions(role_extensions, extension_names),
        // The first md:Organization: the schema permits one.
        .organization = root.find_child(xml::MD.Organization).and_then(describe_organization),
        .contacts = contacts,
        .registration = entity_extensions.find_child(xml::MDRPI.RegistrationInfo)
                            .and_then(describe_registration),
        .entity_attributes = entity_attributes,
        .algorithm_support = describe_algorithm_support(entity_extensions),
        .entity_extensions = selected_extensions(entity_extensions, extension_names),
    };
    MetadataDescription result = {
        .metadata =
            {
                .path = peer.metadata.path,
                .valid_until = peer.metadata.valid_until,
                .age_seconds = peer.metadata.age_seconds,
            },
    };
    // The compiler stops if a role has no `case` here.
    switch (role.role) {
    case Role::SP:
        result.descriptor.form = describe_sp(common, role, role_element, role_extensions);
        break;
    case Role::IDP:
        result.descriptor.form = describe_idp(common, role, role_element, role_extensions);
        break;
    }
    return result;
}
