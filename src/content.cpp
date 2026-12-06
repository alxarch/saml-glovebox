#include "content.hpp"

#include <cstdint>
#include <string>
#include <utility>

#include "algorithms.hpp"
#include "checks.hpp"
#include "limits.hpp"
#include "process.hpp"
#include "profile_rules.hpp"
#include "refusal.hpp"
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

std::optional<CallerElement> CallerElement::from_element_unlimited(xml::Node element) {
    size_t json_bytes = 0;
    return convert_element(element, json_bytes, SIZE_MAX);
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
// A metadata file that the verification accepts must also give a description: the
// functions below refuse nothing. A value that does not have its form is not in the result.

// The text that is directly in the element, with no white space at its start and its end.
// The text of a child element is not in it.
static std::string own_trimmed_text(xml::Node element) {
    return std::string(trim(element.own_text()));
}

// own_trimmed_text of each child with this name.
static std::vector<std::string> own_texts(xml::Node parent, const xml::Name &name) {
    std::vector<std::string> texts;
    for (xml::Node child : parent.children(name)) {
        texts.push_back(own_trimmed_text(child));
    }
    return texts;
}

// The texts with a language of each child with this name.
static std::vector<DescribedText> localized_texts(xml::Node parent, const xml::Name &name) {
    std::vector<DescribedText> texts;
    for (xml::Node child : parent.children(name)) {
        texts.push_back(DescribedText::from_element(child));
    }
    return texts;
}

// The number that the text is, or nothing if the text is not a whole number of 1 to 9
// digits.
static std::optional<int64_t> whole_number(std::string_view text) {
    if (text.empty() || text.size() > 9 ||
        text.find_first_not_of("0123456789") != std::string::npos) {
        return std::nullopt;
    }
    return std::stoll(std::string(text));
}

DescribedText DescribedText::from_element(xml::Node element) {
    DescribedText result = {
        .lang = element.attr(xml::XML.lang).transform(trim).transform(copy_text).value_or(""),
        .text = own_trimmed_text(element),
    };
    return result;
}

std::optional<DescribedRequestedAttribute>
DescribedRequestedAttribute::from_element(xml::Node element) {
    DescribedRequestedAttribute result = {
        .name = element.attr("Name").transform(trim).transform(copy_text).value_or(""),
        .name_format = element.attr("NameFormat").transform(trim).transform(copy_text),
        .friendly_name = element.attr("FriendlyName").transform(trim).transform(copy_text),
        .is_required = element.attr("isRequired").transform(expect_boolean).value_or(false),
    };
    if (result.name.empty()) {
        return std::nullopt;
    }
    return result;
}

std::optional<DescribedAttributeConsumingService>
DescribedAttributeConsumingService::from_element(xml::Node element) {
    // and_then is transform for a function that gives an optional.
    std::optional<int64_t> index = element.attr("index").transform(trim).and_then(whole_number);
    if (!index.has_value()) {
        return std::nullopt;
    }
    DescribedAttributeConsumingService result = {
        .index = index.value(),
        .is_default = element.attr("isDefault").transform(expect_boolean).value_or(false),
        .names = localized_texts(element, xml::MD.ServiceName),
    };
    for (xml::Node child : element.children(xml::MD.RequestedAttribute)) {
        std::optional<DescribedRequestedAttribute> attribute =
            DescribedRequestedAttribute::from_element(child);
        if (attribute.has_value()) {
            result.requested_attributes.push_back(attribute.value());
        }
    }
    return result;
}

DescribedOrganization DescribedOrganization::from_element(xml::Node element) {
    DescribedOrganization result = {
        .names = localized_texts(element, xml::MD.OrganizationName),
        .display_names = localized_texts(element, xml::MD.OrganizationDisplayName),
        .urls = localized_texts(element, xml::MD.OrganizationURL),
    };
    return result;
}

ContactPerson ContactPerson::from_element(xml::Node element) {
    ContactPerson result = {
        .type = element.attr("contactType").transform(trim).transform(copy_text),
        .company = element.find_child(xml::MD.Company).transform(own_trimmed_text),
        .given_name = element.find_child(xml::MD.GivenName).transform(own_trimmed_text),
        .sur_name = element.find_child(xml::MD.SurName).transform(own_trimmed_text),
        .email_addresses = own_texts(element, xml::MD.EmailAddress),
        .telephone_numbers = own_texts(element, xml::MD.TelephoneNumber),
    };
    return result;
}

// True if the name of the element is one of `names`.
static bool is_selected(const CallerElement &element, const std::vector<ExtensionName> &names) {
    for (const ExtensionName &item : names) {
        if (item.namespace_uri == element.namespace_uri && item.name == element.name) {
            return true;
        }
    }
    return false;
}

// A copy of `element` with only the child elements whose names are in `names`, at each
// level. A child element that is not in `names` is not in the result, with all its content,
// and the text before it and after it becomes one text. The function calls itself for each
// level: the depth of the document has a limit.
static CallerElement selected_children(const CallerElement &element,
                                       const std::vector<ExtensionName> &names) {
    CallerElement result = {
        .namespace_uri = element.namespace_uri,
        .name = element.name,
        .attributes = element.attributes,
    };
    result.children.reserve(element.children.size());
    for (const CallerElementChild &child : element.children) {
        if (const CallerText *text = std::get_if<CallerText>(&child)) {
            if (!result.children.empty()) {
                if (CallerText *last = std::get_if<CallerText>(&result.children.back())) {
                    last->text += text->text;
                    continue;
                }
            }
            result.children.push_back(*text);
        } else {
            const std::shared_ptr<CallerElement> &item =
                std::get<std::shared_ptr<CallerElement>>(child);
            if (is_selected(*item, names)) {
                result.children.push_back(
                    std::make_shared<CallerElement>(selected_children(*item, names)));
            }
        }
    }
    return result;
}

// The elements of the first md:Extensions child of `parent` whose names are in `names`,
// with the same selection at each level. Text directly in md:Extensions is not in the
// result. Empty if `parent` has no md:Extensions.
static std::vector<CallerElement> selected_extensions(xml::Node parent,
                                                      const std::vector<ExtensionName> &names) {
    std::vector<CallerElement> elements;
    // No md:Extensions is correct: the result is then empty.
    xml::Node extensions = parent.find_child(xml::MD.Extensions).value_or(xml::MISSING);
    for (xml::Node child : extensions.children()) {
        std::optional<CallerElement> element = CallerElement::from_element_unlimited(child);
        if (element.has_value() && is_selected(element.value(), names)) {
            elements.push_back(selected_children(element.value(), names));
        }
    }
    return elements;
}

MetadataDescription metadata_description(const PeerDocument &peer,
                                         const std::vector<ExtensionName> &extension_names) {
    const RoleDescriptor &role = peer.metadata.role;
    xml::Node root = xml::root_of(peer.document.get());
    xml::Node role_element = expect_role_element(root, role.role);
    MetadataDescription result = {
        .entity_id = role.entity_id,
        .role = role.role,
        .metadata =
            {
                .path = peer.metadata.path,
                .valid_until = peer.metadata.valid_until,
                .age_seconds = peer.metadata.age_seconds,
            },
        .endpoints = role.endpoints,
        .name_id_formats = own_texts(role_element, xml::MD.NameIDFormat),
    };
    // The compiler stops if a role has no `case` here.
    switch (role.role) {
    case Role::SP:
        result.authn_requests_signed = role.authn_requests_signed;
        result.want_assertions_signed = role.want_assertions_signed;
        for (xml::Node child : role_element.children(xml::MD.AttributeConsumingService)) {
            std::optional<DescribedAttributeConsumingService> service =
                DescribedAttributeConsumingService::from_element(child);
            if (service.has_value()) {
                result.attribute_consuming_services.push_back(service.value());
            }
        }
        break;
    case Role::IDP:
        result.want_authn_requests_signed = role.want_authn_requests_signed;
        break;
    }
    // The first md:Organization: the schema permits one.
    result.organization =
        root.find_child(xml::MD.Organization).transform(DescribedOrganization::from_element);
    for (xml::Node contact : root.children(xml::MD.ContactPerson)) {
        result.contacts.push_back(ContactPerson::from_element(contact));
    }
    result.entity_extensions = selected_extensions(root, extension_names);
    result.role_extensions = selected_extensions(role_element, extension_names);
    return result;
}
