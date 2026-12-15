// The C++ tests of the content of verified SAML messages: the parser rules that refuse an
// identifier, an attribute, or a child element that the JSON cannot hold.
#include <optional>
#include <stdexcept>
#include <string>

#include "../content.hpp"
#include "../limits.hpp"
#include "../process.hpp"
#include "../profiles/profile_rules.hpp"
#include "../refusal.hpp"
#include "../verify.hpp"
#include "../xml/names.hpp"
#include "../xml/xml.hpp"
#include "unit_tests.hpp"

namespace {
const std::string NAMESPACES =
    "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
    "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" "
    "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"";
const std::string BASE_ID =
    "<saml:BaseID xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" "
    "xmlns:ex=\"urn:example\" xsi:type=\"ex:SomeIDType\" NameQualifier=\"q\"/>";
const std::string AUTHZ_DECISION =
    "<saml:AuthzDecisionStatement Resource=\"r\" Decision=\"Permit\">"
    "<saml:Action Namespace=\"n\">a</saml:Action></saml:AuthzDecisionStatement>";

std::string response(const std::string &content) {
    return "<samlp:Response " + NAMESPACES +
           " ID=\"_r1\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">"
           "<samlp:Status><samlp:StatusCode "
           "Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>" +
           content +
           "</samlp:Response>";
}

std::string assertion(const std::string &id, const std::string &content,
                      const std::string &attributes = "") {
    return "<saml:Assertion ID=\"" + id +
           "\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"" + attributes + ">" +
           "<saml:Issuer>https://idp.example.org/idp</saml:Issuer>" + content +
           "</saml:Assertion>";
}

std::string authn_request(const std::string &content, const std::string &attributes = "") {
    return "<samlp:AuthnRequest " + NAMESPACES +
           " ID=\"_q1\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\"" + attributes +
           ">" + content + "</samlp:AuthnRequest>";
}

std::string logout_request(const std::string &content) {
    return "<samlp:LogoutRequest " + NAMESPACES +
           " ID=\"_l1\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">" + content +
           "</samlp:LogoutRequest>";
}

VerifiedMessage message(const std::string &xml, bool root_signed) {
    VerifiedMessage result;
    result.document = xml::parse(xml, MAX_MESSAGE_BYTES);
    result.root_signed = root_signed;
    return result;
}

AuthnRequestDetails parse_authn_request(const std::string &content,
                                        const std::string &attributes = "",
                                        bool root_signed = false) {
    VerifiedMessage verified = message(authn_request(content, attributes), root_signed);
    return AuthnRequestDetails::from_element(verified,
                                             xml::root_of(verified.document.get()));
}

LogoutRequestDetails parse_logout_request(const std::string &content) {
    VerifiedMessage verified = message(logout_request(content), true);
    return LogoutRequestDetails::from_element(verified,
                                              xml::root_of(verified.document.get()));
}

Assertion parse_response_assertion(const std::string &content,
                                   const std::string &attributes = "") {
    VerifiedMessage verified =
        message(response(assertion("_a1", content, attributes)), true);
    xml::Node root = xml::root_of(verified.document.get());
    std::optional<xml::Node> found = root.find_child(xml::SAML.Assertion);
    if (!found.has_value()) {
        throw std::runtime_error("the test response has no assertion");
    }
    return Assertion::from_element(verified, found.value(), CoveredBy::OWN_SIGNATURE,
                                   xml::MISSING);
}

template <typename Action>
void expect_refused(Action action, int32_t code, const std::string &detail) {
    bool refused = false;
    try {
        (void)action();
    } catch (const Refusal &refusal) {
        refused = true;
        CHECK(refusal.code == code);
        CHECK(refusal.detail == detail);
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
}

void run_authn_request_content_tests() {
    const std::string base_id_subject = "<saml:Subject>" + BASE_ID + "</saml:Subject>";
    for (bool root_signed : {false, true}) {
        expect_refused(
            [&] { (void)parse_authn_request(base_id_subject, "", root_signed); },
            CODE_MALFORMED, "subject");
    }
    expect_refused([&] { (void)parse_authn_request("<saml:Subject/>"); }, CODE_MALFORMED,
                   "subject");
    expect_refused(
        [&] {
            (void)parse_authn_request(
                "<saml:Subject extra=\"x\"><saml:NameID>alice</saml:NameID></saml:Subject>");
        },
        CODE_MALFORMED, "subject");
    expect_refused([&] { (void)parse_authn_request("", " extra=\"x\""); }, CODE_MALFORMED,
                   "authn_request");
    expect_refused([&] { (void)parse_authn_request("<saml:Conditions/>"); },
                   CODE_UNSUPPORTED, "conditions");
    expect_refused([&] { (void)parse_logout_request(BASE_ID); }, CODE_MALFORMED, "name_id");
}

void run_response_content_tests() {
    expect_refused(
        [&] {
            (void)parse_response_assertion("<saml:Subject>" + BASE_ID + "</saml:Subject>");
        },
        CODE_MALFORMED, "subject");
    expect_refused(
        [&] {
            (void)parse_response_assertion("<saml:Subject>" + BASE_ID +
                                           "<saml:NameID>x</saml:NameID></saml:Subject>");
        },
        CODE_MALFORMED, "subject");
    expect_refused([&] { (void)parse_response_assertion(AUTHZ_DECISION); },
                   CODE_UNSUPPORTED, "assertion");
    expect_refused(
        [&] { (void)parse_response_assertion("<x:Unknown xmlns:x=\"urn:example\"/>"); },
        CODE_MALFORMED, "assertion");
    expect_refused(
        [&] {
            (void)parse_response_assertion(
                "<saml:Subject><saml:NameID>x</saml:NameID>"
                "<x:Unknown xmlns:x=\"urn:example\"/></saml:Subject>");
        },
        CODE_MALFORMED, "subject");
    expect_refused([&] { (void)parse_response_assertion("", " extra=\"x\""); },
                   CODE_MALFORMED, "assertion");
    expect_refused(
        [&] {
            (void)parse_response_assertion(
                "<saml:AttributeStatement><saml:Attribute Name=\"a\" extra=\"x\">"
                "<saml:AttributeValue>v</saml:AttributeValue></saml:Attribute>"
                "</saml:AttributeStatement>");
        },
        CODE_MALFORMED, "attribute");
    expect_refused(
        [&] {
            (void)parse_response_assertion(
                "<saml:AttributeStatement><x:Unknown xmlns:x=\"urn:example\"/>"
                "</saml:AttributeStatement>");
        },
        CODE_MALFORMED, "attribute_statement");
    expect_refused(
        [&] {
            (void)parse_response_assertion(
                "<saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\">"
                "<x:Unknown xmlns:x=\"urn:example\"/>"
                "<saml:AuthnContext><saml:AuthnContextClassRef>urn:x</saml:AuthnContextClassRef>"
                "</saml:AuthnContext></saml:AuthnStatement>");
        },
        CODE_MALFORMED, "authn_statement");
    expect_refused(
        [&] {
            (void)parse_response_assertion(
                "<saml:AuthnStatement AuthnInstant=\"2026-01-01T00:00:00Z\">"
                "<saml:AuthnContext><saml:AuthnContextDecl>x</saml:AuthnContextDecl>"
                "</saml:AuthnContext></saml:AuthnStatement>");
        },
        CODE_UNSUPPORTED, "authn_context");
    expect_refused(
        [&] {
            (void)parse_response_assertion(
                "<saml:AttributeStatement><saml:Attribute Name=\"a\">"
                "<saml:AttributeValue extra=\"x\">v</saml:AttributeValue>"
                "</saml:Attribute></saml:AttributeStatement>");
        },
        CODE_MALFORMED, "attribute_value");
}

void run_advice_content_tests() {
    const std::string unsupported =
        "<saml:Advice>" + assertion("_advice", AUTHZ_DECISION) + "</saml:Advice>";
    CHECK(!parse_response_assertion(unsupported).advice.has_value());
    const std::string unrepresentable =
        "<saml:Advice><xenc:EncryptedData "
        "xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"/></saml:Advice>";
    CHECK(!parse_response_assertion(unrepresentable).advice.has_value());
}

void run_eidas_response_rule_tests() {
    const std::string subject =
        "<saml:Subject><saml:SubjectConfirmation "
        "Method=\"urn:oasis:names:tc:SAML:2.0:cm:bearer\">"
        "<saml:SubjectConfirmationData Recipient=\"https://sp.example.org/acs\" "
        "NotOnOrAfter=\"2026-01-01T00:05:00Z\" InResponseTo=\"_request1\"/>"
        "</saml:SubjectConfirmation></saml:Subject>";
    VerifiedMessage verified =
        message(response(assertion("_a1", subject)), true);
    Solicited solicited = {
        .request_id = "_request1",
        .issuer = "https://idp.example.org/idp",
        .recipient = "https://sp.example.org/acs",
    };
    Requirement requirement = solicited;
    bool refused = false;
    try {
        profiles::check_response(profiles::EIDAS, verified, requirement);
    } catch (const Refusal &refusal) {
        refused = true;
        CHECK(refusal.code == CODE_CONDITION);
        CHECK(refusal.detail == "profile");
        CHECK(refusal.rule.has_value());
        if (refusal.rule.has_value()) {
            CHECK(refusal.rule.value() == "eidas-RESP-02");
        }
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
}
} // namespace

void run_content_tests() {
    use_default_limits();
    run_authn_request_content_tests();
    run_response_content_tests();
    run_advice_content_tests();
    run_eidas_response_rule_tests();
}
