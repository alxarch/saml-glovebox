// The C++ tests of the content of verified SAML messages: the parser rules that refuse an
// identifier, an attribute, or a child element that the JSON cannot hold.
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "../content.hpp"
#include "../limits.hpp"
#include "../refusal.hpp"
#include "../verify.hpp"
#include "../xml/names.hpp"
#include "../xml/writer.hpp"
#include "../xml/xml.hpp"
#include "content_fixtures.hpp"
#include "unit_tests.hpp"
#include "xml_test_support.hpp"

namespace {
const profiles::Selection TEST_PROFILES;
using Action = XmlMutation::Action;

const xml::Name SAML_ACTION = {"Action", xml::NS_SAML};
const xml::Name EXAMPLE_UNKNOWN = {"Unknown", "urn:example"};

const xml::Element BASE_ID = {
    .name = xml::SAML.BaseID,
    .attributes =
        {
            {xml::XSI.type, "ex:SomeIDType"},
            {{"NameQualifier"}, "q"},
        },
    .namespaces =
        {
            {"saml", xml::NS_SAML},
            {"xsi", xml::NS_XSI},
            {"ex", "urn:example"},
        },
};

const xml::Element SUBJECT_BASE_ID = {
    .name = xml::SAML.Subject,
    .namespaces = {{"saml", xml::NS_SAML}},
    .children = {BASE_ID},
};

const xml::Element SUBJECT_BASE_ID_WITH_NAME_ID = {
    .name = xml::SAML.Subject,
    .namespaces = {{"saml", xml::NS_SAML}},
    .children =
        {
            BASE_ID,
            {.name = xml::SAML.NameID, .text = "x"},
        },
};

const xml::Element AUTHN_SUBJECT_EMPTY = {
    .name = xml::SAML.Subject,
    .namespaces = {{"saml", xml::NS_SAML}},
};

const xml::Element AUTHN_SUBJECT_EXTRA_ATTRIBUTE = {
    .name = xml::SAML.Subject,
    .attributes = {{{"extra"}, "x"}},
    .namespaces = {{"saml", xml::NS_SAML}},
    .children = {{.name = xml::SAML.NameID, .text = "alice"}},
};

const xml::Element AUTHN_CONDITIONS = {
    .name = xml::SAML.Conditions,
    .namespaces = {{"saml", xml::NS_SAML}},
};

const xml::Element AUTHZ_DECISION_STATEMENT = {
    .name = xml::SAML.AuthzDecisionStatement,
    .attributes =
        {
            {{"Resource"}, "r"},
            {{"Decision"}, "Permit"},
        },
    .namespaces = {{"saml", xml::NS_SAML}},
    .children =
        {
            {.name = SAML_ACTION, .attributes = {{{"Namespace"}, "n"}}, .text = "a"},
        },
};

const xml::Element RESPONSE_UNKNOWN_ASSERTION_CHILD = {
    .name = EXAMPLE_UNKNOWN,
    .namespaces = {{"x", "urn:example"}},
};

const xml::Element RESPONSE_UNKNOWN_SUBJECT_CHILD = {
    .name = xml::SAML.Subject,
    .namespaces =
        {
            {"saml", xml::NS_SAML},
            {"x", "urn:example"},
        },
    .children =
        {
            {.name = xml::SAML.NameID, .text = "x"},
            {.name = EXAMPLE_UNKNOWN},
        },
};

const xml::Element RESPONSE_UNKNOWN_ATTRIBUTE = {
    .name = xml::SAML.AttributeStatement,
    .namespaces = {{"saml", xml::NS_SAML}},
    .children =
        {
            {.name = xml::SAML.Attribute,
             .attributes =
                 {
                     {{"Name"}, "a"},
                     {{"extra"}, "x"},
                 },
             .children = {{.name = xml::SAML.AttributeValue, .text = "v"}}},
        },
};

const xml::Element RESPONSE_UNKNOWN_ATTRIBUTE_STATEMENT_CHILD = {
    .name = xml::SAML.AttributeStatement,
    .namespaces =
        {
            {"saml", xml::NS_SAML},
            {"x", "urn:example"},
        },
    .children = {{.name = EXAMPLE_UNKNOWN}},
};

const xml::Element RESPONSE_UNKNOWN_ATTRIBUTE_VALUE_ATTRIBUTE = {
    .name = xml::SAML.AttributeStatement,
    .namespaces = {{"saml", xml::NS_SAML}},
    .children =
        {
            {.name = xml::SAML.Attribute,
             .attributes = {{{"Name"}, "a"}},
             .children =
                 {
                     {.name = xml::SAML.AttributeValue,
                      .attributes = {{{"extra"}, "x"}},
                      .text = "v"},
                 }},
        },
};

const xml::Element RESPONSE_UNKNOWN_AUTHN_STATEMENT_CHILD = {
    .name = xml::SAML.AuthnStatement,
    .attributes = {{{"AuthnInstant"}, "2026-01-01T00:00:00Z"}},
    .namespaces =
        {
            {"saml", xml::NS_SAML},
            {"x", "urn:example"},
        },
    .children =
        {
            {.name = EXAMPLE_UNKNOWN},
            {.name = xml::SAML.AuthnContext,
             .children =
                 {
                     {.name = xml::SAML.AuthnContextClassRef, .text = "urn:x"},
                 }},
        },
};

const xml::Element RESPONSE_AUTHN_CONTEXT_DECLARATION = {
    .name = xml::SAML.AuthnStatement,
    .attributes = {{{"AuthnInstant"}, "2026-01-01T00:00:00Z"}},
    .namespaces = {{"saml", xml::NS_SAML}},
    .children =
        {
            {.name = xml::SAML.AuthnContext,
             .children =
                 {
                     {.name = xml::SAML.AuthnContextDecl, .text = "x"},
                 }},
        },
};

const xml::Element RESPONSE_AUTHN_CONTEXT_CLASS_AND_DECL_REF = {
    .name = xml::SAML.AuthnStatement,
    .attributes = {{{"AuthnInstant"}, "2026-01-01T00:00:00Z"}},
    .namespaces = {{"saml", xml::NS_SAML}},
    .children =
        {
            {.name = xml::SAML.AuthnContext,
             .children =
                 {
                     {.name = xml::SAML.AuthnContextClassRef, .text = "urn:x"},
                     {.name = xml::SAML.AuthnContextDeclRef, .text = "urn:y"},
                 }},
        },
};

const xml::Element ADVICE_UNSUPPORTED_ASSERTION = {
    .name = xml::SAML.Advice,
    .namespaces = {{"saml", xml::NS_SAML}},
    .children =
        {
            {.name = xml::SAML.Assertion,
             .attributes =
                 {
                     {{"ID"}, "_advice"},
                     {{"Version"}, "2.0"},
                     {{"IssueInstant"}, "2026-01-01T00:00:00Z"},
                 },
             .children =
                 {
                     {.name = xml::SAML.Issuer, .text = "https://idp.example.org/idp"},
                     AUTHZ_DECISION_STATEMENT,
                 }},
        },
};

const xml::Element ADVICE_ENCRYPTED_ELEMENT = {
    .name = xml::SAML.Advice,
    .namespaces =
        {
            {"saml", xml::NS_SAML},
            {"xenc", xml::NS_XENC},
        },
    .children = {{.name = xml::XENC.EncryptedData}},
};

const xml::Element LOGOUT_ISSUER = {
    .name = xml::SAML.Issuer,
    .namespaces = {{"saml", xml::NS_SAML}},
    .text = "https://idp.example.org/idp",
};

const xml::Element LOGOUT_NAME_ID = {
    .name = xml::SAML.NameID,
    .namespaces = {{"saml", xml::NS_SAML}},
    .text = "alice",
};

VerifiedMessage message(const std::string &xml, bool root_signed) {
    VerifiedMessage result;
    result.document = xml::parse(xml, MAX_MESSAGE_BYTES, Limits{});
    result.root_signed = root_signed;
    return result;
}

AuthnRequestDetails parse_authn_request(const std::string &xml, bool root_signed = false) {
    VerifiedMessage verified = message(xml, root_signed);
    return AuthnRequestDetails::from_element(verified, xml::root_of(verified.document.get()));
}

LogoutRequestDetails parse_logout_request(const std::string &xml) {
    VerifiedMessage verified = message(xml, true);
    ContentPolicy policy = {.profiles = TEST_PROFILES};
    return LogoutRequestDetails::from_element(verified, xml::root_of(verified.document.get()),
                                              policy);
}

Assertion parse_response_assertion(const std::string &xml) {
    VerifiedMessage verified = message(xml, true);
    xml::Node root = xml::root_of(verified.document.get());
    std::optional<xml::Node> found = root.find_child(xml::SAML.Assertion);
    if (!found.has_value()) {
        throw std::runtime_error("the test response has no assertion");
    }
    return Assertion::from_element(verified, found.value(), CoveredBy::OWN_SIGNATURE, xml::MISSING);
}

void expect_refused(const std::function<void()> &action, int32_t code, const std::string &detail) {
    bool refused = false;
    try {
        (void)action();
    } catch (const Refusal &refusal) {
        refused = true;
        CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), code);
        CHECK_EQ(std::string(refusal_detail_text(refusal.detail)), detail);
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
}

struct AuthnRequestSubcase {
    std::string_view name;
    std::vector<XmlMutation> mutations;
    bool root_signed;
    int32_t code;
    std::string_view detail;
};

void run_authn_request_content_tests() {
    const std::vector<AuthnRequestSubcase> cases = {
        {"BaseID subject with an unsigned request",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:AuthnRequest",
           .fragment = &SUBJECT_BASE_ID}},
         false,
         CODE_MALFORMED,
         "subject"},
        {"BaseID subject with a signed request",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:AuthnRequest",
           .fragment = &SUBJECT_BASE_ID}},
         true,
         CODE_MALFORMED,
         "subject"},
        {"empty subject",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:AuthnRequest",
           .fragment = &AUTHN_SUBJECT_EMPTY}},
         false,
         CODE_MALFORMED,
         "subject"},
        {"subject with an unknown attribute",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:AuthnRequest",
           .fragment = &AUTHN_SUBJECT_EXTRA_ATTRIBUTE}},
         false,
         CODE_MALFORMED,
         "subject"},
        {"request with an unknown attribute",
         {{.action = Action::SET_ATTRIBUTE,
           .xpath = "/samlp:AuthnRequest",
           .name = "extra",
           .value = "x"}},
         false,
         CODE_MALFORMED,
         "authn_request"},
        {"unsupported conditions",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:AuthnRequest",
           .fragment = &AUTHN_CONDITIONS}},
         false,
         CODE_UNSUPPORTED,
         "conditions"},
    };
    for (const AuthnRequestSubcase &row : cases) {
        run_test(row.name, [&] {
            const std::string xml = mutate_test_xml(CONTENT_AUTHN_REQUEST, row.mutations);
            expect_refused([&] { (void)parse_authn_request(xml, row.root_signed); }, row.code,
                           std::string(row.detail));
        });
    }
    run_test("LogoutRequest BaseID is refused", [] {
        const std::string xml =
            mutate_test_xml(CONTENT_LOGOUT_REQUEST, {{.action = Action::APPEND_FRAGMENT,
                                                      .xpath = "/samlp:LogoutRequest",
                                                      .fragment = &BASE_ID}});
        expect_refused([&] { (void)parse_logout_request(xml); }, CODE_MALFORMED, "name_id");
    });
}

struct ResponseSubcase {
    std::string_view name;
    std::vector<XmlMutation> mutations;
    int32_t code;
    std::string_view detail;
};

void run_response_content_tests() {
    const std::vector<ResponseSubcase> cases = {
        {"BaseID subject",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &SUBJECT_BASE_ID}},
         CODE_MALFORMED,
         "subject"},
        {"BaseID subject with a NameID",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &SUBJECT_BASE_ID_WITH_NAME_ID}},
         CODE_MALFORMED,
         "subject"},
        {"unsupported AuthzDecisionStatement",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &AUTHZ_DECISION_STATEMENT}},
         CODE_UNSUPPORTED,
         "assertion"},
        {"unknown assertion child",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &RESPONSE_UNKNOWN_ASSERTION_CHILD}},
         CODE_MALFORMED,
         "assertion"},
        {"unknown subject child",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &RESPONSE_UNKNOWN_SUBJECT_CHILD}},
         CODE_MALFORMED,
         "subject"},
        {"unknown assertion attribute",
         {{.action = Action::SET_ATTRIBUTE,
           .xpath = "/samlp:Response/saml:Assertion",
           .name = "extra",
           .value = "x"}},
         CODE_MALFORMED,
         "assertion"},
        {"unknown attribute",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &RESPONSE_UNKNOWN_ATTRIBUTE}},
         CODE_MALFORMED,
         "attribute"},
        {"unknown attribute statement child",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &RESPONSE_UNKNOWN_ATTRIBUTE_STATEMENT_CHILD}},
         CODE_MALFORMED,
         "attribute_statement"},
        {"unknown authentication statement child",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &RESPONSE_UNKNOWN_AUTHN_STATEMENT_CHILD}},
         CODE_MALFORMED,
         "authn_statement"},
        {"unsupported authentication context declaration",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &RESPONSE_AUTHN_CONTEXT_DECLARATION}},
         CODE_UNSUPPORTED,
         "authn_context"},
        {"authentication context with a class and a declaration reference",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &RESPONSE_AUTHN_CONTEXT_CLASS_AND_DECL_REF}},
         CODE_MALFORMED,
         "authn_context"},
        {"unknown attribute value attribute",
         {{.action = Action::APPEND_FRAGMENT,
           .xpath = "/samlp:Response/saml:Assertion",
           .fragment = &RESPONSE_UNKNOWN_ATTRIBUTE_VALUE_ATTRIBUTE}},
         CODE_MALFORMED,
         "attribute_value"},
    };
    for (const ResponseSubcase &row : cases) {
        run_test(row.name, [&] {
            const std::string xml = mutate_test_xml(CONTENT_RESPONSE_ASSERTION, row.mutations);
            expect_refused([&] { (void)parse_response_assertion(xml); }, row.code,
                           std::string(row.detail));
        });
    }
}

struct AdviceSubcase {
    std::string_view name;
    const xml::Element *fragment;
};

void run_advice_content_tests() {
    const std::vector<AdviceSubcase> cases = {
        {"an unsupported advice assertion", &ADVICE_UNSUPPORTED_ASSERTION},
        {"an unrepresentable advice encrypted element", &ADVICE_ENCRYPTED_ELEMENT},
    };
    for (const AdviceSubcase &row : cases) {
        run_test(row.name, [&] {
            const std::string xml = mutate_test_xml(CONTENT_RESPONSE_ASSERTION,
                                                    {{.action = Action::APPEND_FRAGMENT,
                                                      .xpath = "/samlp:Response/saml:Assertion",
                                                      .fragment = row.fragment}});
            CHECK(!parse_response_assertion(xml).advice.has_value());
        });
    }
}

void run_content_policy_tests() {
    run_test("the SessionIndex rule follows the explicit local role", [] {
        const std::string xml =
            mutate_test_xml(CONTENT_LOGOUT_REQUEST, {{.action = Action::APPEND_FRAGMENT,
                                                      .xpath = "/samlp:LogoutRequest",
                                                      .fragment = &LOGOUT_ISSUER},
                                                     {.action = Action::APPEND_FRAGMENT,
                                                      .xpath = "/samlp:LogoutRequest",
                                                      .fragment = &LOGOUT_NAME_ID}});
        VerifiedMessage verified = message(xml, true);
        xml::Node root = xml::root_of(verified.document.get());
        const profiles::Selection profiles;
        ContentPolicy as_idp = {.profiles = profiles, .local_role = Role::IDP};
        ContentPolicy as_sp = {.profiles = profiles, .local_role = Role::SP};
        expect_refused([&] { (void)LogoutRequestDetails::from_element(verified, root, as_idp); },
                       CODE_MALFORMED, "session_index");
        CHECK(LogoutRequestDetails::from_element(verified, root, as_sp).session_indexes.empty());
    });
}
} // namespace

void run_content_tests() {
    run_authn_request_content_tests();
    run_response_content_tests();
    run_advice_content_tests();
    run_content_policy_tests();
}
