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
#include "../xml/xml.hpp"
#include "content_fixtures.hpp"
#include "unit_tests.hpp"
#include "xml_test_support.hpp"

namespace {
const profiles::Selection TEST_PROFILES;
using Action = XmlMutation::Action;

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
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:AuthnRequest",
             .fragment = R"XML(
                 <saml:Subject>
                     <saml:BaseID
                         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                         xmlns:ex="urn:example"
                         xsi:type="ex:SomeIDType"
                         NameQualifier="q"/>
                 </saml:Subject>
             )XML",
         }},
         false,
         CODE_MALFORMED,
         "subject"},
        {"BaseID subject with a signed request",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:AuthnRequest",
             .fragment = R"XML(
                 <saml:Subject>
                     <saml:BaseID
                         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                         xmlns:ex="urn:example"
                         xsi:type="ex:SomeIDType"
                         NameQualifier="q"/>
                 </saml:Subject>
             )XML",
         }},
         true,
         CODE_MALFORMED,
         "subject"},
        {"empty subject",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:AuthnRequest",
             .fragment = R"XML(<saml:Subject/>)XML",
         }},
         false,
         CODE_MALFORMED,
         "subject"},
        {"subject with an unknown attribute",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:AuthnRequest",
             .fragment = R"XML(
                 <saml:Subject extra="x">
                     <saml:NameID>alice</saml:NameID>
                 </saml:Subject>
             )XML",
         }},
         false,
         CODE_MALFORMED,
         "subject"},
        {"request with an unknown attribute",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:AuthnRequest",
             .name = "extra",
             .value = "x",
         }},
         false,
         CODE_MALFORMED,
         "authn_request"},
        {"unsupported conditions",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:AuthnRequest",
             .fragment = R"XML(<saml:Conditions/>)XML",
         }},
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
        const XmlMutation mutation = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:LogoutRequest",
            .fragment = R"XML(
                <saml:BaseID
                    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                    xmlns:ex="urn:example"
                    xsi:type="ex:SomeIDType"
                    NameQualifier="q"/>
            )XML",
        };
        const std::string xml = mutate_test_xml(CONTENT_LOGOUT_REQUEST, {mutation});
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
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:Subject>
                     <saml:BaseID
                         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                         xmlns:ex="urn:example"
                         xsi:type="ex:SomeIDType"
                         NameQualifier="q"/>
                 </saml:Subject>
             )XML",
         }},
         CODE_MALFORMED,
         "subject"},
        {"BaseID subject with a NameID",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:Subject>
                     <saml:BaseID
                         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                         xmlns:ex="urn:example"
                         xsi:type="ex:SomeIDType"
                         NameQualifier="q"/>
                     <saml:NameID>x</saml:NameID>
                 </saml:Subject>
             )XML",
         }},
         CODE_MALFORMED,
         "subject"},
        {"unsupported AuthzDecisionStatement",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:AuthzDecisionStatement Resource="r" Decision="Permit">
                     <saml:Action Namespace="n">a</saml:Action>
                 </saml:AuthzDecisionStatement>
             )XML",
         }},
         CODE_UNSUPPORTED,
         "assertion"},
        {"unknown assertion child",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(<x:Unknown xmlns:x="urn:example"/>)XML",
         }},
         CODE_MALFORMED,
         "assertion"},
        {"unknown subject child",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:Subject>
                     <saml:NameID>x</saml:NameID>
                     <x:Unknown xmlns:x="urn:example"/>
                 </saml:Subject>
             )XML",
         }},
         CODE_MALFORMED,
         "subject"},
        {"unknown assertion attribute",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/saml:Assertion",
             .name = "extra",
             .value = "x",
         }},
         CODE_MALFORMED,
         "assertion"},
        {"unknown attribute",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:AttributeStatement>
                     <saml:Attribute Name="a" extra="x">
                         <saml:AttributeValue>v</saml:AttributeValue>
                     </saml:Attribute>
                 </saml:AttributeStatement>
             )XML",
         }},
         CODE_MALFORMED,
         "attribute"},
        {"unknown attribute statement child",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:AttributeStatement>
                     <x:Unknown xmlns:x="urn:example"/>
                 </saml:AttributeStatement>
             )XML",
         }},
         CODE_MALFORMED,
         "attribute_statement"},
        {"unknown authentication statement child",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:AuthnStatement AuthnInstant="2026-01-01T00:00:00Z">
                     <x:Unknown xmlns:x="urn:example"/>
                     <saml:AuthnContext>
                         <saml:AuthnContextClassRef>urn:x</saml:AuthnContextClassRef>
                     </saml:AuthnContext>
                 </saml:AuthnStatement>
             )XML",
         }},
         CODE_MALFORMED,
         "authn_statement"},
        {"unsupported authentication context declaration",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:AuthnStatement AuthnInstant="2026-01-01T00:00:00Z">
                     <saml:AuthnContext>
                         <saml:AuthnContextDecl>x</saml:AuthnContextDecl>
                     </saml:AuthnContext>
                 </saml:AuthnStatement>
             )XML",
         }},
         CODE_UNSUPPORTED,
         "authn_context"},
        {"authentication context with a class and a declaration reference",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:AuthnStatement AuthnInstant="2026-01-01T00:00:00Z">
                     <saml:AuthnContext>
                         <saml:AuthnContextClassRef>urn:x</saml:AuthnContextClassRef>
                         <saml:AuthnContextDeclRef>urn:y</saml:AuthnContextDeclRef>
                     </saml:AuthnContext>
                 </saml:AuthnStatement>
             )XML",
         }},
         CODE_MALFORMED,
         "authn_context"},
        {"unknown attribute value attribute",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(
                 <saml:AttributeStatement>
                     <saml:Attribute Name="a">
                         <saml:AttributeValue extra="x">v</saml:AttributeValue>
                     </saml:Attribute>
                 </saml:AttributeStatement>
             )XML",
         }},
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
    std::string fragment;
};

void run_advice_content_tests() {
    const std::vector<AdviceSubcase> cases = {
        {"an unsupported advice assertion",
         R"XML(
             <saml:Advice>
                 <saml:Assertion ID="_advice" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
                     <saml:Issuer>https://idp.example.org/idp</saml:Issuer>
                     <saml:AuthzDecisionStatement Resource="r" Decision="Permit">
                         <saml:Action Namespace="n">a</saml:Action>
                     </saml:AuthzDecisionStatement>
                 </saml:Assertion>
             </saml:Advice>
         )XML"},
        {"an unrepresentable advice encrypted element",
         R"XML(
             <saml:Advice>
                 <xenc:EncryptedData xmlns:xenc="http://www.w3.org/2001/04/xmlenc#"/>
             </saml:Advice>
         )XML"},
    };
    for (const AdviceSubcase &row : cases) {
        run_test(row.name, [&] {
            const XmlMutation mutation = {
                .action = Action::APPEND_FRAGMENT,
                .xpath = "/samlp:Response/saml:Assertion",
                .fragment = row.fragment,
            };
            const std::string xml = mutate_test_xml(CONTENT_RESPONSE_ASSERTION, {mutation});
            CHECK(!parse_response_assertion(xml).advice.has_value());
        });
    }
}

void run_content_policy_tests() {
    run_test("the SessionIndex rule follows the explicit local role", [] {
        const std::string xml = mutate_test_xml(
            CONTENT_LOGOUT_REQUEST,
            {{
                 .action = Action::APPEND_FRAGMENT,
                 .xpath = "/samlp:LogoutRequest",
                 .fragment = R"XML(<saml:Issuer>https://idp.example.org/idp</saml:Issuer>)XML",
             },
             {
                 .action = Action::APPEND_FRAGMENT,
                 .xpath = "/samlp:LogoutRequest",
                 .fragment = R"XML(<saml:NameID>alice</saml:NameID>)XML",
             }});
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
