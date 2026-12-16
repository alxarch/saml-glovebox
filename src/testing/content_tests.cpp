// The C++ tests of the content of verified SAML messages: the parser rules that refuse an
// identifier, an attribute, or a child element that the JSON cannot hold.
#include <doctest/doctest.h>

#include <cstdint>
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
#include "xml_test_support.hpp"

TEST_CASE("authn request content") {
    static const char content_authn_request[] = {
#embed "fixtures/content/authn_request.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    struct Expectation {
        bool root_signed;
        int32_t code;
        std::string_view detail;
    };
    struct Case {
        const char *name;
        std::vector<XmlMutation> mutations;
        Expectation expectation;
    };
    static const std::vector<Case> cases = {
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
         {.root_signed = false, .code = CODE_MALFORMED, .detail = "subject"}},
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
         {.root_signed = true, .code = CODE_MALFORMED, .detail = "subject"}},
        {"empty subject",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:AuthnRequest",
             .fragment = R"XML(<saml:Subject/>)XML",
         }},
         {.root_signed = false, .code = CODE_MALFORMED, .detail = "subject"}},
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
         {.root_signed = false, .code = CODE_MALFORMED, .detail = "subject"}},
        {"request with an unknown attribute",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:AuthnRequest",
             .name = "extra",
             .value = "x",
         }},
         {.root_signed = false, .code = CODE_MALFORMED, .detail = "authn_request"}},
        {"unsupported conditions",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:AuthnRequest",
             .fragment = R"XML(<saml:Conditions/>)XML",
         }},
         {.root_signed = false, .code = CODE_UNSUPPORTED, .detail = "conditions"}},
    };
    const auto parse = [](const std::string &xml, bool root_signed) {
        VerifiedMessage verified;
        verified.document = xml::parse(xml, MAX_MESSAGE_BYTES, Limits{});
        verified.root_signed = root_signed;
        return AuthnRequestDetails::from_element(verified, xml::root_of(verified.document.get()));
    };

    for (const Case &test_case : cases) {
        SUBCASE(test_case.name) {
            const std::string xml = mutate_test_xml(content_authn_request, test_case.mutations);
            bool refused = false;
            try {
                (void)parse(xml, test_case.expectation.root_signed);
            } catch (const Refusal &refusal) {
                refused = true;
                CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)),
                         test_case.expectation.code);
                CHECK_EQ(refusal_detail_text(refusal.detail), test_case.expectation.detail);
            } catch (...) {
                refused = true;
                CHECK(false);
            }
            CHECK(refused);
        }
    }
}

TEST_CASE("response content") {
    static const char content_response_assertion[] = {
#embed "fixtures/content/response_assertion.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    struct Expectation {
        int32_t code;
        std::string_view detail;
    };
    struct Case {
        const char *name;
        std::vector<XmlMutation> mutations;
        Expectation expectation;
    };
    static const std::vector<Case> cases = {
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
         {.code = CODE_MALFORMED, .detail = "subject"}},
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
         {.code = CODE_MALFORMED, .detail = "subject"}},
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
         {.code = CODE_UNSUPPORTED, .detail = "assertion"}},
        {"unknown assertion child",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/saml:Assertion",
             .fragment = R"XML(<x:Unknown xmlns:x="urn:example"/>)XML",
         }},
         {.code = CODE_MALFORMED, .detail = "assertion"}},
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
         {.code = CODE_MALFORMED, .detail = "subject"}},
        {"unknown assertion attribute",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/saml:Assertion",
             .name = "extra",
             .value = "x",
         }},
         {.code = CODE_MALFORMED, .detail = "assertion"}},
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
         {.code = CODE_MALFORMED, .detail = "attribute"}},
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
         {.code = CODE_MALFORMED, .detail = "attribute_statement"}},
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
         {.code = CODE_MALFORMED, .detail = "authn_statement"}},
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
         {.code = CODE_UNSUPPORTED, .detail = "authn_context"}},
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
         {.code = CODE_MALFORMED, .detail = "authn_context"}},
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
         {.code = CODE_MALFORMED, .detail = "attribute_value"}},
    };
    const auto parse = [](const std::string &xml) {
        VerifiedMessage verified;
        verified.document = xml::parse(xml, MAX_MESSAGE_BYTES, Limits{});
        verified.root_signed = true;
        xml::Node root = xml::root_of(verified.document.get());
        std::optional<xml::Node> found = root.find_child(xml::SAML.Assertion);
        if (!found.has_value()) {
            throw std::runtime_error("the test response has no assertion");
        }
        return Assertion::from_element(verified, found.value(), CoveredBy::OWN_SIGNATURE,
                                       xml::MISSING);
    };

    for (const Case &test_case : cases) {
        SUBCASE(test_case.name) {
            const std::string xml =
                mutate_test_xml(content_response_assertion, test_case.mutations);
            bool refused = false;
            try {
                (void)parse(xml);
            } catch (const Refusal &refusal) {
                refused = true;
                CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)),
                         test_case.expectation.code);
                CHECK_EQ(refusal_detail_text(refusal.detail), test_case.expectation.detail);
            } catch (...) {
                refused = true;
                CHECK(false);
            }
            CHECK(refused);
        }
    }
}

TEST_CASE("advice content") {
    static const char content_response_assertion[] = {
#embed "fixtures/content/response_assertion.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    struct Case {
        const char *name;
        const char *fragment;
    };
    static const std::vector<Case> cases = {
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

    const auto parse = [](const std::string &xml) {
        VerifiedMessage verified;
        verified.document = xml::parse(xml, MAX_MESSAGE_BYTES, Limits{});
        verified.root_signed = true;
        xml::Node root = xml::root_of(verified.document.get());
        std::optional<xml::Node> found = root.find_child(xml::SAML.Assertion);
        if (!found.has_value()) {
            throw std::runtime_error("the test response has no assertion");
        }
        return Assertion::from_element(verified, found.value(), CoveredBy::OWN_SIGNATURE,
                                       xml::MISSING);
    };

    for (const Case &test_case : cases) {
        SUBCASE(test_case.name) {
            const XmlMutation mutation = {
                .action = Action::APPEND_FRAGMENT,
                .xpath = "/samlp:Response/saml:Assertion",
                .fragment = test_case.fragment,
            };
            const std::string xml = mutate_test_xml(content_response_assertion, {mutation});
            CHECK(!parse(xml).advice.has_value());
        }
    }
}

TEST_CASE("LogoutRequest BaseID is refused") {
    static const char content_logout_request[] = {
#embed "fixtures/content/logout_request.xml" suffix(, '\0')
    };
    const XmlMutation mutation = {
        .action = XmlMutation::Action::APPEND_FRAGMENT,
        .xpath = "/samlp:LogoutRequest",
        .fragment = R"XML(
            <saml:BaseID
                xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
                xmlns:ex="urn:example"
                xsi:type="ex:SomeIDType"
                NameQualifier="q"/>
        )XML",
    };
    const std::string xml = mutate_test_xml(content_logout_request, {mutation});
    bool refused = false;
    try {
        VerifiedMessage verified;
        verified.document = xml::parse(xml, MAX_MESSAGE_BYTES, Limits{});
        verified.root_signed = true;
        const profiles::Selection profiles;
        ContentPolicy policy = {.profiles = profiles};
        (void)LogoutRequestDetails::from_element(verified, xml::root_of(verified.document.get()),
                                                 policy);
    } catch (const Refusal &refusal) {
        refused = true;
        CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), CODE_MALFORMED);
        CHECK_EQ(refusal_detail_text(refusal.detail), "name_id");
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
}

TEST_CASE("the SessionIndex rule follows the explicit local role") {
    static const char content_logout_request[] = {
#embed "fixtures/content/logout_request.xml" suffix(, '\0')
    };
    const std::string xml = mutate_test_xml(
        content_logout_request,
        {{
             .action = XmlMutation::Action::APPEND_FRAGMENT,
             .xpath = "/samlp:LogoutRequest",
             .fragment = R"XML(<saml:Issuer>https://idp.example.org/idp</saml:Issuer>)XML",
         },
         {
             .action = XmlMutation::Action::APPEND_FRAGMENT,
             .xpath = "/samlp:LogoutRequest",
             .fragment = R"XML(<saml:NameID>alice</saml:NameID>)XML",
         }});

    VerifiedMessage verified;
    verified.document = xml::parse(xml, MAX_MESSAGE_BYTES, Limits{});
    verified.root_signed = true;
    xml::Node root = xml::root_of(verified.document.get());
    const profiles::Selection profiles;
    ContentPolicy as_idp = {.profiles = profiles, .local_role = Role::IDP};
    ContentPolicy as_sp = {.profiles = profiles, .local_role = Role::SP};

    bool refused = false;
    try {
        (void)LogoutRequestDetails::from_element(verified, root, as_idp);
    } catch (const Refusal &refusal) {
        refused = true;
        CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), CODE_MALFORMED);
        CHECK_EQ(refusal_detail_text(refusal.detail), "session_index");
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
    CHECK(LogoutRequestDetails::from_element(verified, root, as_sp).session_indexes.empty());
}
