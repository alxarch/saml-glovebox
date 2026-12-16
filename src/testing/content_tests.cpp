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
         {xpath_append_fragment("/samlp:AuthnRequest", CONTENT_FRAGMENT_AUTHN_SUBJECT_BASE_ID)},
         false,
         CODE_MALFORMED,
         "subject"},
        {"BaseID subject with a signed request",
         {xpath_append_fragment("/samlp:AuthnRequest", CONTENT_FRAGMENT_AUTHN_SUBJECT_BASE_ID)},
         true,
         CODE_MALFORMED,
         "subject"},
        {"empty subject",
         {xpath_append_fragment("/samlp:AuthnRequest", CONTENT_FRAGMENT_AUTHN_SUBJECT_EMPTY)},
         false,
         CODE_MALFORMED,
         "subject"},
        {"subject with an unknown attribute",
         {xpath_append_fragment("/samlp:AuthnRequest",
                                CONTENT_FRAGMENT_AUTHN_SUBJECT_EXTRA_ATTRIBUTE)},
         false,
         CODE_MALFORMED,
         "subject"},
        {"request with an unknown attribute",
         {xpath_set_attribute("/samlp:AuthnRequest", "extra", "x")},
         false,
         CODE_MALFORMED,
         "authn_request"},
        {"unsupported conditions",
         {xpath_append_fragment("/samlp:AuthnRequest", CONTENT_FRAGMENT_AUTHN_CONDITIONS)},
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
        const std::string xml = mutate_test_xml(
            CONTENT_LOGOUT_REQUEST,
            {xpath_append_fragment("/samlp:LogoutRequest", CONTENT_FRAGMENT_LOGOUT_BASE_ID)});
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
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_SUBJECT_BASE_ID)},
         CODE_MALFORMED,
         "subject"},
        {"BaseID subject with a NameID",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_SUBJECT_BASE_ID_WITH_NAME_ID)},
         CODE_MALFORMED,
         "subject"},
        {"unsupported AuthzDecisionStatement",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_AUTHZ_DECISION_STATEMENT)},
         CODE_UNSUPPORTED,
         "assertion"},
        {"unknown assertion child",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_UNKNOWN_ASSERTION_CHILD)},
         CODE_MALFORMED,
         "assertion"},
        {"unknown subject child",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_UNKNOWN_SUBJECT_CHILD)},
         CODE_MALFORMED,
         "subject"},
        {"unknown assertion attribute",
         {xpath_set_attribute("/samlp:Response/saml:Assertion", "extra", "x")},
         CODE_MALFORMED,
         "assertion"},
        {"unknown attribute",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_UNKNOWN_ATTRIBUTE)},
         CODE_MALFORMED,
         "attribute"},
        {"unknown attribute statement child",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_UNKNOWN_ATTRIBUTE_STATEMENT_CHILD)},
         CODE_MALFORMED,
         "attribute_statement"},
        {"unknown authentication statement child",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_UNKNOWN_AUTHN_STATEMENT_CHILD)},
         CODE_MALFORMED,
         "authn_statement"},
        {"unsupported authentication context declaration",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_AUTHN_CONTEXT_DECLARATION)},
         CODE_UNSUPPORTED,
         "authn_context"},
        {"authentication context with a class and a declaration reference",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_AUTHN_CONTEXT_CLASS_AND_DECL_REF)},
         CODE_MALFORMED,
         "authn_context"},
        {"unknown attribute value attribute",
         {xpath_append_fragment("/samlp:Response/saml:Assertion",
                                CONTENT_FRAGMENT_RESPONSE_UNKNOWN_ATTRIBUTE_VALUE_ATTRIBUTE)},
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
    std::string_view fragment;
};

void run_advice_content_tests() {
    const std::vector<AdviceSubcase> cases = {
        {"an unsupported advice assertion", CONTENT_FRAGMENT_ADVICE_UNSUPPORTED_ASSERTION},
        {"an unrepresentable advice encrypted element", CONTENT_FRAGMENT_ADVICE_ENCRYPTED_ELEMENT},
    };
    for (const AdviceSubcase &row : cases) {
        run_test(row.name, [&] {
            const std::string xml = mutate_test_xml(
                CONTENT_RESPONSE_ASSERTION,
                {xpath_append_fragment("/samlp:Response/saml:Assertion", row.fragment)});
            CHECK(!parse_response_assertion(xml).advice.has_value());
        });
    }
}

void run_content_policy_tests() {
    run_test("the SessionIndex rule follows the explicit local role", [] {
        const std::string xml =
            mutate_test_xml(CONTENT_LOGOUT_REQUEST,
                            {xpath_append_fragment("/samlp:LogoutRequest",
                                                   CONTENT_FRAGMENT_LOGOUT_ISSUER_AND_NAME_ID)});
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
