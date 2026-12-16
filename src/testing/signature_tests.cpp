// The C++ tests of the signature rules, the verification of signed messages and the
// metadata rules of test/test_signatures.py. They call verify_signature and
// verify_post_message directly, not through JSON-RPC.
#include <doctest/doctest.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <dirent.h>
#include <format>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <utility>
#include <utime.h>
#include <variant>
#include <vector>

#include "../algorithms.hpp"
#include "../base64.hpp"
#include "../descriptor.hpp"
#include "../files.hpp"
#include "../libraries.hpp"
#include "../limits.hpp"
#include "../metadata.hpp"
#include "../process.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"
#include "../signature.hpp"
#include "../verify.hpp"
#include "../words.hpp"
#include "../xml/names.hpp"
#include "../xml/writer.hpp"
#include "../xml/xml.hpp"
#include "signature_support.hpp"
#include "xml_test_support.hpp"

TEST_CASE("signature examination before xmlsec") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;

    struct SignatureCase {
        const char *name;
        std::vector<XmlMutation> mutations;
        SignatureReason reason;
    };
    static const std::vector<SignatureCase> cases = {
        {"inclusive canonicalization",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod",
             .name = "Algorithm",
             .value = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315",
         }},
         SignatureReason::NOT_PERMITTED},
        {"inclusive transform",
         {{
             .action = Action::REPLACE_CHILDREN_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms",
             .fragment = R"XML(
                 <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                 <ds:Transform Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"xpath transform",
         {{
             .action = Action::REPLACE_CHILDREN_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms",
             .fragment = R"XML(
                 <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                 <ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116">
                     <ds:XPath>not(ancestor-or-self::saml:AttributeStatement)</ds:XPath>
                 </ds:Transform>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"duplicate exclusive transform",
         {{
             .action = Action::REPLACE_CHILDREN_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms",
             .fragment = R"XML(
                 <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                 <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
                 <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"exclusive transform only",
         {{
             .action = Action::REPLACE_CHILDREN_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms",
             .fragment = R"XML(
                 <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
             )XML",
         }},
         SignatureReason::NOT_VERIFIED},
        {"64 inclusive prefixes",
         {{
             .action = Action::REPLACE_CHILDREN_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms",
             .fragment = R"XML(
                 <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                 <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">
                     <ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="p0 p1 p2 p3 p4 p5 p6 p7 p8 p9 p10 p11 p12 p13 p14 p15 p16 p17 p18 p19 p20 p21 p22 p23 p24 p25 p26 p27 p28 p29 p30 p31 p32 p33 p34 p35 p36 p37 p38 p39 p40 p41 p42 p43 p44 p45 p46 p47 p48 p49 p50 p51 p52 p53 p54 p55 p56 p57 p58 p59 p60 p61 p62 p63"/>
                 </ds:Transform>
             )XML",
         }},
         SignatureReason::NOT_VERIFIED},
        {"65 inclusive prefixes",
         {{
             .action = Action::REPLACE_CHILDREN_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms",
             .fragment = R"XML(
                 <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                 <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">
                     <ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="p0 p1 p2 p3 p4 p5 p6 p7 p8 p9 p10 p11 p12 p13 p14 p15 p16 p17 p18 p19 p20 p21 p22 p23 p24 p25 p26 p27 p28 p29 p30 p31 p32 p33 p34 p35 p36 p37 p38 p39 p40 p41 p42 p43 p44 p45 p46 p47 p48 p49 p50 p51 p52 p53 p54 p55 p56 p57 p58 p59 p60 p61 p62 p63 p64"/>
                 </ds:Transform>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"two InclusiveNamespaces elements",
         {{
             .action = Action::REPLACE_CHILDREN_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms",
             .fragment = R"XML(
                 <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                 <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">
                     <ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="p0"/>
                     <ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="p0"/>
                 </ds:Transform>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"64 inclusive prefixes on canonicalization method",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod",
             .fragment = R"XML(
                 <ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="p0 p1 p2 p3 p4 p5 p6 p7 p8 p9 p10 p11 p12 p13 p14 p15 p16 p17 p18 p19 p20 p21 p22 p23 p24 p25 p26 p27 p28 p29 p30 p31 p32 p33 p34 p35 p36 p37 p38 p39 p40 p41 p42 p43 p44 p45 p46 p47 p48 p49 p50 p51 p52 p53 p54 p55 p56 p57 p58 p59 p60 p61 p62 p63"/>
             )XML",
         }},
         SignatureReason::NOT_VERIFIED},
        {"65 inclusive prefixes on canonicalization method",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod",
             .fragment = R"XML(
                 <ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="p0 p1 p2 p3 p4 p5 p6 p7 p8 p9 p10 p11 p12 p13 p14 p15 p16 p17 p18 p19 p20 p21 p22 p23 p24 p25 p26 p27 p28 p29 p30 p31 p32 p33 p34 p35 p36 p37 p38 p39 p40 p41 p42 p43 p44 p45 p46 p47 p48 p49 p50 p51 p52 p53 p54 p55 p56 p57 p58 p59 p60 p61 p62 p63 p64"/>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"other element on canonicalization method",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod",
             .fragment = R"XML(
                 <ds:Other/>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"other element on signature method",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:SignatureMethod",
             .fragment = R"XML(
                 <ds:Other/>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"other element on digest method",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:DigestMethod",
             .fragment = R"XML(
                 <ds:Other/>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"other element in exclusive transform",
         {{
             .action = Action::REPLACE_CHILDREN_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms",
             .fragment = R"XML(
                 <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                 <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">
                     <ds:Other/>
                 </ds:Transform>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"HMAC signature method",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:SignatureMethod",
             .name = "Algorithm",
             .value = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256",
         }},
         SignatureReason::NOT_PERMITTED},
        {"MD5 digest method",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:DigestMethod",
             .name = "Algorithm",
             .value = "http://www.w3.org/2001/04/xmldsig-more#md5",
         }},
         SignatureReason::NOT_PERMITTED},
        {"object with an assertion",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature",
             .fragment = R"XML(
                 <ds:Object>
                     <saml:Assertion ID="_evil"/>
                 </ds:Object>
             )XML",
         }},
         SignatureReason::NOT_PERMITTED},
        {"duplicate reference",
         {{
             .action = Action::APPEND_FRAGMENT,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo",
             .fragment = R"XML(
                 <ds:Reference URI="#_r1">
                     <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                     <ds:DigestValue>AAAA</ds:DigestValue>
                 </ds:Reference>
             )XML",
         }},
         SignatureReason::WRONG_REFERENCE},
        {"reference to another ID",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference",
             .name = "URI",
             .value = "#_a1",
         }},
         SignatureReason::WRONG_REFERENCE},
        {"file URI reference",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference",
             .name = "URI",
             .value = "file:///etc/passwd",
         }},
         SignatureReason::WRONG_REFERENCE},
        {"HTTP URI reference",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference",
             .name = "URI",
             .value = "http://127.0.0.1:1/x",
         }},
         SignatureReason::WRONG_REFERENCE},
        {"relative URI reference",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference",
             .name = "URI",
             .value = "x",
         }},
         SignatureReason::WRONG_REFERENCE},
        {"URN reference",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference",
             .name = "URI",
             .value = "urn:example",
         }},
         SignatureReason::WRONG_REFERENCE},
        {"XPointer reference",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference",
             .name = "URI",
             .value = "#xpointer(//*[count(//*)&gt;0])",
         }},
         SignatureReason::WRONG_REFERENCE},
    };

    const auto invalid_reason = [](const std::string &xml) {
        xml::Doc document = xml::parse(xml, MAX_METADATA_BYTES, Limits{});
        xml::register_ids(document.get());
        xml::Node root = xml::root_of(document.get());
        std::optional<xml::Node> signature = root.find_one_child(xml::DSIG.Signature);
        if (!signature.has_value()) {
            return std::optional<SignatureReason>();
        }
        SigningCertificates certificates;
        SignatureResult result = verify_signature(SignatureCheck{
            .element = root,
            .signature = signature.value(),
            .position = ElementPosition::ROOT,
            .certificates = certificates,
            .limits = Limits{},
            .profile = profiles::WEB_SSO,
        });
        const InvalidSignature *invalid = invalid_signature(result);
        if (invalid == nullptr) {
            return std::optional<SignatureReason>();
        }
        return std::optional<SignatureReason>(invalid->reason);
    };

    const auto expect_invalid = [&](const std::string &xml, SignatureReason reason) {
        std::optional<SignatureReason> actual = invalid_reason(xml);
        CHECK(actual.has_value());
        if (actual.has_value()) {
            CHECK_EQ(actual.value(), reason);
        }
    };

    // SignatureRuleTest: the examination before xmlsec.
    const auto start = std::chrono::steady_clock::now();
    for (const SignatureCase &row : cases) {
        SUBCASE(row.name) {
            const std::string changed = mutate_test_xml(signed_response, row.mutations);
            expect_invalid(changed, row.reason);
        }
    }
    const double elapsed =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    CHECK(elapsed < 2.0);
}

TEST_CASE_FIXTURE(SignatureFixture, "signed message verification") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_assertion[] = {
#embed "fixtures/signed_assertion_rsa_sha256.xml" suffix(, '\0')
    };
    static const char certificate_base64[] = {
#embed "fixtures/fixture_idp_certificate.b64" suffix(, '\0')
    };
    start_signature_fixture();
    using Action = XmlMutation::Action;
    const auto whitespace_base64 = [](const std::string &text) {
        std::string result;
        for (size_t position = 0; position < text.size(); position += 76) {
            result += text.substr(position, 76);
            result += "\r\n";
        }
        return result;
    };
    const std::string encoded = encode_base64(signed_response);
    const std::string encoded_assertion = encode_base64(signed_assertion);

    VerifiedMessage result = verify_post_message(encoded, response_expectation());
    CHECK_EQ(result.issuer, idp_entity_id);
    CHECK(result.root_signed);
    CHECK(result.removed.empty());
    CHECK_EQ(result.signatures.size(), 1);
    if (result.signatures.size() == 1) {
        const VerifiedSignature &signature = result.signatures[0];
        CHECK_EQ(signature.element, "Response");
        CHECK_EQ(signature.id, "_r1");
        CHECK_EQ(signature.algorithm, SignatureMethod::RSA_SHA256);
        CHECK(signature.digest.has_value());
        if (signature.digest.has_value()) {
            CHECK_EQ(signature.digest.value(), DigestMethod::SHA256);
        }
        const std::optional<std::string> certificate_bytes = decode_base64(certificate_base64);
        CHECK(certificate_bytes.has_value());
        if (certificate_bytes.has_value()) {
            Certificate certificate = certificate_from_der(certificate_bytes.value());
            CHECK_EQ(signature.certificate_sha256, certificate.sha256);
        }
    }
    CHECK_EQ(result.metadata.path, metadata_path(process_state().metadata_dir, idp_entity_id));
    std::vector<xml::Node> assertions = top_assertions(result);
    CHECK_EQ(assertions.size(), 1);
    if (assertions.size() == 1) {
        CHECK(!has_verified_signature(result, assertions[0]));
    }

    VerifiedMessage assertion_result =
        verify_post_message(encoded_assertion, response_expectation());
    CHECK(!assertion_result.root_signed);
    CHECK_EQ(assertion_result.signatures.size(), 1);
    if (assertion_result.signatures.size() == 1) {
        CHECK_EQ(assertion_result.signatures[0].element, "Assertion");
        CHECK_EQ(assertion_result.signatures[0].id, "_a1");
    }
    std::vector<xml::Node> signed_assertions = top_assertions(assertion_result);
    CHECK_EQ(signed_assertions.size(), 1);
    if (signed_assertions.size() == 1) {
        CHECK(has_verified_signature(assertion_result, signed_assertions[0]));
    }

    VerifiedMessage spaced =
        verify_post_message(whitespace_base64(encoded), response_expectation());
    CHECK(spaced.root_signed);
    for (const char *text : {"", "!!!!", "AAA", "AA=A", "<>/"}) {
        expect_verify_refused(text, CODE_MALFORMED, "base64");
    }
    const XmlMutation changed_value = {
        .action = Action::SET_TEXT,
        .xpath = "//saml:AttributeValue",
        .value = "evil@example.org",
    };
    expect_verify_refused(encode_base64(mutate_test_xml(signed_response, {changed_value})),
                          CODE_SIGNATURE, "not_verified");
    expect_verify_refused(encode_base64(mutate_test_xml(signed_assertion, {changed_value})),
                          CODE_SIGNATURE, "not_verified");
    const std::vector<XmlMutation> bad_reference = {
        {
            .action = Action::SET_ATTRIBUTE,
            .xpath = "/samlp:Response",
            .name = "ID",
            .value = "a b",
        },
        {
            .action = Action::SET_ATTRIBUTE,
            .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference",
            .name = "URI",
            .value = "#a b",
        },
    };
    expect_verify_refused(encode_base64(mutate_test_xml(signed_response, bad_reference)),
                          CODE_SIGNATURE, "not_permitted");
}

TEST_CASE_FIXTURE(SignatureFixture, "signature wrapping") {
    static const char signature_wrapping_evil_before_signed_bytes[] = {
#embed "fixtures/signature/wrapping_evil_before_signed.xml" suffix(, '\0')
    };
    static const char signature_wrapping_evil_after_signed_bytes[] = {
#embed "fixtures/signature/wrapping_evil_after_signed.xml" suffix(, '\0')
    };
    static const char signature_wrapping_duplicate_id_bytes[] = {
#embed "fixtures/signature/wrapping_duplicate_id.xml" suffix(, '\0')
    };
    static const char signature_wrapping_assertion_in_extensions_bytes[] = {
#embed "fixtures/signature/wrapping_assertion_in_extensions.xml" suffix(, '\0')
    };
    static const char signature_wrapping_advice_with_evil_bytes[] = {
#embed "fixtures/signature/wrapping_advice_with_evil.xml" suffix(, '\0')
    };
    static const char signature_wrapping_advice_changed_bytes[] = {
#embed "fixtures/signature/wrapping_advice_changed.xml" suffix(, '\0')
    };
    static const char signature_wrapping_object_with_evil_bytes[] = {
#embed "fixtures/signature/wrapping_object_with_evil.xml" suffix(, '\0')
    };
    static const char signature_wrapping_nested_response_no_status_bytes[] = {
#embed "fixtures/signature/wrapping_nested_response_no_status.xml" suffix(, '\0')
    };
    static const char signature_wrapping_comment_in_text_bytes[] = {
#embed "fixtures/signature/wrapping_comment_in_text.xml" suffix(, '\0')
    };
    start_signature_fixture();

    enum class WrappingExpectation {
        ACCEPTED,
        REFUSED,
        REFUSED_WITHOUT_DETAIL,
        UNSIGNED_OR_REFUSED,
    };
    struct WrappingCase {
        const char *name;
        std::string document;
        WrappingExpectation expectation;
        std::string detail;
        std::vector<std::string> assertions;
    };
    const std::vector<WrappingCase> cases = {
        {"evil assertion before the signed element",
         compact_xml(signature_wrapping_evil_before_signed_bytes),
         WrappingExpectation::ACCEPTED,
         "",
         {"_a1"}},
        {"evil assertion after the signed element",
         compact_xml(signature_wrapping_evil_after_signed_bytes),
         WrappingExpectation::ACCEPTED,
         "",
         {"_a1"}},
        {"duplicate ID",
         compact_xml(signature_wrapping_duplicate_id_bytes),
         WrappingExpectation::REFUSED,
         "duplicate_id",
         {}},
        {"assertion in Extensions",
         compact_xml(signature_wrapping_assertion_in_extensions_bytes),
         WrappingExpectation::ACCEPTED,
         "",
         {}},
        {"Advice with an evil assertion",
         compact_xml(signature_wrapping_advice_with_evil_bytes),
         WrappingExpectation::ACCEPTED,
         "",
         {}},
        {"changed Advice",
         compact_xml(signature_wrapping_advice_changed_bytes),
         WrappingExpectation::REFUSED,
         "not_verified",
         {}},
        {"Object with an evil assertion",
         compact_xml(signature_wrapping_object_with_evil_bytes),
         WrappingExpectation::REFUSED,
         "not_permitted",
         {}},
        {"nested response without Status",
         compact_xml(signature_wrapping_nested_response_no_status_bytes),
         WrappingExpectation::UNSIGNED_OR_REFUSED,
         "",
         {}},
        {"comment in text",
         compact_xml(signature_wrapping_comment_in_text_bytes),
         WrappingExpectation::REFUSED_WITHOUT_DETAIL,
         "",
         {}},
    };
    for (const WrappingCase &row : cases) {
        SUBCASE(row.name) {
            bool refused = false;
            std::string detail;
            bool root_signed = false;
            std::vector<std::string> assertions;
            try {
                VerifiedMessage result =
                    verify_post_message(encode_base64(row.document), response_expectation());
                root_signed = result.root_signed;
                for (xml::Node assertion : top_assertions(result)) {
                    CHECK_EQ(assertion.all_text().find("evil"), std::string::npos);
                    assertions.push_back(std::string(assertion.attr("ID").value_or("")));
                }
            } catch (const Refusal &refusal) {
                refused = true;
                detail = std::string(refusal_detail_text(refusal.detail));
            } catch (...) {
                refused = true;
                detail = "unknown";
            }
            switch (row.expectation) {
            case WrappingExpectation::ACCEPTED:
                CHECK(!refused);
                if (!refused) {
                    CHECK_EQ(assertions, row.assertions);
                }
                break;
            case WrappingExpectation::REFUSED:
                CHECK(refused);
                if (refused) {
                    CHECK_EQ(detail, row.detail);
                }
                break;
            case WrappingExpectation::REFUSED_WITHOUT_DETAIL:
                CHECK(refused);
                break;
            case WrappingExpectation::UNSIGNED_OR_REFUSED:
                if (!refused) {
                    CHECK(!root_signed);
                    CHECK(assertions.empty());
                }
                break;
            }
        }
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "issuer rules") {
    static const char response_minimal[] = {
#embed "fixtures/response_minimal.xml" suffix(, '\0')
    };
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_assertion[] = {
#embed "fixtures/signed_assertion_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_response_other_assertion[] = {
#embed "fixtures/signed_response_assertion_other_issuer.xml" suffix(, '\0')
    };
    static const char signed_response_issuer_format[] = {
#embed "fixtures/signed_response_issuer_with_format.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture();

    const XmlMutation remove_issuer = {
        .action = Action::REMOVE,
        .xpath = "/samlp:Response/saml:Issuer",
    };
    const std::string no_issuer = mutate_test_xml(response_minimal, {remove_issuer});
    expect_verify_refused(encode_base64(no_issuer), CODE_ISSUER, "no_issuer");

    const std::string assertion_only = mutate_test_xml(signed_assertion, {remove_issuer});
    VerifiedMessage assertion_result =
        verify_post_message(encode_base64(assertion_only), response_expectation());
    CHECK_EQ(assertion_result.issuer, idp_entity_id);

    Expectation expected{.root_names = {"Response"}, .expected_issuer = idp_entity_id};
    VerifiedMessage expected_result = verify_post_message(encode_base64(signed_response), expected);
    CHECK_EQ(expected_result.issuer, idp_entity_id);
    Expectation other{.root_names = {"Response"},
                      .expected_issuer = "https://other.example.org/idp"};
    expect_verify_refused(encode_base64(signed_response), other, CODE_ISSUER, "not_expected");

    expect_verify_refused(encode_base64(signed_response_other_assertion), CODE_ISSUER,
                          "assertion_issuer");

    VerifiedMessage format_result =
        verify_post_message(encode_base64(signed_response_issuer_format), response_expectation());
    CHECK_EQ(format_result.issuer, idp_entity_id);
    const XmlMutation bad_format_mutation = {
        .action = Action::SET_ATTRIBUTE,
        .xpath = "/samlp:Response/saml:Issuer",
        .name = "Format",
        .value = "urn:other",
    };
    const std::string bad_format = mutate_test_xml(response_minimal, {bad_format_mutation});
    expect_verify_refused(encode_base64(bad_format), CODE_ISSUER, "format");

    const XmlMutation evil_issuer_mutation = {
        .action = Action::INSERT_BEFORE_FRAGMENT,
        .xpath = "/samlp:Response/saml:Issuer",
        .fragment = R"XML(<saml:Issuer>https://evil.example.org</saml:Issuer>)XML",
    };
    const std::string two_issuers = mutate_test_xml(response_minimal, {evil_issuer_mutation});
    expect_verify_refused(encode_base64(two_issuers), CODE_ISSUER, "two_issuers");

    const XmlMutation whitespace_issuer = {
        .action = Action::REPLACE_CHILDREN_FRAGMENT,
        .xpath = "/samlp:Response/saml:Issuer",
        .fragment = "\n  " + idp_entity_id + "  \n",
    };
    expect_verify_ok(encode_base64(mutate_test_xml(response_minimal, {whitespace_issuer})));
    const XmlMutation comment_issuer = {
        .action = Action::REPLACE_CHILDREN_FRAGMENT,
        .xpath = "/samlp:Response/saml:Issuer",
        .fragment = R"XML(https://idp.<!-- x -->example.org/idp)XML",
    };
    expect_verify_ok(encode_base64(mutate_test_xml(response_minimal, {comment_issuer})));
    const XmlMutation long_issuer = {
        .action = Action::REPLACE_CHILDREN_FRAGMENT,
        .xpath = "/samlp:Response/saml:Issuer",
        .fragment = "https://idp.example.org/" + std::string(1024, 'x'),
    };
    expect_verify_refused(encode_base64(mutate_test_xml(response_minimal, {long_issuer})),
                          CODE_ISSUER, "not_an_entity_id");
}

TEST_CASE_FIXTURE(SignatureFixture, "signature policy") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_assertion[] = {
#embed "fixtures/signed_assertion_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_assertion_advice[] = {
#embed "fixtures/signed_assertion_with_advice.xml" suffix(, '\0')
    };
    static const char signed_assertion_bad_advice[] = {
#embed "fixtures/signed_assertion_with_invalid_advice_signature.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture();

    const XmlMutation remove_assertion_signature = {
        .action = Action::REMOVE,
        .xpath = "/samlp:Response/saml:Assertion/ds:Signature",
    };
    const std::string unsigned_assertion =
        mutate_test_xml(signed_assertion, {remove_assertion_signature});
    VerifiedMessage none =
        verify_post_message(encode_base64(unsigned_assertion), response_expectation());
    CHECK(top_assertions(none).empty());
    CHECK_EQ(none.removed.size(), 1);
    if (none.removed.size() == 1) {
        CHECK_EQ(none.removed[0].name, "Assertion");
        CHECK_EQ(none.removed[0].id, "_a1");
        CHECK_EQ(none.removed[0].reason, SignatureReason::NOT_SIGNED);
    }

    expect_verify_refused(encode_base64(signed_assertion),
                          policy_expectation(SignaturePolicy::RESPONSE), CODE_SIGNATURE,
                          "not_signed");
    VerifiedMessage response_policy = verify_post_message(
        encode_base64(signed_response), policy_expectation(SignaturePolicy::RESPONSE));
    CHECK(response_policy.root_signed);

    VerifiedMessage assertion_policy = verify_post_message(
        encode_base64(signed_response), policy_expectation(SignaturePolicy::ASSERTIONS));
    CHECK(top_assertions(assertion_policy).empty());
    CHECK_EQ(assertion_policy.removed.size(), 1);
    if (assertion_policy.removed.size() == 1) {
        CHECK_EQ(assertion_policy.removed[0].reason, SignatureReason::NOT_SIGNED);
    }
    VerifiedMessage signed_assertion_policy = verify_post_message(
        encode_base64(signed_assertion), policy_expectation(SignaturePolicy::ASSERTIONS));
    CHECK_EQ(top_assertions(signed_assertion_policy).size(), 1);

    VerifiedMessage either =
        verify_post_message(encode_base64(signed_response), response_expectation());
    CHECK_EQ(top_assertions(either).size(), 1);

    VerifiedMessage signed_advice =
        verify_post_message(encode_base64(signed_assertion_advice), response_expectation());
    CHECK(signed_advice.removed.empty());
    std::vector<xml::Node> signed_advice_assertions = top_assertions(signed_advice);
    CHECK_EQ(signed_advice_assertions.size(), 1);
    if (signed_advice_assertions.size() == 1) {
        CHECK(signed_advice_assertions[0].all_text().find("advice@example.org") !=
              std::string::npos);
    }

    const std::string unsigned_advice_document =
        mutate_test_xml(signed_assertion_advice, {remove_assertion_signature});
    VerifiedMessage unsigned_advice =
        verify_post_message(encode_base64(unsigned_advice_document), response_expectation());
    CHECK(top_assertions(unsigned_advice).empty());
    CHECK_EQ(unsigned_advice.removed.size(), 1);
    if (unsigned_advice.removed.size() == 1) {
        CHECK_EQ(unsigned_advice.removed[0].id, "_a1");
    }

    VerifiedMessage bad_advice =
        verify_post_message(encode_base64(signed_assertion_bad_advice), response_expectation());
    CHECK_EQ(bad_advice.removed.size(), 1);
    if (bad_advice.removed.size() == 1) {
        CHECK_EQ(bad_advice.removed[0].name, "Assertion");
        CHECK_EQ(bad_advice.removed[0].id, "_advice");
        CHECK_EQ(bad_advice.removed[0].reason, SignatureReason::NOT_VERIFIED);
    }
    std::vector<xml::Node> bad_advice_assertions = top_assertions(bad_advice);
    CHECK_EQ(bad_advice_assertions.size(), 1);
    if (bad_advice_assertions.size() == 1) {
        CHECK_EQ(bad_advice_assertions[0].all_text().find("advice@example.org"), std::string::npos);
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "namespace and ID rules") {
    static const char response_assertion[] = {
#embed "fixtures/content/response_assertion.xml" suffix(, '\0')
    };
    static const char signed_assertion[] = {
#embed "fixtures/signed_assertion_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_response_evil_prefix[] = {
#embed "fixtures/signed_response_evil_assertion_prefixed_namespace.xml" suffix(, '\0')
    };
    static const char signed_response_evil_default[] = {
#embed "fixtures/signed_response_evil_assertion_default_namespace.xml" suffix(, '\0')
    };
    static const char signed_response_evil_no_ns[] = {
#embed "fixtures/signed_response_evil_assertion_no_namespace.xml" suffix(, '\0')
    };
    static const char signature_response_default_namespace_bytes[] = {
#embed "fixtures/signature/signed_response_default_namespace.xml" suffix(, '\0')
    };
    static const char response_wrong_signature_namespace[] = {
#embed "fixtures/signature/response_assertion_wrong_signature_namespace.xml" suffix(, '\0')
    };
    const std::string signature_response_default_namespace =
        compact_xml(signature_response_default_namespace_bytes);
    using Action = XmlMutation::Action;
    start_signature_fixture();

    struct AcceptedNamespaceCase {
        const char *name;
        std::string fragment;
    };
    const std::vector<AcceptedNamespaceCase> accepted_namespace_cases = {
        {"namespace URI at the limit",
         xml_element_fragment(
             {.name = {"a", ""}, .namespaces = {{"p", "urn:" + std::string(2044, 'u')}}})},
        {"namespace prefix at the limit",
         xml_element_fragment(
             {.name = {"a", ""}, .namespaces = {{std::string(64, 'p'), "urn:x"}}})},
    };
    for (const AcceptedNamespaceCase &row : accepted_namespace_cases) {
        SUBCASE(row.name) {
            const XmlMutation append = {
                .action = Action::APPEND_FRAGMENT,
                .xpath = "/samlp:Response",
                .fragment = row.fragment,
            };
            expect_verify_ok(encode_base64(mutate_test_xml(response_assertion, {append})));
        }
    }

    struct RefusedNamespaceCase {
        const char *name;
        std::string fragment;
        int32_t code;
        const char *detail;
    };
    const std::vector<RefusedNamespaceCase> refused_namespace_cases = {
        {"namespace URI above the limit",
         xml_element_fragment(
             {.name = {"a", ""}, .namespaces = {{"p", "urn:" + std::string(2045, 'u')}}}),
         CODE_LIMIT, "namespace_too_long"},
        {"namespace prefix above the limit",
         xml_element_fragment({.name = {"a", ""}, .namespaces = {{std::string(65, 'p'), "urn:x"}}}),
         CODE_LIMIT, "namespace_too_long"},
        {"default namespace URI above the limit",
         std::format(R"XML(<a xmlns="{}"/>)XML", "urn:" + std::string(2996, 'u')), CODE_LIMIT,
         "namespace_too_long"},
        {"duplicate namespace URI", R"XML(<a xmlns:p="urn:x" xmlns:q="urn:x" p:b="1" q:b="2"/>)XML",
         CODE_MALFORMED, "not_xml"},
    };
    for (const RefusedNamespaceCase &row : refused_namespace_cases) {
        SUBCASE(row.name) {
            const XmlMutation append = {
                .action = Action::APPEND_FRAGMENT,
                .xpath = "/samlp:Response",
                .fragment = row.fragment,
            };
            const std::string document = mutate_test_xml(response_assertion, {append});
            expect_verify_refused(encode_base64(document), row.code, row.detail);
        }
    }

    struct EvilAssertionCase {
        const char *name;
        const char *document;
    };
    const std::vector<EvilAssertionCase> evil_assertion_cases = {
        {"prefixed wrong assertion namespace", signed_response_evil_prefix},
        {"default wrong assertion namespace", signed_response_evil_default},
        {"unqualified wrong assertion namespace", signed_response_evil_no_ns},
    };
    for (const EvilAssertionCase &row : evil_assertion_cases) {
        SUBCASE(row.name) {
            VerifiedMessage result =
                verify_post_message(encode_base64(row.document), response_expectation());
            CHECK(top_assertions(result).empty());
        }
    }

    SUBCASE("signature in a wrong namespace removes the assertion") {
        VerifiedMessage wrong_namespace = verify_post_message(
            encode_base64(response_wrong_signature_namespace), response_expectation());
        CHECK(top_assertions(wrong_namespace).empty());
        CHECK_EQ(wrong_namespace.removed.size(), 1);
        if (wrong_namespace.removed.size() == 1) {
            CHECK_EQ(wrong_namespace.removed[0].name, "Assertion");
            CHECK_EQ(wrong_namespace.removed[0].id, "_a1");
            CHECK_EQ(wrong_namespace.removed[0].reason, SignatureReason::NOT_SIGNED);
        }
    }

    SUBCASE("namespace-qualified ID attribute") {
        const XmlMutation append = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response",
            .fragment = R"XML(<a xmlns:p="urn:x" p:ID="_r1"/>)XML",
        };
        expect_verify_ok(encode_base64(mutate_test_xml(response_assertion, {append})));
    }

    SUBCASE("default namespace response has no issuer") {
        expect_verify_refused(encode_base64(signature_response_default_namespace), CODE_ISSUER,
                              "no_issuer");
    }

    SUBCASE("duplicate assertion ID") {
        const XmlMutation duplicate_id_mutation = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response",
            .fragment = R"XML(
                <saml:Assertion ID="_a1" Version="2.0" IssueInstant="2026-01-01T00:00:00Z">
                    <saml:Issuer>https://idp.example.org/idp</saml:Issuer>
                    <saml:AttributeStatement>
                        <saml:Attribute Name="mail">
                            <saml:AttributeValue>evil</saml:AttributeValue>
                        </saml:Attribute>
                    </saml:AttributeStatement>
                </saml:Assertion>
            )XML",
        };
        const std::string document = mutate_test_xml(signed_assertion, {duplicate_id_mutation});
        expect_verify_refused(encode_base64(document), CODE_MALFORMED, "duplicate_id");
    }

    SUBCASE("xml:id attribute") {
        const XmlMutation xml_id_mutation = {
            .action = Action::INSERT_BEFORE_FRAGMENT,
            .xpath = "/samlp:Response/samlp:Status",
            .fragment = R"XML(
                <samlp:Extensions>
                    <e xml:id="_a1"/>
                </samlp:Extensions>
            )XML",
        };
        const std::string document = mutate_test_xml(signed_assertion, {xml_id_mutation});
        expect_verify_refused(encode_base64(document), CODE_MALFORMED, "xml_id");
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "signature namespace limit settings") {
    static const char response_minimal[] = {
#embed "fixtures/response_minimal.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    prepare_signature_environment();
    Settings base = fixture_settings();
    start_process(base);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);

    SUBCASE("namespace URI length") {
        const std::string uri = "urn:" + std::string(92, 'u');
        const XmlMutation append = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response",
            .fragment = xml_element_fragment({.name = {"a", ""}, .namespaces = {{"p", uri}}}),
        };
        const std::string document = mutate_test_xml(response_minimal, {append});
        expect_verify_ok(encode_base64(document));
        Settings settings = base;
        settings.limits.namespace_uri_bytes = 64;
        start_process(settings);
        expect_verify_refused(encode_base64(document), CODE_LIMIT, "namespace_too_long");
    }

    SUBCASE("large namespace URI limit") {
        const std::string uri = "urn:" + std::string(4996, 'u');
        const XmlMutation append = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response",
            .fragment = xml_element_fragment({.name = {"a", ""}, .namespaces = {{"p", uri}}}),
        };
        Settings settings = base;
        settings.limits.namespace_uri_bytes = 8192;
        start_process(settings);
        expect_verify_ok(encode_base64(mutate_test_xml(response_minimal, {append})));
    }

    SUBCASE("namespace prefix length limit") {
        const XmlMutation append = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response",
            .fragment =
                xml_element_fragment({.name = {"a", ""}, .namespaces = {{"pppppppppp", "urn:x"}}}),
        };
        const std::string document = mutate_test_xml(response_minimal, {append});
        Settings settings = base;
        settings.limits.namespace_prefix_bytes = 8;
        start_process(settings);
        expect_verify_refused(encode_base64(document), CODE_LIMIT, "namespace_too_long");
    }

    SUBCASE("namespace count limit") {
        std::vector<xml::Namespace> namespaces;
        for (int number = 0; number < 9; number++) {
            const std::string name = "n" + std::to_string(number);
            namespaces.push_back({name, "urn:" + name});
        }
        const XmlMutation append = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response",
            .fragment = xml_element_fragment({.name = {"a", ""}, .namespaces = namespaces}),
        };
        const std::string document = mutate_test_xml(response_minimal, {append});
        Settings settings = base;
        settings.limits.namespaces = 8;
        start_process(settings);
        expect_verify_refused(encode_base64(document), CODE_LIMIT, "too_many_namespaces");
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "signature inclusive prefix limit settings") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    prepare_signature_environment();
    Settings base = fixture_settings();
    start_process(base);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);

    const XmlMutation limited_transforms = {
        .action = Action::REPLACE_CHILDREN_FRAGMENT,
        .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms",
        .fragment = R"XML(
            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#">
                <ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="p0 p1"/>
            </ds:Transform>
        )XML",
    };
    const std::string document = mutate_test_xml(signed_response, {limited_transforms});
    expect_verify_refused(encode_base64(document), CODE_SIGNATURE, "not_verified");
    Settings settings = base;
    settings.limits.inclusive_prefixes = 1;
    start_process(settings);
    expect_verify_refused(encode_base64(document), CODE_SIGNATURE, "not_permitted");
}

TEST_CASE_FIXTURE(SignatureFixture, "signature element and attribute limit settings") {
    static const char response_minimal[] = {
#embed "fixtures/response_minimal.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    prepare_signature_environment();
    Settings base = fixture_settings();
    start_process(base);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);

    SUBCASE("element limit") {
        const std::string element = xml_element_fragment({.name = {"a", ""}});
        std::string content;
        for (int number = 0; number < 100; number++) {
            content += element;
        }
        const XmlMutation append = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response",
            .fragment = content,
        };
        const std::string document = mutate_test_xml(response_minimal, {append});
        expect_verify_ok(encode_base64(document));
        Settings settings = base;
        settings.limits.elements = 100;
        start_process(settings);
        expect_verify_refused(encode_base64(document), CODE_LIMIT, "too_many_elements");
    }

    SUBCASE("attribute limit") {
        const std::string element =
            xml_element_fragment({.name = {"a", ""}, .attributes = {{{"b"}, "1"}}});
        std::string content;
        for (int number = 0; number < 100; number++) {
            content += element;
        }
        const XmlMutation append = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response",
            .fragment = content,
        };
        const std::string document = mutate_test_xml(response_minimal, {append});
        Settings settings = base;
        settings.limits.attributes = 100;
        start_process(settings);
        expect_verify_refused(encode_base64(document), CODE_LIMIT, "too_many_attributes");
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "signature count limit settings") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_nested[] = {
#embed "fixtures/signed_nested_elements.xml" suffix(, '\0')
    };
    static const char response_two_signed_extensions[] = {
#embed "fixtures/response_two_signed_extensions.xml" suffix(, '\0')
    };
    static const char idp_metadata_two_certs[] = {
#embed "fixtures/idp_metadata_other_and_idp_certificates.xml" suffix(, '\0')
    };
    prepare_signature_environment();
    Settings base = fixture_settings();
    start_process(base);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);

    SUBCASE("signature count") {
        expect_verify_ok(encode_base64(response_two_signed_extensions));
        Settings settings = base;
        settings.limits.signatures = 1;
        start_process(settings);
        expect_verify_refused(encode_base64(response_two_signed_extensions), CODE_LIMIT,
                              "too_many_signatures");
    }

    SUBCASE("nested signature depth") {
        VerifiedMessage nested =
            verify_post_message(encode_base64(signed_nested), response_expectation());
        CHECK_EQ(nested.signatures.size(), 2);
        Settings settings = base;
        settings.limits.nested_levels = 1;
        start_process(settings);
        expect_verify_refused(encode_base64(signed_nested), CODE_LIMIT, "signed_depth");
    }

    SUBCASE("certificate count") {
        write_file(metadata_path(process_state().metadata_dir, idp_entity_id),
                   idp_metadata_two_certs);
        start_process(base);
        VerifiedMessage certificates =
            verify_post_message(encode_base64(signed_response), response_expectation());
        CHECK_EQ(certificates.metadata.certificates_ignored, 0);
        Settings settings = base;
        settings.limits.certificates = 1;
        start_process(settings);
        expect_verify_refused(encode_base64(signed_response), CODE_SIGNATURE, "not_verified");
        write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);
        start_process(base);
    }
}

TEST_CASE("signature limit setting ranges") {
    struct InvalidSettingCase {
        const char *name;
        const char *option;
        const char *value;
    };
    const std::vector<InvalidSettingCase> cases = {
        {"namespace URI bytes below the minimum", "--limits-namespace-uri-bytes", "63"},
        {"elements above the maximum", "--limits-elements", "100001"},
        {"certificates below the minimum", "--limits-certificates", "0"},
    };
    for (const InvalidSettingCase &row : cases) {
        SUBCASE(row.name) {
            bool threw = false;
            try {
                (void)read_settings({row.option, row.value});
            } catch (const StartError &) {
                threw = true;
            } catch (...) {
                threw = true;
                CHECK(false);
            }
            CHECK(threw);
        }
    }
}
