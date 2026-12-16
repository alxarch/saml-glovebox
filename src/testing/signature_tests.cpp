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
    using Action = XmlMutation::Action;
    const std::string HMAC_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
    const std::string DIGEST_MD5 = "http://www.w3.org/2001/04/xmldsig-more#md5";
    const std::string XPATH = "http://www.w3.org/TR/1999/REC-xpath-19991116";

    const auto prefixes = [](int count) {
        std::string words;
        for (int number = 0; number < count; number++) {
            if (number != 0) {
                words += " ";
            }
            words += "p" + std::to_string(number);
        }
        return xml::Element{
            .name = xml::EXC_C14N.InclusiveNamespaces,
            .attributes = {{{"PrefixList"}, words}},
            .namespaces = {{"ec", xml::NS_EXC_C14N}},
        };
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
    const auto signature_with_transforms = [](const std::string &transforms) {
        return fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, transforms);
    };

    const auto expect_invalid_signature = [&](const std::string &signature,
                                              SignatureReason reason) {
        expect_invalid(response(signature), reason);
    };

    prepare_signature_libraries();

    // SignatureRuleTest: the examination before xmlsec.
    expect_invalid_signature(fake_signature("_r1", INCLUSIVE), SignatureReason::NOT_PERMITTED);

    {
        const std::string transforms = transform(ENVELOPED) + transform(INCLUSIVE);
        expect_invalid_signature(signature_with_transforms(transforms),
                                 SignatureReason::NOT_PERMITTED);
    }
    {
        const xml::Element xpath = {
            .name = {"XPath", xml::NS_DSIG},
            .text = "not(ancestor-or-self::saml:AttributeStatement)",
        };
        const std::string transforms = transform(ENVELOPED) + transform(XPATH, xpath);
        expect_invalid_signature(signature_with_transforms(transforms),
                                 SignatureReason::NOT_PERMITTED);
    }
    {
        const std::string transforms =
            transform(ENVELOPED) + transform(EXCLUSIVE) + transform(EXCLUSIVE);
        expect_invalid_signature(signature_with_transforms(transforms),
                                 SignatureReason::NOT_PERMITTED);
    }
    {
        const std::string transforms = transform(EXCLUSIVE);
        expect_invalid_signature(signature_with_transforms(transforms),
                                 SignatureReason::NOT_VERIFIED);
    }
    {
        const std::string transforms = transform(ENVELOPED) + transform(EXCLUSIVE, prefixes(64));
        expect_invalid_signature(signature_with_transforms(transforms),
                                 SignatureReason::NOT_VERIFIED);
    }
    {
        const std::string transforms = transform(ENVELOPED) + transform(EXCLUSIVE, prefixes(65));
        expect_invalid_signature(signature_with_transforms(transforms),
                                 SignatureReason::NOT_PERMITTED);
    }
    {
        const std::string transforms =
            transform(ENVELOPED) +
            transform(EXCLUSIVE, std::vector<xml::Element>{prefixes(1), prefixes(1)});
        expect_invalid_signature(signature_with_transforms(transforms),
                                 SignatureReason::NOT_PERMITTED);
    }

    const std::string base_response = response(fake_signature("_r1"));
    for (int count : {64, 65}) {
        const XmlMutation mutation = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod",
            .fragment = xml_element_fragment(prefixes(count)),
        };
        const std::string changed = mutate_test_xml(base_response, {mutation});
        expect_invalid(changed, count == 64 ? SignatureReason::NOT_VERIFIED
                                            : SignatureReason::NOT_PERMITTED);
    }

    const xml::Element other = {.name = {"Other", xml::NS_DSIG}};
    const std::string other_fragment = xml_fragment_with_namespaces(other, {{"ds", xml::NS_DSIG}});
    for (const std::string &path :
         {std::string("/samlp:Response/ds:Signature/ds:SignedInfo/ds:SignatureMethod"),
          std::string("/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/"
                      "ds:DigestMethod"),
          std::string("/samlp:Response/ds:Signature/ds:SignedInfo/"
                      "ds:CanonicalizationMethod")}) {
        const XmlMutation mutation = {
            .action = Action::APPEND_FRAGMENT,
            .xpath = path,
            .fragment = other_fragment,
        };
        const std::string changed = mutate_test_xml(base_response, {mutation});
        expect_invalid(changed, SignatureReason::NOT_PERMITTED);
    }

    {
        const std::string transforms = transform(ENVELOPED) + transform(EXCLUSIVE, other);
        expect_invalid_signature(signature_with_transforms(transforms),
                                 SignatureReason::NOT_PERMITTED);
    }
    expect_invalid_signature(fake_signature("_r1", EXCLUSIVE, HMAC_SHA256),
                             SignatureReason::NOT_PERMITTED);
    expect_invalid_signature(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_MD5),
                             SignatureReason::NOT_PERMITTED);

    const std::string evil_object = R"XML(
            <ds:Object>
                <saml:Assertion ID="_evil"/>
            </ds:Object>
        )XML";
    const std::string evil_signature = fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                                      std::nullopt, std::nullopt, "", evil_object);
    expect_invalid_signature(evil_signature, SignatureReason::NOT_PERMITTED);

    const std::string duplicate_reference = R"XML(
            <ds:Reference URI="#_r1">
                <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                <ds:DigestValue>AAAA</ds:DigestValue>
            </ds:Reference>
        )XML";
    const std::string duplicate_signature =
        fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, std::nullopt, std::nullopt,
                       duplicate_reference);
    expect_invalid_signature(duplicate_signature, SignatureReason::WRONG_REFERENCE);

    const std::string wrong_reference =
        fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, std::nullopt, "#_a1");
    expect_invalid_signature(wrong_reference, SignatureReason::WRONG_REFERENCE);

    const auto start = std::chrono::steady_clock::now();
    for (const std::string &uri :
         {std::string("file:///etc/passwd"), std::string("http://127.0.0.1:1/x"), std::string("x"),
          std::string("urn:example")}) {
        const std::string signature =
            fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, std::nullopt, uri);
        expect_invalid_signature(signature, SignatureReason::WRONG_REFERENCE);
    }
    const std::string xpointer = fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                                std::nullopt, "#xpointer(//*[count(//*)&gt;0])");
    expect_invalid_signature(xpointer, SignatureReason::WRONG_REFERENCE);
    const double elapsed =
        std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    CHECK(elapsed < 2.0);
}

TEST_CASE("signed message verification") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_assertion[] = {
#embed "fixtures/signed_assertion_rsa_sha256.xml" suffix(, '\0')
    };
    static const char certificate_base64[] = {
#embed "fixtures/fixture_idp_certificate.b64" suffix(, '\0')
    };
    static const char local_descriptor[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
    };
    static const char local_key[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
    };
    static const char idp_metadata[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
    };
    static const char idp_entity_id[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
    };
    start_signature_fixture(local_descriptor, local_key, idp_metadata, idp_entity_id);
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

TEST_CASE("signature wrapping") {
    static const char local_descriptor[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
    };
    static const char local_key[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
    };
    static const char idp_metadata[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
    };
    static const char idp_entity_id[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
    };
    static const char signature_wrapping_evil_before_signed_bytes[] = {
#embed "fixtures/signature/wrapping_evil_before_signed.xml" suffix(, '\0')
    };
    const std::string signature_wrapping_evil_before_signed =
        compact_xml(signature_wrapping_evil_before_signed_bytes);
    static const char signature_wrapping_evil_after_signed_bytes[] = {
#embed "fixtures/signature/wrapping_evil_after_signed.xml" suffix(, '\0')
    };
    const std::string signature_wrapping_evil_after_signed =
        compact_xml(signature_wrapping_evil_after_signed_bytes);
    static const char signature_wrapping_duplicate_id_bytes[] = {
#embed "fixtures/signature/wrapping_duplicate_id.xml" suffix(, '\0')
    };
    const std::string signature_wrapping_duplicate_id =
        compact_xml(signature_wrapping_duplicate_id_bytes);
    static const char signature_wrapping_assertion_in_extensions_bytes[] = {
#embed "fixtures/signature/wrapping_assertion_in_extensions.xml" suffix(, '\0')
    };
    const std::string signature_wrapping_assertion_in_extensions =
        compact_xml(signature_wrapping_assertion_in_extensions_bytes);
    static const char signature_wrapping_advice_with_evil_bytes[] = {
#embed "fixtures/signature/wrapping_advice_with_evil.xml" suffix(, '\0')
    };
    const std::string signature_wrapping_advice_with_evil =
        compact_xml(signature_wrapping_advice_with_evil_bytes);
    static const char signature_wrapping_advice_changed_bytes[] = {
#embed "fixtures/signature/wrapping_advice_changed.xml" suffix(, '\0')
    };
    const std::string signature_wrapping_advice_changed =
        compact_xml(signature_wrapping_advice_changed_bytes);
    static const char signature_wrapping_object_with_evil_bytes[] = {
#embed "fixtures/signature/wrapping_object_with_evil.xml" suffix(, '\0')
    };
    const std::string signature_wrapping_object_with_evil =
        compact_xml(signature_wrapping_object_with_evil_bytes);
    static const char signature_wrapping_nested_response_no_status_bytes[] = {
#embed "fixtures/signature/wrapping_nested_response_no_status.xml" suffix(, '\0')
    };
    const std::string signature_wrapping_nested_response_no_status =
        compact_xml(signature_wrapping_nested_response_no_status_bytes);
    static const char signature_wrapping_comment_in_text_bytes[] = {
#embed "fixtures/signature/wrapping_comment_in_text.xml" suffix(, '\0')
    };
    const std::string signature_wrapping_comment_in_text =
        compact_xml(signature_wrapping_comment_in_text_bytes);
    start_signature_fixture(local_descriptor, local_key, idp_metadata, idp_entity_id);

    struct WrappingOutcome {
        bool refused = false;
        std::string detail;
        bool root_signed = false;
        std::vector<std::string> assertions;
    };

    const auto wrapping_outcome = [](const std::string &xml) {
        WrappingOutcome outcome;
        try {
            VerifiedMessage result =
                verify_post_message(encode_base64(xml), response_expectation());
            outcome.root_signed = result.root_signed;
            for (xml::Node assertion : top_assertions(result)) {
                CHECK_EQ(assertion.all_text().find("evil"), std::string::npos);
                outcome.assertions.push_back(std::string(assertion.attr("ID").value_or("")));
            }
        } catch (const Refusal &refusal) {
            outcome.refused = true;
            outcome.detail = std::string(refusal_detail_text(refusal.detail));
        } catch (...) {
            outcome.refused = true;
            outcome.detail = "unknown";
        }
        return outcome;
    };

    const auto check_wrapping_ok = [&](const std::string &xml,
                                       const std::vector<std::string> &assertion_ids) {
        WrappingOutcome outcome = wrapping_outcome(xml);
        CHECK(!outcome.refused);
        if (!outcome.refused) {
            CHECK_EQ(outcome.assertions, assertion_ids);
        }
    };

    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
    const auto check_wrapping_refused = [&](const std::string &xml, const std::string &detail) {
        WrappingOutcome outcome = wrapping_outcome(xml);
        CHECK(outcome.refused);
        if (outcome.refused) {
            CHECK_EQ(outcome.detail, detail);
        }
    };

    check_wrapping_ok(signature_wrapping_evil_before_signed, {"_a1"});
    check_wrapping_ok(signature_wrapping_evil_after_signed, {"_a1"});
    check_wrapping_refused(signature_wrapping_duplicate_id, "duplicate_id");
    check_wrapping_ok(signature_wrapping_assertion_in_extensions, {});
    check_wrapping_ok(signature_wrapping_advice_with_evil, {});
    check_wrapping_refused(signature_wrapping_advice_changed, "not_verified");
    check_wrapping_refused(signature_wrapping_object_with_evil, "not_permitted");
    WrappingOutcome wrapped = wrapping_outcome(signature_wrapping_nested_response_no_status);
    if (!wrapped.refused) {
        CHECK(!wrapped.root_signed);
        CHECK(wrapped.assertions.empty());
    }
    CHECK(wrapping_outcome(signature_wrapping_comment_in_text).refused);
}

TEST_CASE("issuer rules") {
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
    static const char local_descriptor[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
    };
    static const char local_key[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
    };
    static const char idp_metadata[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
    };
    static const char idp_entity_id[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture(local_descriptor, local_key, idp_metadata, idp_entity_id);

    const XmlMutation remove_issuer = {
        .action = Action::REMOVE,
        .xpath = "/samlp:Response/saml:Issuer",
    };
    const std::string no_issuer = mutate_test_xml(response(""), {remove_issuer});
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
    const std::string bad_format = mutate_test_xml(response(""), {bad_format_mutation});
    expect_verify_refused(encode_base64(bad_format), CODE_ISSUER, "format");

    const std::string evil_issuer = xml_fragment_with_namespaces(
        {.name = xml::SAML.Issuer, .text = "https://evil.example.org"}, {{"saml", xml::NS_SAML}});
    const XmlMutation evil_issuer_mutation = {
        .action = Action::INSERT_BEFORE_FRAGMENT,
        .xpath = "/samlp:Response/saml:Issuer",
        .fragment = evil_issuer,
    };
    const std::string two_issuers = mutate_test_xml(response(""), {evil_issuer_mutation});
    expect_verify_refused(encode_base64(two_issuers), CODE_ISSUER, "two_issuers");

    expect_verify_ok(
        encode_base64(response_with_issuer("\n  " + std::string(idp_entity_id) + "  \n")));
    expect_verify_ok(
        encode_base64(response_with_issuer(R"XML(https://idp.<!-- x -->example.org/idp)XML")));
    expect_verify_refused(
        encode_base64(response_with_issuer("https://idp.example.org/" + std::string(1024, 'x'))),
        CODE_ISSUER, "not_an_entity_id");
}

TEST_CASE("signature policy") {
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
    static const char local_descriptor[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
    };
    static const char local_key[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
    };
    static const char idp_metadata[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
    };
    static const char idp_entity_id[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture(local_descriptor, local_key, idp_metadata, idp_entity_id);

    VerifiedMessage none =
        verify_post_message(encode_base64(response("", assertion("_a1"))), response_expectation());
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

    const std::string advice = xml_fragment_with_namespaces(
        {.name = xml::SAML.Advice}, {{"saml", xml::NS_SAML}, {"ds", xml::NS_DSIG}},
        {{
            .action = Action::APPEND_FRAGMENT,
            .xpath = "//saml:Advice",
            .fragment = assertion("_advice", "", "advice@example.org"),
        }});
    VerifiedMessage signed_advice =
        verify_post_message(encode_base64(signed_assertion_advice), response_expectation());
    CHECK(signed_advice.removed.empty());
    std::vector<xml::Node> signed_advice_assertions = top_assertions(signed_advice);
    CHECK_EQ(signed_advice_assertions.size(), 1);
    if (signed_advice_assertions.size() == 1) {
        CHECK(signed_advice_assertions[0].all_text().find("advice@example.org") !=
              std::string::npos);
    }

    VerifiedMessage unsigned_advice = verify_post_message(
        encode_base64(response("", assertion("_a1", advice))), response_expectation());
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

TEST_CASE("namespace and ID rules") {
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
    static const char local_descriptor[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
    };
    static const char local_key[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
    };
    static const char idp_metadata[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
    };
    static const char idp_entity_id[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
    };
    static const char signature_response_default_namespace_bytes[] = {
#embed "fixtures/signature/signed_response_default_namespace.xml" suffix(, '\0')
    };
    const std::string signature_response_default_namespace =
        compact_xml(signature_response_default_namespace_bytes);
    using Action = XmlMutation::Action;
    start_signature_fixture(local_descriptor, local_key, idp_metadata, idp_entity_id);

    const auto long_uri = [](int length) {
        return "urn:" + std::string(static_cast<size_t>(length) - 4, 'u');
    };
    const auto element_a = [](const std::vector<xml::Namespace> &namespaces) {
        return xml_element_fragment({.name = {"a", ""}, .namespaces = namespaces});
    };
    expect_verify_ok(encode_base64(response("", element_a({{"p", long_uri(2048)}}))));
    expect_verify_refused(encode_base64(response("", element_a({{"p", long_uri(2049)}}))),
                          CODE_LIMIT, "namespace_too_long");
    expect_verify_ok(encode_base64(response("", element_a({{std::string(64, 'p'), "urn:x"}}))));
    expect_verify_refused(encode_base64(response("", element_a({{std::string(65, 'p'), "urn:x"}}))),
                          CODE_LIMIT, "namespace_too_long");
    expect_verify_refused(
        encode_base64(response("", std::format(R"XML(<a xmlns="{}"/>)XML", long_uri(3000)))),
        CODE_LIMIT, "namespace_too_long");

    expect_verify_refused(encode_base64(response("", R"XML(
        <a xmlns:p="urn:x" xmlns:q="urn:x" p:b="1" q:b="2"/>
    )XML")),
                          CODE_MALFORMED, "not_xml");

    for (const char *fixture :
         {signed_response_evil_prefix, signed_response_evil_default, signed_response_evil_no_ns}) {
        VerifiedMessage result =
            verify_post_message(encode_base64(fixture), response_expectation());
        CHECK(top_assertions(result).empty());
    }

    const std::string wrong_namespace_signature = R"XML(
        <ds:Signature xmlns:ds="urn:evil">
            <ds:SignedInfo>
                <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
                <ds:SignatureMethod
                    Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
                <ds:Reference URI="#_a1">
                    <ds:Transforms>
                        <ds:Transform
                            Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
                        <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
                    </ds:Transforms>
                    <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
                    <ds:DigestValue>AAAA</ds:DigestValue>
                </ds:Reference>
            </ds:SignedInfo>
            <ds:SignatureValue>AAAA</ds:SignatureValue>
            <ds:KeyInfo>
                <ds:X509Data/>
            </ds:KeyInfo>
        </ds:Signature>
    )XML";
    VerifiedMessage wrong_namespace =
        verify_post_message(encode_base64(response("", assertion("_a1", "", "user@example.org",
                                                                 wrong_namespace_signature))),
                            response_expectation());
    CHECK(top_assertions(wrong_namespace).empty());
    CHECK_EQ(wrong_namespace.removed.size(), 1);
    if (wrong_namespace.removed.size() == 1) {
        CHECK_EQ(wrong_namespace.removed[0].name, "Assertion");
        CHECK_EQ(wrong_namespace.removed[0].id, "_a1");
        CHECK_EQ(wrong_namespace.removed[0].reason, SignatureReason::NOT_SIGNED);
    }

    expect_verify_ok(
        encode_base64(response("", xml_element_fragment({.name = {"a", ""},
                                                         .attributes = {{{"ID", "urn:x"}, "_r1"}},
                                                         .namespaces = {{"p", "urn:x"}}}))));

    expect_verify_refused(encode_base64(signature_response_default_namespace), CODE_ISSUER,
                          "no_issuer");

    const XmlMutation duplicate_id_mutation = {
        .action = Action::APPEND_FRAGMENT,
        .xpath = "/samlp:Response",
        .fragment = assertion("_a1", "", "evil"),
    };
    const std::string duplicate_id = mutate_test_xml(signed_assertion, {duplicate_id_mutation});
    expect_verify_refused(encode_base64(duplicate_id), CODE_MALFORMED, "duplicate_id");

    const std::string xml_id_element =
        xml_element_fragment({.name = {"e", ""}, .attributes = {{{"id", xml::NS_XML}, "_a1"}}});
    const XmlMutation xml_id_extension_mutation = {
        .action = Action::APPEND_FRAGMENT,
        .xpath = "//samlp:Extensions",
        .fragment = xml_id_element,
    };
    const std::string xml_id_extension = xml_fragment_with_namespaces(
        {.name = xml::SAMLP.Extensions}, {{"samlp", xml::NS_SAMLP}}, {xml_id_extension_mutation});
    const XmlMutation xml_id_mutation = {
        .action = Action::INSERT_BEFORE_FRAGMENT,
        .xpath = "/samlp:Response/samlp:Status",
        .fragment = xml_id_extension,
    };
    const std::string xml_id = mutate_test_xml(signed_assertion, {xml_id_mutation});
    expect_verify_refused(encode_base64(xml_id), CODE_MALFORMED, "xml_id");
}

TEST_CASE("signature limit settings") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_nested[] = {
#embed "fixtures/signed_nested_elements.xml" suffix(, '\0')
    };
    static const char idp_metadata_two_certs[] = {
#embed "fixtures/idp_metadata_other_and_idp_certificates.xml" suffix(, '\0')
    };
    static const char local_descriptor[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
    };
    static const char local_key[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
    };
    static const char idp_metadata[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
    };
    static const char idp_entity_id[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
    };
    const auto prefixes = [](int count) {
        std::string words;
        for (int number = 0; number < count; number++) {
            if (number != 0) {
                words += " ";
            }
            words += "p" + std::to_string(number);
        }
        return xml::Element{
            .name = xml::EXC_C14N.InclusiveNamespaces,
            .attributes = {{{"PrefixList"}, words}},
            .namespaces = {{"ec", xml::NS_EXC_C14N}},
        };
    };

    const auto expect_invalid_setting = [](const std::string &option, const std::string &value) {
        bool threw = false;
        try {
            (void)read_settings({option, value});
        } catch (const StartError &) {
            threw = true;
        } catch (...) {
            threw = true;
            CHECK(false);
        }
        CHECK(threw);
    };
    prepare_signature_environment(local_descriptor, local_key);

    Settings base = fixture_settings();
    start_process(base);

    const auto long_uri = [](int length) {
        return "urn:" + std::string(static_cast<size_t>(length) - 4, 'u');
    };
    const auto element_a = [](const std::vector<xml::Namespace> &namespaces) {
        return xml_element_fragment({.name = {"a", ""}, .namespaces = namespaces});
    };
    const std::string namespace_document = response("", element_a({{"p", long_uri(96)}}));
    expect_verify_ok(encode_base64(namespace_document));

    Settings namespaces = base;
    namespaces.limits.namespace_uri_bytes = 64;
    start_process(namespaces);
    expect_verify_refused(encode_base64(namespace_document), CODE_LIMIT, "namespace_too_long");

    Settings large_namespaces = base;
    large_namespaces.limits.namespace_uri_bytes = 8192;
    start_process(large_namespaces);
    expect_verify_ok(encode_base64(response("", element_a({{"p", long_uri(5000)}}))));

    Settings prefixes_limit = base;
    prefixes_limit.limits.namespace_prefix_bytes = 8;
    start_process(prefixes_limit);
    expect_verify_refused(encode_base64(response("", element_a({{"pppppppppp", "urn:x"}}))),
                          CODE_LIMIT, "namespace_too_long");

    std::vector<xml::Namespace> namespace_declarations;
    for (int number = 0; number < 9; number++) {
        const std::string name = "n" + std::to_string(number);
        namespace_declarations.push_back({name, "urn:" + name});
    }
    Settings namespace_count = base;
    namespace_count.limits.namespaces = 8;
    start_process(namespace_count);
    expect_verify_refused(encode_base64(response("", element_a(namespace_declarations))),
                          CODE_LIMIT, "too_many_namespaces");

    start_process(base);
    const xml::Element prefix_list = prefixes(2);
    const std::string prefix_transforms = transform(ENVELOPED) + transform(EXCLUSIVE, prefix_list);
    const std::string prefix_document =
        response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, prefix_transforms));
    expect_verify_refused(encode_base64(prefix_document), CODE_SIGNATURE, "not_verified");
    Settings prefix_limit = base;
    prefix_limit.limits.inclusive_prefixes = 1;
    start_process(prefix_limit);
    expect_verify_refused(encode_base64(prefix_document), CODE_SIGNATURE, "not_permitted");

    start_process(base);
    std::string hundred_elements;
    const std::string one_element = element_a({});
    for (int number = 0; number < 100; number++) {
        hundred_elements += one_element;
    }
    expect_verify_ok(encode_base64(response("", hundred_elements)));
    Settings element_limit = base;
    element_limit.limits.elements = 100;
    start_process(element_limit);
    expect_verify_refused(encode_base64(response("", hundred_elements)), CODE_LIMIT,
                          "too_many_elements");

    std::string hundred_attributes;
    const std::string one_attribute =
        xml_element_fragment({.name = {"a", ""}, .attributes = {{{"b"}, "1"}}});
    for (int number = 0; number < 100; number++) {
        hundred_attributes += one_attribute;
    }
    Settings attribute_limit = base;
    attribute_limit.limits.attributes = 100;
    start_process(attribute_limit);
    expect_verify_refused(encode_base64(response("", hundred_attributes)), CODE_LIMIT,
                          "too_many_attributes");

    start_process(base);
    std::vector<std::string> two_fake;
    for (int number = 0; number < 2; number++) {
        const std::string id = "_s" + std::to_string(number);
        two_fake.push_back(signed_element(id, {fake_signature(id)}));
    }
    const std::string two_fake_document = response("", signed_extensions(two_fake));
    expect_verify_ok(encode_base64(two_fake_document));
    Settings signature_limit = base;
    signature_limit.limits.signatures = 1;
    start_process(signature_limit);
    expect_verify_refused(encode_base64(two_fake_document), CODE_LIMIT, "too_many_signatures");

    start_process(base);
    VerifiedMessage nested =
        verify_post_message(encode_base64(signed_nested), response_expectation());
    CHECK_EQ(nested.signatures.size(), 2);
    Settings nested_limit = base;
    nested_limit.limits.nested_levels = 1;
    start_process(nested_limit);
    expect_verify_refused(encode_base64(signed_nested), CODE_LIMIT, "signed_depth");

    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata_two_certs);
    start_process(base);
    VerifiedMessage certificates =
        verify_post_message(encode_base64(signed_response), response_expectation());
    CHECK_EQ(certificates.metadata.certificates_ignored, 0);
    Settings certificate_limit = base;
    certificate_limit.limits.certificates = 1;
    start_process(certificate_limit);
    expect_verify_refused(encode_base64(signed_response), CODE_SIGNATURE, "not_verified");

    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);
    start_process(base);

    expect_invalid_setting("--limits-namespace-uri-bytes", "63");
    expect_invalid_setting("--limits-elements", "100001");
    expect_invalid_setting("--limits-certificates", "0");
}
