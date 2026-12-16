// The C++ tests of the signature rules, the verification of signed messages and the
// metadata rules of test/test_signatures.py. They call verify_signature and
// verify_post_message directly, not through JSON-RPC.
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <dirent.h>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/stat.h>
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
#include "signature_fixtures.hpp"
#include "signature_support.hpp"
#include "signature_test_sections.hpp"
#include "unit_tests.hpp"
#include "xml_test_support.hpp"

namespace {
using Action = XmlMutation::Action;

const std::string HMAC_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
const std::string DIGEST_MD5 = "http://www.w3.org/2001/04/xmldsig-more#md5";
const std::string XPATH = "http://www.w3.org/TR/1999/REC-xpath-19991116";

const xml::Element EVIL_OBJECT = {
    .name = {"Object", xml::NS_DSIG},
    .namespaces =
        {
            {"ds", xml::NS_DSIG},
            {"saml", xml::NS_SAML},
        },
    .children =
        {
            {.name = xml::SAML.Assertion, .attributes = {{{"ID"}, "_evil"}}},
        },
};

const xml::Element DUPLICATE_REFERENCE = {
    .name = xml::DSIG.Reference,
    .attributes = {{{"URI"}, "#_r1"}},
    .namespaces = {{"ds", xml::NS_DSIG}},
    .children =
        {
            {.name = xml::DSIG.DigestMethod,
             .attributes =
                 {
                     {{"Algorithm"}, "http://www.w3.org/2001/04/xmlenc#sha256"},
                 }},
            {.name = xml::DSIG.DigestValue, .text = "AAAA"},
        },
};

const xml::Element WRONG_NAMESPACE_SIGNATURE = {
    .name = {"Signature", "urn:evil"},
    .namespaces = {{"ds", "urn:evil"}},
    .children =
        {
            {.name = {"SignedInfo", "urn:evil"},
             .children =
                 {
                     {.name = {"CanonicalizationMethod", "urn:evil"},
                      .attributes =
                          {
                              {{"Algorithm"}, "http://www.w3.org/2001/10/xml-exc-c14n#"},
                          }},
                     {.name = {"SignatureMethod", "urn:evil"},
                      .attributes =
                          {
                              {{"Algorithm"}, "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"},
                          }},
                     {.name = {"Reference", "urn:evil"},
                      .attributes = {{{"URI"}, "#_a1"}},
                      .children =
                          {
                              {.name = {"Transforms", "urn:evil"},
                               .children =
                                   {
                                       {.name = {"Transform", "urn:evil"},
                                        .attributes =
                                            {
                                                {{"Algorithm"},
                                                 "http://www.w3.org/2000/09/xmldsig#"
                                                 "enveloped-signature"},
                                            }},
                                       {.name = {"Transform", "urn:evil"},
                                        .attributes =
                                            {
                                                {{"Algorithm"},
                                                 "http://www.w3.org/2001/10/xml-exc-c14n#"},
                                            }},
                                   }},
                              {.name = {"DigestMethod", "urn:evil"},
                               .attributes =
                                   {
                                       {{"Algorithm"}, "http://www.w3.org/2001/04/xmlenc#sha256"},
                                   }},
                              {.name = {"DigestValue", "urn:evil"}, .text = "AAAA"},
                          }},
                 }},
            {.name = {"SignatureValue", "urn:evil"}, .text = "AAAA"},
            {.name = {"KeyInfo", "urn:evil"}, .children = {{.name = {"X509Data", "urn:evil"}}}},
        },
};

xml::Element prefixes(int count) {
    std::string words;
    for (int number = 0; number < count; number++) {
        if (number != 0) {
            words += " ";
        }
        words += "p" + std::to_string(number);
    }
    return {
        .name = xml::EXC_C14N.InclusiveNamespaces,
        .attributes = {{{"PrefixList"}, words}},
        .namespaces = {{"ec", xml::NS_EXC_C14N}},
    };
}

std::optional<SignatureReason> invalid_reason(const std::string &xml) {
    xml::Doc document = xml::parse(xml, MAX_METADATA_BYTES, Limits{});
    xml::register_ids(document.get());
    xml::Node root = xml::root_of(document.get());
    std::optional<xml::Node> signature = root.find_one_child(xml::DSIG.Signature);
    if (!signature.has_value()) {
        return std::nullopt;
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
        return std::nullopt;
    }
    return invalid->reason;
}

void expect_invalid(const std::string &xml, SignatureReason reason) {
    std::optional<SignatureReason> actual = invalid_reason(xml);
    CHECK(actual.has_value());
    if (actual.has_value()) {
        CHECK_EQ(actual.value(), reason);
    }
}

std::string whitespace_base64(const std::string &text) {
    std::string result;
    for (size_t position = 0; position < text.size(); position += 76) {
        result += text.substr(position, 76);
        result += "\r\n";
    }
    return result;
}

void run_process_signature_tests() {
    start_libraries();
    fixture_directory = temporary_directory();
    write_file(fixture_directory + "/descriptor.json", LOCAL_DESCRIPTOR);
    write_file(fixture_directory + "/key.pem", LOCAL_KEY);
    if (chmod((fixture_directory + "/key.pem").c_str(), 0600) != 0) {
        throw std::runtime_error("cannot set the key permissions");
    }
    const std::string metadata_directory = fixture_directory + "/metadata";
    if (mkdir(metadata_directory.c_str(), 0700) != 0) {
        throw std::runtime_error("cannot make the metadata directory");
    }
    start_process(fixture_settings());
    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);

    const std::string encoded = encode_base64(SIGNED_RESPONSE);
    const std::string encoded_assertion = encode_base64(SIGNED_ASSERTION);

    VerifiedMessage result = verify_post_message(encoded, response_expectation());
    CHECK_EQ(result.issuer, IDP_ENTITY_ID);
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
        const std::optional<std::string> certificate_bytes = decode_base64(CERTIFICATE);
        CHECK(certificate_bytes.has_value());
        if (certificate_bytes.has_value()) {
            Certificate certificate = certificate_from_der(certificate_bytes.value());
            CHECK_EQ(signature.certificate_sha256, certificate.sha256);
        }
    }
    CHECK_EQ(result.metadata.path, metadata_path(process_state().metadata_dir, IDP_ENTITY_ID));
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
    expect_verify_refused(
        encode_base64(mutate_test_xml(SIGNED_RESPONSE, {{.action = Action::SET_TEXT,
                                                         .xpath = "//saml:AttributeValue",
                                                         .value = "evil@example.org"}})),
        CODE_SIGNATURE, "not_verified");
    expect_verify_refused(
        encode_base64(mutate_test_xml(SIGNED_ASSERTION, {{.action = Action::SET_TEXT,
                                                          .xpath = "//saml:AttributeValue",
                                                          .value = "evil@example.org"}})),
        CODE_SIGNATURE, "not_verified");
    expect_verify_refused(
        encode_base64(mutate_test_xml(
            SIGNED_RESPONSE, {{.action = Action::SET_ATTRIBUTE,
                               .xpath = "/samlp:Response",
                               .name = "ID",
                               .value = "a b"},
                              {.action = Action::SET_ATTRIBUTE,
                               .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference",
                               .name = "URI",
                               .value = "#a b"}})),
        CODE_SIGNATURE, "not_permitted");
}

struct WrappingOutcome {
    bool refused = false;
    std::string detail;
    bool root_signed = false;
    std::vector<std::string> assertions;
};

WrappingOutcome wrapping_outcome(const std::string &xml) {
    WrappingOutcome outcome;
    try {
        VerifiedMessage result = verify_post_message(encode_base64(xml), response_expectation());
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
}

void check_wrapping_ok(const std::string &xml, const std::vector<std::string> &assertion_ids) {
    WrappingOutcome outcome = wrapping_outcome(xml);
    CHECK(!outcome.refused);
    if (!outcome.refused) {
        CHECK_EQ(outcome.assertions, assertion_ids);
    }
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
void check_wrapping_refused(const std::string &xml, const std::string &detail) {
    WrappingOutcome outcome = wrapping_outcome(xml);
    CHECK(outcome.refused);
    if (outcome.refused) {
        CHECK_EQ(outcome.detail, detail);
    }
}

void run_wrapping_signature_tests() {
    check_wrapping_ok(SIGNATURE_WRAPPING_EVIL_BEFORE_SIGNED, {"_a1"});
    check_wrapping_ok(SIGNATURE_WRAPPING_EVIL_AFTER_SIGNED, {"_a1"});
    check_wrapping_refused(SIGNATURE_WRAPPING_DUPLICATE_ID, "duplicate_id");
    check_wrapping_ok(SIGNATURE_WRAPPING_ASSERTION_IN_EXTENSIONS, {});
    check_wrapping_ok(SIGNATURE_WRAPPING_ADVICE_WITH_EVIL, {});
    check_wrapping_refused(SIGNATURE_WRAPPING_ADVICE_CHANGED, "not_verified");
    check_wrapping_refused(SIGNATURE_WRAPPING_OBJECT_WITH_EVIL, "not_permitted");
    WrappingOutcome wrapped = wrapping_outcome(SIGNATURE_WRAPPING_NESTED_RESPONSE_NO_STATUS);
    if (!wrapped.refused) {
        CHECK(!wrapped.root_signed);
        CHECK(wrapped.assertions.empty());
    }
    CHECK(wrapping_outcome(SIGNATURE_WRAPPING_COMMENT_IN_TEXT).refused);
}

void run_issuer_signature_tests() {
    const std::string no_issuer = mutate_test_xml(
        response(""), {{.action = Action::REMOVE, .xpath = "/samlp:Response/saml:Issuer"}});
    expect_verify_refused(encode_base64(no_issuer), CODE_ISSUER, "no_issuer");

    const std::string assertion_only = mutate_test_xml(
        SIGNED_ASSERTION, {{.action = Action::REMOVE, .xpath = "/samlp:Response/saml:Issuer"}});
    VerifiedMessage assertion_result =
        verify_post_message(encode_base64(assertion_only), response_expectation());
    CHECK_EQ(assertion_result.issuer, IDP_ENTITY_ID);

    Expectation expected{.root_names = {"Response"}, .expected_issuer = IDP_ENTITY_ID};
    VerifiedMessage expected_result = verify_post_message(encode_base64(SIGNED_RESPONSE), expected);
    CHECK_EQ(expected_result.issuer, IDP_ENTITY_ID);
    Expectation other{.root_names = {"Response"},
                      .expected_issuer = "https://other.example.org/idp"};
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), other, CODE_ISSUER, "not_expected");

    expect_verify_refused(encode_base64(SIGNED_RESPONSE_OTHER_ASSERTION), CODE_ISSUER,
                          "assertion_issuer");

    VerifiedMessage format_result =
        verify_post_message(encode_base64(SIGNED_RESPONSE_ISSUER_FORMAT), response_expectation());
    CHECK_EQ(format_result.issuer, IDP_ENTITY_ID);
    const std::string bad_format =
        mutate_test_xml(response(""), {{.action = Action::SET_ATTRIBUTE,
                                        .xpath = "/samlp:Response/saml:Issuer",
                                        .name = "Format",
                                        .value = "urn:other"}});
    expect_verify_refused(encode_base64(bad_format), CODE_ISSUER, "format");

    const std::string evil_issuer = xml_fragment_with_namespaces(
        {.name = xml::SAML.Issuer, .text = "https://evil.example.org"}, {{"saml", xml::NS_SAML}});
    const std::string two_issuers =
        mutate_test_xml(response(""), {{.action = Action::INSERT_BEFORE_FRAGMENT,
                                        .xpath = "/samlp:Response/saml:Issuer",
                                        .raw_fragment = evil_issuer}});
    expect_verify_refused(encode_base64(two_issuers), CODE_ISSUER, "two_issuers");

    expect_verify_ok(
        encode_base64(response_with_issuer("\n  " + std::string(IDP_ENTITY_ID) + "  \n")));
    expect_verify_ok(encode_base64(response_with_issuer(SIGNATURE_ISSUER_WITH_COMMENT)));
    expect_verify_refused(
        encode_base64(response_with_issuer("https://idp.example.org/" + std::string(1024, 'x'))),
        CODE_ISSUER, "not_an_entity_id");
}

void run_policy_signature_tests() {
    VerifiedMessage none =
        verify_post_message(encode_base64(response("", assertion("_a1"))), response_expectation());
    CHECK(top_assertions(none).empty());
    CHECK_EQ(none.removed.size(), 1);
    if (none.removed.size() == 1) {
        CHECK_EQ(none.removed[0].name, "Assertion");
        CHECK_EQ(none.removed[0].id, "_a1");
        CHECK_EQ(none.removed[0].reason, SignatureReason::NOT_SIGNED);
    }

    expect_verify_refused(encode_base64(SIGNED_ASSERTION),
                          policy_expectation(SignaturePolicy::RESPONSE), CODE_SIGNATURE,
                          "not_signed");
    VerifiedMessage response_policy = verify_post_message(
        encode_base64(SIGNED_RESPONSE), policy_expectation(SignaturePolicy::RESPONSE));
    CHECK(response_policy.root_signed);

    VerifiedMessage assertion_policy = verify_post_message(
        encode_base64(SIGNED_RESPONSE), policy_expectation(SignaturePolicy::ASSERTIONS));
    CHECK(top_assertions(assertion_policy).empty());
    CHECK_EQ(assertion_policy.removed.size(), 1);
    if (assertion_policy.removed.size() == 1) {
        CHECK_EQ(assertion_policy.removed[0].reason, SignatureReason::NOT_SIGNED);
    }
    VerifiedMessage signed_assertion_policy = verify_post_message(
        encode_base64(SIGNED_ASSERTION), policy_expectation(SignaturePolicy::ASSERTIONS));
    CHECK_EQ(top_assertions(signed_assertion_policy).size(), 1);

    VerifiedMessage either =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK_EQ(top_assertions(either).size(), 1);

    const std::string advice = xml_fragment_with_namespaces(
        {.name = xml::SAML.Advice}, {{"saml", xml::NS_SAML}, {"ds", xml::NS_DSIG}},
        {{.action = Action::APPEND_FRAGMENT,
          .xpath = "//saml:Advice",
          .raw_fragment = assertion("_advice", "", "advice@example.org")}});
    VerifiedMessage signed_advice =
        verify_post_message(encode_base64(SIGNED_ASSERTION_ADVICE), response_expectation());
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
        verify_post_message(encode_base64(SIGNED_ASSERTION_BAD_ADVICE), response_expectation());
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

void run_namespace_and_id_signature_tests() {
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
    expect_verify_refused(encode_base64(response("", SIGNATURE_FRAGMENT_DEFAULT_NAMESPACE_LONG)),
                          CODE_LIMIT, "namespace_too_long");

    expect_verify_refused(
        encode_base64(response("", SIGNATURE_FRAGMENT_DUPLICATE_NAMESPACE_ATTRIBUTE)),
        CODE_MALFORMED, "not_xml");

    for (const char *fixture :
         {SIGNED_RESPONSE_EVIL_PREFIX, SIGNED_RESPONSE_EVIL_DEFAULT, SIGNED_RESPONSE_EVIL_NO_NS}) {
        VerifiedMessage result =
            verify_post_message(encode_base64(fixture), response_expectation());
        CHECK(top_assertions(result).empty());
    }

    VerifiedMessage wrong_namespace = verify_post_message(
        encode_base64(response("", assertion("_a1", "", "user@example.org",
                                             xml_element_fragment(WRONG_NAMESPACE_SIGNATURE)))),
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

    expect_verify_refused(encode_base64(SIGNATURE_RESPONSE_DEFAULT_NAMESPACE), CODE_ISSUER,
                          "no_issuer");

    const std::string duplicate_id =
        mutate_test_xml(SIGNED_ASSERTION, {{.action = Action::APPEND_FRAGMENT,
                                            .xpath = "/samlp:Response",
                                            .raw_fragment = assertion("_a1", "", "evil")}});
    expect_verify_refused(encode_base64(duplicate_id), CODE_MALFORMED, "duplicate_id");

    const std::string xml_id_element =
        xml_element_fragment({.name = {"e", ""}, .attributes = {{{"id", xml::NS_XML}, "_a1"}}});
    const std::string xml_id_extension =
        xml_fragment_with_namespaces({.name = xml::SAMLP.Extensions}, {{"samlp", xml::NS_SAMLP}},
                                     {{.action = Action::APPEND_FRAGMENT,
                                       .xpath = "//samlp:Extensions",
                                       .raw_fragment = xml_id_element}});
    const std::string xml_id =
        mutate_test_xml(SIGNED_ASSERTION, {{.action = Action::INSERT_BEFORE_FRAGMENT,
                                            .xpath = "/samlp:Response/samlp:Status",
                                            .raw_fragment = xml_id_extension}});
    expect_verify_refused(encode_base64(xml_id), CODE_MALFORMED, "xml_id");
}

void expect_invalid_setting(const std::string &option, const std::string &value) {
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
}

void run_limit_setting_signature_tests() {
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
        verify_post_message(encode_base64(SIGNED_NESTED), response_expectation());
    CHECK_EQ(nested.signatures.size(), 2);
    Settings nested_limit = base;
    nested_limit.limits.nested_levels = 1;
    start_process(nested_limit);
    expect_verify_refused(encode_base64(SIGNED_NESTED), CODE_LIMIT, "signed_depth");

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA_TWO_CERTS);
    start_process(base);
    VerifiedMessage certificates =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK_EQ(certificates.metadata.certificates_ignored, 0);
    Settings certificate_limit = base;
    certificate_limit.limits.certificates = 1;
    start_process(certificate_limit);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_SIGNATURE, "not_verified");

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);

    expect_invalid_setting("--limits-namespace-uri-bytes", "63");
    expect_invalid_setting("--limits-elements", "100001");
    expect_invalid_setting("--limits-certificates", "0");
}

} // namespace

void run_signature_tests() {
    run_test("signature examination before xmlsec", [&] {
        // SignatureRuleTest: the examination before xmlsec.
        expect_invalid(response(fake_signature("_r1", INCLUSIVE)), SignatureReason::NOT_PERMITTED);
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                               transform(ENVELOPED) + transform(INCLUSIVE))),
                       SignatureReason::NOT_PERMITTED);
        expect_invalid(
            response(fake_signature(
                "_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                transform(ENVELOPED) +
                    transform(XPATH,
                              xml::Element{
                                  .name = {"XPath", xml::NS_DSIG},
                                  .text = "not(ancestor-or-self::saml:AttributeStatement)",
                              }))),
            SignatureReason::NOT_PERMITTED);
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                               transform(ENVELOPED) + transform(EXCLUSIVE) +
                                                   transform(EXCLUSIVE))),
                       SignatureReason::NOT_PERMITTED);
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                               transform(EXCLUSIVE))),
                       SignatureReason::NOT_VERIFIED);
        expect_invalid(
            response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                    transform(ENVELOPED) + transform(EXCLUSIVE, prefixes(64)))),
            SignatureReason::NOT_VERIFIED);
        expect_invalid(
            response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                    transform(ENVELOPED) + transform(EXCLUSIVE, prefixes(65)))),
            SignatureReason::NOT_PERMITTED);
        expect_invalid(
            response(fake_signature(
                "_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                transform(ENVELOPED) +
                    transform(EXCLUSIVE, std::vector<xml::Element>{prefixes(1), prefixes(1)}))),
            SignatureReason::NOT_PERMITTED);
        const std::string document_with_signature = response(fake_signature("_r1"));
        for (int count : {64, 65}) {
            const std::string changed = mutate_test_xml(
                document_with_signature, {{.action = Action::APPEND_FRAGMENT,
                                           .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/"
                                                    "ds:CanonicalizationMethod",
                                           .raw_fragment = xml_element_fragment(prefixes(count))}});
            expect_invalid(changed, count == 64 ? SignatureReason::NOT_VERIFIED
                                                : SignatureReason::NOT_PERMITTED);
        }

        const std::string other =
            xml_fragment_with_namespaces({.name = {"Other", xml::NS_DSIG}}, {{"ds", xml::NS_DSIG}});
        for (const std::string &path :
             {std::string("/samlp:Response/ds:Signature/ds:SignedInfo/ds:SignatureMethod"),
              std::string("/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/"
                          "ds:DigestMethod"),
              std::string("/samlp:Response/ds:Signature/ds:SignedInfo/"
                          "ds:CanonicalizationMethod")}) {
            const std::string changed = mutate_test_xml(
                response(fake_signature("_r1")),
                {{.action = Action::APPEND_FRAGMENT, .xpath = path, .raw_fragment = other}});
            expect_invalid(changed, SignatureReason::NOT_PERMITTED);
        }
        expect_invalid(
            response(fake_signature(
                "_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                transform(ENVELOPED) +
                    transform(EXCLUSIVE, xml::Element{.name = {"Other", xml::NS_DSIG}}))),
            SignatureReason::NOT_PERMITTED);
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, HMAC_SHA256)),
                       SignatureReason::NOT_PERMITTED);
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_MD5)),
                       SignatureReason::NOT_PERMITTED);
        expect_invalid(
            response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, std::nullopt,
                                    std::nullopt, "", xml_element_fragment(EVIL_OBJECT))),
            SignatureReason::NOT_PERMITTED);
        expect_invalid(
            response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, std::nullopt,
                                    std::nullopt, xml_element_fragment(DUPLICATE_REFERENCE))),
            SignatureReason::WRONG_REFERENCE);
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                               std::nullopt, "#_a1")),
                       SignatureReason::WRONG_REFERENCE);
        const auto start = std::chrono::steady_clock::now();
        for (const std::string &uri :
             {std::string("file:///etc/passwd"), std::string("http://127.0.0.1:1/x"),
              std::string("x"), std::string("urn:example")}) {
            expect_invalid(response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                                   std::nullopt, uri)),
                           SignatureReason::WRONG_REFERENCE);
        }
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                               std::nullopt, "#xpointer(//*[count(//*)&gt;0])")),
                       SignatureReason::WRONG_REFERENCE);
        const double seconds =
            std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
        CHECK(seconds < 2.0);
    });

    run_test("signed message verification", [] { run_process_signature_tests(); });
    run_test("signature wrapping", [] { run_wrapping_signature_tests(); });
    run_test("issuer rules", [] { run_issuer_signature_tests(); });
    run_test("signature policy", [] { run_policy_signature_tests(); });
    run_test("namespace and ID rules", [] { run_namespace_and_id_signature_tests(); });
    run_test("signature limit settings", [] { run_limit_setting_signature_tests(); });
    run_test("signed metadata", [] { run_metadata_signature_tests(); });
    run_test("metadata file rules", [] { run_metadata_tests(); });
    run_verify_tests();
    run_signature_rule_tests();
}
