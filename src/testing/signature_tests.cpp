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
#include "../xml/xml.hpp"
#include "signature_fixtures.hpp"
#include "unit_tests.hpp"

namespace {
const std::string NAMESPACES = "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
                               "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" "
                               "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"";
const std::string EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
const std::string INCLUSIVE = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const std::string ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const std::string RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const std::string HMAC_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#hmac-sha256";
const std::string DIGEST_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";
const std::string DIGEST_MD5 = "http://www.w3.org/2001/04/xmldsig-more#md5";
const std::string XPATH = "http://www.w3.org/TR/1999/REC-xpath-19991116";

std::string transform(const std::string &algorithm, const std::string &content = "") {
    return "<ds:Transform Algorithm=\"" + algorithm + "\">" + content + "</ds:Transform>";
}

std::string signature_template(const std::string &reference_id,
                               const std::string &canonicalization = EXCLUSIVE,
                               const std::string &method = RSA_SHA256,
                               const std::string &digest = DIGEST_SHA256,
                               const std::optional<std::string> &transforms = std::nullopt,
                               const std::optional<std::string> &uri = std::nullopt,
                               const std::string &more_references = "",
                               const std::string &more = "") {
    const std::string effective_uri = uri.has_value() ? uri.value() : "#" + reference_id;
    const std::string effective_transforms =
        transforms.has_value() ? transforms.value() : transform(ENVELOPED) + transform(EXCLUSIVE);
    return "<ds:Signature><ds:SignedInfo>"
           "<ds:CanonicalizationMethod Algorithm=\"" +
           canonicalization + "\"/><ds:SignatureMethod Algorithm=\"" + method +
           "\"/><ds:Reference URI=\"" + effective_uri + "\"><ds:Transforms>" +
           effective_transforms + "</ds:Transforms><ds:DigestMethod Algorithm=\"" + digest +
           "\"/><ds:DigestValue/></ds:Reference>" + more_references +
           "</ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data/></ds:KeyInfo>" + more +
           "</ds:Signature>";
}

std::string fake_signature(const std::string &reference_id,
                           const std::string &canonicalization = EXCLUSIVE,
                           const std::string &method = RSA_SHA256,
                           const std::string &digest = DIGEST_SHA256,
                           const std::optional<std::string> &transforms = std::nullopt,
                           const std::optional<std::string> &uri = std::nullopt,
                           const std::string &more_references = "", const std::string &more = "") {
    std::string signature = signature_template(reference_id, canonicalization, method, digest,
                                               transforms, uri, more_references, more);
    const std::string digest_value = "<ds:DigestValue>AAAA</ds:DigestValue>";
    const std::string signature_value = "<ds:SignatureValue>AAAA</ds:SignatureValue>";
    signature.replace(signature.find("<ds:DigestValue/>"), std::string("<ds:DigestValue/>").size(),
                      digest_value);
    signature.replace(signature.find("<ds:SignatureValue/>"),
                      std::string("<ds:SignatureValue/>").size(), signature_value);
    return signature;
}

std::string response(const std::string &signature, const std::string &content = "",
                     const std::string &response_id = "_r1") {
    return "<samlp:Response " + NAMESPACES + " ID=\"" + response_id +
           "\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">"
           "<saml:Issuer>https://idp.example.org/idp</saml:Issuer>" +
           signature +
           "<samlp:Status><samlp:StatusCode "
           "Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>" +
           content + "</samlp:Response>";
}

std::string prefixes(int count) {
    std::string words;
    for (int number = 0; number < count; number++) {
        if (number != 0) {
            words += " ";
        }
        words += "p" + std::to_string(number);
    }
    return "<ec:InclusiveNamespaces "
           "xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" PrefixList=\"" +
           words + "\"/>";
}

std::optional<SignatureReason> invalid_reason(const std::string &xml) {
    xml::Doc document = xml::parse(xml, MAX_METADATA_BYTES);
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
        CHECK(actual.value() == reason);
    }
}

std::string replace_all(std::string text, const std::string &from, const std::string &to) {
    if (from.empty()) {
        return text;
    }
    size_t position = 0;
    while ((position = text.find(from, position)) != std::string::npos) {
        text.replace(position, from.size(), to);
        position = position + to.size();
    }
    return text;
}

std::string whitespace_base64(const std::string &text) {
    std::string result;
    for (size_t position = 0; position < text.size(); position += 76) {
        result += text.substr(position, 76);
        result += "\r\n";
    }
    return result;
}

std::string replace_once(std::string text, const std::string &from, const std::string &to) {
    const size_t position = text.find(from);
    if (position != std::string::npos) {
        text.replace(position, from.size(), to);
    }
    return text;
}

std::string assertion(const std::string &assertion_id, const std::string &content = "",
                      const std::string &text = "user@example.org",
                      const std::string &signature = "") {
    return "<saml:Assertion ID=\"" + assertion_id +
           "\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">"
           "<saml:Issuer>https://idp.example.org/idp</saml:Issuer>" +
           signature + content +
           "<saml:AttributeStatement><saml:Attribute Name=\"mail\"><saml:AttributeValue>" + text +
           "</saml:AttributeValue></saml:Attribute></saml:AttributeStatement></saml:Assertion>";
}

void write_file(const std::string &path, const std::string &content) {
    std::FILE *file = std::fopen(path.c_str(), "wb");
    if (file == nullptr) {
        throw std::runtime_error("cannot open " + path);
    }
    if (std::fwrite(content.data(), 1, content.size(), file) != content.size()) {
        std::fclose(file);
        throw std::runtime_error("cannot write " + path);
    }
    std::fclose(file);
}

std::string temporary_directory() {
    char directory[] = "/tmp/saml-glovebox-unit-XXXXXX";
    if (mkdtemp(directory) == nullptr) {
        throw std::runtime_error("cannot make a temporary directory");
    }
    return directory;
}

Expectation response_expectation() {
    return Expectation{.root_names = {"Response"}};
}

void expect_verify_refused_with(const std::string &encoded, const Expectation &expectation,
                                int32_t code, const std::string &detail);

void expect_verify_refused(const std::string &encoded, int32_t code, const std::string &detail) {
    expect_verify_refused_with(encoded, response_expectation(), code, detail);
}

void expect_verify_refused_with(const std::string &encoded, const Expectation &expectation,
                                int32_t code, const std::string &detail) {
    bool refused = false;
    try {
        (void)verify_post_message(encoded, expectation);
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

std::string fixture_directory;

Settings fixture_settings() {
    Settings settings;
    settings.descriptor = fixture_directory + "/descriptor.json";
    settings.keys = {fixture_directory + "/key.pem"};
    settings.metadata_dir = fixture_directory + "/metadata";
    settings.metadata_trust = MetadataTrust::SOURCE;
    settings.metadata_max_age_seconds = 3600;
    return settings;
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
    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA);

    const std::string encoded = encode_base64(SIGNED_RESPONSE);
    const std::string encoded_assertion = encode_base64(SIGNED_ASSERTION);

    VerifiedMessage result = verify_post_message(encoded, response_expectation());
    CHECK(result.issuer == IDP_ENTITY_ID);
    CHECK(result.root_signed);
    CHECK(result.removed.empty());
    CHECK(result.signatures.size() == 1);
    if (result.signatures.size() == 1) {
        const VerifiedSignature &signature = result.signatures[0];
        CHECK(signature.element == "Response");
        CHECK(signature.id == "_r1");
        CHECK(signature.algorithm == SignatureMethod::RSA_SHA256);
        CHECK(signature.digest.has_value());
        if (signature.digest.has_value()) {
            CHECK(signature.digest.value() == DigestMethod::SHA256);
        }
        const std::optional<std::string> certificate_bytes = decode_base64(CERTIFICATE);
        CHECK(certificate_bytes.has_value());
        if (certificate_bytes.has_value()) {
            Certificate certificate = certificate_from_der(certificate_bytes.value());
            CHECK(signature.certificate_sha256 == certificate.sha256);
        }
    }
    CHECK(result.metadata.path == metadata_path(IDP_ENTITY_ID));
    std::vector<xml::Node> assertions = top_assertions(result);
    CHECK(assertions.size() == 1);
    if (assertions.size() == 1) {
        CHECK(!has_verified_signature(result, assertions[0]));
    }

    VerifiedMessage assertion_result =
        verify_post_message(encoded_assertion, response_expectation());
    CHECK(!assertion_result.root_signed);
    CHECK(assertion_result.signatures.size() == 1);
    if (assertion_result.signatures.size() == 1) {
        CHECK(assertion_result.signatures[0].element == "Assertion");
        CHECK(assertion_result.signatures[0].id == "_a1");
    }
    std::vector<xml::Node> signed_assertions = top_assertions(assertion_result);
    CHECK(signed_assertions.size() == 1);
    if (signed_assertions.size() == 1) {
        CHECK(has_verified_signature(assertion_result, signed_assertions[0]));
    }

    VerifiedMessage spaced =
        verify_post_message(whitespace_base64(encoded), response_expectation());
    CHECK(spaced.root_signed);
    for (const char *text : {"", "!!!!", "AAA", "AA=A", "<samlp:Response/>"}) {
        expect_verify_refused(text, CODE_MALFORMED, "base64");
    }
    expect_verify_refused(
        encode_base64(replace_all(SIGNED_RESPONSE, "user@example.org", "evil@example.org")),
        CODE_SIGNATURE, "not_verified");
    expect_verify_refused(
        encode_base64(replace_all(SIGNED_ASSERTION, "user@example.org", "evil@example.org")),
        CODE_SIGNATURE, "not_verified");
    expect_verify_refused(encode_base64(replace_all(SIGNED_RESPONSE, "_r1", "a b")), CODE_SIGNATURE,
                          "not_permitted");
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
            CHECK(assertion.all_text().find("evil") == std::string::npos);
            outcome.assertions.push_back(std::string(assertion.attr("ID").value_or("")));
        }
    } catch (const Refusal &refusal) {
        outcome.refused = true;
        outcome.detail = refusal.detail;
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
        CHECK(outcome.assertions == assertion_ids);
    }
}

void check_wrapping_refused(const std::string &xml, const std::string &detail) {
    WrappingOutcome outcome = wrapping_outcome(xml);
    CHECK(outcome.refused);
    if (outcome.refused) {
        CHECK(outcome.detail == detail);
    }
}

void run_wrapping_signature_tests() {
    const std::string signed_document = SIGNED_ASSERTION;
    const size_t start = signed_document.find("<saml:Assertion");
    const size_t end =
        signed_document.find("</saml:Assertion>") + std::string("</saml:Assertion>").size();
    const std::string original = signed_document.substr(start, end - start);
    const std::string before = signed_document.substr(0, start);
    const std::string after = signed_document.substr(end);
    const std::string evil = assertion("_evil", "", "evil@example.org");

    check_wrapping_ok(before + evil + original + after, {"_a1"});
    check_wrapping_ok(before + original + evil + after, {"_a1"});
    check_wrapping_refused(before + assertion("_a1", "", "evil@example.org") + original + after,
                           "duplicate_id");

    const std::string extensions = "<samlp:Extensions>" + original + "</samlp:Extensions>";
    const std::string moved =
        replace_once(before, "<samlp:Status>", extensions + "<samlp:Status>") + evil + after;
    check_wrapping_ok(moved, {});

    const std::string advice_evil =
        assertion("_evil", "<saml:Advice>" + original + "</saml:Advice>", "evil@example.org");
    check_wrapping_ok(before + advice_evil + after, {});

    const std::string changed_advice =
        replace_once(original, "<saml:AttributeStatement>",
                     "<saml:Advice>" + evil + "</saml:Advice><saml:AttributeStatement>");
    check_wrapping_refused(before + changed_advice + after, "not_verified");

    const std::string with_object = replace_once(
        original, "</ds:Signature>", "<ds:Object>" + evil + "</ds:Object></ds:Signature>");
    check_wrapping_refused(before + with_object + after, "not_permitted");

    const std::string signed_response = SIGNED_RESPONSE;
    const std::string inner = signed_response.substr(signed_response.find("<samlp:Response"));
    const std::string evil_response =
        response("", "<samlp:Extensions>" + inner + "</samlp:Extensions>" + evil, "_evil_response");
    std::string no_status = replace_once(evil_response, "<samlp:Status>", "");
    no_status =
        replace_once(no_status,
                     "<samlp:StatusCode Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/>"
                     "</samlp:Status>",
                     "");
    WrappingOutcome wrapped = wrapping_outcome(no_status);
    if (!wrapped.refused) {
        CHECK(!wrapped.root_signed);
        CHECK(wrapped.assertions.empty());
    }

    const std::string with_comment =
        replace_once(original, "user@example.org", "user@example.org<!-- x -->.evil.example");
    CHECK(wrapping_outcome(before + with_comment + after).refused);
}

std::string response_with_issuer(const std::string &issuer) {
    return replace_once(response(""), "<saml:Issuer>https://idp.example.org/idp</saml:Issuer>",
                        "<saml:Issuer>" + issuer + "</saml:Issuer>");
}

void expect_verify_ok(const std::string &encoded) {
    try {
        (void)verify_post_message(encoded, response_expectation());
    } catch (const Refusal &) {
        CHECK(false);
    } catch (...) {
        CHECK(false);
    }
}

void run_issuer_signature_tests() {
    const std::string no_issuer =
        replace_once(response(""), "<saml:Issuer>https://idp.example.org/idp</saml:Issuer>", "");
    expect_verify_refused(encode_base64(no_issuer), CODE_ISSUER, "no_issuer");

    const std::string assertion_only = replace_once(
        SIGNED_ASSERTION, "<saml:Issuer>https://idp.example.org/idp</saml:Issuer>", "");
    VerifiedMessage assertion_result =
        verify_post_message(encode_base64(assertion_only), response_expectation());
    CHECK(assertion_result.issuer == IDP_ENTITY_ID);

    Expectation expected{.root_names = {"Response"}, .expected_issuer = IDP_ENTITY_ID};
    VerifiedMessage expected_result = verify_post_message(encode_base64(SIGNED_RESPONSE), expected);
    CHECK(expected_result.issuer == IDP_ENTITY_ID);
    Expectation other{.root_names = {"Response"},
                      .expected_issuer = "https://other.example.org/idp"};
    expect_verify_refused_with(encode_base64(SIGNED_RESPONSE), other, CODE_ISSUER, "not_expected");

    expect_verify_refused(encode_base64(SIGNED_RESPONSE_OTHER_ASSERTION), CODE_ISSUER,
                          "assertion_issuer");

    VerifiedMessage format_result =
        verify_post_message(encode_base64(SIGNED_RESPONSE_ISSUER_FORMAT), response_expectation());
    CHECK(format_result.issuer == IDP_ENTITY_ID);
    const std::string bad_format =
        replace_once(response(""), "<saml:Issuer>", "<saml:Issuer Format=\"urn:other\">");
    expect_verify_refused(encode_base64(bad_format), CODE_ISSUER, "format");

    const std::string two_issuers =
        replace_once(response(""), "<saml:Issuer>",
                     "<saml:Issuer>https://evil.example.org</saml:Issuer><saml:Issuer>");
    expect_verify_refused(encode_base64(two_issuers), CODE_ISSUER, "two_issuers");

    expect_verify_ok(
        encode_base64(response_with_issuer("\n  " + std::string(IDP_ENTITY_ID) + "  \n")));
    expect_verify_ok(encode_base64(
        response_with_issuer(replace_once(std::string(IDP_ENTITY_ID), "idp.", "idp.<!-- x -->"))));
    expect_verify_refused(
        encode_base64(response_with_issuer("https://idp.example.org/" + std::string(1024, 'x'))),
        CODE_ISSUER, "not_an_entity_id");
}

Expectation policy_expectation(SignaturePolicy policy) {
    return Expectation{.root_names = {"Response"}, .policy = policy};
}

void run_policy_signature_tests() {
    VerifiedMessage none =
        verify_post_message(encode_base64(response("", assertion("_a1"))), response_expectation());
    CHECK(top_assertions(none).empty());
    CHECK(none.removed.size() == 1);
    if (none.removed.size() == 1) {
        CHECK(none.removed[0].name == "Assertion");
        CHECK(none.removed[0].id == "_a1");
        CHECK(none.removed[0].reason == SignatureReason::NOT_SIGNED);
    }

    expect_verify_refused_with(encode_base64(SIGNED_ASSERTION),
                               policy_expectation(SignaturePolicy::RESPONSE), CODE_SIGNATURE,
                               "not_signed");
    VerifiedMessage response_policy = verify_post_message(
        encode_base64(SIGNED_RESPONSE), policy_expectation(SignaturePolicy::RESPONSE));
    CHECK(response_policy.root_signed);

    VerifiedMessage assertion_policy = verify_post_message(
        encode_base64(SIGNED_RESPONSE), policy_expectation(SignaturePolicy::ASSERTIONS));
    CHECK(top_assertions(assertion_policy).empty());
    CHECK(assertion_policy.removed.size() == 1);
    if (assertion_policy.removed.size() == 1) {
        CHECK(assertion_policy.removed[0].reason == SignatureReason::NOT_SIGNED);
    }
    VerifiedMessage signed_assertion_policy = verify_post_message(
        encode_base64(SIGNED_ASSERTION), policy_expectation(SignaturePolicy::ASSERTIONS));
    CHECK(top_assertions(signed_assertion_policy).size() == 1);

    VerifiedMessage either =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK(top_assertions(either).size() == 1);

    const std::string advice =
        "<saml:Advice>" + assertion("_advice", "", "advice@example.org") + "</saml:Advice>";
    VerifiedMessage signed_advice =
        verify_post_message(encode_base64(SIGNED_ASSERTION_ADVICE), response_expectation());
    CHECK(signed_advice.removed.empty());
    std::vector<xml::Node> signed_advice_assertions = top_assertions(signed_advice);
    CHECK(signed_advice_assertions.size() == 1);
    if (signed_advice_assertions.size() == 1) {
        CHECK(signed_advice_assertions[0].all_text().find("advice@example.org") !=
              std::string::npos);
    }

    VerifiedMessage unsigned_advice = verify_post_message(
        encode_base64(response("", assertion("_a1", advice))), response_expectation());
    CHECK(top_assertions(unsigned_advice).empty());
    CHECK(unsigned_advice.removed.size() == 1);
    if (unsigned_advice.removed.size() == 1) {
        CHECK(unsigned_advice.removed[0].id == "_a1");
    }

    VerifiedMessage bad_advice =
        verify_post_message(encode_base64(SIGNED_ASSERTION_BAD_ADVICE), response_expectation());
    CHECK(bad_advice.removed.size() == 1);
    if (bad_advice.removed.size() == 1) {
        CHECK(bad_advice.removed[0].name == "Assertion");
        CHECK(bad_advice.removed[0].id == "_advice");
        CHECK(bad_advice.removed[0].reason == SignatureReason::NOT_VERIFIED);
    }
    std::vector<xml::Node> bad_advice_assertions = top_assertions(bad_advice);
    CHECK(bad_advice_assertions.size() == 1);
    if (bad_advice_assertions.size() == 1) {
        CHECK(bad_advice_assertions[0].all_text().find("advice@example.org") == std::string::npos);
    }
}

void run_namespace_and_id_signature_tests() {
    const auto long_uri = [](int length) {
        return "urn:" + std::string(static_cast<size_t>(length) - 4, 'u');
    };
    expect_verify_ok(encode_base64(response("", "<a xmlns:p=\"" + long_uri(2048) + "\"/>")));
    expect_verify_refused(encode_base64(response("", "<a xmlns:p=\"" + long_uri(2049) + "\"/>")),
                          CODE_LIMIT, "namespace_too_long");
    expect_verify_ok(
        encode_base64(response("", "<a xmlns:" + std::string(64, 'p') + "=\"urn:x\"/>")));
    expect_verify_refused(
        encode_base64(response("", "<a xmlns:" + std::string(65, 'p') + "=\"urn:x\"/>")),
        CODE_LIMIT, "namespace_too_long");
    expect_verify_refused(encode_base64(response("", "<a xmlns=\"" + long_uri(3000) + "\"/>")),
                          CODE_LIMIT, "namespace_too_long");

    expect_verify_refused(
        encode_base64(response("", "<a xmlns:p=\"urn:x\" xmlns:q=\"urn:x\" p:b=\"1\" q:b=\"2\"/>")),
        CODE_MALFORMED, "not_xml");

    for (const char *fixture :
         {SIGNED_RESPONSE_EVIL_PREFIX, SIGNED_RESPONSE_EVIL_DEFAULT, SIGNED_RESPONSE_EVIL_NO_NS}) {
        VerifiedMessage result =
            verify_post_message(encode_base64(fixture), response_expectation());
        CHECK(top_assertions(result).empty());
    }

    const std::string wrong_namespace_signature = replace_once(
        fake_signature("_a1"), "<ds:Signature>", "<ds:Signature xmlns:ds=\"urn:evil\">");
    VerifiedMessage wrong_namespace =
        verify_post_message(encode_base64(response("", assertion("_a1", "", "user@example.org",
                                                                 wrong_namespace_signature))),
                            response_expectation());
    CHECK(top_assertions(wrong_namespace).empty());
    CHECK(wrong_namespace.removed.size() == 1);
    if (wrong_namespace.removed.size() == 1) {
        CHECK(wrong_namespace.removed[0].name == "Assertion");
        CHECK(wrong_namespace.removed[0].id == "_a1");
        CHECK(wrong_namespace.removed[0].reason == SignatureReason::NOT_SIGNED);
    }

    expect_verify_ok(encode_base64(response("", "<a xmlns:p=\"urn:x\" p:ID=\"_r1\"/>")));

    std::string default_namespace =
        replace_all(replace_all(SIGNED_RESPONSE, "samlp:", ""), "saml:", "");
    default_namespace =
        replace_once(default_namespace, "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\"",
                     "xmlns=\"urn:oasis:names:tc:SAML:2.0:protocol\"");
    expect_verify_refused(encode_base64(default_namespace), CODE_ISSUER, "no_issuer");

    const std::string duplicate_id = replace_once(
        SIGNED_ASSERTION, "</samlp:Response>", assertion("_a1", "", "evil") + "</samlp:Response>");
    expect_verify_refused(encode_base64(duplicate_id), CODE_MALFORMED, "duplicate_id");

    const std::string xml_id =
        replace_once(SIGNED_ASSERTION, "<samlp:Status>",
                     "<samlp:Extensions><e xml:id=\"_a1\"/></samlp:Extensions><samlp:Status>");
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
    const std::string namespace_document = response("", "<a xmlns:p=\"" + long_uri(96) + "\"/>");
    expect_verify_ok(encode_base64(namespace_document));

    Settings namespaces = base;
    namespaces.limits.namespace_uri_bytes = 64;
    start_process(namespaces);
    expect_verify_refused(encode_base64(namespace_document), CODE_LIMIT, "namespace_too_long");

    Settings large_namespaces = base;
    large_namespaces.limits.namespace_uri_bytes = 8192;
    start_process(large_namespaces);
    expect_verify_ok(encode_base64(response("", "<a xmlns:p=\"" + long_uri(5000) + "\"/>")));

    Settings prefixes_limit = base;
    prefixes_limit.limits.namespace_prefix_bytes = 8;
    start_process(prefixes_limit);
    expect_verify_refused(encode_base64(response("", "<a xmlns:pppppppppp=\"urn:x\"/>")),
                          CODE_LIMIT, "namespace_too_long");

    std::string declarations;
    for (int number = 0; number < 9; number++) {
        declarations +=
            " xmlns:n" + std::to_string(number) + "=\"urn:n" + std::to_string(number) + "\"";
    }
    Settings namespace_count = base;
    namespace_count.limits.namespaces = 8;
    start_process(namespace_count);
    expect_verify_refused(encode_base64(response("", "<a" + declarations + "/>")), CODE_LIMIT,
                          "too_many_namespaces");

    start_process(base);
    const std::string prefix_list = prefixes(2);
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
    for (int number = 0; number < 100; number++) {
        hundred_elements += "<a/>";
    }
    expect_verify_ok(encode_base64(response("", hundred_elements)));
    Settings element_limit = base;
    element_limit.limits.elements = 100;
    start_process(element_limit);
    expect_verify_refused(encode_base64(response("", hundred_elements)), CODE_LIMIT,
                          "too_many_elements");

    std::string hundred_attributes;
    for (int number = 0; number < 100; number++) {
        hundred_attributes += "<a b=\"1\"/>";
    }
    Settings attribute_limit = base;
    attribute_limit.limits.attributes = 100;
    start_process(attribute_limit);
    expect_verify_refused(encode_base64(response("", hundred_attributes)), CODE_LIMIT,
                          "too_many_attributes");

    start_process(base);
    std::string two_fake;
    for (int number = 0; number < 2; number++) {
        two_fake += "<Signed ID=\"_s" + std::to_string(number) + "\">" +
                    fake_signature("_s" + std::to_string(number)) + "</Signed>";
    }
    const std::string two_fake_document =
        response("", "<samlp:Extensions>" + two_fake + "</samlp:Extensions>");
    expect_verify_ok(encode_base64(two_fake_document));
    Settings signature_limit = base;
    signature_limit.limits.signatures = 1;
    start_process(signature_limit);
    expect_verify_refused(encode_base64(two_fake_document), CODE_LIMIT, "too_many_signatures");

    start_process(base);
    VerifiedMessage nested =
        verify_post_message(encode_base64(SIGNED_NESTED), response_expectation());
    CHECK(nested.signatures.size() == 2);
    Settings nested_limit = base;
    nested_limit.limits.nested_levels = 1;
    start_process(nested_limit);
    expect_verify_refused(encode_base64(SIGNED_NESTED), CODE_LIMIT, "signed_depth");

    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA_TWO_CERTS);
    start_process(base);
    VerifiedMessage certificates =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK(certificates.metadata.certificates_ignored == 0);
    Settings certificate_limit = base;
    certificate_limit.limits.certificates = 1;
    start_process(certificate_limit);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_SIGNATURE, "not_verified");

    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);

    expect_invalid_setting("--limits-namespace-uri-bytes", "63");
    expect_invalid_setting("--limits-elements", "100001");
    expect_invalid_setting("--limits-certificates", "0");
}

void expect_metadata_refused(const std::string &encoded, const std::string &cause,
                             const std::string &entity) {
    bool caught = false;
    try {
        (void)verify_post_message(encoded, response_expectation());
    } catch (const Refusal &refusal) {
        caught = true;
        CHECK(refusal.code == CODE_METADATA);
        CHECK(refusal.detail == cause);
        const MetadataErrorData *data = std::get_if<MetadataErrorData>(&refusal.data);
        CHECK(data != nullptr);
        if (data != nullptr) {
            CHECK(data->cause == cause);
            CHECK(data->entity == entity);
            CHECK(data->path == metadata_path(entity));
        }
    } catch (...) {
        caught = true;
        CHECK(false);
    }
    CHECK(caught);
}

std::string read_text_file(const std::string &path) {
    std::FILE *file = std::fopen(path.c_str(), "rb");
    if (file == nullptr) {
        throw std::runtime_error("cannot read " + path);
    }
    std::string content;
    char buffer[65536];
    for (;;) {
        const size_t count = std::fread(buffer, 1, sizeof(buffer), file);
        content.append(buffer, count);
        if (count < sizeof(buffer)) {
            break;
        }
    }
    std::fclose(file);
    return content;
}

std::vector<std::string> directory_entries(const std::string &path) {
    DIR *directory = opendir(path.c_str());
    if (directory == nullptr) {
        throw std::runtime_error("cannot list " + path);
    }
    std::vector<std::string> entries;
    while (dirent *entry = readdir(directory)) {
        const std::string name = entry->d_name;
        if (name != "." && name != "..") {
            entries.push_back(name);
        }
    }
    closedir(directory);
    std::sort(entries.begin(), entries.end());
    return entries;
}

std::string metadata_role(const std::string &metadata) {
    const size_t start = metadata.find("<md:IDPSSODescriptor");
    const size_t end =
        metadata.find("</md:IDPSSODescriptor>") + std::string("</md:IDPSSODescriptor>").size();
    return metadata.substr(start, end - start);
}

std::string metadata_without_role(const std::string &metadata) {
    const size_t start = metadata.find("<md:IDPSSODescriptor");
    const size_t end =
        metadata.find("</md:IDPSSODescriptor>") + std::string("</md:IDPSSODescriptor>").size();
    return metadata.substr(0, start) + metadata.substr(end);
}

std::string metadata_with_two_roles(const std::string &metadata) {
    const std::string role = metadata_role(metadata);
    const size_t start = metadata.find("<md:IDPSSODescriptor");
    const size_t end =
        metadata.find("</md:IDPSSODescriptor>") + std::string("</md:IDPSSODescriptor>").size();
    return metadata.substr(0, start) + role + role + metadata.substr(end);
}

std::string metadata_with_valid_until(const std::string &metadata, const std::string &value) {
    return replace_once(metadata, " entityID=", " validUntil=\"" + value + "\" entityID=");
}

void set_metadata_age(const std::string &path, time_t time) {
    utimbuf times{.actime = time, .modtime = time};
    if (utime(path.c_str(), &times) != 0) {
        throw std::runtime_error("cannot set the time of " + path);
    }
}

Settings signed_metadata_settings(const std::vector<std::string> &certificates) {
    Settings settings = fixture_settings();
    settings.metadata_trust = MetadataTrust::SIGNED;
    settings.metadata_trust_certificates = certificates;
    return settings;
}

void run_metadata_signature_tests() {
    const std::string federation_path = fixture_directory + "/federation.crt";
    const std::string other_path = fixture_directory + "/other.crt";
    write_file(federation_path, FEDERATION_CERTIFICATE);
    write_file(other_path, OTHER_CERTIFICATE_PEM);
    Settings base = fixture_settings();
    Settings signed_settings = signed_metadata_settings({federation_path});

    write_file(metadata_path(IDP_ENTITY_ID), SIGNED_METADATA);
    start_process(signed_settings);
    VerifiedMessage signed_result =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK(signed_result.root_signed);

    write_file(metadata_path(IDP_ENTITY_ID), SIGNED_METADATA_WITHOUT_ID);
    start_process(signed_settings);
    VerifiedMessage without_id_result =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK(without_id_result.root_signed);

    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA);
    start_process(signed_settings);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_METADATA, "signature");
    start_process(base);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));

    write_file(metadata_path(IDP_ENTITY_ID), SIGNED_METADATA_OTHER_SIGNER);
    start_process(signed_settings);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_METADATA, "signature");

    write_file(metadata_path(IDP_ENTITY_ID),
               replace_once(SIGNED_METADATA, CERTIFICATE, OTHER_CERTIFICATE));
    start_process(signed_settings);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_METADATA, "signature");

    write_file(metadata_path(IDP_ENTITY_ID), SIGNED_METADATA);
    Settings two_trust = signed_metadata_settings({other_path, federation_path});
    start_process(two_trust);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));

    Settings not_certificate = signed_metadata_settings({fixture_directory + "/key.pem"});
    bool threw = false;
    try {
        start_process(not_certificate);
    } catch (const StartError &error) {
        threw = true;
        CHECK(error.message.find("not a PEM certificate") != std::string::npos);
    } catch (...) {
        threw = true;
        CHECK(false);
    }
    CHECK(threw);

    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);
}

void run_metadata_tests() {
    Settings base = fixture_settings();
    const std::string metadata_file = metadata_path(IDP_ENTITY_ID);
    start_process(base);
    write_file(metadata_file, IDP_METADATA);

    std::remove(metadata_file.c_str());
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "missing", IDP_ENTITY_ID);
    write_file(metadata_file, IDP_METADATA);
    VerifiedMessage recovered =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK(recovered.root_signed);

    std::remove(metadata_file.c_str());
    const std::string issuer = "../../../etc/passwd";
    expect_metadata_refused(encode_base64(response_with_issuer(issuer)), "missing", issuer);
    const std::string issuer_path = metadata_path(issuer);
    CHECK(issuer_path.find(issuer) == std::string::npos);
    const std::string basename = issuer_path.substr(issuer_path.rfind('/') + 1);
    CHECK(basename.size() == 44);
    CHECK(std::all_of(basename.begin(), basename.end() - 4, [](char character) {
        return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
    }));
    write_file(metadata_file, IDP_METADATA);

    set_metadata_age(metadata_file, std::time(nullptr) - 3700);
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "stale", IDP_ENTITY_ID);
    set_metadata_age(metadata_file, std::time(nullptr) - 3500);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    set_metadata_age(metadata_file, std::time(nullptr) - 3700);
    Settings no_age = base;
    no_age.metadata_max_age_seconds = 0;
    start_process(no_age);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    Settings age_sixty = base;
    age_sixty.metadata_max_age_seconds = 60;
    start_process(age_sixty);
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "stale", IDP_ENTITY_ID);
    start_process(base);

    write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, "2099-01-01T00:00:00Z"));
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, "2020-01-01T00:00:00.5Z"));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "expired", IDP_ENTITY_ID);
    write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, "2096-02-29T00:00:00Z"));
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    for (const char *value : {"2099-01-01", "2099-01-01T00:00:00", "2099-01-01T00:00:00+01:00",
                              "soon", "2099-13-01T00:00:00Z", "2099-02-30T00:00:00Z",
                              "2099-04-31T00:00:00Z", "2100-02-29T00:00:00Z"}) {
        write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, value));
        expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);
    }

    write_file(metadata_file, IDP_METADATA);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    Settings require_valid_until = base;
    require_valid_until.metadata_require_valid_until = true;
    start_process(require_valid_until);
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);
    write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, "2099-01-01T00:00:00Z"));
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    start_process(base);

    write_file(metadata_file, replace_once(IDP_METADATA, "entityID=\"https://idp.example.org/idp\"",
                                           "entityID=\"https://evil.example.org/idp\""));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);

    for (const std::string &content :
         {std::string(), std::string("not xml"), std::string("<a/>"),
          std::string("<!DOCTYPE a [<!ENTITY e \"x\">]><a/>"), std::string(1024 * 1024 + 1, 'x')}) {
        write_file(metadata_file, content);
        expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);
    }

    write_file(metadata_file, metadata_without_role(IDP_METADATA));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "no_role", IDP_ENTITY_ID);
    write_file(metadata_file, metadata_with_two_roles(IDP_METADATA));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);
    write_file(metadata_file, replace_once(IDP_METADATA, "use=\"signing\"", "use=\"encryption\""));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "no_certificate", IDP_ENTITY_ID);

    std::remove(metadata_file.c_str());
    const std::vector<std::string> wrong_names = {
        metadata_file + ".tmp",
        metadata_file.substr(0, metadata_file.size() - 4),
        fixture_directory + "/metadata/idp.xml",
    };
    for (const std::string &wrong_name : wrong_names) {
        write_file(wrong_name, IDP_METADATA);
    }
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "missing", IDP_ENTITY_ID);
    for (const std::string &wrong_name : wrong_names) {
        std::remove(wrong_name.c_str());
    }

    write_file(metadata_file, IDP_METADATA);
    const std::vector<std::string> entries_before =
        directory_entries(fixture_directory + "/metadata");
    const std::string content_before = read_text_file(metadata_file);
    struct stat stat_before{};
    if (stat(metadata_file.c_str(), &stat_before) != 0) {
        throw std::runtime_error("cannot stat the metadata file");
    }
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    try {
        (void)verify_post_message(
            encode_base64(response_with_issuer("https://unknown.example.org/idp")),
            response_expectation());
        CHECK(false);
    } catch (const Refusal &refusal) {
        CHECK(refusal.code != 0);
    }
    const std::vector<std::string> entries_after =
        directory_entries(fixture_directory + "/metadata");
    const std::string content_after = read_text_file(metadata_file);
    struct stat stat_after{};
    if (stat(metadata_file.c_str(), &stat_after) != 0) {
        throw std::runtime_error("cannot stat the metadata file");
    }
    CHECK(entries_before == entries_after);
    CHECK(content_before == content_after);
    CHECK(stat_before.st_mtim.tv_sec == stat_after.st_mtim.tv_sec);
    CHECK(stat_before.st_mtim.tv_nsec == stat_after.st_mtim.tv_nsec);

    std::remove(metadata_file.c_str());
    expect_metadata_refused(encode_base64(response("")), "missing", IDP_ENTITY_ID);
    write_file(metadata_file, IDP_METADATA);
    start_process(base);
}

std::string padded_message(size_t size) {
    const std::string document = response("");
    const size_t comment = size - document.size() - 7;
    return replace_once(document, "<samlp:Status>",
                        "<!--" + std::string(comment, 'x') + "--><samlp:Status>");
}

struct RefusalCase {
    std::string_view name;
    std::string xml;
    int32_t code;
    std::string detail;
};

void run_verify_tests() {
    Settings base = fixture_settings();
    start_process(base);

    VerifiedMessage encrypted =
        verify_post_message(encode_base64(SIGNED_RESPONSE_ENCRYPTED_PLAIN), response_expectation());
    CHECK(encrypted.not_decrypted == 1);
    CHECK(encrypted.decrypted == 0);
    CHECK(top_assertions(encrypted).empty());

    VerifiedMessage both = verify_post_message(encode_base64(SIGNED_RESPONSE_SIGNED_ASSERTION),
                                               policy_expectation(SignaturePolicy::BOTH));
    CHECK(both.signatures.size() == 2);
    if (both.signatures.size() == 2) {
        CHECK(both.signatures[0].id == "_r1");
        CHECK(both.signatures[1].id == "_a1");
    }

    expect_verify_refused(encode_base64(SIGNED_RESPONSE_OTHER_SIGNER), CODE_SIGNATURE,
                          "not_verified");
    CHECK(std::string(SIGNED_RESPONSE_OTHER_SIGNER_CERT).find("<ds:X509Certificate>") !=
          std::string::npos);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE_OTHER_SIGNER_CERT), CODE_SIGNATURE,
                          "not_verified");

    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA_TWO_CERTS);
    start_process(base);
    VerifiedMessage certificates =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    const std::optional<std::string> certificate_bytes = decode_base64(CERTIFICATE);
    CHECK(certificate_bytes.has_value());
    if (certificate_bytes.has_value()) {
        Certificate certificate = certificate_from_der(certificate_bytes.value());
        CHECK(certificates.signatures.size() == 1);
        if (certificates.signatures.size() == 1) {
            CHECK(certificates.signatures[0].certificate_sha256 == certificate.sha256);
        }
    }

    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA_EC);
    start_process(base);
    VerifiedMessage ec =
        verify_post_message(encode_base64(SIGNED_RESPONSE_EC), response_expectation());
    CHECK(ec.root_signed);

    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA_EIGHT_IDP_LAST);
    start_process(base);
    VerifiedMessage eight =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK(eight.metadata.certificates_ignored == 0);
    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA_EIGHT_IGNORED);
    start_process(base);
    VerifiedMessage ignored =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK(ignored.metadata.certificates_ignored == 1);
    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA_NINE_IDP_IGNORED);
    start_process(base);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_SIGNATURE, "not_verified");
    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);

    run_test("message size limit", {}, [&] {
        const size_t message_limit = size_t{2} * 1024 * 1024;
        CHECK(padded_message(message_limit).size() == message_limit);
        expect_verify_ok(encode_base64(padded_message(message_limit)));
        expect_verify_refused(encode_base64(padded_message(message_limit + 1)), CODE_LIMIT,
                              "message_too_large");
        expect_verify_refused(encode_base64(padded_message(message_limit + 900000)), CODE_LIMIT,
                              "message_too_large");
    });

    std::string logout = response("");
    logout = replace_once(logout, "<samlp:Response", "<samlp:LogoutResponse");
    logout = replace_once(logout, "</samlp:Response>", "</samlp:LogoutResponse>");
    std::string utf16 = "\xFF\xFE";
    for (char character : response("")) {
        utf16 += character;
        utf16 += '\0';
    }
    std::string deep;
    for (int number = 0; number < 70; number++) {
        deep += "<a>";
    }
    for (int number = 0; number < 70; number++) {
        deep += "</a>";
    }
    const std::vector<RefusalCase> cases = {
        {"another message type", logout, CODE_UNSUPPORTED, "message_type"},
        {"another protocol namespace",
         replace_all(response(""), "urn:oasis:names:tc:SAML:2.0:protocol", "urn:other"),
         CODE_UNSUPPORTED, "message_type"},
        {"SAML version 1.1", replace_once(response(""), "Version=\"2.0\"", "Version=\"1.1\""),
         CODE_UNSUPPORTED, "version"},
        {"missing SAML version", replace_once(response(""), " Version=\"2.0\"", ""),
         CODE_UNSUPPORTED, "version"},
        {"not XML", "not xml", CODE_MALFORMED, "not_xml"},
        {"doctype declaration", std::string("<!DOCTYPE a [<!ENTITY e \"x\">]>") + response(""),
         CODE_MALFORMED, "doctype"},
        {"UTF-16 XML", utf16, CODE_MALFORMED, "not_xml"},
        {"too deep", response("", deep), CODE_LIMIT, "too_deep"},
        {"undeclared element prefix", response("", "<undeclared:a/>"), CODE_MALFORMED, "not_xml"},
        {"undeclared attribute prefix", response("", "<a undeclared:b=\"c\"/>"), CODE_MALFORMED,
         "not_xml"},
    };
    for (const RefusalCase &row : cases) {
        run_test(row.name, {},
                 [&] { expect_verify_refused(encode_base64(row.xml), row.code, row.detail); });
    }
}

void check_signature_algorithm(const VerifiedMessage &message, SignatureMethod method,
                               DigestMethod digest) {
    CHECK(message.signatures.size() == 1);
    if (message.signatures.size() == 1) {
        const VerifiedSignature &signature = message.signatures[0];
        CHECK(signature.algorithm == method);
        const std::optional<DigestMethod> &actual = signature.digest;
        CHECK(actual.has_value());
        if (actual.has_value()) {
            CHECK(actual.value() == digest);
        }
    }
}

void run_signature_rule_tests() {
    Settings base = fixture_settings();
    start_process(base);
    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);

    run_test("whole document signature without an ID covers a prefix", {}, [] {
        VerifiedMessage message;
        message.document =
            xml::parse("<saml:AttributeValue xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" "
                       "xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">value</saml:AttributeValue>",
                       MAX_MESSAGE_BYTES);
        xml::Node root = xml::root_of(message.document.get());
        message.root_signed = true;
        message.signatures.push_back(VerifiedSignature{
            .element = "Response",
            .coverage = {.target = SignatureTarget::WHOLE_DOCUMENT, .value_prefixes = {"xs"}},
        });
        CHECK(has_verified_signature(message, root));
        CHECK(signature_covers_value_prefix(message, root, "xs"));
        CHECK(!signature_covers_value_prefix(message, root, "other"));
    });
    CHECK(verify_post_message(encode_base64(SIGNED_INCLUSIVE), response_expectation()).root_signed);
    run_test("InclusiveNamespaces belongs only to canonicalization", {}, [] {
        const std::string prefixes =
            "<ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" "
            "PrefixList=\"xs\"/>";
        const std::string transforms = transform(ENVELOPED, prefixes) + transform(EXCLUSIVE);
        const std::string document =
            response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, transforms));
        expect_verify_refused(encode_base64(document), CODE_SIGNATURE, "not_permitted");
    });

    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA_PSS);
    start_process(base);
    check_signature_algorithm(
        verify_post_message(encode_base64(SIGNED_PSS_DEFAULT), response_expectation()),
        SignatureMethod::RSA_PSS_SHA256, DigestMethod::SHA256);
    check_signature_algorithm(
        verify_post_message(encode_base64(SIGNED_PSS_EXPLICIT), response_expectation()),
        SignatureMethod::RSA_PSS_SHA256, DigestMethod::SHA256);
    check_signature_algorithm(
        verify_post_message(encode_base64(SIGNED_PSS_MINIMAL), response_expectation()),
        SignatureMethod::RSA_PSS_SHA256, DigestMethod::SHA256);
    struct PssParameterCase {
        std::string_view name;
        const char *document;
    };
    const std::vector<PssParameterCase> pss_parameter_cases = {
        {"salt length differs from the URI", SIGNED_PSS_SALT},
        {"trailer field differs from the URI", SIGNED_PSS_TRAILER},
        {"MGF1-SHA1 is not permitted", SIGNED_PSS_MGF1_SHA1},
        {"SHA-512 digest is not permitted", SIGNED_PSS_DIGEST_SHA512},
        {"explicit MGF1-SHA256 is not permitted", SIGNED_PSS_MGF1_SHA256},
        {"unknown mask generation function", SIGNED_PSS_OTHER_MGF},
    };
    for (const PssParameterCase &row : pss_parameter_cases) {
        run_test(row.name, {}, [&] {
            expect_verify_refused(encode_base64(row.document), CODE_SIGNATURE, "not_permitted");
        });
    }

    write_file(metadata_path(IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);
    for (const char *uri : {"http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1",
                            "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1"}) {
        expect_verify_refused(encode_base64(replace_once(SIGNED_RESPONSE, RSA_SHA256, uri)),
                              CODE_SIGNATURE, "not_permitted");
    }

    check_signature_algorithm(
        verify_post_message(encode_base64(SIGNED_SHA1), response_expectation()),
        SignatureMethod::RSA_SHA1, DigestMethod::SHA1);
    check_signature_algorithm(
        verify_post_message(encode_base64(SIGNED_SHA512), response_expectation()),
        SignatureMethod::RSA_SHA512, DigestMethod::SHA512);

    CHECK(verify_post_message(encode_base64(SIGNED_EMPTY_URI), response_expectation()).root_signed);
    VerifiedMessage empty_uri =
        verify_post_message(encode_base64(SIGNED_EMPTY_URI), response_expectation());
    CHECK(empty_uri.signatures.size() == 1);
    if (empty_uri.signatures.size() == 1) {
        CHECK(empty_uri.signatures[0].coverage.target == SignatureTarget::WHOLE_DOCUMENT);
    }
    expect_verify_refused(
        encode_base64(response("", assertion("_a1", "", "user@example.org",
                                             fake_signature("_a1", EXCLUSIVE, RSA_SHA256,
                                                            DIGEST_SHA256, std::nullopt, "")))),
        CODE_SIGNATURE, "wrong_reference");

    for (int length : {256, 257}) {
        const std::string long_id(static_cast<size_t>(length), 'i');
        const std::string extension = "<samlp:Extensions><Signed ID=\"" + long_id + "\">" +
                                      fake_signature(long_id) + "</Signed></samlp:Extensions>";
        VerifiedMessage result =
            verify_post_message(encode_base64(replace_once(SIGNED_ASSERTION, "<samlp:Status>",
                                                           extension + "<samlp:Status>")),
                                response_expectation());
        CHECK(result.removed.size() == 1);
        if (result.removed.size() == 1) {
            CHECK(result.removed[0].reason ==
                  (length == 256 ? SignatureReason::NOT_VERIFIED : SignatureReason::NOT_PERMITTED));
        }
    }

    std::string many;
    for (int number = 0; number < 60; number++) {
        many += "<Signed ID=\"_s" + std::to_string(number) + "\">" +
                fake_signature("_s" + std::to_string(number)) + "</Signed>";
    }
    VerifiedMessage many_result =
        verify_post_message(encode_base64(replace_once(SIGNED_ASSERTION, "<samlp:Status>",
                                                       "<samlp:Extensions>" + many +
                                                           "</samlp:Extensions><samlp:Status>")),
                            response_expectation());
    CHECK(many_result.removed.size() == 60);
    for (const RemovedElement &element : many_result.removed) {
        CHECK(element.reason == SignatureReason::NOT_VERIFIED);
    }
    CHECK(top_assertions(many_result).size() == 1);

    for (const char *document : {SIGNED_CANONICAL_EXCLUSIVE, SIGNED_CANONICAL_EXCLUSIVE_PREFIX,
                                 SIGNED_CANONICAL_COMMENTS, SIGNED_CANONICAL_COMMENTS_PREFIX}) {
        CHECK(verify_post_message(encode_base64(document), response_expectation()).removed.empty());
    }
    for (const char *document : {SIGNED_CANONICAL_EXCLUSIVE, SIGNED_CANONICAL_EXCLUSIVE_PREFIX}) {
        CHECK(verify_post_message(encode_base64(replace_once(document, "<!-- a comment -->",
                                                             "<!-- a  comment -->")),
                                  response_expectation())
                  .removed.empty());
    }
    for (const char *document : {SIGNED_CANONICAL_COMMENTS, SIGNED_CANONICAL_COMMENTS_PREFIX}) {
        expect_verify_refused(
            encode_base64(replace_once(document, "<!-- a comment -->", "<!-- a  comment -->")),
            CODE_SIGNATURE, "not_verified");
    }

    const std::string signed_response = SIGNED_RESPONSE;
    const size_t signature_start = signed_response.find("<ds:Signature");
    const size_t signature_end =
        signed_response.find("</ds:Signature>") + std::string("</ds:Signature>").size();
    const std::string duplicated =
        signed_response.substr(0, signature_end) +
        signed_response.substr(signature_start, signature_end - signature_start) +
        signed_response.substr(signature_end);
    expect_verify_refused(encode_base64(duplicated), CODE_SIGNATURE, "two_signatures");

    const std::string signed_assertion = SIGNED_ASSERTION;
    const size_t assertion_signature_start = signed_assertion.find("<ds:Signature");
    const size_t assertion_signature_end =
        signed_assertion.find("</ds:Signature>") + std::string("</ds:Signature>").size();
    const std::string signature_block = signed_assertion.substr(
        assertion_signature_start, assertion_signature_end - assertion_signature_start);
    const std::string evil = assertion("_evil", "", "evil@example.org", signature_block);
    std::string moved = signed_assertion.substr(0, assertion_signature_start) +
                        signed_assertion.substr(assertion_signature_end);
    moved = replace_once(moved, "</samlp:Response>", evil + "</samlp:Response>");
    expect_verify_refused(encode_base64(moved), CODE_SIGNATURE, "wrong_reference");

    struct SignedElementCase {
        std::string_view name;
        std::string attributes;
        std::string signature;
        SignatureReason reason;
    };
    const std::vector<SignedElementCase> signed_element_cases = {
        {"signature does not verify", " ID=\"_s1\"", fake_signature("_s1"),
         SignatureReason::NOT_VERIFIED},
        {"signed element without an ID", "", fake_signature("_s1"), SignatureReason::NO_ID},
        {"two signatures on one element", " ID=\"_s1\"",
         fake_signature("_s1") + fake_signature("_s1"), SignatureReason::TWO_SIGNATURES},
        {"inclusive canonicalization", " ID=\"_s1\"", fake_signature("_s1", INCLUSIVE),
         SignatureReason::NOT_PERMITTED},
        {"signature for another ID", " ID=\"_s1\"", fake_signature("_other"),
         SignatureReason::WRONG_REFERENCE},
    };
    for (const SignedElementCase &row : signed_element_cases) {
        run_test(row.name, {}, [&] {
            const std::string extension = "<samlp:Extensions><Signed" + row.attributes + ">" +
                                          row.signature + "secret</Signed></samlp:Extensions>";
            VerifiedMessage result =
                verify_post_message(encode_base64(replace_once(SIGNED_ASSERTION, "<samlp:Status>",
                                                               extension + "<samlp:Status>")),
                                    response_expectation());
            CHECK(result.removed.size() == 1);
            if (result.removed.size() == 1) {
                CHECK(result.removed[0].name == "Signed");
                CHECK(result.removed[0].reason == row.reason);
            }
            CHECK(top_assertions(result).size() == 1);
        });
    }
}
} // namespace

void run_signature_tests() {
    use_default_limits();

    run_test("signature examination before xmlsec", {}, [&] {
        // SignatureRuleTest: the examination before xmlsec.
        expect_invalid(response(fake_signature("_r1", INCLUSIVE)), SignatureReason::NOT_PERMITTED);
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                               transform(ENVELOPED) + transform(INCLUSIVE))),
                       SignatureReason::NOT_PERMITTED);
        expect_invalid(
            response(fake_signature(
                "_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                transform(ENVELOPED) +
                    transform(XPATH, "<ds:XPath>not(ancestor-or-self::saml:AttributeStatement)"
                                     "</ds:XPath>"))),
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
        expect_invalid(response(fake_signature(
                           "_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                           transform(ENVELOPED) + transform(EXCLUSIVE, prefixes(1) + prefixes(1)))),
                       SignatureReason::NOT_PERMITTED);
        const std::string canonicalization_uri =
            "<ds:CanonicalizationMethod Algorithm=\"" + EXCLUSIVE + "\"/>";
        const std::string document_with_signature = response(fake_signature("_r1"));
        for (int count : {64, 65}) {
            const std::string replacement = "<ds:CanonicalizationMethod Algorithm=\"" + EXCLUSIVE +
                                            "\">" + prefixes(count) +
                                            "</ds:CanonicalizationMethod>";
            std::string changed = document_with_signature;
            const size_t position = changed.find(canonicalization_uri);
            CHECK(position != std::string::npos);
            if (position != std::string::npos) {
                changed.replace(position, canonicalization_uri.size(), replacement);
                expect_invalid(changed, count == 64 ? SignatureReason::NOT_VERIFIED
                                                    : SignatureReason::NOT_PERMITTED);
            }
        }

        std::string document = response(fake_signature("_r1"));
        for (const char *name : {"SignatureMethod", "DigestMethod", "CanonicalizationMethod"}) {
            const std::string start = std::string("<ds:") + name + " ";
            const size_t begin = document.find(start);
            const size_t end = document.find("/>", begin);
            CHECK(begin != std::string::npos);
            CHECK(end != std::string::npos);
            if (begin != std::string::npos && end != std::string::npos) {
                const std::string changed = document.substr(0, end) + "><ds:Other/></ds:" + name +
                                            ">" + document.substr(end + 2);
                expect_invalid(changed, SignatureReason::NOT_PERMITTED);
            }
        }
        expect_invalid(
            response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                    transform(ENVELOPED) + transform(EXCLUSIVE, "<ds:Other/>"))),
            SignatureReason::NOT_PERMITTED);
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, HMAC_SHA256)),
                       SignatureReason::NOT_PERMITTED);
        expect_invalid(response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_MD5)),
                       SignatureReason::NOT_PERMITTED);
        expect_invalid(response(fake_signature(
                           "_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, std::nullopt, std::nullopt,
                           "", "<ds:Object><saml:Assertion ID=\"_evil\"/></ds:Object>")),
                       SignatureReason::NOT_PERMITTED);
        expect_invalid(
            response(fake_signature(
                "_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, std::nullopt, std::nullopt,
                "<ds:Reference URI=\"#_r1\"><ds:DigestMethod Algorithm=\"" + DIGEST_SHA256 +
                    "\"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>")),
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

    run_test("signed message verification", {}, [] { run_process_signature_tests(); });
    run_test("signature wrapping", {}, [] { run_wrapping_signature_tests(); });
    run_test("issuer rules", {}, [] { run_issuer_signature_tests(); });
    run_test("signature policy", {}, [] { run_policy_signature_tests(); });
    run_test("namespace and ID rules", {}, [] { run_namespace_and_id_signature_tests(); });
    run_test("signature limit settings", {}, [] { run_limit_setting_signature_tests(); });
    run_test("signed metadata", {}, [] { run_metadata_signature_tests(); });
    run_test("metadata file rules", {}, [] { run_metadata_tests(); });
    run_test("verification result", {}, [] { run_verify_tests(); });
    run_test("signature algorithms and references", {}, [] { run_signature_rule_tests(); });
}
