// The C++ tests of the verification result and the signature rules. They call the functions
// of the executable directly, not through JSON-RPC.
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "../base64.hpp"
#include "../limits.hpp"
#include "../process.hpp"
#include "../refusal.hpp"
#include "../signature.hpp"
#include "../verify.hpp"
#include "signature_fixtures.hpp"
#include "signature_support.hpp"
#include "text_test_support.hpp"
#include "unit_tests.hpp"

namespace {
struct RefusalCase {
    std::string_view name;
    std::string xml;
    int32_t code;
    std::string detail;
};
} // namespace

void run_verify_tests() {
    Settings base = fixture_settings();
    run_test("verification result", [&] {
        start_process(base);

        VerifiedMessage encrypted =
            verify_post_message(encode_base64(SIGNED_RESPONSE_ENCRYPTED_PLAIN),
                                response_expectation());
        CHECK_EQ(encrypted.not_decrypted, 1);
        CHECK_EQ(encrypted.decrypted, 0);
        CHECK(top_assertions(encrypted).empty());

        VerifiedMessage both = verify_post_message(encode_base64(SIGNED_RESPONSE_SIGNED_ASSERTION),
                                                   policy_expectation(SignaturePolicy::BOTH));
        CHECK_EQ(both.signatures.size(), 2);
        if (both.signatures.size() == 2) {
            CHECK_EQ(both.signatures[0].id, "_r1");
            CHECK_EQ(both.signatures[1].id, "_a1");
        }

        expect_verify_refused(encode_base64(SIGNED_RESPONSE_OTHER_SIGNER), CODE_SIGNATURE,
                              "not_verified");
        CHECK(std::string(SIGNED_RESPONSE_OTHER_SIGNER_CERT).find("<ds:X509Certificate>") !=
              std::string::npos);
        expect_verify_refused(encode_base64(SIGNED_RESPONSE_OTHER_SIGNER_CERT), CODE_SIGNATURE,
                              "not_verified");

        write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA_TWO_CERTS);
        start_process(base);
        VerifiedMessage certificates =
            verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
        const std::optional<std::string> certificate_bytes = decode_base64(CERTIFICATE);
        CHECK(certificate_bytes.has_value());
        if (certificate_bytes.has_value()) {
            Certificate certificate = certificate_from_der(certificate_bytes.value());
            CHECK_EQ(certificates.signatures.size(), 1);
            if (certificates.signatures.size() == 1) {
                CHECK_EQ(certificates.signatures[0].certificate_sha256, certificate.sha256);
            }
        }

        write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA_EC);
        start_process(base);
        VerifiedMessage ec =
            verify_post_message(encode_base64(SIGNED_RESPONSE_EC), response_expectation());
        CHECK(ec.root_signed);

        write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA_EIGHT_IDP_LAST);
        start_process(base);
        VerifiedMessage eight =
            verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
        CHECK_EQ(eight.metadata.certificates_ignored, 0);
        write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA_EIGHT_IGNORED);
        start_process(base);
        VerifiedMessage ignored =
            verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
        CHECK_EQ(ignored.metadata.certificates_ignored, 1);
        write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA_NINE_IDP_IGNORED);
        start_process(base);
        expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_SIGNATURE, "not_verified");
        write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
        start_process(base);
    });

    run_test("message size limit", [&] {
        const size_t message_limit = size_t{2} * 1024 * 1024;
        CHECK_EQ(padded_message(message_limit).size(), message_limit);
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
        run_test(row.name,
                 [&] { expect_verify_refused(encode_base64(row.xml), row.code, row.detail); });
    }
}

void run_signature_rule_tests() {
    Settings base = fixture_settings();

    run_test("whole document signature without an ID covers a prefix", [&] {
        start_process(base);
        write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
        start_process(base);

        VerifiedMessage message;
        message.document =
            xml::parse("<saml:AttributeValue xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" "
                       "xmlns:xs=\"http://www.w3.org/2001/XMLSchema\">value</saml:AttributeValue>",
                       MAX_MESSAGE_BYTES, limits());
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
    run_test("InclusiveNamespaces belongs only to canonicalization", [] {
        CHECK(verify_post_message(encode_base64(SIGNED_INCLUSIVE), response_expectation())
                  .root_signed);
        const std::string prefixes =
            "<ec:InclusiveNamespaces xmlns:ec=\"http://www.w3.org/2001/10/xml-exc-c14n#\" "
            "PrefixList=\"xs\"/>";
        const std::string transforms = transform(ENVELOPED, prefixes) + transform(EXCLUSIVE);
        const std::string document =
            response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, transforms));
        expect_verify_refused(encode_base64(document), CODE_SIGNATURE, "not_permitted");
    });

    run_test("RSA-PSS signature parameters are reported", [&] {
        write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA_PSS);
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
    });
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
        run_test(row.name, [&] {
            expect_verify_refused(encode_base64(row.document), CODE_SIGNATURE, "not_permitted");
        });
    }

    run_test("signature algorithms and references", [&] {
        write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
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

        CHECK(verify_post_message(encode_base64(SIGNED_EMPTY_URI), response_expectation())
                  .root_signed);
        VerifiedMessage empty_uri =
            verify_post_message(encode_base64(SIGNED_EMPTY_URI), response_expectation());
        CHECK_EQ(empty_uri.signatures.size(), 1);
        if (empty_uri.signatures.size() == 1) {
            CHECK_EQ(empty_uri.signatures[0].coverage.target, SignatureTarget::WHOLE_DOCUMENT);
        }
        expect_verify_refused(
            encode_base64(response("", assertion("_a1", "", "user@example.org",
                                                 fake_signature("_a1", EXCLUSIVE, RSA_SHA256,
                                                                DIGEST_SHA256, std::nullopt, "")))),
            CODE_SIGNATURE, "wrong_reference");
    });

    run_test("signed element limits and canonicalization", [&] {
        for (int length : {256, 257}) {
            const std::string long_id(static_cast<size_t>(length), 'i');
            const std::string extension = "<samlp:Extensions><Signed ID=\"" + long_id + "\">" +
                                          fake_signature(long_id) + "</Signed></samlp:Extensions>";
            VerifiedMessage result =
                verify_post_message(encode_base64(replace_once(SIGNED_ASSERTION, "<samlp:Status>",
                                                               extension + "<samlp:Status>")),
                                    response_expectation());
            CHECK_EQ(result.removed.size(), 1);
            if (result.removed.size() == 1) {
                CHECK_EQ(result.removed[0].reason,
                         (length == 256 ? SignatureReason::NOT_VERIFIED
                                        : SignatureReason::NOT_PERMITTED));
            }
        }

        std::string many;
        for (int number = 0; number < 60; number++) {
            many += "<Signed ID=\"_s" + std::to_string(number) + "\">" +
                    fake_signature("_s" + std::to_string(number)) + "</Signed>";
        }
        VerifiedMessage many_result =
            verify_post_message(
                encode_base64(replace_once(SIGNED_ASSERTION, "<samlp:Status>",
                                           "<samlp:Extensions>" + many +
                                               "</samlp:Extensions><samlp:Status>")),
                response_expectation());
        CHECK_EQ(many_result.removed.size(), 60);
        for (const RemovedElement &element : many_result.removed) {
            CHECK_EQ(element.reason, SignatureReason::NOT_VERIFIED);
        }
        CHECK_EQ(top_assertions(many_result).size(), 1);

        for (const char *document : {SIGNED_CANONICAL_EXCLUSIVE, SIGNED_CANONICAL_EXCLUSIVE_PREFIX,
                                     SIGNED_CANONICAL_COMMENTS,
                                     SIGNED_CANONICAL_COMMENTS_PREFIX}) {
            CHECK(verify_post_message(encode_base64(document), response_expectation())
                      .removed.empty());
        }
        for (const char *document :
             {SIGNED_CANONICAL_EXCLUSIVE, SIGNED_CANONICAL_EXCLUSIVE_PREFIX}) {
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
    });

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
        run_test(row.name, [&] {
            const std::string extension = "<samlp:Extensions><Signed" + row.attributes + ">" +
                                          row.signature + "secret</Signed></samlp:Extensions>";
            VerifiedMessage result =
                verify_post_message(encode_base64(replace_once(SIGNED_ASSERTION, "<samlp:Status>",
                                                               extension + "<samlp:Status>")),
                                    response_expectation());
            CHECK_EQ(result.removed.size(), 1);
            if (result.removed.size() == 1) {
                CHECK_EQ(result.removed[0].name, "Signed");
                CHECK_EQ(result.removed[0].reason, row.reason);
            }
            CHECK_EQ(top_assertions(result).size(), 1);
        });
    }
}
