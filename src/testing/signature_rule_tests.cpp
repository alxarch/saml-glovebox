// The C++ tests of the verification result and the signature rules. They call the functions
// of the executable directly, not through JSON-RPC.
#include <doctest/doctest.h>

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "../base64.hpp"
#include "../limits.hpp"
#include "../process.hpp"
#include "../refusal.hpp"
#include "../signature.hpp"
#include "../verify.hpp"
#include "../xml/names.hpp"
#include "../xml/writer.hpp"
#include "signature_support.hpp"
#include "xml_test_support.hpp"

TEST_CASE_FIXTURE(SignatureFixture, "verification result") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char idp_metadata_two_certs[] = {
#embed "fixtures/idp_metadata_other_and_idp_certificates.xml" suffix(, '\0')
    };
    static const char signed_response_encrypted_plain[] = {
#embed "fixtures/signed_response_encrypted_assertion_without_data.xml" suffix(, '\0')
    };
    static const char signed_response_signed_assertion[] = {
#embed "fixtures/signed_response_with_signed_assertion.xml" suffix(, '\0')
    };
    static const char signed_response_other_signer[] = {
#embed "fixtures/signed_response_by_other_signer.xml" suffix(, '\0')
    };
    static const char signed_response_other_signer_cert[] = {
#embed "fixtures/signed_response_by_other_signer_with_key_info_certificate.xml" suffix(, '\0')
    };
    static const char signed_response_ec[] = {
#embed "fixtures/signed_response_ecdsa_sha256.xml" suffix(, '\0')
    };
    static const char idp_metadata_ec[] = {
#embed "fixtures/idp_metadata_ec_signing_certificate.xml" suffix(, '\0')
    };
    static const char idp_metadata_eight_idp_last[] = {
#embed "fixtures/idp_metadata_eight_certificates_idp_last.xml" suffix(, '\0')
    };
    static const char idp_metadata_eight_ignored[] = {
#embed "fixtures/idp_metadata_eight_used_and_one_ignored.xml" suffix(, '\0')
    };
    static const char idp_metadata_nine_idp_ignored[] = {
#embed "fixtures/idp_metadata_nine_certificates_idp_ninth.xml" suffix(, '\0')
    };
    static const char certificate_base64[] = {
#embed "fixtures/fixture_idp_certificate.b64" suffix(, '\0')
    };
    start_signature_fixture();
    Settings base = fixture_settings();
    start_process(base, Mode::SP);

    SUBCASE("encrypted assertion without data") {
        VerifiedMessage encrypted = verify_post_message(
            encode_base64(signed_response_encrypted_plain), response_expectation());
        CHECK_EQ(encrypted.not_decrypted, 1);
        CHECK_EQ(encrypted.decrypted, 0);
        CHECK(top_assertions(encrypted).empty());
    }

    SUBCASE("response and assertion signatures") {
        VerifiedMessage both = verify_post_message(encode_base64(signed_response_signed_assertion),
                                                   policy_expectation(SignaturePolicy::BOTH));
        CHECK_EQ(both.signatures.size(), 2);
        if (both.signatures.size() == 2) {
            CHECK_EQ(both.signatures[0].id, "_r1");
            CHECK_EQ(both.signatures[1].id, "_a1");
        }
    }

    SUBCASE("other signer") {
        expect_verify_refused(encode_base64(signed_response_other_signer), CODE_SIGNATURE,
                              "not_verified");
        CHECK(xml_has_element(signed_response_other_signer_cert, XPath{"//ds:X509Certificate"}));
        expect_verify_refused(encode_base64(signed_response_other_signer_cert), CODE_SIGNATURE,
                              "not_verified");
    }

    SUBCASE("signing certificate selection") {
        write_file(metadata_path(process_state().metadata_dir, idp_entity_id),
                   idp_metadata_two_certs);
        start_process(base, Mode::SP);
        VerifiedMessage certificates =
            verify_post_message(encode_base64(signed_response), response_expectation());
        const std::optional<std::string> certificate_bytes = decode_base64(certificate_base64);
        CHECK(certificate_bytes.has_value());
        if (certificate_bytes.has_value()) {
            Certificate certificate = certificate_from_der(certificate_bytes.value());
            const VerifiedSignature &signature = single_signature(certificates);
            CHECK_EQ(signature.certificate_sha256, certificate.sha256);
        }
    }

    SUBCASE("ECDSA signing certificate") {
        write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata_ec);
        start_process(base, Mode::SP);
        VerifiedMessage ec =
            verify_post_message(encode_base64(signed_response_ec), response_expectation());
        CHECK(ec.root_signed);
    }

    SUBCASE("eight certificates with the IDP certificate last") {
        write_file(metadata_path(process_state().metadata_dir, idp_entity_id),
                   idp_metadata_eight_idp_last);
        start_process(base, Mode::SP);
        VerifiedMessage eight =
            verify_post_message(encode_base64(signed_response), response_expectation());
        CHECK_EQ(eight.metadata.certificates_ignored, 0);
    }

    SUBCASE("eight used certificates and one ignored") {
        write_file(metadata_path(process_state().metadata_dir, idp_entity_id),
                   idp_metadata_eight_ignored);
        start_process(base, Mode::SP);
        VerifiedMessage ignored =
            verify_post_message(encode_base64(signed_response), response_expectation());
        CHECK_EQ(ignored.metadata.certificates_ignored, 1);
    }

    SUBCASE("nine certificates with the IDP certificate ninth") {
        write_file(metadata_path(process_state().metadata_dir, idp_entity_id),
                   idp_metadata_nine_idp_ignored);
        start_process(base, Mode::SP);
        expect_verify_refused(encode_base64(signed_response), CODE_SIGNATURE, "not_verified");
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "message size limit") {
    start_signature_fixture();

    const size_t message_limit = size_t{2} * 1024 * 1024;
    CHECK_EQ(padded_message(message_limit).size(), message_limit);
    expect_verify_ok(encode_base64(padded_message(message_limit)));
    expect_verify_refused(encode_base64(padded_message(message_limit + 1)), CODE_LIMIT,
                          "message_too_large");
    expect_verify_refused(encode_base64(padded_message(message_limit + 900000)), CODE_LIMIT,
                          "message_too_large");
}

TEST_CASE_FIXTURE(SignatureFixture, "verification refusals") {
    static const char response_minimal[] = {
#embed "fixtures/response_minimal.xml" suffix(, '\0')
    };
    static const char signature_response_other_protocol[] = {
#embed "fixtures/signature/response_other_protocol.xml" suffix(, '\0')
    };
    static const char signature_doctype_response[] = {
#embed "fixtures/signature/doctype_response.xml" suffix(, '\0')
    };
    static const char signature_not_xml[] = {
#embed "fixtures/signature/not_xml.txt" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    struct RefusalCase {
        const char *name;
        std::string xml;
        int32_t code;
        std::string detail;
    };
    start_signature_fixture();
    const XmlMutation logout_mutation = {
        .action = Action::SET_LOCAL_NAME,
        .xpath = {"/samlp:Response"},
        .name = "LogoutResponse",
    };
    const std::string logout = mutate_test_xml(response_minimal, {logout_mutation});
    std::string utf16 = "\xFF\xFE";
    for (char character : std::string(response_minimal)) {
        utf16 += character;
        utf16 += '\0';
    }
    std::string deep;
    for (int level = 0; level < 70; level++) {
        deep += "<a>";
    }
    for (int level = 0; level < 70; level++) {
        deep += "</a>";
    }
    const XmlMutation version_1_1 = {
        .action = Action::SET_ATTRIBUTE,
        .xpath = {"/samlp:Response"},
        .name = "Version",
        .value = "1.1",
    };
    const XmlMutation missing_version = {
        .action = Action::REMOVE_ATTRIBUTE,
        .xpath = {"/samlp:Response"},
        .name = "Version",
    };
    const XmlMutation deep_mutation = {
        .action = Action::APPEND_FRAGMENT,
        .xpath = {"/samlp:Response"},
        .fragment = deep,
    };
    const XmlMutation undeclared_element = {
        .action = Action::APPEND_FRAGMENT,
        .xpath = {"/samlp:Response"},
        .fragment = R"XML(<undeclared:a/>)XML",
    };
    const XmlMutation undeclared_attribute = {
        .action = Action::APPEND_FRAGMENT,
        .xpath = {"/samlp:Response"},
        .fragment = R"XML(<a undeclared:b="c"/>)XML",
    };
    // The parser gives a warning for the value of xml:space and for a relative namespace. The
    // last problem of the document is then not the error.
    const XmlMutation undeclared_then_space = {
        .action = Action::APPEND_FRAGMENT,
        .xpath = {"/samlp:Response"},
        .fragment = R"XML(<undeclared:a/><a xml:space="other"/>)XML",
    };
    const XmlMutation undeclared_then_relative = {
        .action = Action::APPEND_FRAGMENT,
        .xpath = {"/samlp:Response"},
        .fragment = R"XML(<a undeclared:b="c"/><a xmlns="relative"/>)XML",
    };
    const std::vector<RefusalCase> cases = {
        {"another message type", logout, CODE_UNSUPPORTED, "message_type"},
        {"another protocol namespace", signature_response_other_protocol, CODE_UNSUPPORTED,
         "message_type"},
        {"SAML version 1.1", mutate_test_xml(response_minimal, {version_1_1}), CODE_UNSUPPORTED,
         "version"},
        {"missing SAML version", mutate_test_xml(response_minimal, {missing_version}),
         CODE_UNSUPPORTED, "version"},
        {"not XML", signature_not_xml, CODE_MALFORMED, "not_xml"},
        {"doctype declaration", signature_doctype_response, CODE_MALFORMED, "doctype"},
        {"UTF-16 XML", utf16, CODE_MALFORMED, "not_xml"},
        {"too deep", mutate_test_xml(response_minimal, {deep_mutation}), CODE_LIMIT, "too_deep"},
        {"undeclared element prefix", mutate_test_xml(response_minimal, {undeclared_element}),
         CODE_MALFORMED, "not_xml"},
        {"undeclared attribute prefix", mutate_test_xml(response_minimal, {undeclared_attribute}),
         CODE_MALFORMED, "not_xml"},
        {"undeclared element prefix before a warning",
         mutate_test_xml(response_minimal, {undeclared_then_space}), CODE_MALFORMED, "not_xml"},
        {"undeclared attribute prefix before a warning",
         mutate_test_xml(response_minimal, {undeclared_then_relative}), CODE_MALFORMED, "not_xml"},
    };
    for (const RefusalCase &row : cases) {
        SUBCASE(row.name) {
            expect_verify_refused(encode_base64(row.xml), row.code, row.detail);
        }
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "whole document signature without an ID covers a prefix") {
    start_signature_fixture();
    Settings base = fixture_settings();

    start_process(base, Mode::SP);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);
    start_process(base, Mode::SP);

    VerifiedMessage message;
    message.document = parse_test_xml(R"XML(
            <saml:AttributeValue
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                xmlns:xs="http://www.w3.org/2001/XMLSchema">value</saml:AttributeValue>
        )XML");
    xml::Node root = xml::root_of(message.document.get());
    message.root_signed = true;
    message.signatures.push_back(VerifiedSignature{
        .element = "Response",
        .coverage = {.target = SignatureTarget::WHOLE_DOCUMENT, .value_prefixes = {"xs"}},
    });
    CHECK(has_verified_signature(message, root));
    CHECK(signature_covers_value_prefix(message, root, "xs"));
    CHECK(!signature_covers_value_prefix(message, root, "other"));
}

TEST_CASE_FIXTURE(SignatureFixture, "InclusiveNamespaces belongs only to canonicalization") {
    static const char signed_inclusive[] = {
#embed "fixtures/signed_response_inclusive_namespaces_transform.xml" suffix(, '\0')
    };
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture();

    CHECK(verify_post_message(encode_base64(signed_inclusive), response_expectation()).root_signed);
    const XmlMutation misplaced_inclusive = {
        .action = Action::REPLACE_CHILDREN_FRAGMENT,
        .xpath = {"/samlp:Response/ds:Signature/ds:SignedInfo/ds:Reference/ds:Transforms"},
        .fragment = R"XML(
            <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature">
                <ec:InclusiveNamespaces xmlns:ec="http://www.w3.org/2001/10/xml-exc-c14n#" PrefixList="xs"/>
            </ds:Transform>
            <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        )XML",
    };
    const std::string document = mutate_test_xml(signed_response, {misplaced_inclusive});
    expect_verify_refused(encode_base64(document), CODE_SIGNATURE, "not_permitted");
}

TEST_CASE_FIXTURE(SignatureFixture, "RSA-PSS signature parameters are reported") {
    static const char idp_metadata_pss[] = {
#embed "fixtures/idp_metadata_pss_signing_certificate.xml" suffix(, '\0')
    };
    static const char signed_pss_default[] = {
#embed "fixtures/signed_response_rsa_pss_sha256.xml" suffix(, '\0')
    };
    static const char signed_pss_explicit[] = {
#embed "fixtures/signed_response_rsa_pss_sha256_explicit_parameters.xml" suffix(, '\0')
    };
    static const char signed_pss_minimal[] = {
#embed "fixtures/signed_response_rsa_pss_sha256_minimal_parameters.xml" suffix(, '\0')
    };
    start_signature_fixture();
    Settings base = fixture_settings();

    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata_pss);
    start_process(base, Mode::SP);
    check_signature_algorithm(
        verify_post_message(encode_base64(signed_pss_default), response_expectation()),
        SignatureMethod::RSA_PSS_SHA256, DigestMethod::SHA256);
    check_signature_algorithm(
        verify_post_message(encode_base64(signed_pss_explicit), response_expectation()),
        SignatureMethod::RSA_PSS_SHA256, DigestMethod::SHA256);
    check_signature_algorithm(
        verify_post_message(encode_base64(signed_pss_minimal), response_expectation()),
        SignatureMethod::RSA_PSS_SHA256, DigestMethod::SHA256);
}

TEST_CASE_FIXTURE(SignatureFixture, "RSA-PSS parameter failures") {
    static const char idp_metadata_pss[] = {
#embed "fixtures/idp_metadata_pss_signing_certificate.xml" suffix(, '\0')
    };
    static const char signed_pss_salt[] = {
#embed "fixtures/signed_response_rsa_pss_wrong_salt_length.xml" suffix(, '\0')
    };
    static const char signed_pss_trailer[] = {
#embed "fixtures/signed_response_rsa_pss_wrong_trailer_field.xml" suffix(, '\0')
    };
    static const char signed_pss_mgf1_sha1[] = {
#embed "fixtures/signed_response_rsa_pss_mgf1_sha1.xml" suffix(, '\0')
    };
    static const char signed_pss_digest_sha512[] = {
#embed "fixtures/signed_response_rsa_pss_digest_sha512.xml" suffix(, '\0')
    };
    static const char signed_pss_mgf1_sha256[] = {
#embed "fixtures/signed_response_rsa_pss_explicit_mgf1_sha256.xml" suffix(, '\0')
    };
    static const char signed_pss_other_mgf[] = {
#embed "fixtures/signed_response_rsa_pss_other_mgf.xml" suffix(, '\0')
    };
    start_signature_fixture();
    Settings base = fixture_settings();
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata_pss);
    start_process(base, Mode::SP);
    struct PssParameterCase {
        const char *name;
        const char *document;
    };
    const std::vector<PssParameterCase> pss_parameter_cases = {
        {"salt length differs from the URI", signed_pss_salt},
        {"trailer field differs from the URI", signed_pss_trailer},
        {"MGF1-SHA1 is not permitted", signed_pss_mgf1_sha1},
        {"SHA-512 digest is not permitted", signed_pss_digest_sha512},
        {"explicit MGF1-SHA256 is not permitted", signed_pss_mgf1_sha256},
        {"unknown mask generation function", signed_pss_other_mgf},
    };
    for (const PssParameterCase &row : pss_parameter_cases) {
        SUBCASE(row.name) {
            expect_verify_refused(encode_base64(row.document), CODE_SIGNATURE, "not_permitted");
        }
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "signature algorithms and references") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_empty_uri[] = {
#embed "fixtures/signed_response_empty_reference_uri.xml" suffix(, '\0')
    };
    static const char signed_sha1[] = {
#embed "fixtures/signed_response_rsa_sha1.xml" suffix(, '\0')
    };
    static const char signed_sha512[] = {
#embed "fixtures/signed_response_rsa_sha512.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture();

    struct AlgorithmCase {
        const char *name;
        const char *document;
        SignatureMethod method;
        DigestMethod digest;
    };
    const std::vector<AlgorithmCase> algorithms = {
        {"RSA-SHA1", signed_sha1, SignatureMethod::RSA_SHA1, DigestMethod::SHA1},
        {"RSA-SHA512", signed_sha512, SignatureMethod::RSA_SHA512, DigestMethod::SHA512},
    };
    for (const AlgorithmCase &row : algorithms) {
        SUBCASE(row.name) {
            check_signature_algorithm(
                verify_post_message(encode_base64(row.document), response_expectation()),
                row.method, row.digest);
        }
    }

    struct RefusedAlgorithmCase {
        const char *name;
        const char *uri;
    };
    const std::vector<RefusedAlgorithmCase> refused_algorithms = {
        {"MGF1-SHA1 signature method", "http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1"},
        {"MGF1-SHA224 signature method", "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1"},
    };
    for (const RefusedAlgorithmCase &row : refused_algorithms) {
        SUBCASE(row.name) {
            const XmlMutation mutation = {
                .action = Action::SET_ATTRIBUTE,
                .xpath = {"/samlp:Response/ds:Signature/ds:SignedInfo/ds:SignatureMethod"},
                .name = "Algorithm",
                .value = row.uri,
            };
            expect_verify_refused(encode_base64(mutate_test_xml(signed_response, {mutation})),
                                  CODE_SIGNATURE, "not_permitted");
        }
    }

    SUBCASE("empty reference URI") {
        CHECK(verify_post_message(encode_base64(signed_empty_uri), response_expectation())
                  .root_signed);
        VerifiedMessage empty_uri =
            verify_post_message(encode_base64(signed_empty_uri), response_expectation());
        const VerifiedSignature &signature = single_signature(empty_uri);
        CHECK_EQ(signature.coverage.target, SignatureTarget::WHOLE_DOCUMENT);
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "assertion reference with an empty URI") {
    static const char signed_assertion[] = {
#embed "fixtures/signed_assertion_rsa_sha256.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture();
    const XmlMutation empty_uri = {
        .action = Action::SET_ATTRIBUTE,
        .xpath = {"/samlp:Response/saml:Assertion/ds:Signature/ds:SignedInfo/ds:Reference"},
        .name = "URI",
        .value = "",
    };
    const std::string document = mutate_test_xml(signed_assertion, {empty_uri});
    expect_verify_refused(encode_base64(document), CODE_SIGNATURE, "wrong_reference");
}

TEST_CASE_FIXTURE(SignatureFixture, "signed element ID limits") {
    static const char signed_extension[] = {
#embed "fixtures/signed_assertion_with_signed_extension.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture();

    struct IdCase {
        const char *name;
        std::string id;
        SignatureReason reason;
    };
    const std::vector<IdCase> cases = {
        {"256-character ID", std::string(256, 'i'), SignatureReason::NOT_VERIFIED},
        {"257-character ID", std::string(257, 'i'), SignatureReason::NOT_PERMITTED},
        {"ID that is not an NCName", "1 a", SignatureReason::NOT_PERMITTED},
    };
    for (const IdCase &row : cases) {
        SUBCASE(row.name) {
            const XmlMutation set_id = {
                .action = Action::SET_ATTRIBUTE,
                .xpath = {"//Signed"},
                .name = "ID",
                .value = row.id,
            };
            const XmlMutation set_uri = {
                .action = Action::SET_ATTRIBUTE,
                .xpath = {"//Signed/ds:Signature/ds:SignedInfo/ds:Reference"},
                .name = "URI",
                .value = "#" + row.id,
            };
            const std::string document = mutate_test_xml(signed_extension, {set_id, set_uri});
            VerifiedMessage result =
                verify_post_message(encode_base64(document), response_expectation());
            const RemovedElement &removed = single_removed(result);
            CHECK_EQ(removed.reason, row.reason);
        }
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "many signed elements are removed") {
    static const char signed_assertion[] = {
#embed "fixtures/signed_assertion_rsa_sha256.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture();

    std::vector<std::string> elements;
    for (int number = 0; number < 60; number++) {
        const std::string id = "_s" + std::to_string(number);
        elements.push_back(signed_element(id, {fake_signature(id)}));
    }
    const XmlMutation insert_extensions = {
        .action = Action::INSERT_BEFORE_FRAGMENT,
        .xpath = {"/samlp:Response/samlp:Status"},
        .fragment = signed_extensions(elements),
    };
    const std::string document = mutate_test_xml(signed_assertion, {insert_extensions});
    VerifiedMessage result = verify_post_message(encode_base64(document), response_expectation());
    CHECK_EQ(result.removed.size(), 60);
    for (const RemovedElement &element : result.removed) {
        CHECK_EQ(element.reason, SignatureReason::NOT_VERIFIED);
    }
    CHECK_EQ(top_assertions(result).size(), 1);
}

TEST_CASE_FIXTURE(SignatureFixture, "canonicalization removes no elements") {
    static const char signed_canonical_exclusive[] = {
#embed "fixtures/signed_response_canonical_exclusive.xml" suffix(, '\0')
    };
    static const char signed_canonical_exclusive_prefix[] = {
#embed "fixtures/signed_response_canonical_exclusive_prefix_list.xml" suffix(, '\0')
    };
    static const char signed_canonical_comments[] = {
#embed "fixtures/signed_response_canonical_exclusive_with_comments.xml" suffix(, '\0')
    };
    static const char signed_canonical_comments_prefix[] = {
#embed "fixtures/signed_response_canonical_exclusive_with_comments_prefix_list.xml" suffix(, '\0')
    };
    static const char signature_canonical_exclusive_double_comment_bytes[] = {
#embed "fixtures/signature/signed_response_canonical_exclusive_double_comment.xml" suffix(, '\0')
    };
    static const char signature_canonical_exclusive_prefix_double_comment_bytes[] = {
#embed "fixtures/signature/canonical_exclusive_prefix_double_comment.xml" suffix(, '\0')
    };
    struct CanonicalizationCase {
        const char *name;
        std::string document;
    };
    const std::vector<CanonicalizationCase> cases = {
        {"exclusive canonicalization", signed_canonical_exclusive},
        {"exclusive canonicalization with prefixes", signed_canonical_exclusive_prefix},
        {"exclusive canonicalization with comments", signed_canonical_comments},
        {"exclusive canonicalization with comments and prefixes", signed_canonical_comments_prefix},
        {"exclusive canonicalization with a double comment",
         compact_xml(signature_canonical_exclusive_double_comment_bytes)},
        {"exclusive canonicalization with prefixes and a double comment",
         compact_xml(signature_canonical_exclusive_prefix_double_comment_bytes)},
    };
    start_signature_fixture();
    for (const CanonicalizationCase &row : cases) {
        SUBCASE(row.name) {
            CHECK(verify_post_message(encode_base64(row.document), response_expectation())
                      .removed.empty());
        }
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "a reference with no canonicalization transform") {
    // The reference has only the enveloped signature transform. XML Signature then uses
    // inclusive canonicalization for the bytes of the digest. xmlsec1 made the signature.
    static const char signed_no_canonicalization[] = {
#embed "fixtures/signed_response_no_canonicalization.xml" suffix(, '\0')
    };
    start_signature_fixture();
    SUBCASE("the signature covers the document and no prefix of a value") {
        const VerifiedMessage message =
            verify_post_message(encode_base64(signed_no_canonicalization), response_expectation());
        CHECK(message.root_signed);
        CHECK(message.removed.empty());
        const VerifiedSignature &signature = single_signature(message);
        CHECK_EQ(signature.coverage.target, SignatureTarget::ELEMENT);
        CHECK_FALSE(signature.coverage.canonicalization.has_value());
        CHECK(signature.coverage.value_prefixes.empty());
        CHECK_FALSE(
            signature_covers_value_prefix(message, xml::root_of(message.document.get()), "saml"));
    }
    SUBCASE("a changed value is refused") {
        const XmlMutation changed = {
            .action = XmlMutation::Action::SET_TEXT,
            .xpath = {"//saml:AttributeValue"},
            .value = "admin@example.org",
        };
        expect_verify_refused(encode_base64(mutate_test_xml(signed_no_canonicalization, {changed})),
                              CODE_SIGNATURE, "not_verified");
    }
    SUBCASE("a changed namespace declaration is refused") {
        // Inclusive canonicalization has each declaration in scope, also an unused one.
        std::string changed = signed_no_canonicalization;
        changed.insert(changed.find(" ID=\"_r1\""), " xmlns:x=\"urn:x\"");
        expect_verify_refused(encode_base64(changed), CODE_SIGNATURE, "not_verified");
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "canonicalization refusals") {
    static const char signature_canonical_comments_double_comment_bytes[] = {
#embed "fixtures/signature/signed_response_canonical_comments_double_comment.xml" suffix(, '\0')
    };
    static const char signature_canonical_comments_prefix_double_comment_bytes[] = {
#embed "fixtures/signature/canonical_comments_prefix_double_comment.xml" suffix(, '\0')
    };
    struct CanonicalizationRefusalCase {
        const char *name;
        std::string document;
    };
    const std::vector<CanonicalizationRefusalCase> cases = {
        {"comments with a double comment",
         compact_xml(signature_canonical_comments_double_comment_bytes)},
        {"comments with prefixes and a double comment",
         compact_xml(signature_canonical_comments_prefix_double_comment_bytes)},
    };
    start_signature_fixture();
    for (const CanonicalizationRefusalCase &row : cases) {
        SUBCASE(row.name) {
            expect_verify_refused(encode_base64(row.document), CODE_SIGNATURE, "not_verified");
        }
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "signature placement refusals") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signature_wrapping_moved_signature_bytes[] = {
#embed "fixtures/signature/wrapping_moved_signature.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture();
    const XmlMutation duplicate_signature = {
        .action = Action::DUPLICATE,
        .xpath = {"/samlp:Response/ds:Signature"},
    };
    struct PlacementRefusalCase {
        const char *name;
        std::string document;
        const char *detail;
    };
    const std::vector<PlacementRefusalCase> cases = {
        {"duplicate response signature", mutate_test_xml(signed_response, {duplicate_signature}),
         "two_signatures"},
        {"moved response signature", compact_xml(signature_wrapping_moved_signature_bytes),
         "wrong_reference"},
    };
    for (const PlacementRefusalCase &row : cases) {
        SUBCASE(row.name) {
            expect_verify_refused(encode_base64(row.document), CODE_SIGNATURE, row.detail);
        }
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "signed element cases") {
    static const char signed_extension[] = {
#embed "fixtures/signed_assertion_with_signed_extension.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;
    start_signature_fixture();
    struct SignedElementCase {
        const char *name;
        std::vector<XmlMutation> mutations;
        SignatureReason reason;
    };
    const std::vector<SignedElementCase> cases = {
        {"signature does not verify", {}, SignatureReason::NOT_VERIFIED},
        {"signed element without an ID",
         {{
             .action = Action::REMOVE_ATTRIBUTE,
             .xpath = {"//Signed"},
             .name = "ID",
         }},
         SignatureReason::NO_ID},
        {"two signatures on one element",
         {{
             .action = Action::DUPLICATE,
             .xpath = {"//Signed/ds:Signature"},
         }},
         SignatureReason::TWO_SIGNATURES},
        {"inclusive canonicalization",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"//Signed/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod"},
             .name = "Algorithm",
             .value = INCLUSIVE,
         }},
         SignatureReason::NOT_PERMITTED},
        {"signature for another ID",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"//Signed/ds:Signature/ds:SignedInfo/ds:Reference"},
             .name = "URI",
             .value = "#_other",
         }},
         SignatureReason::WRONG_REFERENCE},
    };
    for (const SignedElementCase &row : cases) {
        SUBCASE(row.name) {
            const std::string document = mutate_test_xml(signed_extension, row.mutations);
            VerifiedMessage result =
                verify_post_message(encode_base64(document), response_expectation());
            const RemovedElement &removed = single_removed(result);
            CHECK_EQ(removed.name, "Signed");
            CHECK_EQ(removed.reason, row.reason);
            CHECK_EQ(top_assertions(result).size(), 1);
        }
    }
}
