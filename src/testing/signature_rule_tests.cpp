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
#include "signature_fixtures.hpp"
#include "signature_support.hpp"
#include "xml_test_support.hpp"

TEST_CASE("verification result") {
    start_signature_fixture();
    Settings base = fixture_settings();

    start_process(base);

    VerifiedMessage encrypted =
        verify_post_message(encode_base64(SIGNED_RESPONSE_ENCRYPTED_PLAIN), response_expectation());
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
    CHECK(xml_has_element(SIGNED_RESPONSE_OTHER_SIGNER_CERT, "//ds:X509Certificate"));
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

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID),
               IDP_METADATA_EIGHT_IDP_LAST);
    start_process(base);
    VerifiedMessage eight =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK_EQ(eight.metadata.certificates_ignored, 0);
    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID),
               IDP_METADATA_EIGHT_IGNORED);
    start_process(base);
    VerifiedMessage ignored =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK_EQ(ignored.metadata.certificates_ignored, 1);
    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID),
               IDP_METADATA_NINE_IDP_IGNORED);
    start_process(base);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_SIGNATURE, "not_verified");
    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);
}

TEST_CASE("message size limit") {
    start_signature_fixture();

    const size_t message_limit = size_t{2} * 1024 * 1024;
    CHECK_EQ(padded_message(message_limit).size(), message_limit);
    expect_verify_ok(encode_base64(padded_message(message_limit)));
    expect_verify_refused(encode_base64(padded_message(message_limit + 1)), CODE_LIMIT,
                          "message_too_large");
    expect_verify_refused(encode_base64(padded_message(message_limit + 900000)), CODE_LIMIT,
                          "message_too_large");
}

TEST_CASE("verification refusals") {
    using Action = XmlMutation::Action;
    struct RefusalCase {
        const char *name;
        std::string xml;
        int32_t code;
        std::string detail;
    };
    const auto nested_elements = [](int depth) {
        xml::Element element = {.name = {"a", ""}};
        for (int level = 1; level < depth; level++) {
            xml::Element wrapper = {.name = {"a", ""}};
            wrapper.children.push_back(std::move(element));
            element = std::move(wrapper);
        }
        return xml_element_fragment(element);
    };
    start_signature_fixture();
    const XmlMutation logout_mutation = {
        .action = Action::SET_LOCAL_NAME,
        .xpath = "/samlp:Response",
        .name = "LogoutResponse",
    };
    const std::string logout = mutate_test_xml(response(""), {logout_mutation});
    std::string utf16 = "\xFF\xFE";
    for (char character : response("")) {
        utf16 += character;
        utf16 += '\0';
    }
    const std::string deep = nested_elements(70);
    const XmlMutation version_1_1 = {
        .action = Action::SET_ATTRIBUTE,
        .xpath = "/samlp:Response",
        .name = "Version",
        .value = "1.1",
    };
    const XmlMutation missing_version = {
        .action = Action::REMOVE_ATTRIBUTE,
        .xpath = "/samlp:Response",
        .name = "Version",
    };
    const std::vector<RefusalCase> cases = {
        {"another message type", logout, CODE_UNSUPPORTED, "message_type"},
        {"another protocol namespace", SIGNATURE_RESPONSE_OTHER_PROTOCOL, CODE_UNSUPPORTED,
         "message_type"},
        {"SAML version 1.1", mutate_test_xml(response(""), {version_1_1}), CODE_UNSUPPORTED,
         "version"},
        {"missing SAML version", mutate_test_xml(response(""), {missing_version}), CODE_UNSUPPORTED,
         "version"},
        {"not XML", SIGNATURE_NOT_XML, CODE_MALFORMED, "not_xml"},
        {"doctype declaration", SIGNATURE_DOCTYPE_RESPONSE, CODE_MALFORMED, "doctype"},
        {"UTF-16 XML", utf16, CODE_MALFORMED, "not_xml"},
        {"too deep", response("", deep), CODE_LIMIT, "too_deep"},
        {"undeclared element prefix", response("", R"XML(<undeclared:a/>)XML"), CODE_MALFORMED,
         "not_xml"},
        {"undeclared attribute prefix", response("", R"XML(<a undeclared:b="c"/>)XML"),
         CODE_MALFORMED, "not_xml"},
    };
    for (const RefusalCase &row : cases) {
        SUBCASE(row.name) {
            expect_verify_refused(encode_base64(row.xml), row.code, row.detail);
        }
    }
}

TEST_CASE("whole document signature without an ID covers a prefix") {
    start_signature_fixture();
    Settings base = fixture_settings();

    start_process(base);
    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);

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

TEST_CASE("InclusiveNamespaces belongs only to canonicalization") {
    start_signature_fixture();

    CHECK(verify_post_message(encode_base64(SIGNED_INCLUSIVE), response_expectation()).root_signed);
    const xml::Element prefixes = {
        .name = xml::EXC_C14N.InclusiveNamespaces,
        .attributes = {{{"PrefixList"}, "xs"}},
        .namespaces = {{"ec", xml::NS_EXC_C14N}},
    };
    const std::string transforms = transform(ENVELOPED, prefixes) + transform(EXCLUSIVE);
    const std::string document =
        response(fake_signature("_r1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256, transforms));
    expect_verify_refused(encode_base64(document), CODE_SIGNATURE, "not_permitted");
}

TEST_CASE("RSA-PSS signature parameters are reported") {
    start_signature_fixture();
    Settings base = fixture_settings();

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
}

TEST_CASE("RSA-PSS parameter failures") {
    start_signature_fixture();
    Settings base = fixture_settings();
    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA_PSS);
    start_process(base);
    struct PssParameterCase {
        const char *name;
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
        SUBCASE(row.name) {
            expect_verify_refused(encode_base64(row.document), CODE_SIGNATURE, "not_permitted");
        }
    }
}

TEST_CASE("signature algorithms and references") {
    using Action = XmlMutation::Action;
    start_signature_fixture();
    Settings base = fixture_settings();

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);
    for (const char *uri : {"http://www.w3.org/2007/05/xmldsig-more#sha1-rsa-MGF1",
                            "http://www.w3.org/2007/05/xmldsig-more#sha224-rsa-MGF1"}) {
        const XmlMutation mutation = {
            .action = Action::SET_ATTRIBUTE,
            .xpath = "/samlp:Response/ds:Signature/ds:SignedInfo/ds:SignatureMethod",
            .name = "Algorithm",
            .value = uri,
        };
        expect_verify_refused(encode_base64(mutate_test_xml(SIGNED_RESPONSE, {mutation})),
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
    CHECK_EQ(empty_uri.signatures.size(), 1);
    if (empty_uri.signatures.size() == 1) {
        CHECK_EQ(empty_uri.signatures[0].coverage.target, SignatureTarget::WHOLE_DOCUMENT);
    }
    expect_verify_refused(
        encode_base64(response("", assertion("_a1", "", "user@example.org",
                                             fake_signature("_a1", EXCLUSIVE, RSA_SHA256,
                                                            DIGEST_SHA256, std::nullopt, "")))),
        CODE_SIGNATURE, "wrong_reference");
}

TEST_CASE("signed element limits and canonicalization") {
    using Action = XmlMutation::Action;
    const auto assertion_with_extensions = [](const std::string &extensions) {
        const XmlMutation mutation = {
            .action = Action::INSERT_BEFORE_FRAGMENT,
            .xpath = "/samlp:Response/samlp:Status",
            .fragment = extensions,
        };
        return mutate_test_xml(SIGNED_ASSERTION, {mutation});
    };
    start_signature_fixture();

    for (int length : {256, 257}) {
        const std::string long_id(static_cast<size_t>(length), 'i');
        const std::string extension =
            signed_extensions({signed_element(long_id, {fake_signature(long_id)})});
        VerifiedMessage result = verify_post_message(
            encode_base64(assertion_with_extensions(extension)), response_expectation());
        CHECK_EQ(result.removed.size(), 1);
        if (result.removed.size() == 1) {
            CHECK_EQ(result.removed[0].reason, (length == 256 ? SignatureReason::NOT_VERIFIED
                                                              : SignatureReason::NOT_PERMITTED));
        }
    }

    std::vector<std::string> many_elements;
    for (int number = 0; number < 60; number++) {
        const std::string id = "_s" + std::to_string(number);
        many_elements.push_back(signed_element(id, {fake_signature(id)}));
    }
    VerifiedMessage many_result = verify_post_message(
        encode_base64(assertion_with_extensions(signed_extensions(many_elements))),
        response_expectation());
    CHECK_EQ(many_result.removed.size(), 60);
    for (const RemovedElement &element : many_result.removed) {
        CHECK_EQ(element.reason, SignatureReason::NOT_VERIFIED);
    }
    CHECK_EQ(top_assertions(many_result).size(), 1);

    for (const char *document : {SIGNED_CANONICAL_EXCLUSIVE, SIGNED_CANONICAL_EXCLUSIVE_PREFIX,
                                 SIGNED_CANONICAL_COMMENTS, SIGNED_CANONICAL_COMMENTS_PREFIX}) {
        CHECK(verify_post_message(encode_base64(document), response_expectation()).removed.empty());
    }
    for (const std::string &document : {SIGNATURE_CANONICAL_EXCLUSIVE_DOUBLE_COMMENT,
                                        SIGNATURE_CANONICAL_EXCLUSIVE_PREFIX_DOUBLE_COMMENT}) {
        CHECK(verify_post_message(encode_base64(document), response_expectation()).removed.empty());
    }
    for (const std::string &document : {SIGNATURE_CANONICAL_COMMENTS_DOUBLE_COMMENT,
                                        SIGNATURE_CANONICAL_COMMENTS_PREFIX_DOUBLE_COMMENT}) {
        expect_verify_refused(encode_base64(document), CODE_SIGNATURE, "not_verified");
    }

    const XmlMutation duplicate_signature = {
        .action = Action::DUPLICATE,
        .xpath = "/samlp:Response/ds:Signature",
    };
    const std::string duplicated = mutate_test_xml(SIGNED_RESPONSE, {duplicate_signature});
    expect_verify_refused(encode_base64(duplicated), CODE_SIGNATURE, "two_signatures");

    expect_verify_refused(encode_base64(SIGNATURE_WRAPPING_MOVED_SIGNATURE), CODE_SIGNATURE,
                          "wrong_reference");
}

TEST_CASE("signed element cases") {
    using Action = XmlMutation::Action;
    const auto assertion_with_extensions = [](const std::string &extensions) {
        const XmlMutation mutation = {
            .action = Action::INSERT_BEFORE_FRAGMENT,
            .xpath = "/samlp:Response/samlp:Status",
            .fragment = extensions,
        };
        return mutate_test_xml(SIGNED_ASSERTION, {mutation});
    };
    start_signature_fixture();
    struct SignedElementCase {
        const char *name;
        bool has_id;
        std::vector<std::string> signatures;
        SignatureReason reason;
    };
    const std::vector<SignedElementCase> signed_element_cases = {
        {"signature does not verify", true, {fake_signature("_s1")}, SignatureReason::NOT_VERIFIED},
        {"signed element without an ID", false, {fake_signature("_s1")}, SignatureReason::NO_ID},
        {"two signatures on one element",
         true,
         {fake_signature("_s1"), fake_signature("_s1")},
         SignatureReason::TWO_SIGNATURES},
        {"inclusive canonicalization",
         true,
         {fake_signature("_s1", INCLUSIVE)},
         SignatureReason::NOT_PERMITTED},
        {"signature for another ID",
         true,
         {fake_signature("_other")},
         SignatureReason::WRONG_REFERENCE},
    };
    for (const SignedElementCase &row : signed_element_cases) {
        SUBCASE(row.name) {

            const std::string extension = signed_extensions(
                {signed_element(row.has_id ? "_s1" : "", row.signatures, "secret")});
            VerifiedMessage result = verify_post_message(
                encode_base64(assertion_with_extensions(extension)), response_expectation());
            CHECK_EQ(result.removed.size(), 1);
            if (result.removed.size() == 1) {
                CHECK_EQ(result.removed[0].name, "Signed");
                CHECK_EQ(result.removed[0].reason, row.reason);
            }
            CHECK_EQ(top_assertions(result).size(), 1);
        }
    }
}
