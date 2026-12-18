#include "signature_support.hpp"

#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <utility>
#include <vector>

#include "../keys.hpp"
#include "../libraries.hpp"
#include "../limits.hpp"
#include "../profiles/profiles.hpp"
#include "../refusal.hpp"
#include "../signature.hpp"
#include "../verify.hpp"
#include "../xml/names.hpp"
#include "../xml/writer.hpp"
#include "../xml/xml.hpp"
#include "xml_test_support.hpp"
#include <doctest/doctest.h>

const std::string ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const std::string EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
const std::string INCLUSIVE = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const std::string RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const std::string DIGEST_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";

namespace {
const char IDP_ISSUER[] = "https://idp.example.org/idp";

xml::Element response_element(const std::string &response_id) {
    return {
        .name = xml::SAMLP.Response,
        .attributes =
            {
                {{"ID"}, response_id},
                {{"Version"}, "2.0"},
                {{"IssueInstant"}, "2026-01-01T00:00:00Z"},
            },
        .namespaces =
            {
                {"samlp", xml::NS_SAMLP},
                {"saml", xml::NS_SAML},
                {"ds", xml::NS_DSIG},
            },
        .children =
            {
                {.name = xml::SAML.Issuer, .text = IDP_ISSUER},
                {.name = xml::SAMLP.Status,
                 .children =
                     {
                         {.name = xml::SAMLP.StatusCode,
                          .attributes = {{{"Value"},
                                          "urn:oasis:names:tc:SAML:2.0:status:Success"}}},
                     }},
            },
    };
}

xml::Element transform_element(const std::string &algorithm,
                               const std::optional<xml::Element> &content) {
    xml::Element element = {
        .name = xml::DSIG.Transform,
        .attributes = {{{"Algorithm"}, algorithm}},
    };
    if (content.has_value()) {
        element.children.push_back(content.value());
    }
    return element;
}

// NOLINTBEGIN(bugprone-easily-swappable-parameters): distinct roles.
xml::Element signature_element(
    const std::string &reference_id, const std::string &canonicalization, const std::string &method,
    const std::string &digest, const std::optional<std::string> &transforms,
    const std::optional<std::string> &uri) { // NOLINTEND(bugprone-easily-swappable-parameters)
    const std::string effective_uri = uri.has_value() ? uri.value() : "#" + reference_id;
    xml::Element transforms_element = {.name = xml::DSIG.Transforms};
    if (!transforms.has_value()) {
        transforms_element.children.push_back(transform_element(ENVELOPED, std::nullopt));
        transforms_element.children.push_back(transform_element(EXCLUSIVE, std::nullopt));
    }
    xml::Element reference = {
        .name = xml::DSIG.Reference,
        .attributes = {{{"URI"}, effective_uri}},
        .children =
            {
                std::move(transforms_element),
                {.name = xml::DSIG.DigestMethod, .attributes = {{{"Algorithm"}, digest}}},
                {.name = xml::DSIG.DigestValue, .text = "AAAA"},
            },
    };
    return {
        .name = xml::DSIG.Signature,
        .children =
            {
                {.name = xml::DSIG.SignedInfo,
                 .children =
                     {
                         {.name = xml::DSIG.CanonicalizationMethod,
                          .attributes = {{{"Algorithm"}, canonicalization}}},
                         {.name = xml::DSIG.SignatureMethod,
                          .attributes = {{{"Algorithm"}, method}}},
                         std::move(reference),
                     }},
                {.name = xml::DSIG.SignatureValue, .text = "AAAA"},
                {.name = xml::DSIG.KeyInfo, .children = {{.name = xml::DSIG.X509Data}}},
            },
    };
}

std::string signature_fragment(const std::string &reference_id, const std::string &canonicalization,
                               const std::string &method, const std::string &digest,
                               const std::optional<std::string> &transforms,
                               const std::optional<std::string> &uri,
                               const std::string &more_references, const std::string &more) {
    const xml::Element wrapper = {
        .name = {"wrapper", ""},
        .namespaces = {{"ds", xml::NS_DSIG}, {"saml", xml::NS_SAML}},
        .children = {signature_element(reference_id, canonicalization, method, digest, transforms,
                                       uri)},
    };
    xml::Doc document = build_test_document(wrapper);
    std::vector<XmlMutation> mutations;
    if (transforms.has_value() && !transforms.value().empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = {"//ds:Reference/ds:Transforms"},
            .fragment = transforms.value(),
        });
    }
    if (!more_references.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = {"//ds:Signature/ds:SignedInfo"},
            .fragment = more_references,
        });
    }
    if (!more.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = {"//ds:Signature"},
            .fragment = more,
        });
    }
    apply_xml_mutations(document.get(), mutations);
    return serialize_test_node(xmlDocGetRootElement(document.get())->children);
}
} // namespace

std::string transform(const std::string &algorithm, const std::optional<xml::Element> &content) {
    return xml_fragment_with_namespaces(transform_element(algorithm, content),
                                        {{"ds", xml::NS_DSIG}});
}

std::string fake_signature(const std::string &reference_id, const std::string &canonicalization,
                           const std::string &method, const std::string &digest,
                           const std::optional<std::string> &transforms,
                           const std::optional<std::string> &uri,
                           const std::string &more_references, const std::string &more) {
    return signature_fragment(reference_id, canonicalization, method, digest, transforms, uri,
                              more_references, more);
}

std::string signed_element(const std::string &id, const std::vector<std::string> &signatures,
                           const std::string &text) {
    xml::Element element = {.name = {"Signed", ""}};
    if (!id.empty()) {
        element.attributes.push_back({{"ID"}, id});
    }
    std::vector<XmlMutation> mutations;
    for (const std::string &signature : signatures) {
        if (!signature.empty()) {
            mutations.push_back({
                .action = XmlMutation::Action::APPEND_FRAGMENT,
                .xpath = {"//Signed"},
                .fragment = signature,
            });
        }
    }
    if (!text.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = {"//Signed"},
            .fragment = text,
        });
    }
    return xml_fragment_with_namespaces(element, {{"ds", xml::NS_DSIG}, {"saml", xml::NS_SAML}},
                                        mutations);
}

std::string signed_extensions(const std::vector<std::string> &elements) {
    xml::Element extensions = {.name = xml::SAMLP.Extensions};
    std::vector<XmlMutation> mutations;
    for (const std::string &element : elements) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = {"//samlp:Extensions"},
            .fragment = element,
        });
    }
    return xml_fragment_with_namespaces(
        extensions, {{"samlp", xml::NS_SAMLP}, {"ds", xml::NS_DSIG}, {"saml", xml::NS_SAML}},
        mutations);
}

void write_file(const std::filesystem::path &path, std::string_view content) {
    const std::string path_text = path.string();
    std::FILE *file = std::fopen(path.c_str(), "wb");
    if (file == nullptr) {
        throw std::runtime_error("cannot open " + path_text);
    }
    if (std::fwrite(content.data(), 1, content.size(), file) != content.size()) {
        std::fclose(file);
        throw std::runtime_error("cannot write " + path_text);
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

void expect_verify_refused(const std::string &encoded, const Expectation &expectation, int32_t code,
                           const std::string &detail) {
    bool refused = false;
    try {
        (void)verify_post_message(encoded, expectation);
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

void expect_verify_refused(const std::string &encoded, int32_t code, const std::string &detail) {
    expect_verify_refused(encoded, response_expectation(), code, detail);
}

std::string fixture_directory;

// The four files that the signature tests share as setup. They are the same everywhere,
// so they are embedded once here and SignatureFixture gives them to the tests.
namespace {
const char local_descriptor_bytes[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
};
const char local_key_bytes[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
};
const char idp_metadata_bytes[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
};
const char idp_entity_id_bytes[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
};

const std::string &local_descriptor_fixture() {
    static const std::string value(local_descriptor_bytes);
    return value;
}

const std::string &local_key_fixture() {
    static const std::string value(local_key_bytes);
    return value;
}

const std::string &idp_metadata_fixture() {
    static const std::string value(idp_metadata_bytes);
    return value;
}

const std::string &idp_entity_id_fixture() {
    static const std::string value(idp_entity_id_bytes);
    return value;
}
} // namespace

SignatureFixture::SignatureFixture()
    : local_descriptor(local_descriptor_fixture()), local_key(local_key_fixture()),
      idp_metadata(idp_metadata_fixture()), idp_entity_id(idp_entity_id_fixture()) {
}

void prepare_signature_libraries() {
    static bool prepared = false;
    if (prepared) {
        return;
    }
    start_libraries();
    prepared = true;
}

void prepare_signature_environment() {
    prepare_signature_libraries();
    static bool prepared = false;
    if (prepared) {
        return;
    }
    fixture_directory = temporary_directory();
    write_file(fixture_directory + "/descriptor.json", local_descriptor_fixture());
    // key.pem is a file that is not a certificate for the tests of the trust certificates. The
    // active key directory has the same key under the name of the hash of its public key.
    const std::string key_directory = fixture_directory + "/keys";
    if (mkdir(key_directory.c_str(), 0700) != 0) {
        throw std::runtime_error("cannot make the key directory");
    }
    const std::string staged_key = fixture_directory + "/key.pem";
    write_file(staged_key, local_key_fixture());
    if (chmod(staged_key.c_str(), 0600) != 0) {
        throw std::runtime_error("cannot set the key permissions");
    }
    const std::string key_path = key_directory + "/spki-sha256-" +
                                 public_key_sha256(load_private_key(staged_key).pkey) + ".pem";
    write_file(key_path, local_key_fixture());
    if (chmod(key_path.c_str(), 0600) != 0) {
        throw std::runtime_error("cannot set the key permissions");
    }
    const std::string metadata_directory = fixture_directory + "/metadata";
    if (mkdir(metadata_directory.c_str(), 0700) != 0) {
        throw std::runtime_error("cannot make the metadata directory");
    }
    prepared = true;
}

void start_signature_fixture() {
    prepare_signature_environment();
    start_process(fixture_settings(), Mode::SP);
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id_fixture()),
               idp_metadata_fixture());
}

Settings fixture_settings() {
    Settings settings;
    settings.descriptor = fixture_directory + "/descriptor.json";
    settings.active_keys = fixture_directory + "/keys";
    settings.metadata_dir = fixture_directory + "/metadata";
    settings.metadata_trust = MetadataTrust::SOURCE;
    settings.metadata_max_age_seconds = 3600;
    return settings;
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

Expectation policy_expectation(SignaturePolicy policy) {
    return Expectation{.root_names = {"Response"}, .policy = policy};
}

std::string padded_message(size_t size) {
    xml::Doc padded = build_test_document(response_element("_r1"));
    const std::string document = serialize_test_node(xmlDocGetRootElement(padded.get()));
    const size_t comment_size = size - document.size() - 7;
    const XmlMutation mutation = {
        .action = XmlMutation::Action::INSERT_COMMENT_BEFORE,
        .xpath = {"/samlp:Response/samlp:Status"},
        .value = std::string(comment_size, 'x'),
    };
    apply_xml_mutations(padded.get(), {mutation});
    return serialize_test_node(xmlDocGetRootElement(padded.get()));
}

const VerifiedSignature &single_signature(const VerifiedMessage &message) {
    CHECK_EQ(message.signatures.size(), 1);
    return message.signatures.at(0);
}

const RemovedElement &single_removed(const VerifiedMessage &message) {
    CHECK_EQ(message.removed.size(), 1);
    return message.removed.at(0);
}

xml::Node single_top_assertion(const VerifiedMessage &message) {
    const std::vector<xml::Node> assertions = top_assertions(message);
    CHECK_EQ(assertions.size(), 1);
    return assertions.at(0);
}

void check_signature_algorithm(const VerifiedMessage &message, SignatureMethod method,
                               DigestMethod digest) {
    const VerifiedSignature &signature = single_signature(message);
    CHECK_EQ(signature.algorithm, method);
    const std::optional<DigestMethod> &actual = signature.digest;
    CHECK(actual.has_value());
    if (actual.has_value()) {
        CHECK_EQ(actual.value(), digest);
    }
}

std::optional<SignatureReason> signature_invalid_reason(const std::string &xml) {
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
}

void expect_signature_invalid(const std::string &xml, SignatureReason reason) {
    std::optional<SignatureReason> actual = signature_invalid_reason(xml);
    CHECK(actual.has_value());
    if (actual.has_value()) {
        CHECK_EQ(actual.value(), reason);
    }
}
