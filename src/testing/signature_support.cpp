#include "signature_support.hpp"

#include <cstdio>
#include <cstdlib>
#include <optional>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <utility>
#include <vector>

#include "../libraries.hpp"
#include "../refusal.hpp"
#include "../verify.hpp"
#include "../xml/names.hpp"
#include "../xml/writer.hpp"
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

xml::Element assertion_element(const std::string &assertion_id, const std::string &text) {
    return {
        .name = xml::SAML.Assertion,
        .attributes =
            {
                {{"ID"}, assertion_id},
                {{"Version"}, "2.0"},
                {{"IssueInstant"}, "2026-01-01T00:00:00Z"},
            },
        .children =
            {
                {.name = xml::SAML.Issuer, .text = IDP_ISSUER},
                {.name = xml::SAML.AttributeStatement,
                 .children =
                     {
                         {.name = xml::SAML.Attribute,
                          .attributes = {{{"Name"}, "mail"}},
                          .children = {{.name = xml::SAML.AttributeValue, .text = text}}},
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

xml::Element signature_element(const std::string &reference_id, const std::string &canonicalization,
                               const std::string &method, const std::string &digest,
                               const std::optional<std::string> &transforms,
                               const std::optional<std::string> &uri, bool fake) {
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
                {.name = xml::DSIG.DigestValue,
                 .text = fake ? std::optional<std::string>("AAAA") : std::nullopt},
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
                {.name = xml::DSIG.SignatureValue,
                 .text = fake ? std::optional<std::string>("AAAA") : std::nullopt},
                {.name = xml::DSIG.KeyInfo, .children = {{.name = xml::DSIG.X509Data}}},
            },
    };
}

std::string signature_fragment(const std::string &reference_id, const std::string &canonicalization,
                               const std::string &method, const std::string &digest,
                               const std::optional<std::string> &transforms,
                               const std::optional<std::string> &uri,
                               const std::string &more_references, const std::string &more,
                               bool fake) {
    const xml::Element wrapper = {
        .name = {"wrapper", ""},
        .namespaces = {{"ds", xml::NS_DSIG}, {"saml", xml::NS_SAML}},
        .children = {signature_element(reference_id, canonicalization, method, digest, transforms,
                                       uri, fake)},
    };
    xml::Doc document = build_test_document(wrapper);
    std::vector<XmlMutation> mutations;
    if (transforms.has_value() && !transforms.value().empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = "//ds:Reference/ds:Transforms",
            .fragment = transforms.value(),
        });
    }
    if (!more_references.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = "//ds:Signature/ds:SignedInfo",
            .fragment = more_references,
        });
    }
    if (!more.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = "//ds:Signature",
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

std::string transform(const std::string &algorithm, const std::vector<xml::Element> &contents) {
    xml::Element element = {
        .name = xml::DSIG.Transform,
        .attributes = {{{"Algorithm"}, algorithm}},
    };
    for (const xml::Element &content : contents) {
        element.children.push_back(content);
    }
    return xml_fragment_with_namespaces(element, {{"ds", xml::NS_DSIG}});
}

std::string signature_template(const std::string &reference_id, const std::string &canonicalization,
                               const std::string &method, const std::string &digest,
                               const std::optional<std::string> &transforms,
                               const std::optional<std::string> &uri,
                               const std::string &more_references, const std::string &more) {
    return signature_fragment(reference_id, canonicalization, method, digest, transforms, uri,
                              more_references, more, false);
}

std::string fake_signature(const std::string &reference_id, const std::string &canonicalization,
                           const std::string &method, const std::string &digest,
                           const std::optional<std::string> &transforms,
                           const std::optional<std::string> &uri,
                           const std::string &more_references, const std::string &more) {
    return signature_fragment(reference_id, canonicalization, method, digest, transforms, uri,
                              more_references, more, true);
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
                .xpath = "//Signed",
                .fragment = signature,
            });
        }
    }
    if (!text.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = "//Signed",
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
            .xpath = "//samlp:Extensions",
            .fragment = element,
        });
    }
    return xml_fragment_with_namespaces(
        extensions, {{"samlp", xml::NS_SAMLP}, {"ds", xml::NS_DSIG}, {"saml", xml::NS_SAML}},
        mutations);
}

std::string response(const std::string &signature, const std::string &content,
                     const std::string &response_id) {
    xml::Doc document = build_test_document(response_element(response_id));
    std::vector<XmlMutation> mutations;
    if (!signature.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::INSERT_AFTER_FRAGMENT,
            .xpath = "/samlp:Response/saml:Issuer",
            .fragment = signature,
        });
    }
    if (!content.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::APPEND_FRAGMENT,
            .xpath = "/samlp:Response",
            .fragment = content,
        });
    }
    apply_xml_mutations(document.get(), mutations);
    return serialize_test_node(xmlDocGetRootElement(document.get()));
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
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

void prepare_signature_libraries() {
    static bool prepared = false;
    if (prepared) {
        return;
    }
    start_libraries();
    prepared = true;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
void prepare_signature_environment(std::string_view descriptor, std::string_view key) {
    prepare_signature_libraries();
    static bool prepared = false;
    if (prepared) {
        return;
    }
    fixture_directory = temporary_directory();
    write_file(fixture_directory + "/descriptor.json", std::string(descriptor));
    write_file(fixture_directory + "/key.pem", std::string(key));
    if (chmod((fixture_directory + "/key.pem").c_str(), 0600) != 0) {
        throw std::runtime_error("cannot set the key permissions");
    }
    const std::string metadata_directory = fixture_directory + "/metadata";
    if (mkdir(metadata_directory.c_str(), 0700) != 0) {
        throw std::runtime_error("cannot make the metadata directory");
    }
    prepared = true;
}

// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
void start_signature_fixture(std::string_view descriptor, std::string_view key,
                             std::string_view metadata, std::string_view entity_id) {
    prepare_signature_environment(descriptor, key);
    start_process(fixture_settings());
    write_file(metadata_path(process_state().metadata_dir, std::string(entity_id)),
               std::string(metadata));
}

Settings fixture_settings() {
    Settings settings;
    settings.descriptor = fixture_directory + "/descriptor.json";
    settings.keys = {fixture_directory + "/key.pem"};
    settings.metadata_dir = fixture_directory + "/metadata";
    settings.metadata_trust = MetadataTrust::SOURCE;
    settings.metadata_max_age_seconds = 3600;
    return settings;
}

std::string assertion(const std::string &assertion_id, const std::string &content,
                      const std::string &text, const std::string &signature) {
    const xml::Element wrapper = {
        .name = {"wrapper", ""},
        .namespaces = {{"saml", xml::NS_SAML}, {"ds", xml::NS_DSIG}},
        .children = {assertion_element(assertion_id, text)},
    };
    xml::Doc document = build_test_document(wrapper);
    std::vector<XmlMutation> mutations;
    if (!signature.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::INSERT_AFTER_FRAGMENT,
            .xpath = "//saml:Assertion/saml:Issuer",
            .fragment = signature,
        });
    }
    if (!content.empty()) {
        mutations.push_back({
            .action = XmlMutation::Action::INSERT_BEFORE_FRAGMENT,
            .xpath = "//saml:Assertion/saml:AttributeStatement",
            .fragment = content,
        });
    }
    apply_xml_mutations(document.get(), mutations);
    return serialize_test_node(xmlDocGetRootElement(document.get())->children);
}

std::string response_with_issuer(const std::string &issuer) {
    xml::Doc document = build_test_document(response_element("_r1"));
    const XmlMutation mutation = {
        .action = XmlMutation::Action::REPLACE_CHILDREN_FRAGMENT,
        .xpath = "/samlp:Response/saml:Issuer",
        .fragment = issuer,
    };
    apply_xml_mutations(document.get(), {mutation});
    return serialize_test_node(xmlDocGetRootElement(document.get()));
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
    const std::string document = response("");
    const size_t comment_size = size - document.size() - 7;
    xml::Doc padded = build_test_document(response_element("_r1"));
    const XmlMutation mutation = {
        .action = XmlMutation::Action::INSERT_COMMENT_BEFORE,
        .xpath = "/samlp:Response/samlp:Status",
        .value = std::string(comment_size, 'x'),
    };
    apply_xml_mutations(padded.get(), {mutation});
    return serialize_test_node(xmlDocGetRootElement(padded.get()));
}

void check_signature_algorithm(const VerifiedMessage &message, SignatureMethod method,
                               DigestMethod digest) {
    CHECK_EQ(message.signatures.size(), 1);
    if (message.signatures.size() == 1) {
        const VerifiedSignature &signature = message.signatures[0];
        CHECK_EQ(signature.algorithm, method);
        const std::optional<DigestMethod> &actual = signature.digest;
        CHECK(actual.has_value());
        if (actual.has_value()) {
            CHECK_EQ(actual.value(), digest);
        }
    }
}
