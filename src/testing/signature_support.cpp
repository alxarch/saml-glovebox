#include "signature_support.hpp"

#include <cstdio>
#include <cstdlib>
#include <stdexcept>

#include "../refusal.hpp"
#include "../verify.hpp"
#include "unit_tests.hpp"

const std::string NAMESPACES = "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
                               "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" "
                               "xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"";
const std::string ENVELOPED = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const std::string EXCLUSIVE = "http://www.w3.org/2001/10/xml-exc-c14n#";
const std::string RSA_SHA256 = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const std::string DIGEST_SHA256 = "http://www.w3.org/2001/04/xmlenc#sha256";

std::string transform(const std::string &algorithm, const std::string &content) {
    return "<ds:Transform Algorithm=\"" + algorithm + "\">" + content + "</ds:Transform>";
}

std::string signature_template(const std::string &reference_id,
                               const std::string &canonicalization, const std::string &method,
                               const std::string &digest,
                               const std::optional<std::string> &transforms,
                               const std::optional<std::string> &uri,
                               const std::string &more_references, const std::string &more) {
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
                           const std::string &canonicalization, const std::string &method,
                           const std::string &digest,
                           const std::optional<std::string> &transforms,
                           const std::optional<std::string> &uri,
                           const std::string &more_references, const std::string &more) {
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

std::string response(const std::string &signature, const std::string &content,
                     const std::string &response_id) {
    return "<samlp:Response " + NAMESPACES + " ID=\"" + response_id +
           "\" Version=\"2.0\" IssueInstant=\"2026-01-01T00:00:00Z\">"
           "<saml:Issuer>https://idp.example.org/idp</saml:Issuer>" +
           signature +
           "<samlp:Status><samlp:StatusCode "
           "Value=\"urn:oasis:names:tc:SAML:2.0:status:Success\"/></samlp:Status>" +
           content + "</samlp:Response>";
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

void expect_verify_refused(const std::string &encoded, const Expectation &expectation,
                           int32_t code, const std::string &detail) {
    bool refused = false;
    try {
        (void)verify_post_message(encoded, expectation);
    } catch (const Refusal &refusal) {
        refused = true;
        CHECK_EQ(refusal.code, code);
        CHECK_EQ(refusal.detail, detail);
    } catch (...) {
        refused = true;
        CHECK(false);
    }
    CHECK(refused);
}

void expect_verify_refused(const std::string &encoded, int32_t code,
                           const std::string &detail) {
    expect_verify_refused(encoded, response_expectation(), code, detail);
}
