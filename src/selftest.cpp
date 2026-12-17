#include "selftest.hpp"

#include <optional>
#include <string>
#include <vector>

#include "base64.hpp"
#include "build.hpp"
#include "descriptor.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "process.hpp"
#include "refusal.hpp"
#include "selftest_vector.hpp"
#include "signature.hpp"
#include "times.hpp"
#include "xml/changes.hpp"
#include "xml/xml.hpp"

// The fixed signature was made once with xmlsec1 and OpenSSL. Its key is not in the
// repository; the certificate is public. A failure here means the Fil-C build of libxml2,
// xmlsec or OpenSSL, or the code that examines a signature, is not the build that made it.
static void verify_fixed_vector() {
    std::optional<std::string> der = decode_base64(SELFTEST_CERTIFICATE);
    if (!der.has_value()) {
        throw StartError{"the self-test certificate is not base64"};
    }
    Certificate certificate = certificate_from_der(der.value());
    certificate.for_signing = true;
    std::vector<Certificate> certificates = {certificate};
    SigningCertificates prepared = prepare_certificates(certificates);
    if (prepared.entries.empty()) {
        throw StartError{"the self-test certificate cannot be loaded"};
    }

    xml::Doc document = xml::parse(SELFTEST_VECTOR, MAX_MESSAGE_BYTES, Limits{});
    xml::register_ids(document.get());
    xml::Node root = xml::root_of(document.get());
    std::optional<xml::Node> signature = root.find_one_child(xml::DSIG.Signature);
    if (!signature.has_value()) {
        throw StartError{"the self-test vector has no signature"};
    }
    SignatureResult result = verify_signature({
        .element = root,
        .signature = signature.value(),
        .position = ElementPosition::ROOT,
        .certificates = prepared,
        .limits = Limits{},
    });
    if (!is_valid_signature(result)) {
        throw StartError{"the self-test signature is not valid"};
    }
}

// Signs a small response with the local key and verifies the serialized form with the
// rules for an incoming message.
static void verify_own_signature() {
    const SigningContext signing = make_signing_context(now_seconds());
    xml::Element response = {
        .name = xml::SAMLP.Response,
        .attributes =
            {
                {{"ID"}, "_selftest"},
                {{"Version"}, "2.0"},
                {{"IssueInstant"}, utc_text(signing.now, 0)},
            },
        .namespaces = MESSAGE_NAMESPACES,
        .children =
            {
                {.name = xml::SAML.Issuer, .text = signing.local_entity.entity_id},
            },
    };
    xml::Doc document = xml::build_document(response, signing.limits);
    sign_element(document.get(), "_selftest", signing);
    std::string text = serialize(document.get());
    check_own_message(text, RootSignature::REQUIRED, signing);
}

void run_self_test() {
    try {
        verify_fixed_vector();
        verify_own_signature();
    } catch (const Refusal &refusal) {
        throw StartError{"the self-test failed: " + refusal.message};
    }
}

void run_publisher_self_test() {
    try {
        verify_fixed_vector();
        const PrivateKey &key = publisher_key();
        const Certificate &certificate = publisher_certificate();
        SignatureMethod method = EVP_PKEY_get_base_id(key.pkey.get()) == EVP_PKEY_EC
                                     ? SignatureMethod::ECDSA_SHA256
                                     : SignatureMethod::RSA_SHA256;
        xml::Doc document =
            xml::parse("<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\""
                       " entityID=\"https://selftest.example.org/\"/>",
                       MAX_METADATA_BYTES, Limits{});
        xmlNode *signature = signature_template(document.get(), {.method = method, .uri = ""});
        xml::put_root_signature(document.get(), signature);
        sign_template(signature, key, certificate);
        std::string text = serialize(document.get());
        xml::Doc check_document = xml::parse(text, MAX_METADATA_BYTES, Limits{});
        xml::Node root = xml::root_of(check_document.get());
        xml::register_ids(check_document.get());
        std::optional<xml::Node> root_signature = root.find_one_child(xml::DSIG.Signature);
        if (!root_signature.has_value()) {
            throw StartError{"the self-test document has no signature"};
        }
        SigningCertificates certificates = prepare_certificates({certificate});
        SignatureResult result = verify_signature({
            .element = root,
            .signature = root_signature.value(),
            .position = ElementPosition::ROOT,
            .certificates = certificates,
            .limits = Limits{},
        });
        if (!is_valid_signature(result)) {
            throw StartError{"the self-test publisher signature is not valid"};
        }
    } catch (const Refusal &refusal) {
        throw StartError{"the self-test failed: " + refusal.message};
    }
}
