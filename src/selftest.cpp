#include "selftest.hpp"

#include <optional>
#include <string>
#include <vector>

#include "base64.hpp"
#include "build.hpp"
#include "descriptor.hpp"
#include "limits.hpp"
#include "process.hpp"
#include "refusal.hpp"
#include "selftest_vector.hpp"
#include "signature.hpp"
#include "times.hpp"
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
