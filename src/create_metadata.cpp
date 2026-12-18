// metadata.sign of create.hpp: the signed md:EntityDescriptor of the local entity, and its
// check (create_metadata.hpp). It is the one method of create.hpp that uses the structs of
// descriptor_model.hpp, so it is in a file of its own: create.cpp does not compile again
// when a struct of the descriptor changes.
#include "create.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

#include "build.hpp"
#include "create_metadata.hpp"
#include "descriptor_model.hpp"
#include "descriptor_xml.hpp"
#include "files.hpp"
#include "keys.hpp"
#include "limits.hpp"
#include "process.hpp"
#include "refusal.hpp"
#include "signature.hpp"
#include "times.hpp"
#include "xml/xml.hpp"

// ---- metadata.sign ----

// The validUntil of the metadata of the local entity: the present time and the period of the
// settings, and not after the end of a certificate of the descriptor. Throws an internal
// error with descriptor-CERT-03 if a certificate is not valid at the present time, and with
// descriptor-ISSUE-01 if the time is not after the present time.
static int64_t self_metadata_valid_until(int64_t now, int64_t period) {
    int64_t valid_until = now + period;
    for (const Certificate &certificate : process_state().entity.certificates) {
        std::optional<int64_t> start = parse_utc_time(certificate.not_before);
        std::optional<int64_t> end = parse_utc_time(certificate.not_after);
        if (!start.has_value() || !end.has_value()) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::CERTIFICATE,
                .message = "a certificate of the descriptor has no time",
            };
        }
        if (now < start.value() || now > end.value()) {
            throw Refusal{
                .reason = ErrorReason::INTERNAL_ERROR,
                .detail = ErrorDetail::CERTIFICATE,
                .message = "descriptor-CERT-03: the certificate with the SHA-256 " +
                           certificate.sha256 + " is not valid at this time",
                .rule = ErrorRule::DESCRIPTOR_CERT_03,
            };
        }
        if (end.value() < valid_until) {
            valid_until = end.value();
        }
    }
    if (valid_until <= now) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::VALID_UNTIL,
            .message = "descriptor-ISSUE-01: validUntil is not after the present time",
            .rule = ErrorRule::DESCRIPTOR_ISSUE_01,
        };
    }
    return valid_until;
}

void check_own_metadata(const std::string &xml, const SamlDescriptor &resolved,
                        const DescriptorIssuance &issuance, const Certificate &certificate,
                        const Limits &limits) {
    // descriptor-SELF-01: the strict reader gives the descriptor and the issuance data again.
    std::optional<std::string> problem = descriptor_self_problem(xml, resolved, issuance);
    if (problem.has_value()) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::DESCRIPTOR,
            .message = "descriptor-SELF-01: " + problem.value(),
            .rule = ErrorRule::DESCRIPTOR_SELF_01,
        };
    }

    // The signature verifies with the signing certificate, with the rules for a signature of
    // a peer.
    xml::Doc parsed = xml::parse_own(xml, MAX_METADATA_BYTES);
    xml::Node root = xml::root_of(parsed.get());
    std::optional<xml::Node> signature = root.find_child(xml::DSIG.Signature);
    std::vector<Certificate> own = {certificate};
    SigningCertificates certificates = prepare_certificates(own);
    if (!signature.has_value() || !is_valid_signature(verify_signature({
                                      .element = root,
                                      .signature = signature.value(),
                                      .position = ElementPosition::ROOT,
                                      .certificates = certificates,
                                      .limits = limits,
                                  }))) {
        throw Refusal{
            .reason = ErrorReason::INTERNAL_ERROR,
            .detail = ErrorDetail::OWN_SIGNATURE,
            .message = "the process cannot verify its own signature",
        };
    }
}

SelfMetadata metadata_self() {
    const ProcessState &state = process_state();
    if (!state.settings.self_metadata_valid_for_seconds.has_value()) {
        throw Refusal{
            .reason = ErrorReason::METHOD_NOT_FOUND,
            .detail = ErrorDetail::METHOD_NOT_FOUND,
            .message = "the method does not exist",
        };
    }
    int64_t now = now_seconds();
    const SigningContext signing = make_signing_context(now);
    int64_t valid_until =
        self_metadata_valid_until(now, state.settings.self_metadata_valid_for_seconds.value());
    DescriptorIssuance issuance = {.valid_until = utc_seconds_text(valid_until)};
    xml::Doc document = write_descriptor(local_descriptor(), issuance, signing.limits);
    bool eidas = false;
    for (profiles::Profile profile : conforms_to_of(local_descriptor().form)) {
        eidas = eidas || profile == profiles::EIDAS;
    }
    // The signature method of the table of section 13.4.3, as sign-metadata and
    // descriptor.sign: the key and conforms_to, and not signature.rsa_padding.
    sign_descriptor_root(document.get(), signing, eidas);
    std::string xml = serialize(document.get());
    issuance.signed_root = true;
    check_own_metadata(xml, local_descriptor(), issuance, signing_certificate(signing),
                       signing.limits);

    SelfMetadata result = {
        .xml = xml,
        .valid_until = issuance.valid_until.value_or(""),
        .sha256 = sha256_hex(xml),
    };
    return result;
}
