// The SAML message builders, file helpers and refusal checks that the C++ signature tests
// share. The bytes of the messages are in the fixtures under src/testing/fixtures/.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "../process.hpp"
#include "../times.hpp"
#include "../verify.hpp"
#include "../xml/writer.hpp"

extern const std::string ENVELOPED;
extern const std::string EXCLUSIVE;
extern const std::string INCLUSIVE;
extern const std::string RSA_SHA256;
extern const std::string DIGEST_SHA256;

// The tests start a process and verify with its policy. The production functions take the
// policy explicitly; this bridge keeps the test calls short until they build the policy
// themselves.
inline VerifiedMessage verify_post_message(const std::string &encoded,
                                           const Expectation &expectation) {
    return ::verify_post_message(encoded, expectation, make_verification_policy(now_seconds()));
}

std::string transform(const std::string &algorithm,
                      const std::optional<xml::Element> &content = std::nullopt);
std::string transform(const std::string &algorithm, const std::vector<xml::Element> &contents);

std::string signature_template(const std::string &reference_id,
                               const std::string &canonicalization = EXCLUSIVE,
                               const std::string &method = RSA_SHA256,
                               const std::string &digest = DIGEST_SHA256,
                               const std::optional<std::string> &transforms = std::nullopt,
                               const std::optional<std::string> &uri = std::nullopt,
                               const std::string &more_references = "",
                               const std::string &more = "");

std::string fake_signature(const std::string &reference_id,
                           const std::string &canonicalization = EXCLUSIVE,
                           const std::string &method = RSA_SHA256,
                           const std::string &digest = DIGEST_SHA256,
                           const std::optional<std::string> &transforms = std::nullopt,
                           const std::optional<std::string> &uri = std::nullopt,
                           const std::string &more_references = "", const std::string &more = "");

// A signed element for the tests of the generic signed element rules: an optional ID, the
// signature fragments, and text after them.
std::string signed_element(const std::string &id, const std::vector<std::string> &signatures,
                           const std::string &text = "");
// The contents of samlp:Extensions from signed element fragments.
std::string signed_extensions(const std::vector<std::string> &elements);

std::string response(const std::string &signature, const std::string &content = "",
                     const std::string &response_id = "_r1");

void write_file(const std::string &path, const std::string &content);
std::string temporary_directory();
Expectation response_expectation();

void expect_verify_refused(const std::string &encoded, const Expectation &expectation, int32_t code,
                           const std::string &detail);
void expect_verify_refused(const std::string &encoded, int32_t code, const std::string &detail);

extern std::string fixture_directory;
Settings fixture_settings();
void prepare_signature_libraries();
void prepare_signature_environment();
void start_signature_fixture();

// The fixture files that the signature tests share. signature_support.cpp embeds them
// once; the test still decides when to prepare or start its process.
struct SignatureFixture {
    const std::string &local_descriptor;
    const std::string &local_key;
    const std::string &idp_metadata;
    const std::string &idp_entity_id;

    SignatureFixture();
};

std::string assertion(const std::string &assertion_id, const std::string &content = "",
                      const std::string &text = "user@example.org",
                      const std::string &signature = "");
std::string response_with_issuer(const std::string &issuer);
void expect_verify_ok(const std::string &encoded);
Expectation policy_expectation(SignaturePolicy policy);
std::string padded_message(size_t size);
void check_signature_algorithm(const VerifiedMessage &message, SignatureMethod method,
                               DigestMethod digest);
std::optional<SignatureReason> signature_invalid_reason(const std::string &xml);
void expect_signature_invalid(const std::string &xml, SignatureReason reason);
