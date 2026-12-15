// The SAML message builders, file helpers and refusal checks that the C++ signature tests
// share. The bytes of the messages are in the fixtures under src/testing/fixtures/.
#pragma once

#include <cstdint>
#include <optional>
#include <string>

#include "../verify.hpp"

extern const std::string NAMESPACES;
extern const std::string ENVELOPED;
extern const std::string EXCLUSIVE;
extern const std::string RSA_SHA256;
extern const std::string DIGEST_SHA256;

std::string transform(const std::string &algorithm, const std::string &content = "");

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

std::string response(const std::string &signature, const std::string &content = "",
                     const std::string &response_id = "_r1");

void write_file(const std::string &path, const std::string &content);
std::string temporary_directory();
Expectation response_expectation();

void expect_verify_refused(const std::string &encoded, const Expectation &expectation,
                           int32_t code, const std::string &detail);
void expect_verify_refused(const std::string &encoded, int32_t code, const std::string &detail);
