// The parameters and the results of the test methods (test_methods.cpp) as plain structs.
// src/json/testing.cpp reads and writes their JSON.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct TestSpinParams {
    int64_t milliseconds = 0;
};

struct TestRepeatParams {
    std::string text;
    int64_t count = 0;
};

struct TestVerifySignaturesParams {
    std::string saml_response;
    std::optional<std::string> expected_issuer;
    std::optional<std::string> policy;
};

struct TestDescriptorParams {
    std::string text;
};

struct TestDescriptorXmlParams {
    std::string text;
    std::string directory;
    std::optional<std::string> valid_until;
};

struct TestDescriptorReadParams {
    std::string xml;
    std::vector<std::string> conforms_to;
};

struct TestSignature {
    std::string element;
    std::string id;
    std::string algorithm;
    // "" for the signature of a query string.
    std::string digest;
    std::string certificate_sha256;
};

struct TestRemoved {
    std::string name;
    std::string id;
    std::string reason;
};

// An assertion that is a child of the root, with all the text in it.
struct TestAssertion {
    std::string id;
    bool is_signed = false;
    bool encrypted = false;
    std::string text;
};

// The result of test.verify_signatures.
struct TestVerifiedSignatures {
    std::string issuer;
    bool root_signed = false;
    int64_t not_decrypted = 0;
    int64_t decrypted = 0;
    std::string metadata_path;
    size_t certificates_ignored = 0;
    std::vector<TestSignature> signatures;
    std::vector<TestRemoved> removed;
    std::vector<TestAssertion> assertions;
};

// A problem of a descriptor: its code, its JSON pointer and its message.
struct TestProblem {
    std::string code;
    std::string pointer;
    std::string message;
};

// The result of test.descriptor.
struct TestDescriptorResult {
    std::vector<TestProblem> problems;
    std::optional<std::string> json;
};

// The result of test.descriptor_xml: the XML, or the problems.
struct TestDescriptorXmlResult {
    std::optional<std::string> xml;
    std::optional<std::vector<TestProblem>> problems;
};

struct TestIssuance {
    std::optional<std::string> valid_until;
    std::optional<std::string> cache_duration;
    std::optional<std::string> id;
    bool signed_root = false;
};

// The result of test.descriptor_read: the JSON and the issuance, or the problems.
struct TestDescriptorReadResult {
    std::optional<std::string> json;
    std::optional<TestIssuance> issuance;
    std::optional<std::vector<TestProblem>> problems;
};
