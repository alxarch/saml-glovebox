// The C++ tests of the exact worst-message boundaries and of the removed-element reasons
// that cannot be observed through response.verify.
#include <optional>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <vector>

#include "../base64.hpp"
#include "../limits.hpp"
#include "../metadata.hpp"
#include "../process.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"
#include "../signature.hpp"
#include "../verify.hpp"
#include "signature_fixtures.hpp"
#include "signature_support.hpp"
#include "unit_tests.hpp"

namespace {
// NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
std::string signed_element(const std::string &element_id, const std::string &content = "",
                           const std::string &signature = "") {
    const std::string effective_signature =
        signature.empty() ? fake_signature(element_id) : signature;
    return "<Signed ID=\"" + element_id + "\">" + effective_signature + content + "</Signed>";
}

std::string repeat(const std::string &text, size_t count) {
    std::string result;
    for (size_t number = 0; number < count; number++) {
        result += text;
    }
    return result;
}

void expect_refused(const std::string &xml, int32_t code, const std::string &detail) {
    expect_verify_refused(encode_base64(xml), response_expectation(), code, detail);
}

VerifiedMessage verify_ok(const std::string &xml) {
    return verify_post_message(encode_base64(xml), response_expectation());
}

void check_removed(const std::vector<RemovedElement> &removed, size_t count,
                   SignatureReason reason) {
    CHECK_EQ(removed.size(), count);
    for (const RemovedElement &element : removed) {
        CHECK_EQ(element.reason, reason);
    }
}

struct RemovalCase {
    const char *name;
    std::string document;
    SignatureReason reason;
    size_t count;
};

void run_fixture() {
    const std::string directory = temporary_directory();
    write_file(directory + "/descriptor.json", LOCAL_DESCRIPTOR);
    write_file(directory + "/key.pem", LOCAL_KEY);
    if (chmod((directory + "/key.pem").c_str(), 0600) != 0) {
        throw std::runtime_error("cannot set the key permissions");
    }
    const std::string metadata_directory = directory + "/metadata";
    if (mkdir(metadata_directory.c_str(), 0700) != 0) {
        throw std::runtime_error("cannot make the metadata directory");
    }
    Settings settings;
    settings.descriptor = directory + "/descriptor.json";
    settings.keys = {directory + "/key.pem"};
    settings.metadata_dir = metadata_directory;
    settings.metadata_trust = MetadataTrust::SOURCE;
    start_process(settings);
    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
}
} // namespace

void run_worst_tests() {
    run_fixture();

    run_test("message size limits", [] {
        (void)verify_ok(response("", "<a>" + std::string(2090000, 'x') + "</a>"));
        expect_refused(response("", "<a>" + std::string(2097152, 'x') + "</a>"), CODE_LIMIT,
                       "message_too_large");
    });

    run_test("parser element limits", [] {
        std::string content;
        for (int number = 0; number < 9990; number++) {
            content += "<a/>";
        }
        (void)verify_ok(response("", content));
        for (int number = 9990; number < 19990; number++) {
            content += "<a/>";
        }
        expect_refused(response("", content), CODE_LIMIT, "too_many_elements");
    });

    run_test("parser attribute limits", [] {
        std::string one = "<a";
        for (int number = 0; number < 64; number++) {
            one += " a" + std::to_string(number) + "=\"x\"";
        }
        (void)verify_ok(response("", one + "/>"));
        std::string many;
        for (int number = 0; number < 450; number++) {
            many += "<a";
            for (int attribute = 0; attribute < 60; attribute++) {
                many += " a" + std::to_string(attribute) + "=\"x\"";
            }
            many += "/>";
        }
        expect_refused(response("", many), CODE_LIMIT, "too_many_attributes");
    });

    run_test("parser depth and namespace limits", [] {
        const std::string deep_ok =
            repeat("<a>", 62) + std::string(2000000, 'x') + repeat("</a>", 62);
        (void)verify_ok(response("", deep_ok));
        expect_refused(response("", repeat("<a>", 64) + repeat("</a>", 64)), CODE_LIMIT,
                       "too_deep");
        std::string namespaces;
        for (int number = 0; number < 44; number++) {
            namespaces +=
                " xmlns:n" + std::to_string(number) + "=\"urn:n" + std::to_string(number) + "\"";
        }
        expect_refused(response("", "<a" + namespaces + "/>"), CODE_LIMIT, "too_many_namespaces");
        expect_refused(response("", "<a xmlns:p=\"urn:" + std::string(1000000, 'u') + "\"/>"),
                       CODE_LIMIT, "namespace_too_long");
    });

    run_test("signed element with a long ID", [] {
        const std::string long_id(1000000, 'x');
        VerifiedMessage result = verify_ok(
            response("", "<samlp:Extensions>" + signed_element(long_id) + "</samlp:Extensions>"));
        CHECK_EQ(result.removed.size(), 1);
        if (result.removed.size() == 1) {
            CHECK_EQ(result.removed[0].reason, SignatureReason::NOT_PERMITTED);
        }
    });

    run_test("signed elements that do not verify", [] {
        std::string content;
        for (int number = 0; number < 60; number++) {
            std::string inner;
            for (int element = 0; element < 150; element++) {
                inner += "<a/>";
            }
            content += signed_element("_s" + std::to_string(number), inner);
        }
        VerifiedMessage result =
            verify_ok(response("", "<samlp:Extensions>" + content + "</samlp:Extensions>"));
        check_removed(result.removed, 60, SignatureReason::NOT_VERIFIED);
    });

    run_test("signature removal rules", [] {
        const std::string reference = "<ds:Reference URI=\"#_s0\"><ds:DigestMethod Algorithm=\"" +
                                      DIGEST_SHA256 +
                                      "\"/><ds:DigestValue>AAAA</ds:DigestValue></ds:Reference>";
        const std::vector<RemovalCase> cases = {
            {"XPointer expression",
             response("", "<samlp:Extensions>" +
                              signed_element("_s0", "",
                                             fake_signature("_s0", EXCLUSIVE, RSA_SHA256,
                                                            DIGEST_SHA256, std::nullopt,
                                                            "#xpointer(//*[count(//*)&gt;0])")) +
                              "</samlp:Extensions>"),
             SignatureReason::WRONG_REFERENCE, 1},
            {"200 transforms",
             response("",
                      "<samlp:Extensions>" +
                          signed_element("_s0", "",
                                         fake_signature("_s0", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                                        repeat(transform(EXCLUSIVE), 200))) +
                          "</samlp:Extensions>"),
             SignatureReason::NOT_PERMITTED, 1},
            {"manifest with 200 references",
             response("",
                      "<samlp:Extensions>" +
                          signed_element("_s0", "",
                                         fake_signature("_s0", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                                                        std::nullopt, std::nullopt, "",
                                                        "<ds:Object><ds:Manifest>" +
                                                            repeat(reference, 200) +
                                                            "</ds:Manifest></ds:Object>")) +
                          "</samlp:Extensions>"),
             SignatureReason::NOT_PERMITTED, 1},
            {"200 references in a signature",
             response("", "<samlp:Extensions>" +
                              signed_element("_s0", "",
                                             fake_signature("_s0", EXCLUSIVE, RSA_SHA256,
                                                            DIGEST_SHA256, std::nullopt,
                                                            std::nullopt, repeat(reference, 199))) +
                              "</samlp:Extensions>"),
             SignatureReason::WRONG_REFERENCE, 1},
        };
        for (const RemovalCase &row : cases) {
            run_test(row.name, [&] {
                VerifiedMessage result = verify_ok(row.document);
                check_removed(result.removed, row.count, row.reason);
            });
        }
    });

    run_test("65 signatures are refused", [] {
        std::string content;
        for (int number = 0; number < 65; number++) {
            content += signed_element("_s" + std::to_string(number));
        }
        expect_refused(response("", "<samlp:Extensions>" + content + "</samlp:Extensions>"),
                       CODE_LIMIT, "too_many_signatures");
    });

    run_test("63 signatures with a wrong reference", [] {
        std::string content;
        for (int number = 0; number < 63; number++) {
            content += signed_element("_s" + std::to_string(number), "", fake_signature("_other"));
        }
        VerifiedMessage result =
            verify_ok(response("", "<samlp:Extensions>" + content + "</samlp:Extensions>"));
        check_removed(result.removed, 63, SignatureReason::WRONG_REFERENCE);
    });

    run_test("PrefixList with 100000 prefixes", [] {
        std::string prefixes;
        for (int number = 0; number < 100000; number++) {
            if (number != 0) {
                prefixes += " ";
            }
            prefixes += "samlp";
        }
        const std::string includes = "<ec:InclusiveNamespaces xmlns:ec=\"" + EXCLUSIVE +
                                     "\" PrefixList=\"" + prefixes + "\"/>";
        const std::string signature =
            fake_signature("_s1", EXCLUSIVE, RSA_SHA256, DIGEST_SHA256,
                           transform(ENVELOPED) + transform(EXCLUSIVE, includes));
        VerifiedMessage result =
            verify_ok(response("", "<samlp:Extensions>" + signed_element("_s1", "", signature) +
                                       "</samlp:Extensions>"));
        check_removed(result.removed, 1, SignatureReason::NOT_PERMITTED);
    });
}
