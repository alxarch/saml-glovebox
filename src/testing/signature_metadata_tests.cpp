// The C++ tests of signed metadata and the metadata file rules. They call the functions
// of the executable directly, not through JSON-RPC.
#include <doctest/doctest.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <dirent.h>
#include <filesystem>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <utime.h>
#include <variant>
#include <vector>

#include "../base64.hpp"
#include "../files.hpp"
#include "../limits.hpp"
#include "../metadata.hpp"
#include "../process.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"
#include "../signature.hpp"
#include "../verify.hpp"
#include "signature_support.hpp"
#include "xml_test_support.hpp"

// The settings of a metadata trust with the given certificates.
static Settings signed_metadata_settings(const std::vector<std::string> &certificates) {
    Settings settings = fixture_settings();
    settings.metadata_trust = MetadataTrust::SIGNED;
    settings.metadata_trust_certificates = certificates;
    return settings;
}

// Checks that verification refuses metadata with the expected cause, entity and path.
static void expect_metadata_refused(const std::string &encoded, MetadataCause cause,
                                    const std::string &entity) {
    bool caught = false;
    try {
        (void)verify_post_message(encoded, response_expectation());
    } catch (const Refusal &refusal) {
        caught = true;
        CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), CODE_METADATA);
        CHECK_EQ(std::string(refusal_detail_text(refusal.detail)), metadata_cause_text(cause));
        const MetadataErrorData *data = std::get_if<MetadataErrorData>(&refusal.data);
        CHECK(data != nullptr);
        if (data != nullptr) {
            CHECK_EQ(metadata_cause_text(data->cause), metadata_cause_text(cause));
            CHECK_EQ(data->entity, entity);
            CHECK_EQ(data->path, metadata_path(process_state().metadata_dir, entity));
        }
    } catch (...) {
        caught = true;
        CHECK(false);
    }
    CHECK(caught);
}

// Sets the modification time of the metadata file.
static void set_metadata_age(const std::filesystem::path &path, time_t time) {
    utimbuf times{.actime = time, .modtime = time};
    if (utime(path.c_str(), &times) != 0) {
        throw std::runtime_error("cannot set the time of " + path.string());
    }
}

// Returns the sorted names of the files in a directory.
static std::vector<std::string> directory_entries(const std::filesystem::path &path) {
    DIR *directory = opendir(path.c_str());
    if (directory == nullptr) {
        throw std::runtime_error("cannot list " + path.string());
    }
    std::vector<std::string> entries;
    while (dirent *entry = readdir(directory)) {
        const std::string name = entry->d_name;
        if (name != "." && name != "..") {
            entries.push_back(name);
        }
    }
    closedir(directory);
    std::sort(entries.begin(), entries.end());
    return entries;
}

TEST_CASE_FIXTURE(SignatureFixture, "signed metadata") {
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char signed_metadata[] = {
#embed "fixtures/signed_idp_metadata_by_federation.xml" suffix(, '\0')
    };
    static const char signed_metadata_without_id[] = {
#embed "fixtures/signed_idp_metadata_by_federation_without_id.xml" suffix(, '\0')
    };
    static const char signed_metadata_other_signer[] = {
#embed "fixtures/signed_idp_metadata_by_other_signer.xml" suffix(, '\0')
    };
    static const char federation_certificate[] = {
#embed "fixtures/federation_certificate.pem" suffix(, '\0')
    };
    static const char other_certificate_pem[] = {
#embed "fixtures/other_certificate.pem" suffix(, '\0')
    };
    static const char other_certificate_base64[] = {
#embed "fixtures/fixture_other_certificate.b64" suffix(, '\0')
    };
    using Action = XmlMutation::Action;

    start_signature_fixture();

    const std::string federation_path = fixture_directory + "/federation.crt";
    const std::string other_path = fixture_directory + "/other.crt";
    write_file(federation_path, federation_certificate);
    write_file(other_path, other_certificate_pem);
    Settings base = fixture_settings();
    Settings signed_settings = signed_metadata_settings({federation_path});
    const std::string metadata_file = metadata_path(process_state().metadata_dir, idp_entity_id);

    SUBCASE("signed metadata is accepted") {
        write_file(metadata_file, signed_metadata);
        start_process(signed_settings, Mode::SP);
        VerifiedMessage result =
            verify_post_message(encode_base64(signed_response), response_expectation());
        CHECK(result.root_signed);
    }

    SUBCASE("signed metadata without an ID is accepted") {
        write_file(metadata_file, signed_metadata_without_id);
        start_process(signed_settings, Mode::SP);
        VerifiedMessage result =
            verify_post_message(encode_base64(signed_response), response_expectation());
        CHECK(result.root_signed);
    }

    SUBCASE("signed trust refuses metadata without a signature") {
        write_file(metadata_file, idp_metadata);
        start_process(signed_settings, Mode::SP);
        expect_verify_refused(encode_base64(signed_response), CODE_METADATA, "signature");
        start_process(base, Mode::SP);
        expect_verify_ok(encode_base64(signed_response));
    }

    SUBCASE("signed trust refuses metadata from another signer") {
        write_file(metadata_file, signed_metadata_other_signer);
        start_process(signed_settings, Mode::SP);
        expect_verify_refused(encode_base64(signed_response), CODE_METADATA, "signature");
    }

    SUBCASE("signed trust refuses metadata with another certificate") {
        const XmlMutation other_certificate = {
            .action = Action::SET_TEXT,
            .xpath = {"//md:IDPSSODescriptor/md:KeyDescriptor/ds:KeyInfo/ds:X509Data/"
                      "ds:X509Certificate"},
            .value = other_certificate_base64,
        };
        write_file(metadata_file, mutate_test_xml(signed_metadata, {other_certificate}));
        start_process(signed_settings, Mode::SP);
        expect_verify_refused(encode_base64(signed_response), CODE_METADATA, "signature");
    }

    SUBCASE("two trust certificates accept the signed metadata") {
        write_file(metadata_file, signed_metadata);
        Settings two_trust = signed_metadata_settings({other_path, federation_path});
        start_process(two_trust, Mode::SP);
        expect_verify_ok(encode_base64(signed_response));
    }

    SUBCASE("a trust key that is not a certificate is refused") {
        Settings not_certificate = signed_metadata_settings({fixture_directory + "/key.pem"});
        bool threw = false;
        try {
            start_process(not_certificate, Mode::SP);
        } catch (const StartError &error) {
            threw = true;
            CHECK(error.message.find("not a PEM certificate") != std::string::npos);
        } catch (...) {
            threw = true;
            CHECK(false);
        }
        CHECK(threw);
    }
}

TEST_CASE_FIXTURE(SignatureFixture, "metadata file rules") {
    static const char metadata_not_xml[] = {
#embed "fixtures/metadata/not_xml.txt" suffix(, '\0')
    };
    static const char metadata_root_only[] = {
#embed "fixtures/metadata/root_only.xml" suffix(, '\0')
    };
    static const char metadata_doctype[] = {
#embed "fixtures/metadata/doctype.xml" suffix(, '\0')
    };
    static const char signed_response[] = {
#embed "fixtures/signed_response_rsa_sha256.xml" suffix(, '\0')
    };
    static const char response_minimal[] = {
#embed "fixtures/response_minimal.xml" suffix(, '\0')
    };
    using Action = XmlMutation::Action;

    start_signature_fixture();

    Settings base = fixture_settings();
    const std::string metadata_file = metadata_path(process_state().metadata_dir, idp_entity_id);
    start_process(base, Mode::SP);
    write_file(metadata_file, idp_metadata);

    SUBCASE("missing metadata file") {
        std::remove(metadata_file.c_str());
        expect_metadata_refused(encode_base64(signed_response), MetadataCause::MISSING,
                                idp_entity_id);
        write_file(metadata_file, idp_metadata);
        VerifiedMessage recovered =
            verify_post_message(encode_base64(signed_response), response_expectation());
        CHECK(recovered.root_signed);

        std::remove(metadata_file.c_str());
        const std::string issuer = "../../../etc/passwd";
        const XmlMutation hostile_issuer = {
            .action = Action::REPLACE_CHILDREN_FRAGMENT,
            .xpath = {"/samlp:Response/saml:Issuer"},
            .fragment = issuer,
        };
        expect_metadata_refused(encode_base64(mutate_test_xml(response_minimal, {hostile_issuer})),
                                MetadataCause::MISSING, issuer);
        const std::string issuer_path = metadata_path(process_state().metadata_dir, issuer);
        CHECK_EQ(issuer_path.find(issuer), std::string::npos);
        const std::string basename = issuer_path.substr(issuer_path.rfind('/') + 1);
        CHECK_EQ(basename.size(), 44);
        CHECK(std::all_of(basename.begin(), basename.end() - 4, [](char character) {
            return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
        }));
        write_file(metadata_file, idp_metadata);

        std::remove(metadata_file.c_str());
        const std::vector<std::string> wrong_names = {
            metadata_file + ".tmp",
            metadata_file.substr(0, metadata_file.size() - 4),
            fixture_directory + "/metadata/idp.xml",
        };
        for (const std::string &wrong_name : wrong_names) {
            write_file(wrong_name, idp_metadata);
        }
        expect_metadata_refused(encode_base64(signed_response), MetadataCause::MISSING,
                                idp_entity_id);
        for (const std::string &wrong_name : wrong_names) {
            std::remove(wrong_name.c_str());
        }

        std::remove(metadata_file.c_str());
        expect_metadata_refused(encode_base64(response_minimal), MetadataCause::MISSING,
                                idp_entity_id);
        write_file(metadata_file, idp_metadata);
    }

    SUBCASE("metadata file age") {
        set_metadata_age(metadata_file, std::time(nullptr) - 3700);
        expect_metadata_refused(encode_base64(signed_response), MetadataCause::STALE,
                                idp_entity_id);
        set_metadata_age(metadata_file, std::time(nullptr) - 3500);
        expect_verify_ok(encode_base64(signed_response));
        set_metadata_age(metadata_file, std::time(nullptr) - 3700);
        Settings no_age = base;
        no_age.metadata_max_age_seconds = 0;
        start_process(no_age, Mode::SP);
        expect_verify_ok(encode_base64(signed_response));
        Settings age_sixty = base;
        age_sixty.metadata_max_age_seconds = 60;
        start_process(age_sixty, Mode::SP);
        expect_metadata_refused(encode_base64(signed_response), MetadataCause::STALE,
                                idp_entity_id);
        start_process(base, Mode::SP);
    }

    struct AcceptedValidUntilCase {
        const char *name;
        const char *value;
    };
    const std::vector<AcceptedValidUntilCase> accepted_valid_until_cases = {
        {"validUntil in the future", "2099-01-01T00:00:00Z"},
        {"validUntil on a leap day", "2096-02-29T00:00:00Z"},
    };
    for (const AcceptedValidUntilCase &row : accepted_valid_until_cases) {
        SUBCASE(row.name) {
            const XmlMutation mutation = {
                .action = Action::SET_ATTRIBUTE,
                .xpath = {"/md:EntityDescriptor"},
                .name = "validUntil",
                .value = row.value,
            };
            write_file(metadata_file, mutate_test_xml(idp_metadata, {mutation}));
            expect_verify_ok(encode_base64(signed_response));
        }
    }

    struct RefusedValidUntilCase {
        const char *name;
        const char *value;
        MetadataCause cause;
    };
    const std::vector<RefusedValidUntilCase> refused_valid_until_cases = {
        {"expired validUntil", "2020-01-01T00:00:00.5Z", MetadataCause::EXPIRED},
        {"validUntil without time", "2099-01-01", MetadataCause::INVALID},
        {"validUntil without zone", "2099-01-01T00:00:00", MetadataCause::INVALID},
        {"validUntil with a zone offset", "2099-01-01T00:00:00+01:00", MetadataCause::INVALID},
        {"validUntil with text", "soon", MetadataCause::INVALID},
        {"validUntil with month 13", "2099-13-01T00:00:00Z", MetadataCause::INVALID},
        {"validUntil with February 30", "2099-02-30T00:00:00Z", MetadataCause::INVALID},
        {"validUntil with April 31", "2099-04-31T00:00:00Z", MetadataCause::INVALID},
        {"validUntil in a non-leap year", "2100-02-29T00:00:00Z", MetadataCause::INVALID},
    };
    for (const RefusedValidUntilCase &row : refused_valid_until_cases) {
        SUBCASE(row.name) {
            const XmlMutation mutation = {
                .action = Action::SET_ATTRIBUTE,
                .xpath = {"/md:EntityDescriptor"},
                .name = "validUntil",
                .value = row.value,
            };
            write_file(metadata_file, mutate_test_xml(idp_metadata, {mutation}));
            expect_metadata_refused(encode_base64(signed_response), row.cause, idp_entity_id);
        }
    }

    SUBCASE("required validUntil") {
        write_file(metadata_file, idp_metadata);
        expect_verify_ok(encode_base64(signed_response));
        Settings require_valid_until = base;
        require_valid_until.metadata_require_valid_until = true;
        start_process(require_valid_until, Mode::SP);
        expect_metadata_refused(encode_base64(signed_response), MetadataCause::INVALID,
                                idp_entity_id);
        const XmlMutation mutation = {
            .action = Action::SET_ATTRIBUTE,
            .xpath = {"/md:EntityDescriptor"},
            .name = "validUntil",
            .value = "2099-01-01T00:00:00Z",
        };
        write_file(metadata_file, mutate_test_xml(idp_metadata, {mutation}));
        expect_verify_ok(encode_base64(signed_response));
        start_process(base, Mode::SP);
    }

    struct InvalidMetadataCase {
        const char *name;
        std::string content;
    };
    const std::vector<InvalidMetadataCase> invalid_metadata_cases = {
        {"empty metadata file", ""},
        {"not XML metadata file", metadata_not_xml},
        {"root only metadata file", metadata_root_only},
        {"metadata file with a doctype declaration", metadata_doctype},
        {"oversized metadata file", std::string(1024 * 1024 + 1, 'x')},
    };
    for (const InvalidMetadataCase &row : invalid_metadata_cases) {
        SUBCASE(row.name) {
            write_file(metadata_file, row.content);
            expect_metadata_refused(encode_base64(signed_response), MetadataCause::INVALID,
                                    idp_entity_id);
        }
    }

    struct MetadataMutationCase {
        const char *name;
        std::vector<XmlMutation> mutations;
        MetadataCause cause;
    };
    const std::vector<MetadataMutationCase> metadata_mutation_cases = {
        {"metadata entityID mismatch",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"/md:EntityDescriptor"},
             .name = "entityID",
             .value = "https://evil.example.org/idp",
         }},
         MetadataCause::INVALID},
        {"missing IDP role",
         {{
             .action = Action::REMOVE,
             .xpath = {"//md:IDPSSODescriptor"},
         }},
         MetadataCause::NO_ROLE},
        {"two IDP roles",
         {{
             .action = Action::DUPLICATE,
             .xpath = {"//md:IDPSSODescriptor"},
         }},
         MetadataCause::INVALID},
        {"encryption-only key descriptor",
         {{
             .action = Action::SET_ATTRIBUTE,
             .xpath = {"//md:IDPSSODescriptor/md:KeyDescriptor"},
             .name = "use",
             .value = "encryption",
         }},
         MetadataCause::NO_CERTIFICATE},
    };
    for (const MetadataMutationCase &row : metadata_mutation_cases) {
        SUBCASE(row.name) {
            write_file(metadata_file, mutate_test_xml(idp_metadata, row.mutations));
            expect_metadata_refused(encode_base64(signed_response), row.cause, idp_entity_id);
        }
    }

    SUBCASE("metadata reads do not change the file") {
        const size_t metadata_file_limit = size_t{1024} * 1024;
        write_file(metadata_file, idp_metadata);
        const std::vector<std::string> entries_before =
            directory_entries(fixture_directory + "/metadata");
        const std::string content_before =
            read_file(metadata_file, metadata_file_limit, "metadata");
        struct stat stat_before{};
        if (stat(metadata_file.c_str(), &stat_before) != 0) {
            throw std::runtime_error("cannot stat the metadata file");
        }
        expect_verify_ok(encode_base64(signed_response));
        const XmlMutation unknown_issuer = {
            .action = Action::REPLACE_CHILDREN_FRAGMENT,
            .xpath = {"/samlp:Response/saml:Issuer"},
            .fragment = "https://unknown.example.org/idp",
        };
        try {
            (void)verify_post_message(
                encode_base64(mutate_test_xml(response_minimal, {unknown_issuer})),
                response_expectation());
            CHECK(false);
        } catch (const Refusal &refusal) {
            CHECK(static_cast<int32_t>(error_code(refusal.reason)) != 0);
        }
        const std::vector<std::string> entries_after =
            directory_entries(fixture_directory + "/metadata");
        const std::string content_after = read_file(metadata_file, metadata_file_limit, "metadata");
        struct stat stat_after{};
        if (stat(metadata_file.c_str(), &stat_after) != 0) {
            throw std::runtime_error("cannot stat the metadata file");
        }
        CHECK_EQ(entries_before, entries_after);
        CHECK_EQ(content_before, content_after);
        CHECK_EQ(stat_before.st_mtim.tv_sec, stat_after.st_mtim.tv_sec);
        CHECK_EQ(stat_before.st_mtim.tv_nsec, stat_after.st_mtim.tv_nsec);
    }
}
