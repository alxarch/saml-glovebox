// The C++ tests of signed metadata and the metadata file rules. They call the functions
// of the executable directly, not through JSON-RPC.
#include <doctest/doctest.h>

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <dirent.h>
#include <stdexcept>
#include <string>
#include <sys/stat.h>
#include <utime.h>
#include <variant>
#include <vector>

#include "../base64.hpp"
#include "../limits.hpp"
#include "../metadata.hpp"
#include "../process.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"
#include "../signature.hpp"
#include "../verify.hpp"
#include "signature_support.hpp"
#include "xml_test_support.hpp"

TEST_CASE("signed metadata") {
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
    static const char local_descriptor[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
    };
    static const char local_key[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
    };
    static const char idp_metadata[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
    };
    static const char idp_entity_id[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
    };
    using Action = XmlMutation::Action;

    const auto signed_metadata_settings = [](const std::vector<std::string> &certificates) {
        Settings settings = fixture_settings();
        settings.metadata_trust = MetadataTrust::SIGNED;
        settings.metadata_trust_certificates = certificates;
        return settings;
    };

    start_signature_fixture(local_descriptor, local_key, idp_metadata, idp_entity_id);

    const std::string federation_path = fixture_directory + "/federation.crt";
    const std::string other_path = fixture_directory + "/other.crt";
    write_file(federation_path, federation_certificate);
    write_file(other_path, other_certificate_pem);
    Settings base = fixture_settings();
    Settings signed_settings = signed_metadata_settings({federation_path});

    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), signed_metadata);
    start_process(signed_settings);
    VerifiedMessage signed_result =
        verify_post_message(encode_base64(signed_response), response_expectation());
    CHECK(signed_result.root_signed);

    write_file(metadata_path(process_state().metadata_dir, idp_entity_id),
               signed_metadata_without_id);
    start_process(signed_settings);
    VerifiedMessage without_id_result =
        verify_post_message(encode_base64(signed_response), response_expectation());
    CHECK(without_id_result.root_signed);

    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);
    start_process(signed_settings);
    expect_verify_refused(encode_base64(signed_response), CODE_METADATA, "signature");
    start_process(base);
    expect_verify_ok(encode_base64(signed_response));

    write_file(metadata_path(process_state().metadata_dir, idp_entity_id),
               signed_metadata_other_signer);
    start_process(signed_settings);
    expect_verify_refused(encode_base64(signed_response), CODE_METADATA, "signature");

    const XmlMutation other_certificate = {
        .action = Action::SET_TEXT,
        .xpath = "//md:IDPSSODescriptor/md:KeyDescriptor/ds:KeyInfo/ds:X509Data/"
                 "ds:X509Certificate",
        .value = other_certificate_base64,
    };
    write_file(metadata_path(process_state().metadata_dir, idp_entity_id),
               mutate_test_xml(signed_metadata, {other_certificate}));
    start_process(signed_settings);
    expect_verify_refused(encode_base64(signed_response), CODE_METADATA, "signature");

    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), signed_metadata);
    Settings two_trust = signed_metadata_settings({other_path, federation_path});
    start_process(two_trust);
    expect_verify_ok(encode_base64(signed_response));

    Settings not_certificate = signed_metadata_settings({fixture_directory + "/key.pem"});
    bool threw = false;
    try {
        start_process(not_certificate);
    } catch (const StartError &error) {
        threw = true;
        CHECK(error.message.find("not a PEM certificate") != std::string::npos);
    } catch (...) {
        threw = true;
        CHECK(false);
    }
    CHECK(threw);

    write_file(metadata_path(process_state().metadata_dir, idp_entity_id), idp_metadata);
    start_process(base);
}

TEST_CASE("metadata file rules") {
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
    static const char local_descriptor[] = {
#embed "fixtures/local_sp_descriptor.json" suffix(, '\0')
    };
    static const char local_key[] = {
#embed "fixtures/local_sp_key.pem" suffix(, '\0')
    };
    static const char idp_metadata[] = {
#embed "fixtures/idp_metadata.xml" suffix(, '\0')
    };
    static const char idp_entity_id[] = {
#embed "fixtures/idp_entity_id.txt" suffix(, '\0')
    };
    using Action = XmlMutation::Action;

    // NOLINTNEXTLINE(bugprone-easily-swappable-parameters): distinct roles.
    const auto expect_metadata_refused = [](const std::string &encoded, const std::string &cause,
                                            const std::string &entity) {
        bool caught = false;
        try {
            (void)verify_post_message(encoded, response_expectation());
        } catch (const Refusal &refusal) {
            caught = true;
            CHECK_EQ(static_cast<int32_t>(error_code(refusal.reason)), CODE_METADATA);
            CHECK_EQ(std::string(refusal_detail_text(refusal.detail)), cause);
            const MetadataErrorData *data = std::get_if<MetadataErrorData>(&refusal.data);
            CHECK(data != nullptr);
            if (data != nullptr) {
                CHECK_EQ(std::string(metadata_cause_text(data->cause)), cause);
                CHECK_EQ(data->entity, entity);
                CHECK_EQ(data->path, metadata_path(process_state().metadata_dir, entity));
            }
        } catch (...) {
            caught = true;
            CHECK(false);
        }
        CHECK(caught);
    };

    const auto read_text_file = [](const std::string &path) {
        std::FILE *file = std::fopen(path.c_str(), "rb");
        if (file == nullptr) {
            throw std::runtime_error("cannot read " + path);
        }
        std::string content;
        char buffer[65536];
        for (;;) {
            const size_t count = std::fread(buffer, 1, sizeof(buffer), file);
            content.append(buffer, count);
            if (count < sizeof(buffer)) {
                break;
            }
        }
        std::fclose(file);
        return content;
    };

    const auto directory_entries = [](const std::string &path) {
        DIR *directory = opendir(path.c_str());
        if (directory == nullptr) {
            throw std::runtime_error("cannot list " + path);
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
    };

    const auto metadata_without_role = [](const std::string &metadata) {
        const XmlMutation mutation = {
            .action = Action::REMOVE,
            .xpath = "//md:IDPSSODescriptor",
        };
        return mutate_test_xml(metadata, {mutation});
    };

    const auto metadata_with_two_roles = [](const std::string &metadata) {
        const XmlMutation mutation = {
            .action = Action::DUPLICATE,
            .xpath = "//md:IDPSSODescriptor",
        };
        return mutate_test_xml(metadata, {mutation});
    };

    const auto metadata_with_valid_until = [](const std::string &metadata,
                                              const std::string &value) {
        const XmlMutation mutation = {
            .action = Action::SET_ATTRIBUTE,
            .xpath = "/md:EntityDescriptor",
            .name = "validUntil",
            .value = value,
        };
        return mutate_test_xml(metadata, {mutation});
    };

    const auto set_metadata_age = [](const std::string &path, time_t time) {
        utimbuf times{.actime = time, .modtime = time};
        if (utime(path.c_str(), &times) != 0) {
            throw std::runtime_error("cannot set the time of " + path);
        }
    };

    start_signature_fixture(local_descriptor, local_key, idp_metadata, idp_entity_id);

    Settings base = fixture_settings();
    const std::string metadata_file = metadata_path(process_state().metadata_dir, idp_entity_id);
    start_process(base);
    write_file(metadata_file, idp_metadata);

    std::remove(metadata_file.c_str());
    expect_metadata_refused(encode_base64(signed_response), "missing", idp_entity_id);
    write_file(metadata_file, idp_metadata);
    VerifiedMessage recovered =
        verify_post_message(encode_base64(signed_response), response_expectation());
    CHECK(recovered.root_signed);

    std::remove(metadata_file.c_str());
    const std::string issuer = "../../../etc/passwd";
    expect_metadata_refused(encode_base64(response_with_issuer(issuer)), "missing", issuer);
    const std::string issuer_path = metadata_path(process_state().metadata_dir, issuer);
    CHECK_EQ(issuer_path.find(issuer), std::string::npos);
    const std::string basename = issuer_path.substr(issuer_path.rfind('/') + 1);
    CHECK_EQ(basename.size(), 44);
    CHECK(std::all_of(basename.begin(), basename.end() - 4, [](char character) {
        return (character >= '0' && character <= '9') || (character >= 'a' && character <= 'f');
    }));
    write_file(metadata_file, idp_metadata);

    set_metadata_age(metadata_file, std::time(nullptr) - 3700);
    expect_metadata_refused(encode_base64(signed_response), "stale", idp_entity_id);
    set_metadata_age(metadata_file, std::time(nullptr) - 3500);
    expect_verify_ok(encode_base64(signed_response));
    set_metadata_age(metadata_file, std::time(nullptr) - 3700);
    Settings no_age = base;
    no_age.metadata_max_age_seconds = 0;
    start_process(no_age);
    expect_verify_ok(encode_base64(signed_response));
    Settings age_sixty = base;
    age_sixty.metadata_max_age_seconds = 60;
    start_process(age_sixty);
    expect_metadata_refused(encode_base64(signed_response), "stale", idp_entity_id);
    start_process(base);

    write_file(metadata_file, metadata_with_valid_until(idp_metadata, "2099-01-01T00:00:00Z"));
    expect_verify_ok(encode_base64(signed_response));
    write_file(metadata_file, metadata_with_valid_until(idp_metadata, "2020-01-01T00:00:00.5Z"));
    expect_metadata_refused(encode_base64(signed_response), "expired", idp_entity_id);
    write_file(metadata_file, metadata_with_valid_until(idp_metadata, "2096-02-29T00:00:00Z"));
    expect_verify_ok(encode_base64(signed_response));
    for (const char *value : {"2099-01-01", "2099-01-01T00:00:00", "2099-01-01T00:00:00+01:00",
                              "soon", "2099-13-01T00:00:00Z", "2099-02-30T00:00:00Z",
                              "2099-04-31T00:00:00Z", "2100-02-29T00:00:00Z"}) {
        write_file(metadata_file, metadata_with_valid_until(idp_metadata, value));
        expect_metadata_refused(encode_base64(signed_response), "invalid", idp_entity_id);
    }

    write_file(metadata_file, idp_metadata);
    expect_verify_ok(encode_base64(signed_response));
    Settings require_valid_until = base;
    require_valid_until.metadata_require_valid_until = true;
    start_process(require_valid_until);
    expect_metadata_refused(encode_base64(signed_response), "invalid", idp_entity_id);
    write_file(metadata_file, metadata_with_valid_until(idp_metadata, "2099-01-01T00:00:00Z"));
    expect_verify_ok(encode_base64(signed_response));
    start_process(base);

    const XmlMutation evil_entity_id = {
        .action = Action::SET_ATTRIBUTE,
        .xpath = "/md:EntityDescriptor",
        .name = "entityID",
        .value = "https://evil.example.org/idp",
    };
    write_file(metadata_file, mutate_test_xml(idp_metadata, {evil_entity_id}));
    expect_metadata_refused(encode_base64(signed_response), "invalid", idp_entity_id);

    for (const std::string &content :
         {std::string(), std::string(metadata_not_xml), std::string(metadata_root_only),
          std::string(metadata_doctype), std::string(1024 * 1024 + 1, 'x')}) {
        write_file(metadata_file, content);
        expect_metadata_refused(encode_base64(signed_response), "invalid", idp_entity_id);
    }

    write_file(metadata_file, metadata_without_role(idp_metadata));
    expect_metadata_refused(encode_base64(signed_response), "no_role", idp_entity_id);
    write_file(metadata_file, metadata_with_two_roles(idp_metadata));
    expect_metadata_refused(encode_base64(signed_response), "invalid", idp_entity_id);
    const XmlMutation encryption_key = {
        .action = Action::SET_ATTRIBUTE,
        .xpath = "//md:IDPSSODescriptor/md:KeyDescriptor",
        .name = "use",
        .value = "encryption",
    };
    write_file(metadata_file, mutate_test_xml(idp_metadata, {encryption_key}));
    expect_metadata_refused(encode_base64(signed_response), "no_certificate", idp_entity_id);

    std::remove(metadata_file.c_str());
    const std::vector<std::string> wrong_names = {
        metadata_file + ".tmp",
        metadata_file.substr(0, metadata_file.size() - 4),
        fixture_directory + "/metadata/idp.xml",
    };
    for (const std::string &wrong_name : wrong_names) {
        write_file(wrong_name, idp_metadata);
    }
    expect_metadata_refused(encode_base64(signed_response), "missing", idp_entity_id);
    for (const std::string &wrong_name : wrong_names) {
        std::remove(wrong_name.c_str());
    }

    write_file(metadata_file, idp_metadata);
    const std::vector<std::string> entries_before =
        directory_entries(fixture_directory + "/metadata");
    const std::string content_before = read_text_file(metadata_file);
    struct stat stat_before{};
    if (stat(metadata_file.c_str(), &stat_before) != 0) {
        throw std::runtime_error("cannot stat the metadata file");
    }
    expect_verify_ok(encode_base64(signed_response));
    try {
        (void)verify_post_message(
            encode_base64(response_with_issuer("https://unknown.example.org/idp")),
            response_expectation());
        CHECK(false);
    } catch (const Refusal &refusal) {
        CHECK(static_cast<int32_t>(error_code(refusal.reason)) != 0);
    }
    const std::vector<std::string> entries_after =
        directory_entries(fixture_directory + "/metadata");
    const std::string content_after = read_text_file(metadata_file);
    struct stat stat_after{};
    if (stat(metadata_file.c_str(), &stat_after) != 0) {
        throw std::runtime_error("cannot stat the metadata file");
    }
    CHECK_EQ(entries_before, entries_after);
    CHECK_EQ(content_before, content_after);
    CHECK_EQ(stat_before.st_mtim.tv_sec, stat_after.st_mtim.tv_sec);
    CHECK_EQ(stat_before.st_mtim.tv_nsec, stat_after.st_mtim.tv_nsec);

    std::remove(metadata_file.c_str());
    expect_metadata_refused(encode_base64(response("")), "missing", idp_entity_id);
    write_file(metadata_file, idp_metadata);
    start_process(base);
}
