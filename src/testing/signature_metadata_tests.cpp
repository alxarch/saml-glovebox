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
#include "metadata_fixtures.hpp"
#include "signature_fixtures.hpp"
#include "signature_support.hpp"
#include "xml_test_support.hpp"

TEST_CASE("signed metadata") {
    using Action = XmlMutation::Action;

    const auto signed_metadata_settings = [](const std::vector<std::string> &certificates) {
        Settings settings = fixture_settings();
        settings.metadata_trust = MetadataTrust::SIGNED;
        settings.metadata_trust_certificates = certificates;
        return settings;
    };

    start_signature_fixture();

    const std::string federation_path = fixture_directory + "/federation.crt";
    const std::string other_path = fixture_directory + "/other.crt";
    write_file(federation_path, FEDERATION_CERTIFICATE);
    write_file(other_path, OTHER_CERTIFICATE_PEM);
    Settings base = fixture_settings();
    Settings signed_settings = signed_metadata_settings({federation_path});

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), SIGNED_METADATA);
    start_process(signed_settings);
    VerifiedMessage signed_result =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK(signed_result.root_signed);

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID),
               SIGNED_METADATA_WITHOUT_ID);
    start_process(signed_settings);
    VerifiedMessage without_id_result =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
    CHECK(without_id_result.root_signed);

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
    start_process(signed_settings);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_METADATA, "signature");
    start_process(base);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID),
               SIGNED_METADATA_OTHER_SIGNER);
    start_process(signed_settings);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_METADATA, "signature");

    const XmlMutation other_certificate = {
        .action = Action::SET_TEXT,
        .xpath = "//md:IDPSSODescriptor/md:KeyDescriptor/ds:KeyInfo/ds:X509Data/"
                 "ds:X509Certificate",
        .value = OTHER_CERTIFICATE,
    };
    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID),
               mutate_test_xml(SIGNED_METADATA, {other_certificate}));
    start_process(signed_settings);
    expect_verify_refused(encode_base64(SIGNED_RESPONSE), CODE_METADATA, "signature");

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), SIGNED_METADATA);
    Settings two_trust = signed_metadata_settings({other_path, federation_path});
    start_process(two_trust);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));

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

    write_file(metadata_path(process_state().metadata_dir, IDP_ENTITY_ID), IDP_METADATA);
    start_process(base);
}

TEST_CASE("metadata file rules") {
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

    start_signature_fixture();

    Settings base = fixture_settings();
    const std::string metadata_file = metadata_path(process_state().metadata_dir, IDP_ENTITY_ID);
    start_process(base);
    write_file(metadata_file, IDP_METADATA);

    std::remove(metadata_file.c_str());
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "missing", IDP_ENTITY_ID);
    write_file(metadata_file, IDP_METADATA);
    VerifiedMessage recovered =
        verify_post_message(encode_base64(SIGNED_RESPONSE), response_expectation());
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
    write_file(metadata_file, IDP_METADATA);

    set_metadata_age(metadata_file, std::time(nullptr) - 3700);
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "stale", IDP_ENTITY_ID);
    set_metadata_age(metadata_file, std::time(nullptr) - 3500);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    set_metadata_age(metadata_file, std::time(nullptr) - 3700);
    Settings no_age = base;
    no_age.metadata_max_age_seconds = 0;
    start_process(no_age);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    Settings age_sixty = base;
    age_sixty.metadata_max_age_seconds = 60;
    start_process(age_sixty);
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "stale", IDP_ENTITY_ID);
    start_process(base);

    write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, "2099-01-01T00:00:00Z"));
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, "2020-01-01T00:00:00.5Z"));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "expired", IDP_ENTITY_ID);
    write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, "2096-02-29T00:00:00Z"));
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    for (const char *value : {"2099-01-01", "2099-01-01T00:00:00", "2099-01-01T00:00:00+01:00",
                              "soon", "2099-13-01T00:00:00Z", "2099-02-30T00:00:00Z",
                              "2099-04-31T00:00:00Z", "2100-02-29T00:00:00Z"}) {
        write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, value));
        expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);
    }

    write_file(metadata_file, IDP_METADATA);
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    Settings require_valid_until = base;
    require_valid_until.metadata_require_valid_until = true;
    start_process(require_valid_until);
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);
    write_file(metadata_file, metadata_with_valid_until(IDP_METADATA, "2099-01-01T00:00:00Z"));
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
    start_process(base);

    const XmlMutation evil_entity_id = {
        .action = Action::SET_ATTRIBUTE,
        .xpath = "/md:EntityDescriptor",
        .name = "entityID",
        .value = "https://evil.example.org/idp",
    };
    write_file(metadata_file, mutate_test_xml(IDP_METADATA, {evil_entity_id}));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);

    for (const std::string &content :
         {std::string(), std::string(METADATA_NOT_XML), std::string(METADATA_ROOT_ONLY),
          std::string(METADATA_DOCTYPE), std::string(1024 * 1024 + 1, 'x')}) {
        write_file(metadata_file, content);
        expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);
    }

    write_file(metadata_file, metadata_without_role(IDP_METADATA));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "no_role", IDP_ENTITY_ID);
    write_file(metadata_file, metadata_with_two_roles(IDP_METADATA));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "invalid", IDP_ENTITY_ID);
    const XmlMutation encryption_key = {
        .action = Action::SET_ATTRIBUTE,
        .xpath = "//md:IDPSSODescriptor/md:KeyDescriptor",
        .name = "use",
        .value = "encryption",
    };
    write_file(metadata_file, mutate_test_xml(IDP_METADATA, {encryption_key}));
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "no_certificate", IDP_ENTITY_ID);

    std::remove(metadata_file.c_str());
    const std::vector<std::string> wrong_names = {
        metadata_file + ".tmp",
        metadata_file.substr(0, metadata_file.size() - 4),
        fixture_directory + "/metadata/idp.xml",
    };
    for (const std::string &wrong_name : wrong_names) {
        write_file(wrong_name, IDP_METADATA);
    }
    expect_metadata_refused(encode_base64(SIGNED_RESPONSE), "missing", IDP_ENTITY_ID);
    for (const std::string &wrong_name : wrong_names) {
        std::remove(wrong_name.c_str());
    }

    write_file(metadata_file, IDP_METADATA);
    const std::vector<std::string> entries_before =
        directory_entries(fixture_directory + "/metadata");
    const std::string content_before = read_text_file(metadata_file);
    struct stat stat_before{};
    if (stat(metadata_file.c_str(), &stat_before) != 0) {
        throw std::runtime_error("cannot stat the metadata file");
    }
    expect_verify_ok(encode_base64(SIGNED_RESPONSE));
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
    expect_metadata_refused(encode_base64(response("")), "missing", IDP_ENTITY_ID);
    write_file(metadata_file, IDP_METADATA);
    start_process(base);
}
