// The tests of the names of the key files of a key directory (keys.hpp, SPECIFICATION.md,
// section 10.1). The integration tests in test/test_key_files.py read real directories.
#include <doctest/doctest.h>

#include <optional>
#include <string>
#include <vector>

#include <sys/stat.h>
#include <unistd.h>

#include "../keys.hpp"
#include "../process.hpp"
#include "signature_support.hpp"

struct KeyNameCase {
    std::string name;
    std::string file_name;
    std::optional<std::string> hash;
};

static const std::string HASH = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

TEST_CASE("the name of a key file") {
    const std::vector<KeyNameCase> cases = {
        {.name = "a correct name", .file_name = "spki-sha256-" + HASH + ".pem", .hash = HASH},
        {.name = "uppercase digits",
         .file_name = "spki-sha256-0123456789ABCDEF" + HASH.substr(16) + ".pem",
         .hash = std::nullopt},
        {.name = "a short prefix of the hash",
         .file_name = "spki-sha256-" + HASH.substr(0, 12) + ".pem",
         .hash = std::nullopt},
        {.name = "one digit too many",
         .file_name = "spki-sha256-" + HASH + "0.pem",
         .hash = std::nullopt},
        {.name = "a digit that is not hexadecimal",
         .file_name = "spki-sha256-g" + HASH.substr(1) + ".pem",
         .hash = std::nullopt},
        {.name = "base64url",
         .file_name = "spki-sha256-" + std::string(43, 'A') + ".pem",
         .hash = std::nullopt},
        {.name = "a different suffix",
         .file_name = "spki-sha256-" + HASH + ".key",
         .hash = std::nullopt},
        {.name = "a different prefix",
         .file_name = "spki-sha384-" + HASH + ".pem",
         .hash = std::nullopt},
        {.name = "a hidden file",
         .file_name = ".spki-sha256-" + HASH + ".pem",
         .hash = std::nullopt},
        {.name = "a name with a directory",
         .file_name = "a/spki-sha256-" + HASH + ".pem",
         .hash = std::nullopt},
        {.name = "an empty name", .file_name = "", .hash = std::nullopt},
    };
    for (const KeyNameCase &item : cases) {
        INFO("case: " << item.name);
        CHECK_EQ(key_file_name_hash(item.file_name), item.hash);
    }
}

TEST_CASE("a start with no retired key directory keeps no retired key of an earlier start") {
    static const char retired_key[] = {
#embed "fixtures/retired_key.pem" suffix(, '\0')
    };
    prepare_signature_environment();
    const std::string directory = temporary_directory();
    const std::string staged = directory + "/staged.pem";
    write_file(staged, retired_key);
    const std::string path =
        directory + "/spki-sha256-" + public_key_sha256(load_private_key(staged).pkey) + ".pem";
    write_file(path, retired_key);
    CHECK_EQ(chmod(path.c_str(), 0600), 0);
    CHECK_EQ(unlink(staged.c_str()), 0);

    Settings settings = fixture_settings();
    settings.retired_keys = directory;
    start_process(settings, Mode::SP);
    CHECK_EQ(process_state().private_keys.retired_keys.size(), 1);

    settings.retired_keys.clear();
    start_process(settings, Mode::SP);
    CHECK(process_state().private_keys.retired_keys.empty());
}
