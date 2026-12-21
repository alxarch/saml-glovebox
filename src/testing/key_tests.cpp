// The tests of the active and the retired keys of a start (keys.hpp, SPECIFICATION.md, section
// 10.1). The integration tests in test/test_key_files.py read the files of the options.
#include <doctest/doctest.h>

#include <string>

#include <sys/stat.h>

#include "../keys.hpp"
#include "../process.hpp"
#include "signature_support.hpp"

TEST_CASE("a start with no retired key keeps no retired key of an earlier start") {
    static const char retired_key[] = {
#embed "fixtures/retired_key.pem" suffix(, '\0')
    };
    prepare_signature_environment();
    const std::string path = temporary_directory() + "/retired.pem";
    write_file(path, retired_key);
    CHECK_EQ(chmod(path.c_str(), 0600), 0);

    Settings settings = fixture_settings();
    settings.retired_keys = {
        {.sha256 = public_key_sha256(load_private_key(path).pkey), .path = path}};
    start_process(settings, Mode::SP);
    CHECK_EQ(process_state().private_keys.retired_keys.size(), 1);

    settings.retired_keys.clear();
    start_process(settings, Mode::SP);
    CHECK(process_state().private_keys.retired_keys.empty());
}
