// The tests of the role mode table (mode.hpp): the allowlists, their match with the mode tags
// of the OpenRPC document that the build puts in the executable, the methods of rpc.discover,
// the column of each mode in the table of the settings, the help of each mode, the folders
// of the process (folder.hpp), the feed sources of the settings file and the signature
// method table of the descriptor signers.
#include <algorithm>
#include <cctype>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <doctest/doctest.h>
#include <filesystem>
#include <unistd.h>

#include <fcntl.h>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <sys/resource.h>
#include <sys/stat.h>
#include <vector>

#include <openssl/evp.h>

#include "../build.hpp"
#include "../command.hpp"
#include "../embedded.hpp"
#include "../files.hpp"
#include "../folder.hpp"
#include "../json/request.hpp"
#include "../json/yy.hpp"
#include "../keys.hpp"
#include "../mode.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"
#include "signature_support.hpp"

static const std::vector<Mode> MODES = role_modes();

// The names of the methods of the mode table, without rpc.discover: openrpc.json does not
// list the discovery method of OpenRPC.
static std::set<std::string> table_names(Mode mode, bool self_metadata) {
    std::set<std::string> names;
    for (const std::string &name : mode_method_names(mode, self_metadata)) {
        if (name != "rpc.discover") {
            names.insert(name);
        }
    }
    return names;
}

// The names of the methods of an OpenRPC value.
static std::set<std::string> openrpc_names(yyjson_val *document) {
    std::set<std::string> names;
    for (yyjson_val *method : json::items_of(json::member_of(document, "methods"))) {
        names.insert(json::text_of(json::member_of(method, "name")).value_or(""));
    }
    return names;
}

// The names of the methods of openrpc.json that have the tag `tag`.
static std::set<std::string> tagged_names(yyjson_val *document, std::string_view tag) {
    std::set<std::string> names;
    for (yyjson_val *method : json::items_of(json::member_of(document, "methods"))) {
        for (yyjson_val *item : json::items_of(json::member_of(method, "tags"))) {
            if (json::text_of(json::member_of(item, "name")) == std::string(tag)) {
                names.insert(json::text_of(json::member_of(method, "name")).value_or(""));
            }
        }
    }
    return names;
}

// The message of the StartError of read_settings in `mode`, or nothing if it accepts the
// options.
static std::optional<std::string> settings_error(Mode mode,
                                                 const std::vector<std::string> &options) {
    try {
        (void)read_settings(mode, options);
    } catch (const StartError &error) {
        return error.message;
    }
    return std::nullopt;
}

// True if `text` has `part`.
static bool has_text(const std::string &text, const std::string &part) {
    return text.find(part) != std::string::npos;
}

TEST_CASE("role mode table") {
    SUBCASE("metadata.sign is in the sp and idp allowlists only with self_metadata") {
        for (Mode mode : {Mode::SP, Mode::IDP}) {
            CHECK(mode_has_method(mode, "metadata.sign", true));
            CHECK_FALSE(mode_has_method(mode, "metadata.sign", false));
        }
        for (Mode mode : {Mode::PEERS, Mode::FEED, Mode::PUBLISH}) {
            CHECK_FALSE(mode_has_method(mode, "metadata.sign", true));
            CHECK_FALSE(mode_has_method(mode, "metadata.sign", false));
        }
    }
    SUBCASE("mode_has_method and mode_method_names agree") {
        for (Mode mode : MODES) {
            for (bool self_metadata : {false, true}) {
                std::vector<std::string> names = mode_method_names(mode, self_metadata);
                for (const std::string &name : names) {
                    CHECK(mode_has_method(mode, name, self_metadata));
                }
                CHECK(mode_has_method(mode, "rpc.discover", self_metadata));
                CHECK(mode_has_method(mode, "process.describe", self_metadata));
                CHECK_FALSE(mode_has_method(mode, "no.such_method", self_metadata));
            }
        }
    }
    SUBCASE("the mode tags of openrpc.json state the mode table") {
        json::Doc document = json::read_document(openrpc_bytes());
        REQUIRE(document != nullptr);
        yyjson_val *root = yyjson_doc_get_root(document.get());
        for (Mode mode : MODES) {
            INFO("mode: " << mode_text(mode));
            CHECK_EQ(tagged_names(root, mode_text(mode)), table_names(mode, true));
        }
    }
    SUBCASE("rpc.discover gives the methods of the mode table") {
        json::load_openrpc();
        for (Mode mode : MODES) {
            for (bool self_metadata : {false, true}) {
                INFO("mode: " << mode_text(mode) << ", self_metadata: " << self_metadata);
                json::Doc response =
                    json::read_document(json::write_openrpc_response("1", mode, self_metadata));
                REQUIRE(response != nullptr);
                yyjson_val *result = json::member_of(yyjson_doc_get_root(response.get()), "result");
                CHECK_EQ(openrpc_names(result), table_names(mode, self_metadata));
            }
        }
    }
}

TEST_CASE("the methods of each mode") {
    SUBCASE("peers has metadata.describe only") {
        CHECK(mode_has_method(Mode::PEERS, "metadata.describe", false));
        CHECK_FALSE(mode_has_method(Mode::PEERS, "feed.verify", false));
        CHECK_FALSE(mode_has_method(Mode::PEERS, "descriptor.sign", false));
        CHECK_FALSE(mode_has_method(Mode::PEERS, "response.verify", false));
    }
    SUBCASE("feed has feed.verify only") {
        CHECK(mode_has_method(Mode::FEED, "feed.verify", false));
        CHECK_FALSE(mode_has_method(Mode::FEED, "metadata.describe", false));
        CHECK_FALSE(mode_has_method(Mode::FEED, "descriptor.sign", false));
    }
    SUBCASE("publish has descriptor.sign only") {
        CHECK(mode_has_method(Mode::PUBLISH, "descriptor.sign", false));
        CHECK_FALSE(mode_has_method(Mode::PUBLISH, "feed.verify", false));
        CHECK_FALSE(mode_has_method(Mode::PUBLISH, "metadata.describe", false));
    }
    SUBCASE("the online modes read the clock and the batch modes do not") {
        CHECK(mode_reads_clock(Mode::SP));
        CHECK(mode_reads_clock(Mode::IDP));
        CHECK(mode_reads_clock(Mode::PEERS));
        CHECK_FALSE(mode_reads_clock(Mode::FEED));
        CHECK_FALSE(mode_reads_clock(Mode::PUBLISH));
    }
}

TEST_CASE("the column of each mode in the table of the settings") {
    SUBCASE("each setting is for one mode at least") {
        for (const SettingDefinition &definition : setting_definitions()) {
            INFO("setting: " << definition.path);
            CHECK_FALSE(definition.modes.empty());
        }
    }
    SUBCASE("each mode has the limits of a namespace and process.max_requests") {
        for (Mode mode : MODES) {
            INFO("mode: " << mode_text(mode));
            CHECK(mode_uses_setting(mode, "limits.namespace_uri_bytes"));
            CHECK(mode_uses_setting(mode, "process.max_requests"));
        }
    }
    SUBCASE("each mode has one secret at most and one source of trust anchors at most") {
        CHECK(mode_uses_setting(Mode::SP, "active_key"));
        CHECK_FALSE(mode_uses_setting(Mode::SP, "publisher.key"));
        CHECK_FALSE(mode_uses_setting(Mode::PEERS, "active_key"));
        CHECK_FALSE(mode_uses_setting(Mode::FEED, "active_key"));
        CHECK_FALSE(mode_uses_setting(Mode::FEED, "publisher.key"));
        CHECK_FALSE(mode_uses_setting(Mode::FEED, "metadata.trust_certificate"));
        CHECK(mode_uses_setting(Mode::FEED, "feed.sources"));
        CHECK(mode_uses_setting(Mode::PUBLISH, "publisher.key"));
        CHECK_FALSE(mode_uses_setting(Mode::PUBLISH, "active_key"));
        CHECK_FALSE(mode_uses_setting(Mode::PUBLISH, "metadata.dir"));
        CHECK_FALSE(mode_uses_setting(Mode::PUBLISH, "feed.sources"));
    }
    SUBCASE("the response settings are for the idp mode only") {
        for (const char *path : {"response.signing", "response.encryption",
                                 "response.encryption_algorithm", "response.key_transport"}) {
            INFO("setting: " << path);
            CHECK(mode_uses_setting(Mode::IDP, path));
            CHECK_FALSE(mode_uses_setting(Mode::SP, path));
        }
    }
    SUBCASE("the settings of response.verify are for the sp mode only") {
        for (const char *path :
             {"checks.allow_unsolicited", "checks.enforce_audience",
              "checks.enforce_authn_statement", "verification.signature_policy"}) {
            INFO("setting: " << path);
            CHECK(mode_uses_setting(Mode::SP, path));
            CHECK_FALSE(mode_uses_setting(Mode::IDP, path));
        }
        // The checks and the decryption of the other incoming messages are for both.
        for (const char *path :
             {"checks.enforce_destination_when_signed", "checks.clock_skew_seconds",
              "checks.max_message_age_seconds", "decryption.signed_only"}) {
            INFO("setting: " << path);
            CHECK(mode_uses_setting(Mode::SP, path));
            CHECK(mode_uses_setting(Mode::IDP, path));
        }
    }
    SUBCASE("the peers mode uses the limits, process, metadata and profile settings") {
        for (const SettingDefinition &definition : setting_definitions()) {
            if (!mode_uses_setting(Mode::PEERS, definition.path)) {
                continue;
            }
            const std::string &path = definition.path;
            INFO("setting: " << path);
            CHECK((path == "profile" || path == "process.max_requests" || path == "sandbox" ||
                   path.starts_with("limits.") || path.starts_with("metadata.")));
        }
    }
}

TEST_CASE("each mode refuses the settings of another mode") {
    struct ForeignCase {
        const char *name;
        Mode mode;
        std::vector<std::string> options;
        const char *message;
    };
    const std::vector<ForeignCase> cases = {
        {"a response setting in the sp mode",
         Mode::SP,
         {"--response-signing", "both"},
         "the setting response.signing is not for the sp mode"},
        {"a setting of response.verify in the idp mode",
         Mode::IDP,
         {"--checks-allow-unsolicited", "true"},
         "the setting checks.allow_unsolicited is not for the idp mode"},
        {"the signature policy in the idp mode",
         Mode::IDP,
         {"--verification-signature-policy", "assertions"},
         "the setting verification.signature_policy is not for the idp mode"},
        {"an active key in the peers mode",
         Mode::PEERS,
         {"--active-key", "/no/such/key"},
         "the setting active_key is not for the peers mode"},
        {"a check setting in the peers mode",
         Mode::PEERS,
         {"--checks-allow-unsolicited", "true"},
         "the setting checks.allow_unsolicited is not for the peers mode"},
        {"the metadata folder in the feed mode",
         Mode::FEED,
         {"--metadata-dir", "/tmp"},
         "the setting metadata.dir is not for the feed mode"},
        {"the descriptor in the feed mode",
         Mode::FEED,
         {"--descriptor", "/no/such.json"},
         "the setting descriptor is not for the feed mode"},
        {"the publisher key in the feed mode",
         Mode::FEED,
         {"--publisher-key", "/no/such.key"},
         "the setting publisher.key is not for the feed mode"},
        {"an active key in the publish mode",
         Mode::PUBLISH,
         {"--active-key", "/no/such/key"},
         "the setting active_key is not for the publish mode"},
        {"the feed input folder in the publish mode",
         Mode::PUBLISH,
         {"--feed-input-dir", "/tmp"},
         "the setting feed.input_dir is not for the publish mode"},
        {"the metadata trust in the publish mode",
         Mode::PUBLISH,
         {"--metadata-trust", "source"},
         "the setting metadata.trust is not for the publish mode"},
        {"the publisher policy in the idp mode",
         Mode::IDP,
         {"--mdrpi-publisher", "x"},
         "the setting mdrpi.publisher is not for the idp mode"},
    };
    for (const ForeignCase &row : cases) {
        SUBCASE(row.name) {
            CHECK_EQ(settings_error(row.mode, row.options).value_or(""), row.message);
        }
    }
}

TEST_CASE("each mode needs its own settings") {
    CHECK(has_text(settings_error(Mode::SP, {}).value_or(""), "--descriptor"));
    CHECK(has_text(settings_error(Mode::FEED, {}).value_or(""), "feed.sources"));
    CHECK(has_text(settings_error(Mode::PUBLISH, {}).value_or(""), "--publisher-key"));
    CHECK_FALSE(
        settings_error(Mode::PEERS, {"--metadata-dir", "/m", "--metadata-trust", "source",
                                     "--limits-elements", "250", "--process-max-requests", "10"})
            .has_value());
    // The modes that read peer metadata need the folder: there is no default one.
    CHECK_EQ(settings_error(Mode::PEERS, {"--metadata-trust", "source"}).value_or(""),
             "--metadata-dir is necessary");
    for (Mode mode : {Mode::SP, Mode::IDP}) {
        CHECK_EQ(settings_error(mode, {"--descriptor", "/d", "--active-key", "/k",
                                       "--metadata-trust", "source"})
                     .value_or(""),
                 "--metadata-dir is necessary");
        CHECK_FALSE(settings_error(mode, {"--descriptor", "/d", "--active-key", "/k",
                                          "--metadata-dir", "/m", "--metadata-trust", "source"})
                        .has_value());
    }
    // The publisher policy without its maximum validity is a start error.
    std::string publish =
        settings_error(Mode::PUBLISH, {"--publisher-key", "/k", "--publisher-certificate", "/c",
                                       "--store-dir", "/s"})
            .value_or("");
    CHECK(has_text(publish, "--publish-max-validity-seconds"));
    // assets_base_url must be an http(s) URL that ends with "/".
    CHECK(has_text(settings_error(Mode::PUBLISH,
                                  {"--publisher-key", "/k", "--publisher-certificate", "/c",
                                   "--store-dir", "/s", "--publish-max-validity-seconds", "86400",
                                   "--assets-base-url", "https://assets.example/logos"})
                       .value_or(""),
                   "assets_base_url"));
}

TEST_CASE("the help of each mode names only its settings") {
    SUBCASE("peers") {
        for (CommandName name : {CommandName::PEERS_JSONRPC, CommandName::PEERS_CHECK}) {
            std::string text = help_text(name);
            CHECK(has_text(text, "  --metadata-dir "));
            CHECK(has_text(text, "  --limits-elements "));
            CHECK_FALSE(has_text(text, "  --descriptor "));
            CHECK_FALSE(has_text(text, "  --active-key "));
            CHECK_FALSE(has_text(text, "  --retired-key "));
            CHECK_FALSE(has_text(text, "  --certificates-dir "));
            CHECK_FALSE(has_text(text, "  --response-signing "));
            CHECK_FALSE(has_text(text, "  --store-dir "));
        }
    }
    SUBCASE("feed") {
        std::string text = help_text(CommandName::FEED_JSONRPC);
        CHECK(has_text(text, "  --feed-input-dir "));
        CHECK(has_text(text, "  --store-dir "));
        CHECK(has_text(text, "feed.sources"));
        CHECK_FALSE(has_text(text, "  --metadata-dir "));
        CHECK_FALSE(has_text(text, "  --publisher-key "));
        CHECK_FALSE(has_text(text, "  --active-key "));
    }
    SUBCASE("publish") {
        std::string text = help_text(CommandName::PUBLISH_JSONRPC);
        CHECK(has_text(text, "  --publisher-key "));
        CHECK(has_text(text, "  --publisher-certificate "));
        CHECK(has_text(text, "  --mdrpi-publisher "));
        CHECK(has_text(text, "  --assets-base-url "));
        CHECK(has_text(text, "  --publish-max-validity-seconds "));
        CHECK_FALSE(has_text(text, "  --feed-input-dir "));
        CHECK_FALSE(has_text(text, "  --metadata-dir "));
        CHECK_FALSE(has_text(text, "  --descriptor "));
    }
    SUBCASE("sp and idp") {
        std::string sp = help_text(CommandName::SP_JSONRPC);
        CHECK(has_text(sp, "  --descriptor "));
        CHECK_FALSE(has_text(sp, "  --response-signing "));
        CHECK_FALSE(has_text(sp, "  --publisher-key "));
        std::string idp = help_text(CommandName::IDP_JSONRPC);
        CHECK(has_text(idp, "  --response-signing "));
    }
    SUBCASE("the help of all commands gives the modes of each setting") {
        std::string text = help_text(std::nullopt);
        CHECK(has_text(text, "Modes: feed, publish"));
        CHECK(has_text(text, "Modes: idp"));
    }
}

TEST_CASE("the folders of the process") {
    SUBCASE("a folder name has no absolute, empty, . or .. component") {
        CHECK(is_folder_name("feed.xml"));
        CHECK(is_folder_name("a/b/feed.xml"));
        for (const char *name : {"", "/etc/passwd", "../feed.xml", "a/../../feed.xml", "a//b",
                                 "./feed.xml", "a/.", "a/"}) {
            INFO("name: " << name);
            CHECK_FALSE(is_folder_name(name));
        }
    }
    SUBCASE("a file is opened only beneath its folder") {
        std::string root = temporary_directory();
        REQUIRE(mkdir((root + "/in").c_str(), 0700) == 0);
        write_file(root + "/in/feed.xml", "<x/>");
        write_file(root + "/outside.xml", "<x/>");
        REQUIRE(symlink("../outside.xml", (root + "/in/link.xml").c_str()) == 0);
        FileDescriptor folder = open_start_folder(root + "/in", "the feed input folder");
        FileDescriptor file;
        CHECK(open_file_beneath(folder.value, "feed.xml", file) == FolderOpen::OK);
        for (const char *name : {"../outside.xml", "link.xml", "missing.xml"}) {
            INFO("name: " << name);
            FileDescriptor refused;
            CHECK(open_file_beneath(folder.value, name, refused) != FolderOpen::OK);
        }
        FileDescriptor absolute;
        CHECK(open_file_beneath(folder.value, root + "/outside.xml", absolute) != FolderOpen::OK);
    }
    SUBCASE("a store directory is made only beneath the store") {
        std::string root = temporary_directory();
        FileDescriptor store = open_start_store(root);
        CHECK(make_store_directory(store.value, "feeds/a/b").value >= 0);
        CHECK_THROWS_AS((void)make_store_directory(store.value, "../escape"), Refusal);
        CHECK_THROWS_AS((void)make_store_directory(store.value, "/tmp"), Refusal);
        write_new_store_file(store.value, {.name = "file.txt", .bytes = "bytes"});
        CHECK_EQ(read_store_file(store.value, "file.txt", 100).value_or(""), "bytes");
        CHECK_FALSE(read_store_file(store.value, "../file.txt", 100).has_value());
    }
    SUBCASE("a store that other users can write is a start error") {
        std::string root = temporary_directory();
        REQUIRE(chmod(root.c_str(), 0777) == 0);
        CHECK_THROWS_AS((void)open_start_store(root), StartError);
        CHECK_THROWS_AS((void)open_start_store(root + "/missing"), StartError);
    }
    SUBCASE("a store of a different user is a start error") {
        // Root owns /usr, and only root can write it.
        CHECK(open_start_store("/usr").value >= 0);
        // Only root can give a folder to a different user.
        if (geteuid() == 0) {
            std::string root = temporary_directory();
            REQUIRE(chown(root.c_str(), 65534, 65534) == 0);
            CHECK_THROWS_AS((void)open_start_store(root), StartError);
        }
    }
    SUBCASE("a write that fails leaves no file in the store") {
        std::string root = temporary_directory();
        FileDescriptor store = open_start_store(root);
        // The limit of the file size stops the write after the first 4 bytes.
        struct rlimit before = {};
        REQUIRE(getrlimit(RLIMIT_FSIZE, &before) == 0);
        struct rlimit small = before;
        small.rlim_cur = 4;
        auto *handler = std::signal(SIGXFSZ, SIG_IGN);
        REQUIRE(setrlimit(RLIMIT_FSIZE, &small) == 0);
        std::string new_error;
        std::string atomic_error;
        try {
            write_new_store_file(store.value, {.name = "new", .bytes = "more than 4"});
        } catch (const Refusal &refusal) {
            new_error = refusal.message;
        }
        try {
            write_store_file_atomically(store.value, {.name = "atomic", .bytes = "more than 4"});
        } catch (const Refusal &refusal) {
            atomic_error = refusal.message;
        }
        REQUIRE(setrlimit(RLIMIT_FSIZE, &before) == 0);
        std::signal(SIGXFSZ, handler);
        // The message has the cause of the write, not of the removal.
        CHECK(new_error.contains(std::strerror(EFBIG)));
        CHECK(atomic_error.contains(std::strerror(EFBIG)));
        CHECK(std::filesystem::is_empty(root));
    }
    SUBCASE("a file that exists stays when a new file has its name") {
        std::string root = temporary_directory();
        FileDescriptor store = open_start_store(root);
        write_new_store_file(store.value, {.name = "file", .bytes = "first"});
        CHECK_THROWS_AS(write_new_store_file(store.value, {.name = "file", .bytes = "second"}),
                        Refusal);
        CHECK_EQ(read_store_file(store.value, "file", 100).value_or(""), "first");
        write_store_file_atomically(store.value, {.name = "file", .bytes = "third"});
        CHECK_EQ(read_store_file(store.value, "file", 100).value_or(""), "third");
    }
}

TEST_CASE("a setting of the settings file by its path with a dot") {
    // The one form of a setting in the file is the field in its group, as in
    // settings.schema.json. The path with a dot is not a name of a field.
    const std::string path = temporary_directory() + "/settings.json";
    auto error_of = [&](Mode mode, const std::string &fields) {
        write_file(path, "{\"mode\": \"" + std::string(mode_text(mode)) + "\", " + fields + "}");
        return settings_error(mode, {"--settings", path}).value_or("");
    };
    SUBCASE("each setting that has a group") {
        size_t refused = 0;
        for (const SettingDefinition &definition : setting_definitions()) {
            const size_t dot = definition.path.find('.');
            if (dot == std::string::npos || is_option_only(definition)) {
                continue;
            }
            INFO("setting: " << definition.path);
            const std::string message =
                error_of(definition.modes.front(), "\"" + definition.path + "\": 1");
            CHECK_EQ(message, "the settings file has the field " + definition.path +
                                  ": write it as " + definition.path.substr(dot + 1) +
                                  " in the object " + definition.path.substr(0, dot));
            refused++;
        }
        CHECK_GT(refused, 0);
    }
    struct RefusedCase {
        const char *name;
        const char *fields;
        const char *message;
    };
    const std::vector<RefusedCase> cases = {
        {"the group and then the path",
         R"JSON("limits": {"elements": 250}, "limits.elements": 250)JSON",
         "the settings file has the field limits.elements: write it as elements in the object "
         "limits"},
        {"the path and then the group",
         R"JSON("limits.elements": 250, "limits": {"elements": 250})JSON",
         "the settings file has the field limits.elements: write it as elements in the object "
         "limits"},
        {"the path in its group", R"JSON("limits": {"limits.elements": 250})JSON",
         "the settings file has a field that is not known: limits.limits.elements"},
        {"a path that is not known", R"JSON("limits.other": 250)JSON",
         "the settings file has a field that is not known: limits.other"},
        {"a setting that is only an option", R"JSON("store.dir": "/s")JSON",
         "the field store.dir of the settings file is only a command line option: --store-dir"},
    };
    for (const RefusedCase &row : cases) {
        SUBCASE(row.name) {
            CHECK_EQ(error_of(Mode::PEERS, row.fields), row.message);
        }
    }
}

TEST_CASE("the feed sources of the settings file") {
    std::string root = temporary_directory();
    std::string input = root + "/in";
    std::string store = root + "/cas";
    const std::string digits(64, 'a');
    // The settings of the feed mode, with `sources` as the value of feed.sources.
    auto settings_file = [&](const std::string &sources) {
        std::string path = root + "/settings.json";
        write_file(path, "{\"mode\": \"feed\", \"feed\": {\"sources\": " + sources + "}}");
        return path;
    };
    // The options of the feed mode: the file names no folder.
    auto options_with = [&](const std::string &sources) {
        return std::vector<std::string>{"--settings",
                                        settings_file(sources),
                                        "--feed-input-dir",
                                        input,
                                        "--store-dir",
                                        store,
                                        "--feed-certificates-dir",
                                        root};
    };
    SUBCASE("a signature source and a configured source") {
        Settings settings = read_settings(
            Mode::FEED,
            options_with(
                "{\"https://feed.example/md.xml\": {\"mode\": \"signature\", \"certificates\": "
                "[{\"sha256\": \"AA:" +
                digits.substr(0, 2) +
                ":aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:aa:"
                "aa:aa:aa:aa\", \"path\": \"federation.pem\"}], \"require_valid_until\": true}, "
                "\"file:///srv/md.xml\": {\"mode\": \"configured\", \"require_valid_until\": "
                "false}}"));
        REQUIRE_EQ(settings.feed_sources.size(), 2);
        const FeedSourceSetting &signed_source =
            settings.feed_sources.at("https://feed.example/md.xml");
        CHECK(signed_source.signature);
        // The fingerprint is 64 lowercase digits, and the path is as the file has it:
        // the file of the settings is not a base for it.
        REQUIRE_EQ(signed_source.certificates.size(), 1);
        CHECK_EQ(signed_source.certificates[0].sha256, digits);
        CHECK_EQ(signed_source.certificates[0].path, "federation.pem");
        const FeedSourceSetting &configured = settings.feed_sources.at("file:///srv/md.xml");
        CHECK_FALSE(configured.signature);
        CHECK_FALSE(configured.require_valid_until);
        CHECK_EQ(settings.feed_input_dir, input);
        CHECK_EQ(settings.store_dir, store);
        CHECK_EQ(settings.feed_certificates_dir, root);
    }
    SUBCASE("a signature source needs the certificate folder") {
        const std::string sources =
            "{\"https://feed.example/md.xml\": {\"mode\": \"signature\", \"certificates\": "
            "[{\"sha256\": \"" +
            digits + "\", \"path\": \"federation.pem\"}], \"require_valid_until\": true}}";
        std::optional<std::string> error =
            settings_error(Mode::FEED, {"--settings", settings_file(sources), "--feed-input-dir",
                                        input, "--store-dir", store});
        CHECK(has_text(error.value_or(""), "--feed-certificates-dir is necessary"));
        CHECK_FALSE(settings_error(Mode::FEED, options_with(sources)).has_value());
    }
    struct BadSourceCase {
        const char *name;
        const char *sources;
    };
    const std::vector<BadSourceCase> cases = {
        {"no source", "{}"},
        {"a URL that is not http, https or file",
         "{\"ftp://feed.example/md.xml\": {\"mode\": \"configured\", "
         "\"require_valid_until\": true}}"},
        {"a signature source with no certificate",
         "{\"https://feed.example/md.xml\": {\"mode\": \"signature\", \"certificates\": [], "
         "\"require_valid_until\": true}}"},
        {"a certificate that is a path alone",
         "{\"https://feed.example/md.xml\": {\"mode\": \"signature\", \"certificates\": "
         "[\"federation.pem\"], \"require_valid_until\": true}}"},
        {"a certificate with a SHA-1 fingerprint",
         "{\"https://feed.example/md.xml\": {\"mode\": \"signature\", \"certificates\": "
         "[{\"sha256\": \"da39a3ee5e6b4b0d3255bfef95601890afd80709\", \"path\": \"a.pem\"}], "
         "\"require_valid_until\": true}}"},
        {"a certificate with no path",
         "{\"https://feed.example/md.xml\": {\"mode\": \"signature\", \"certificates\": "
         "[{\"sha256\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}], "
         "\"require_valid_until\": true}}"},
        {"a configured source with certificates",
         "{\"https://feed.example/md.xml\": {\"mode\": \"configured\", \"certificates\": "
         "[{\"sha256\": \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\", "
         "\"path\": \"a.pem\"}], \"require_valid_until\": true}}"},
        {"a source with no require_valid_until",
         "{\"https://feed.example/md.xml\": {\"mode\": \"configured\"}}"},
        {"a source with an unknown member",
         "{\"https://feed.example/md.xml\": {\"mode\": \"configured\", "
         "\"require_valid_until\": true, \"trust\": {}}}"},
    };
    for (const BadSourceCase &row : cases) {
        SUBCASE(row.name) {
            CHECK(settings_error(Mode::FEED, options_with(row.sources)).has_value());
        }
    }
    SUBCASE("feed.sources is not a command line option") {
        CHECK(settings_error(Mode::FEED, {"--feed-sources", "{}"}).has_value());
    }
}

TEST_CASE("the signature method table of the descriptor signers") {
    PrivateKey rsa;
    rsa.pkey = Pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", size_t{2048}));
    PrivateKey ec;
    ec.pkey = Pkey(EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", "P-256"));
    REQUIRE(rsa.pkey != nullptr);
    REQUIRE(ec.pkey != nullptr);
    CHECK(descriptor_signature_method(rsa, false) == SignatureMethod::RSA_SHA256);
    CHECK(descriptor_signature_method(rsa, true) == SignatureMethod::RSA_PSS_SHA256);
    CHECK(descriptor_signature_method(ec, false) == SignatureMethod::ECDSA_SHA256);
    CHECK(descriptor_signature_method(ec, true) == SignatureMethod::ECDSA_SHA256);
}

TEST_CASE("the value of --retired-key") {
    const std::string hash = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const std::string upper = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
    const auto read = [](const std::string &value) {
        return read_start_options(Mode::SP, {"--retired-key", value}).retired_keys;
    };
    SUBCASE("the first colon ends the hash") {
        struct Row {
            std::string name;
            std::string value;
            std::string path;
        };
        const std::vector<Row> rows = {
            {"a path", hash + ":/k/old.pem", "/k/old.pem"},
            {"uppercase digits", upper + ":/k/old.pem", "/k/old.pem"},
            {"a relative path", hash + ":old.pem", "old.pem"},
            {"a path with colons", hash + ":/k/10:30:00/old.pem", "/k/10:30:00/old.pem"},
            {"a path that starts with a colon", hash + "::old.pem", ":old.pem"},
        };
        for (const Row &row : rows) {
            CAPTURE(row.name);
            const std::vector<RetiredKeySetting> keys = read(row.value);
            REQUIRE_EQ(keys.size(), 1);
            CHECK_EQ(keys[0].sha256, hash);
            CHECK_EQ(keys[0].path, row.path);
        }
    }
    SUBCASE("a value with a different form is refused") {
        struct Row {
            std::string name;
            std::string value;
        };
        const std::vector<Row> rows = {
            {"a path with no hash", "/k/old.pem"},
            {"a hash with no path", hash},
            {"an empty path", hash + ":"},
            {"an empty hash", ":/k/old.pem"},
            {"a digit too few", hash.substr(1) + ":/k/old.pem"},
            {"a digit too many", hash + "0:/k/old.pem"},
            {"a digit that is not hexadecimal", "g" + hash.substr(1) + ":/k/old.pem"},
            {"the name of the hash", "sha256:" + hash + ":/k/old.pem"},
            {"the path first", "/k/old.pem:" + hash},
        };
        for (const Row &row : rows) {
            CAPTURE(row.name);
            CHECK_EQ(settings_error(Mode::SP, {"--retired-key", row.value}).value_or(""),
                     "--retired-key must be SHA256:FILE, with the SHA-256 of the public key as "
                     "64 hexadecimal digits");
        }
    }
}

TEST_CASE("the options alone give the files of the start") {
    SUBCASE("the options are read with no file") {
        // The settings file does not exist: read_start_options does not open it.
        StartOptions options = read_start_options(
            Mode::SP, {"--settings", "/no/such/settings.json", "--descriptor", "/d/sp.json",
                       "--certificates-dir", "/c", "--active-key", "/k/a.pem", "--active-key",
                       "/k/b.pem", "--retired-key", std::string(64, 'a') + ":/k/old.pem",
                       "--metadata-dir", "/m", "--metadata-trust-certificate", "/t/a.pem",
                       "--metadata-trust-certificate", "/t/b.pem"});
        CHECK_EQ(options.settings_file, "/no/such/settings.json");
        CHECK_EQ(options.descriptor, "/d/sp.json");
        CHECK_EQ(options.certificates_dir, "/c");
        CHECK_EQ(options.active_keys, std::vector<std::string>{"/k/a.pem", "/k/b.pem"});
        REQUIRE_EQ(options.retired_keys.size(), 1);
        CHECK_EQ(options.retired_keys[0].path, "/k/old.pem");
        CHECK_EQ(options.metadata_dir, "/m");
        CHECK_EQ(options.metadata_trust_certificates,
                 std::vector<std::string>{"/t/a.pem", "/t/b.pem"});
        CHECK(options.sandbox == SandboxLevel::FULL);
        CHECK_THROWS_AS((void)read_settings(Mode::SP, options), StartError);
    }
    SUBCASE("the folders of the feed and the files of the publisher") {
        StartOptions feed = read_start_options(
            Mode::FEED, {"--feed-input-dir", "/in", "--store-dir", "/cas",
                         "--feed-certificates-dir", "/certs", "--sandbox", "off"});
        CHECK_EQ(feed.feed_input_dir, "/in");
        CHECK_EQ(feed.store_dir, "/cas");
        CHECK_EQ(feed.feed_certificates_dir, "/certs");
        CHECK(feed.sandbox == SandboxLevel::OFF);
        CHECK(read_start_options(Mode::PEERS, {"--sandbox", "syscalls"}).sandbox ==
              SandboxLevel::SYSCALLS);
        // The values of before, and a restriction of the files only, are not values.
        for (const char *word : {"true", "false", "files", "landlock", ""}) {
            CAPTURE(word);
            CHECK_THROWS_AS((void)read_start_options(Mode::PEERS, {"--sandbox", word}), StartError);
        }
        StartOptions publish = read_start_options(
            Mode::PUBLISH, {"--publisher-key", "/p/key.pem", "--publisher-certificate",
                            "/p/cert.pem", "--store-dir", "/cas"});
        CHECK_EQ(publish.publisher_key, "/p/key.pem");
        CHECK_EQ(publish.publisher_certificate, "/p/cert.pem");
        CHECK_EQ(publish.store_dir, "/cas");
    }
    SUBCASE("an option of a different mode is a start error before a file is read") {
        CHECK_THROWS_AS((void)read_start_options(
                            Mode::PEERS, {"--settings", "/no/such.json", "--store-dir", "/cas"}),
                        StartError);
    }
    SUBCASE("each path and sandbox are only options") {
        std::vector<std::string> only;
        for (const SettingDefinition &definition : setting_definitions()) {
            if (is_option_only(definition)) {
                only.push_back(definition.path);
            }
        }
        std::sort(only.begin(), only.end());
        CHECK_EQ(only,
                 std::vector<std::string>{"active_key", "certificates_dir", "descriptor",
                                          "feed.certificates_dir", "feed.input_dir", "metadata.dir",
                                          "metadata.trust_certificate", "publisher.certificate",
                                          "publisher.key", "retired_key", "sandbox", "store.dir"});
    }
    SUBCASE("a settings file with one of them refuses the start") {
        std::string root = temporary_directory();
        struct Row {
            const char *name;
            Mode mode;
            const char *file;
            const char *option;
        };
        const std::vector<Row> rows = {
            {"descriptor", Mode::SP, "{\"mode\": \"sp\", \"descriptor\": \"sp.json\"}",
             "--descriptor"},
            {"certificates_dir", Mode::SP, "{\"mode\": \"sp\", \"certificates_dir\": \"c\"}",
             "--certificates-dir"},
            {"active_key", Mode::IDP, "{\"mode\": \"idp\", \"active_key\": [\"a.pem\"]}",
             "--active-key"},
            {"retired_key", Mode::SP, "{\"mode\": \"sp\", \"retired_key\": [\"a.pem\"]}",
             "--retired-key"},
            {"metadata.dir", Mode::PEERS, "{\"mode\": \"peers\", \"metadata\": {\"dir\": \"m\"}}",
             "--metadata-dir"},
            {"metadata.trust_certificate", Mode::PEERS,
             "{\"mode\": \"peers\", \"metadata\": {\"trust_certificate\": [\"a.pem\"]}}",
             "--metadata-trust-certificate"},
            {"feed.input_dir", Mode::FEED,
             "{\"mode\": \"feed\", \"feed\": {\"input_dir\": \"in\"}}", "--feed-input-dir"},
            {"feed.certificates_dir", Mode::FEED,
             "{\"mode\": \"feed\", \"feed\": {\"certificates_dir\": \"certs\"}}",
             "--feed-certificates-dir"},
            {"store.dir", Mode::PUBLISH, "{\"mode\": \"publish\", \"store\": {\"dir\": \"cas\"}}",
             "--store-dir"},
            {"publisher.key", Mode::PUBLISH,
             "{\"mode\": \"publish\", \"publisher\": {\"key\": \"key.pem\"}}", "--publisher-key"},
            {"publisher.certificate", Mode::PUBLISH,
             "{\"mode\": \"publish\", \"publisher\": {\"certificate\": \"cert.pem\"}}",
             "--publisher-certificate"},
            {"sandbox", Mode::PEERS, "{\"mode\": \"peers\", \"sandbox\": \"off\"}", "--sandbox"},
        };
        for (const Row &row : rows) {
            CAPTURE(row.name);
            write_file(root + "/settings.json", row.file);
            std::optional<std::string> error =
                settings_error(row.mode, {"--settings", root + "/settings.json"});
            CHECK_EQ(error.value_or(""),
                     "the field " + std::string(row.name) +
                         " of the settings file is only a command line option: " + row.option);
        }
    }
}

TEST_CASE("the form of a SHA-256 fingerprint") {
    const std::string digits = "3f9a00ffabcdef0123456789abcdef0123456789abcdef0123456789abcdef01";
    std::string pairs;
    std::string upper_pairs;
    for (size_t i = 0; i < digits.size(); i += 2) {
        if (i > 0) {
            pairs += ":";
            upper_pairs += ":";
        }
        pairs += digits.substr(i, 2);
        for (char letter : digits.substr(i, 2)) {
            upper_pairs += static_cast<char>(std::toupper(static_cast<unsigned char>(letter)));
        }
    }
    CHECK_EQ(sha256_fingerprint(digits).value_or(""), digits);
    CHECK_EQ(sha256_fingerprint(pairs).value_or(""), digits);
    CHECK_EQ(sha256_fingerprint(upper_pairs).value_or(""), digits);
    struct Row {
        const char *name;
        std::string text;
    };
    const std::vector<Row> rows = {
        {"empty", ""},
        {"a SHA-1 fingerprint", "da39a3ee5e6b4b0d3255bfef95601890afd80709"},
        {"a SHA-1 fingerprint with colons",
         "DA:39:A3:EE:5E:6B:4B:0D:32:55:BF:EF:95:60:18:90:AF:D8:07:09"},
        {"63 digits", digits.substr(1)},
        {"65 digits", digits + "0"},
        {"a letter that is not a digit", "g" + digits.substr(1)},
        {"31 pairs", pairs.substr(3)},
        {"33 pairs", pairs + ":00"},
        {"a colon at the start", ":" + pairs.substr(1)},
        {"a colon at the end", pairs + ":"},
        {"one colon only", digits.substr(0, 2) + ":" + digits.substr(2)},
        {"a space between the pairs", digits.substr(0, 2) + " " + digits.substr(2)},
        {"a name before the digits", "sha256:" + digits},
        {"a line end", digits + "\n"},
    };
    for (const Row &row : rows) {
        CAPTURE(row.name);
        CHECK_FALSE(sha256_fingerprint(row.text).has_value());
    }
}

TEST_CASE("the name of a file beneath a folder") {
    std::string root = std::filesystem::canonical(temporary_directory()).string();
    REQUIRE(mkdir((root + "/folder").c_str(), 0700) == 0);
    REQUIRE(mkdir((root + "/folder/sub").c_str(), 0700) == 0);
    write_file(root + "/folder/a.pem", "a");
    write_file(root + "/folder/sub/b.pem", "b");
    write_file(root + "/outside.pem", "c");
    REQUIRE(symlink("a.pem", (root + "/folder/inside-link.pem").c_str()) == 0);
    REQUIRE(symlink("../outside.pem", (root + "/folder/outside-link.pem").c_str()) == 0);
    REQUIRE(symlink(root.c_str(), (root + "/folder/up").c_str()) == 0);
    REQUIRE(symlink("folder", (root + "/folder-link").c_str()) == 0);
    const std::string folder = root + "/folder";
    struct Row {
        const char *name;
        std::string path;
        // "" if the path is not beneath the folder.
        std::string expected;
    };
    const std::vector<Row> rows = {
        {"a name", "a.pem", "a.pem"},
        {"a name with a dot", "./a.pem", "a.pem"},
        {"a name in a folder", "sub/b.pem", "sub/b.pem"},
        {"an absolute path beneath the folder", folder + "/sub/b.pem", "sub/b.pem"},
        {"a path that goes down and up", "sub/../a.pem", "a.pem"},
        {"a file that does not exist", "absent.pem", "absent.pem"},
        {"a link in the folder to a file of the folder", "inside-link.pem", "a.pem"},
        {"an absolute path through a link to the folder", root + "/folder-link/a.pem", "a.pem"},
        {"the folder", ".", ""},
        {"the folder as an absolute path", folder, ""},
        {"an empty path", "", ""},
        {"a path that goes up", "../outside.pem", ""},
        {"an absolute path outside the folder", root + "/outside.pem", ""},
        {"a link to a file outside the folder", "outside-link.pem", ""},
        {"a link to a folder outside the folder", "up/outside.pem", ""},
        {"a folder whose name starts with the name of the folder", root + "/folder-2/a.pem", ""},
    };
    for (const Row &row : rows) {
        CAPTURE(row.name);
        CHECK_EQ(name_beneath(folder, row.path).value_or(""), row.expected);
    }
    // The folder can be a link: the files beneath its target are beneath it.
    CHECK_EQ(name_beneath(root + "/folder-link", "a.pem").value_or(""), "a.pem");
    CHECK_FALSE(name_beneath(root + "/no-such-folder", "a.pem").has_value());
}

TEST_CASE("a value that is not a mode has no methods") {
    const Mode unknown = static_cast<Mode>(255);
    CHECK_THROWS_AS((void)mode_has_method(unknown, "rpc.discover", false), std::logic_error);
    CHECK_THROWS_AS((void)mode_method_names(unknown, false), std::logic_error);
}
