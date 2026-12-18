// The tests of the role mode table (mode.hpp): the allowlists, their match with the mode tags
// of the OpenRPC document that the build puts in the executable, the methods of rpc.discover,
// the column of each mode in the table of the settings, the help of each mode, the folders
// of the process (folder.hpp), the feed sources of the settings file and the signature
// method table of the descriptor signers.
#include <doctest/doctest.h>

#include <fcntl.h>
#include <optional>
#include <set>
#include <string>
#include <sys/stat.h>
#include <vector>

#include <openssl/evp.h>

#include "../build.hpp"
#include "../command.hpp"
#include "../embedded.hpp"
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
    SUBCASE("each mode has the limits of a request and process.max_requests") {
        for (Mode mode : MODES) {
            INFO("mode: " << mode_text(mode));
            CHECK(mode_uses_setting(mode, "limits.request_ms"));
            CHECK(mode_uses_setting(mode, "process.max_requests"));
        }
    }
    SUBCASE("each mode has one secret at most and one source of trust anchors at most") {
        CHECK(mode_uses_setting(Mode::SP, "active_keys"));
        CHECK_FALSE(mode_uses_setting(Mode::SP, "publisher.key"));
        CHECK_FALSE(mode_uses_setting(Mode::PEERS, "active_keys"));
        CHECK_FALSE(mode_uses_setting(Mode::FEED, "active_keys"));
        CHECK_FALSE(mode_uses_setting(Mode::FEED, "publisher.key"));
        CHECK_FALSE(mode_uses_setting(Mode::FEED, "metadata.trust_certificate"));
        CHECK(mode_uses_setting(Mode::FEED, "feed.sources"));
        CHECK(mode_uses_setting(Mode::PUBLISH, "publisher.key"));
        CHECK_FALSE(mode_uses_setting(Mode::PUBLISH, "active_keys"));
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
            CHECK((path == "profile" || path == "process.max_requests" ||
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
        {"the key directory in the peers mode",
         Mode::PEERS,
         {"--active-keys", "/no/such/keys"},
         "the setting active_keys is not for the peers mode"},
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
        {"the key directory in the publish mode",
         Mode::PUBLISH,
         {"--active-keys", "/no/such/keys"},
         "the setting active_keys is not for the publish mode"},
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
    CHECK_FALSE(settings_error(Mode::PEERS, {"--metadata-trust", "source", "--limits-request-ms",
                                             "250", "--process-max-requests", "10"})
                    .has_value());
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
            CHECK(has_text(text, "  --limits-request-ms "));
            CHECK_FALSE(has_text(text, "  --descriptor "));
            CHECK_FALSE(has_text(text, "  --active-keys "));
            CHECK_FALSE(has_text(text, "  --retired-keys "));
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
        CHECK_FALSE(has_text(text, "  --active-keys "));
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
        FileDescriptor folder = open_start_folder(root + "/in", "the feed input folder", false);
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
        FileDescriptor store = open_start_folder(root, "the store", true);
        CHECK(open_store_directory(store.value, "feeds/a/b", true).has_value());
        CHECK_THROWS_AS((void)open_store_directory(store.value, "../escape", true), Refusal);
        CHECK_THROWS_AS((void)open_store_directory(store.value, "/tmp", true), Refusal);
        write_new_store_file(store.value, {.name = "file.txt", .bytes = "bytes"});
        CHECK_EQ(read_store_file(store.value, "file.txt", 100).value_or(""), "bytes");
        CHECK_FALSE(read_store_file(store.value, "../file.txt", 100).has_value());
    }
    SUBCASE("a store that other users can write is a start error") {
        std::string root = temporary_directory();
        REQUIRE(chmod(root.c_str(), 0777) == 0);
        CHECK_THROWS_AS((void)open_start_folder(root, "the store", true), StartError);
        CHECK_THROWS_AS((void)open_start_folder(root + "/missing", "the store", true), StartError);
    }
}

TEST_CASE("the feed sources of the settings file") {
    std::string root = temporary_directory();
    write_file(root + "/federation.pem", "not read by the parser");
    std::string input = root + "/in";
    std::string store = root + "/cas";
    // The settings of the feed mode, with `sources` as the value of feed.sources.
    auto settings_file = [&](const std::string &sources) {
        std::string path = root + "/settings.json";
        write_file(path, "{\"mode\": \"feed\", \"feed\": {\"sources\": " + sources +
                             ", \"input_dir\": \"" + input + "\"}, \"store\": {\"dir\": \"" +
                             store + "\"}}");
        return path;
    };
    SUBCASE("a signature source and a configured source") {
        std::string path = settings_file(
            "{\"https://feed.example/md.xml\": {\"mode\": \"signature\", \"certificates\": "
            "[\"federation.pem\"], \"require_valid_until\": true}, \"file:///srv/md.xml\": "
            "{\"mode\": \"configured\", \"require_valid_until\": false}}");
        Settings settings = read_settings(Mode::FEED, {"--settings", path});
        REQUIRE_EQ(settings.feed_sources.size(), 2);
        const FeedSourceSetting &signed_source =
            settings.feed_sources.at("https://feed.example/md.xml");
        CHECK(signed_source.signature);
        // A certificate path is relative to the settings file.
        REQUIRE_EQ(signed_source.certificates.size(), 1);
        CHECK_EQ(signed_source.certificates[0], root + "/federation.pem");
        const FeedSourceSetting &configured = settings.feed_sources.at("file:///srv/md.xml");
        CHECK_FALSE(configured.signature);
        CHECK_FALSE(configured.require_valid_until);
        CHECK_EQ(settings.feed_input_dir, input);
        CHECK_EQ(settings.store_dir, store);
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
        {"a configured source with certificates",
         "{\"https://feed.example/md.xml\": {\"mode\": \"configured\", \"certificates\": "
         "[\"federation.pem\"], \"require_valid_until\": true}}"},
        {"a source with no require_valid_until",
         "{\"https://feed.example/md.xml\": {\"mode\": \"configured\"}}"},
        {"a source with an unknown member",
         "{\"https://feed.example/md.xml\": {\"mode\": \"configured\", "
         "\"require_valid_until\": true, \"trust\": {}}}"},
    };
    for (const BadSourceCase &row : cases) {
        SUBCASE(row.name) {
            CHECK(
                settings_error(Mode::FEED, {"--settings", settings_file(row.sources)}).has_value());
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
