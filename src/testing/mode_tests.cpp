// The tests of the role mode table (mode.hpp): the allowlists, their match with the mode tags
// of the OpenRPC document that the build puts in the executable, the methods of rpc.discover,
// and the settings and the help of the keyless metadata mode.
#include <doctest/doctest.h>

#include <optional>
#include <set>
#include <string>
#include <vector>

#include "../command.hpp"
#include "../embedded.hpp"
#include "../json/request.hpp"
#include "../json/yy.hpp"
#include "../mode.hpp"
#include "../refusal.hpp"
#include "../settings.hpp"

static const std::vector<Mode> MODES = {Mode::SP, Mode::IDP, Mode::METADATA, Mode::PUBLISH};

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

// The message of the StartError of read_metadata_settings, or nothing if it accepts the
// options.
static std::optional<std::string> metadata_settings_error(const std::vector<std::string> &options) {
    try {
        (void)read_metadata_settings(options);
    } catch (const StartError &error) {
        return error.message;
    }
    return std::nullopt;
}

TEST_CASE("role mode table") {
    SUBCASE("metadata.sign is in the sp and idp allowlists only with self_metadata") {
        for (Mode mode : {Mode::SP, Mode::IDP}) {
            CHECK(mode_has_method(mode, "metadata.sign", true));
            CHECK_FALSE(mode_has_method(mode, "metadata.sign", false));
        }
        for (Mode mode : {Mode::METADATA, Mode::PUBLISH}) {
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

TEST_CASE("metadata mode settings") {
    SUBCASE("the mode uses the limits, process, metadata and profile settings") {
        std::set<std::string> used;
        for (const SettingDefinition &definition : setting_definitions()) {
            if (metadata_mode_uses_setting(definition.path)) {
                used.insert(definition.path);
            }
        }
        CHECK(used.contains("profile"));
        CHECK(used.contains("process.max_requests"));
        CHECK(used.contains("limits.request_ms"));
        CHECK(used.contains("metadata.dir"));
        CHECK(used.contains("metadata.trust_certificate"));
        for (const std::string &path : used) {
            INFO("setting: " << path);
            CHECK((path == "profile" || path == "process.max_requests" ||
                   path.starts_with("limits.") || path.starts_with("metadata.")));
        }
    }
    SUBCASE("a setting of a local entity is a start error") {
        for (const std::string &option :
             {"--response-signing", "--checks-allow-unsolicited", "--signature-rsa-padding"}) {
            INFO("option: " << option);
            std::string value = option == "--response-signing"        ? "both"
                                : option == "--signature-rsa-padding" ? "pss"
                                                                      : "true";
            std::optional<std::string> error =
                metadata_settings_error({"--metadata-trust", "source", option, value});
            CHECK(error.value_or("").find("is not for the metadata mode") != std::string::npos);
        }
        std::optional<std::string> key_error = metadata_settings_error(
            {"--metadata-trust", "source", "--active-keys", "/no/such/keys"});
        CHECK_EQ(key_error.value_or(""), "the metadata mode has no descriptor or key option");
    }
    SUBCASE("the settings that the mode uses are accepted") {
        CHECK_FALSE(metadata_settings_error({"--metadata-trust", "source", "--limits-request-ms",
                                             "250", "--process-max-requests", "10"})
                        .has_value());
    }
    SUBCASE("the help of the mode names only its settings") {
        for (CommandName name : {CommandName::METADATA_JSONRPC, CommandName::METADATA_CHECK}) {
            std::string text = help_text(name);
            CHECK(text.find("  --metadata-dir ") != std::string::npos);
            CHECK(text.find("  --limits-request-ms ") != std::string::npos);
            CHECK(text.find("  --descriptor ") == std::string::npos);
            CHECK(text.find("  --active-keys ") == std::string::npos);
            CHECK(text.find("  --retired-keys ") == std::string::npos);
            CHECK(text.find("  --response-signing ") == std::string::npos);
        }
        // The help of a key-bearing mode still names each setting.
        std::string sp = help_text(CommandName::SP_JSONRPC);
        CHECK(sp.find("  --descriptor ") != std::string::npos);
        CHECK(sp.find("  --response-signing ") != std::string::npos);
    }
}
