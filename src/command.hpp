// The command line of saml-glovebox (SPECIFICATION.md, section 4.1). Each command is one form of
// the union Command, with typed values. One table, command_definitions(), has the words,
// the argument and the options of each command. parse_command and help_text both use the
// table, so the help cannot be different from what the parser accepts.
#pragma once

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

#include "settings.hpp"

enum class CommandName : uint8_t {
    JSONRPC_SERVE,
    JSONRPC_CHECK,
    JSONRPC_SELF_TEST,
    SP_MODE,
    IDP_MODE,
    SCHEMA,
    METADATA_SIGN,
    FEED_VERIFY,
    PUBLISH,
    SQL_MIGRATIONS,
    SQL_SCHEMA_VERSION,
    VERSION,
    HELP,
};

// The JSON Schemas that the executable has as bytes.
enum class SchemaName : uint8_t {
    OPENRPC,
    SETTINGS,
    DESCRIPTOR,
    PUBLISH_REQUEST,
    METADATA_METHODS,
    PUBLISH_METHODS,
};

// What `saml-glovebox metadata sign` does with an output file that exists.
enum class ExistingOutput : uint8_t {
    // The command stops with a start error, and the file stays as it was.
    REFUSE,
    // The command replaces the file atomically. It does not skip a check.
    REPLACE,
};

// The forms of the output of `saml-glovebox sql migrations`.
enum class MigrationsFormat : uint8_t {
    // The bytes of each migration, in order.
    SQL,
    // A JSON array with the version, the name, the SHA-256 and the SQL of each migration.
    JSON,
};

// All values of SchemaName, in the order of the help.
const std::vector<SchemaName> &schema_names();

// The word of a schema on the command line: "openrpc".
std::string_view schema_name_text(SchemaName name);

// ---- The forms of a command ----

// saml-glovebox jsonrpc serve: the request loop on stdin and stdout.
struct JsonrpcServe {
    static constexpr CommandName name = CommandName::JSONRPC_SERVE;
    Settings settings;
};

// saml-glovebox jsonrpc check: the start of the request loop, and no request.
struct JsonrpcCheck {
    static constexpr CommandName name = CommandName::JSONRPC_CHECK;
    Settings settings;
};

// saml-glovebox jsonrpc self-test: the start of the request loop, and the known-answer check of
// the build.
struct JsonrpcSelfTest {
    static constexpr CommandName name = CommandName::JSONRPC_SELF_TEST;
    Settings settings;
};

// What a role mode does at start: serve the request loop, check the context, or check it and
// run the known-answer signature test.
enum class ModeAction : uint8_t {
    SERVE,
    CHECK,
    SELF_TEST,
};

// saml-glovebox sp: the local service provider mode.
struct SpMode {
    static constexpr CommandName name = CommandName::SP_MODE;
    Settings settings;
    ModeAction action = ModeAction::SERVE;
};

// saml-glovebox idp: the local identity provider mode.
struct IdpMode {
    static constexpr CommandName name = CommandName::IDP_MODE;
    Settings settings;
    ModeAction action = ModeAction::SERVE;
};

// saml-glovebox schema NAME: writes one JSON Schema to stdout.
struct PrintSchema {
    static constexpr CommandName name = CommandName::SCHEMA;
    SchemaName schema;
};

// saml-glovebox metadata sign: the signed metadata of the descriptor, in a file (SPECIFICATION.md,
// section 13.4).
struct MetadataSign {
    static constexpr CommandName name = CommandName::METADATA_SIGN;
    std::string descriptor;
    std::string key;
    // validUntil, in seconds since 1970 (UTC): in the future, and at most 366 days after the
    // start.
    int64_t valid_until = 0;
    std::string out;
    ExistingOutput existing;
};

// saml-glovebox feed verify: stage A of the publication, one body of one feed (SPECIFICATION.md,
// section 13.5).
struct FeedVerify {
    static constexpr CommandName name = CommandName::FEED_VERIFY;
    std::string request;
    // The URL of a source of the request.
    std::string url;
    std::string body;
    std::string verified;
    // The time of the run: the clock.
    std::chrono::sys_seconds now;
};

// saml-glovebox publish: stage B of the publication, the manifests of the channels
// (SPECIFICATION.md, section 13.5).
struct Publish {
    static constexpr CommandName name = CommandName::PUBLISH;
    std::string request;
    std::string downloads;
    std::string verified;
    std::string key;
    std::string certificate;
    std::string out;
    // The names of the channels to publish. Empty: each channel of the request.
    std::vector<std::string> channels;
    // The time of the run: the clock.
    std::chrono::sys_seconds now;
};

// saml-glovebox sql migrations: the SQL that the gate installs (SPECIFICATION.md, section 6.6).
struct PrintMigrations {
    static constexpr CommandName name = CommandName::SQL_MIGRATIONS;
    MigrationsFormat format;
};

// saml-glovebox sql schema-version: the version of the embedded SQL schema.
struct PrintSqlSchemaVersion {
    static constexpr CommandName name = CommandName::SQL_SCHEMA_VERSION;
};

// saml-glovebox version: the executable and each library.
struct PrintVersion {
    static constexpr CommandName name = CommandName::VERSION;
};

// saml-glovebox help [COMMAND], and saml-glovebox COMMAND --help.
struct PrintHelp {
    static constexpr CommandName name = CommandName::HELP;
    // Nothing: the help of all commands.
    std::optional<CommandName> command;
};

using Command = std::variant<JsonrpcServe, JsonrpcCheck, JsonrpcSelfTest, SpMode, IdpMode,
                             PrintSchema, MetadataSign, FeedVerify, Publish, PrintMigrations,
                             PrintSqlSchemaVersion, PrintVersion, PrintHelp>;
inline CommandName name_of(const Command &command) {
    return std::visit([](const auto &form) { return form.name; }, command);
}

// ---- The table ----

// Where the options of a command come from.
enum class OptionSource : uint8_t {
    // The `options` of the definition.
    LISTED,
    // The table of the settings (settings.hpp): the options and the settings file.
    SETTINGS,
};

// How many times an option can be given.
enum class OptionCount : uint8_t {
    // Exactly one time.
    REQUIRED,
    // One time or not at all.
    OPTIONAL,
    // Zero times or more.
    REPEATED,
};

struct OptionDefinition {
    // With the two dashes: "--out".
    std::string name;
    // The value in the help: "FILE". An option always has a value.
    std::string value;
    OptionCount count;
    // The permitted values. Empty: each value that is not empty.
    std::vector<std::string> choices;
    std::string description;
};

struct CommandDefinition {
    CommandName name;
    // The words after "saml-glovebox": {"jsonrpc", "serve"}.
    std::vector<std::string> words;
    // The one argument after the words, as the help names it, for example "NAME". "": the
    // command has no argument.
    std::string argument;
    // The permitted values of the argument.
    std::vector<std::string> argument_choices;
    OptionSource source;
    std::vector<OptionDefinition> options;
    std::string description;
};

// The table of all commands, in the order of the help.
const std::vector<CommandDefinition> &command_definitions();

// The command of the command line, without the name of the program. Throws StartError for
// a command or an option that is not known, an option with no value, an option that is
// given too many times or is missing, and a value that is not one of the choices. For the
// jsonrpc commands it also reads the settings file (read_settings).
Command parse_command(const std::vector<std::string> &arguments);

// The text of `saml-glovebox help`, or of `saml-glovebox COMMAND --help`. Nothing: all commands.
std::string help_text(std::optional<CommandName> command);
