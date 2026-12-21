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

#include "mode.hpp"
#include "settings.hpp"

enum class CommandName : uint8_t {
    SP_JSONRPC,
    SP_CHECK,
    SP_SELF_TEST,
    SP_SIGN_METADATA,
    IDP_JSONRPC,
    IDP_CHECK,
    IDP_SELF_TEST,
    IDP_SIGN_METADATA,
    PEERS_JSONRPC,
    PEERS_CHECK,
    FEED_JSONRPC,
    FEED_CHECK,
    PUBLISH_JSONRPC,
    PUBLISH_CHECK,
    PUBLISH_SELF_TEST,
    SCHEMA,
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
    ENTITY,
    FEED_METHODS,
    PUBLISH_METHODS,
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

// What a role mode does at start: serve the request loop, check the context, or check it and
// run the known-answer signature test.
enum class ModeAction : uint8_t {
    SERVE,
    CHECK,
    SELF_TEST,
};

// saml-glovebox MODE jsonrpc|check|self-test: one subcommand of a role mode, with the
// settings of the column of the mode.
struct ModeRun {
    CommandName name = CommandName::SP_JSONRPC;
    Mode mode = Mode::SP;
    ModeAction action = ModeAction::SERVE;
    // The options of the command line. The settings file is not read yet: the process
    // reads it after it has restricted itself (read_settings).
    StartOptions options;
};

// saml-glovebox MODE sign-metadata: signs the local descriptor with the mode key and writes
// the XML to stdout.
struct ModeSignMetadata {
    CommandName name = CommandName::SP_SIGN_METADATA;
    Mode mode = Mode::SP;
    std::string descriptor;
    // The folder of the certificate files of the descriptor. "" for its directory.
    std::string certificates_dir;
    std::string key;
    int64_t valid_until = 0;
    int64_t now = 0;
};

// saml-glovebox schema NAME: writes one JSON Schema to stdout.
struct PrintSchema {
    static constexpr CommandName name = CommandName::SCHEMA;
    SchemaName schema;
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

using Command = std::variant<ModeRun, ModeSignMetadata, PrintSchema, PrintMigrations,
                             PrintSqlSchemaVersion, PrintVersion, PrintHelp>;
inline CommandName name_of(const Command &command) {
    return std::visit([](const auto &form) { return form.name; }, command);
}

// ---- The table ----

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
    // The words after "saml-glovebox": {"sp", "jsonrpc"}.
    std::vector<std::string> words;
    // The one argument after the words, as the help names it, for example "NAME". "": the
    // command has no argument.
    std::string argument;
    // The permitted values of the argument.
    std::vector<std::string> argument_choices;
    // The role mode of a subcommand of a mode: the column of the mode in the table of the
    // settings (settings.hpp) gives its options and its settings file. Nothing: the
    // `options` of the definition.
    std::optional<Mode> settings_mode;
    ModeAction action = ModeAction::SERVE;
    std::vector<OptionDefinition> options;
    std::string description;
};

// The table of all commands, in the order of the help.
const std::vector<CommandDefinition> &command_definitions();

// The command of the command line, without the name of the program. Throws StartError for
// a command or an option that is not known, an option with no value, an option that is
// given too many times or is missing, and a value that is not one of the choices. For the
// commands that use settings it also reads the settings file (read_settings).
Command parse_command(const std::vector<std::string> &arguments);

// The text of `saml-glovebox help`, or of `saml-glovebox COMMAND --help`. Nothing: all commands.
std::string help_text(std::optional<CommandName> command);
