#include "command.hpp"

#include <algorithm>
#include <cstddef>
#include <map>
#include <stdexcept>
#include <string_view>
#include <utility>

#include "refusal.hpp"
#include "times.hpp"

const std::vector<SchemaName> &schema_names() {
    static const std::vector<SchemaName> names = {
        SchemaName::OPENRPC, SchemaName::SETTINGS,     SchemaName::DESCRIPTOR,
        SchemaName::ENTITY,  SchemaName::FEED_METHODS, SchemaName::PUBLISH_METHODS,
    };
    return names;
}

std::string_view schema_name_text(SchemaName name) {
    switch (name) {
    case SchemaName::OPENRPC:
        return "openrpc";
    case SchemaName::SETTINGS:
        return "settings";
    case SchemaName::DESCRIPTOR:
        return "descriptor";
    case SchemaName::ENTITY:
        return "entity";
    case SchemaName::FEED_METHODS:
        return "feed-methods";
    case SchemaName::PUBLISH_METHODS:
        return "publish-methods";
    }
    throw std::logic_error("a SchemaName with no text");
}

// The words of schema_names(), for the choices of the argument of `saml-glovebox schema`.
static std::vector<std::string> schema_name_texts() {
    std::vector<std::string> texts;
    for (SchemaName name : schema_names()) {
        texts.push_back(std::string(schema_name_text(name)));
    }
    return texts;
}

// The options of `saml-glovebox sp|idp sign-metadata`.
static std::vector<OptionDefinition> sign_metadata_options() {
    return {
        {
            .name = "--descriptor",
            .value = "FILE",
            .count = OptionCount::REQUIRED,
            .choices = {},
            .description = "The descriptor JSON of the local entity.",
        },
        {
            .name = "--certificates-dir",
            .value = "DIR",
            .count = OptionCount::OPTIONAL,
            .choices = {},
            .description = "The folder of the certificate files that the descriptor\n"
                           "      names: each one must be beneath it. Default: the\n"
                           "      directory of the descriptor.",
        },
        {
            .name = "--signing-key",
            .value = "FILE",
            .count = OptionCount::REQUIRED,
            .choices = {},
            .description = "The PEM private key that signs the metadata. It is\n"
                           "      never in a text or in a log.",
        },
        {
            .name = "--valid-until",
            .value = "TIME",
            .count = OptionCount::REQUIRED,
            .choices = {},
            .description = "validUntil as an absolute UTC time, for example\n"
                           "      2030-01-01T00:00:00Z. It must be after --now and at\n"
                           "      most 366 days after --now.",
        },
        {
            .name = "--now",
            .value = "TIME",
            .count = OptionCount::OPTIONAL,
            .choices = {},
            .description = "The present time as an absolute UTC time. Default: the\n"
                           "      system clock.",
        },
    };
}

// The descriptions of the subcommands of the role modes.
static std::string mode_description(Mode mode, ModeAction action) {
    std::string word(mode_text(mode));
    switch (action) {
    case ModeAction::SERVE:
        switch (mode) {
        case Mode::SP:
            return "The local service provider mode. Reads JSON-RPC 2.0 requests from\n"
                   "stdin, one for each line, and writes the responses to stdout. The\n"
                   "mode has only the methods of the sp allowlist.";
        case Mode::IDP:
            return "The local identity provider mode. Reads JSON-RPC 2.0 requests from\n"
                   "stdin, one for each line, and writes the responses to stdout. The\n"
                   "mode has only the methods of the idp allowlist.";
        case Mode::PEERS:
            return "The peers mode: the metadata of the peers in the metadata folder, with\n"
                   "no private key. Reads JSON-RPC 2.0 requests from stdin and writes the\n"
                   "responses to stdout. It has metadata.describe, and reads the system clock.";
        case Mode::FEED:
            return "The feed mode: verifies a feed body of the input folder for a feed source\n"
                   "of the settings and writes its bundle to the store, with no private key\n"
                   "and no clock. Reads JSON-RPC 2.0 requests from stdin and writes the\n"
                   "responses to stdout.";
        case Mode::PUBLISH:
            return "The publish mode: signs a descriptor of the store with the publisher key\n"
                   "and the publisher policy of the settings. It reads no clock: each request\n"
                   "gives now. Reads JSON-RPC 2.0 requests from stdin and writes the\n"
                   "responses to stdout.";
        }
        return "";
    case ModeAction::CHECK:
        if (mode == Mode::SP || mode == Mode::IDP) {
            return "Checks the " + word +
                   " context, the descriptor, the keys and the settings and\n"
                   "stops. It reads no request.";
        }
        return "Checks the " + word + " context and its settings and stops. It reads no request.";
    case ModeAction::SELF_TEST:
        if (mode == Mode::PUBLISH) {
            return "Checks the publish context and signs and verifies a fixed document with\n"
                   "the publisher key and certificate.";
        }
        return "Checks the " + word +
               " context and runs the known-answer signature test, then\n"
               "stops. It reads no request.";
    }
    return "";
}

// The definition of one subcommand of a role mode: the words, the settings of the mode and
// the description.
static CommandDefinition mode_command(CommandName name, Mode mode, ModeAction action) {
    std::string subcommand = "jsonrpc";
    if (action == ModeAction::CHECK) {
        subcommand = "check";
    } else if (action == ModeAction::SELF_TEST) {
        subcommand = "self-test";
    }
    return {
        .name = name,
        .words = {std::string(mode_text(mode)), subcommand},
        .argument = "",
        .argument_choices = {},
        .settings_mode = mode,
        .action = action,
        .options = {},
        .description = mode_description(mode, action),
    };
}

// The definition of `saml-glovebox sp|idp sign-metadata`.
static CommandDefinition sign_metadata_command(CommandName name, Mode mode) {
    std::string word(mode_text(mode));
    return {
        .name = name,
        .words = {word, "sign-metadata"},
        .argument = "",
        .argument_choices = {},
        .settings_mode = std::nullopt,
        .action = ModeAction::SERVE,
        .options = sign_metadata_options(),
        .description = "Reads the " + word +
                       " descriptor, checks it with the rules of each profile\n"
                       "of conforms_to, writes its md:EntityDescriptor with validUntil,\n"
                       "signs the root, checks the result and writes the XML to stdout.\n"
                       "The key and conforms_to give the signature method. It reads no\n"
                       "settings.",
    };
}

// The definition of a command with listed options only.
static CommandDefinition listed_command(CommandName name, std::vector<std::string> words,
                                        std::vector<OptionDefinition> options,
                                        std::string description) {
    return {
        .name = name,
        .words = std::move(words),
        .argument = "",
        .argument_choices = {},
        .settings_mode = std::nullopt,
        .action = ModeAction::SERVE,
        .options = std::move(options),
        .description = std::move(description),
    };
}

const std::vector<CommandDefinition> &command_definitions() {
    static const std::vector<CommandDefinition> definitions = {
        mode_command(CommandName::SP_JSONRPC, Mode::SP, ModeAction::SERVE),
        mode_command(CommandName::SP_CHECK, Mode::SP, ModeAction::CHECK),
        mode_command(CommandName::SP_SELF_TEST, Mode::SP, ModeAction::SELF_TEST),
        sign_metadata_command(CommandName::SP_SIGN_METADATA, Mode::SP),
        mode_command(CommandName::IDP_JSONRPC, Mode::IDP, ModeAction::SERVE),
        mode_command(CommandName::IDP_CHECK, Mode::IDP, ModeAction::CHECK),
        mode_command(CommandName::IDP_SELF_TEST, Mode::IDP, ModeAction::SELF_TEST),
        sign_metadata_command(CommandName::IDP_SIGN_METADATA, Mode::IDP),
        mode_command(CommandName::PEERS_JSONRPC, Mode::PEERS, ModeAction::SERVE),
        mode_command(CommandName::PEERS_CHECK, Mode::PEERS, ModeAction::CHECK),
        mode_command(CommandName::FEED_JSONRPC, Mode::FEED, ModeAction::SERVE),
        mode_command(CommandName::FEED_CHECK, Mode::FEED, ModeAction::CHECK),
        mode_command(CommandName::PUBLISH_JSONRPC, Mode::PUBLISH, ModeAction::SERVE),
        mode_command(CommandName::PUBLISH_CHECK, Mode::PUBLISH, ModeAction::CHECK),
        mode_command(CommandName::PUBLISH_SELF_TEST, Mode::PUBLISH, ModeAction::SELF_TEST),
        {
            .name = CommandName::SCHEMA,
            .words = {"schema"},
            .argument = "NAME",
            .argument_choices = schema_name_texts(),
            .settings_mode = std::nullopt,
            .action = ModeAction::SERVE,
            .options = {},
            .description =
                "Writes a JSON Schema that the executable has: openrpc is the interface\n"
                "(the method rpc.discover gives it too), settings is the settings file,\n"
                "descriptor is the descriptor file, entity is the facts of an entity that\n"
                "feed.verify and descriptor.sign write, feed-methods has the parameters of\n"
                "feed.verify and publish-methods has the parameters of descriptor.sign.",
        },
        listed_command(
            CommandName::SQL_MIGRATIONS, {"sql", "migrations"},
            {
                {
                    .name = "--format",
                    .value = "FORMAT",
                    .count = OptionCount::OPTIONAL,
                    .choices = {"sql", "json"},
                    .description = "sql (the default) writes the bytes of each migration;\n"
                                   "      json writes the version, name, SHA-256 and text of\n"
                                   "      each migration as an array.",
                },
            },
            "Writes the SQL that the gate installs. The process never runs SQL."),
        listed_command(CommandName::SQL_SCHEMA_VERSION, {"sql", "schema-version"}, {},
                       "Writes the version of the embedded SQL schema."),
        listed_command(CommandName::VERSION, {"version"}, {},
                       "Writes the version of the executable and of each library."),
        {
            .name = CommandName::HELP,
            .words = {"help"},
            // The words of a command: parse_command reads them itself.
            .argument = "[COMMAND]",
            .argument_choices = {},
            .settings_mode = std::nullopt,
            .action = ModeAction::SERVE,
            .options = {},
            .description = "Writes the help of all commands, or of one command. COMMAND --help\n"
                           "writes the same text.",
        },
    };
    return definitions;
}

// ---- The parser ----

// The values of the listed options of one command, by the name of the option.
using ListedOptions = std::map<std::string, std::vector<std::string>>;

// The command words of a definition as one text: "sp jsonrpc".
static std::string words_text(const CommandDefinition &definition) {
    std::string text;
    for (const std::string &word : definition.words) {
        if (!text.empty()) {
            text += " ";
        }
        text += word;
    }
    return text;
}

// The choices as one text: "a, b, c".
static std::string choices_text(const std::vector<std::string> &choices) {
    std::string text;
    for (const std::string &choice : choices) {
        if (!text.empty()) {
            text += ", ";
        }
        text += choice;
    }
    return text;
}

static bool is_choice(const std::vector<std::string> &choices, const std::string &value) {
    for (const std::string &choice : choices) {
        if (choice == value) {
            return true;
        }
    }
    return false;
}

// True if the words of `definition` are the first `arguments`.
static bool starts_with_words(const std::vector<std::string> &arguments,
                              const CommandDefinition &definition) {
    if (arguments.size() < definition.words.size()) {
        return false;
    }
    for (size_t i = 0; i < definition.words.size(); i++) {
        if (arguments[i] != definition.words[i]) {
            return false;
        }
    }
    return true;
}

// The definition whose words are the first `arguments`. Throws StartError if there is none.
// No list of words is the start of a different list, so there is at most one.
static const CommandDefinition &definition_at_start(const std::vector<std::string> &arguments) {
    if (arguments.empty()) {
        throw StartError{"the command line has no command"};
    }
    std::vector<std::string> next_words;
    const CommandDefinition *best = nullptr;
    for (const CommandDefinition &definition : command_definitions()) {
        bool matches = starts_with_words(arguments, definition);
        if (matches && (best == nullptr || definition.words.size() > best->words.size())) {
            best = &definition;
        }
        if (definition.words.size() > 1 && definition.words[0] == arguments[0] &&
            (!matches || definition.words.size() > 1)) {
            if (!matches) {
                next_words.push_back(definition.words[1]);
            }
        }
    }
    if (best != nullptr) {
        return *best;
    }
    if (!next_words.empty()) {
        throw StartError{arguments[0] + " needs one of the commands: " + choices_text(next_words)};
    }
    throw StartError{"the command is not known: " + arguments[0]};
}

// The definition whose words are exactly `words`. Throws StartError if there is none.
static const CommandDefinition &definition_of_words(const std::vector<std::string> &words) {
    const CommandDefinition &definition = definition_at_start(words);
    if (definition.words.size() != words.size()) {
        throw StartError{"help takes the words of one command, and no option"};
    }
    return definition;
}

// The definition of an option of `definition`, or nothing.
static std::optional<OptionDefinition> option_of(const CommandDefinition &definition,
                                                 const std::string &name) {
    for (const OptionDefinition &option : definition.options) {
        if (option.name == name) {
            return option;
        }
    }
    return std::nullopt;
}

// Reads the options of a command with OptionSource::LISTED. Each option has one value after
// it. Throws StartError for an option that is not known, an option with no value or with an
// empty value, a value that is not one of the choices, an option that is given too many
// times, and a REQUIRED option that is missing.
static ListedOptions read_listed_options(const CommandDefinition &definition,
                                         const std::vector<std::string> &arguments) {
    ListedOptions result;
    for (size_t i = 0; i < arguments.size(); i = i + 2) {
        const std::string &name = arguments[i];
        std::optional<OptionDefinition> option = option_of(definition, name);
        if (!option.has_value()) {
            throw StartError{"the option is not known: " + name + " (saml-glovebox " +
                             words_text(definition) + ")"};
        }
        if (i + 1 >= arguments.size()) {
            throw StartError{"the option has no value: " + name};
        }
        const std::string &value = arguments[i + 1];
        if (value.empty()) {
            throw StartError{name + " must not be empty"};
        }
        if (!option.value().choices.empty() && !is_choice(option.value().choices, value)) {
            throw StartError{name + " must be one of: " + choices_text(option.value().choices)};
        }
        if (option.value().count != OptionCount::REPEATED && result.contains(name)) {
            throw StartError{"the option is given two times: " + name};
        }
        result[name].push_back(value);
    }
    for (const OptionDefinition &option : definition.options) {
        if (option.count == OptionCount::REQUIRED && !result.contains(option.name)) {
            throw StartError{option.name + " is necessary (saml-glovebox " +
                             words_text(definition) + ")"};
        }
    }
    return result;
}

// The value of an option that read_listed_options found: a REQUIRED option, or an OPTIONAL
// option that `options` has.
static std::string one_value(const ListedOptions &options, const std::string &name) {
    return options.at(name)[0];
}

// The latest validUntil: 366 days after the present time.
static const int64_t MAX_VALID_UNTIL_SECONDS = int64_t{366} * 86400;

// An absolute UTC time with whole seconds from the option `name`, in seconds since 1970.
static int64_t time_option(const std::string &text, std::string_view name) {
    const std::string name_text(name);
    if (text.size() != 20 || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
        text[13] != ':' || text[16] != ':' || text[19] != 'Z') {
        throw StartError{name_text +
                         " must be an absolute UTC time, for example 2030-01-01T00:00:00Z"};
    }
    if (text[17] == '6' && text[18] == '0') {
        throw StartError{name_text + " must not have a leap second"};
    }
    std::optional<int64_t> seconds = parse_utc_time(text);
    if (!seconds.has_value()) {
        throw StartError{name_text + " is not a correct UTC time"};
    }
    return seconds.value();
}

// The time of --valid-until, in seconds since 1970 (UTC). Throws StartError if it is not an
// absolute UTC time with no leap second, in the future and at most 366 days ahead.
static int64_t valid_until_seconds(const std::string &text, int64_t now) {
    int64_t seconds = time_option(text, "--valid-until");
    if (seconds <= now) {
        throw StartError{"--valid-until must be in the future"};
    }
    if (seconds > now + MAX_VALID_UNTIL_SECONDS) {
        throw StartError{
            "--valid-until must be at most 366 days after the present time, or after --now"};
    }
    return seconds;
}

// The MigrationsFormat of the option --format. No option: SQL.
static MigrationsFormat migrations_format(const ListedOptions &options) {
    if (!options.contains("--format")) {
        return MigrationsFormat::SQL;
    }
    std::string word = one_value(options, "--format");
    if (word == "sql") {
        return MigrationsFormat::SQL;
    }
    if (word == "json") {
        return MigrationsFormat::JSON;
    }
    throw std::logic_error("the parser accepted a --format that is not known: " + word);
}

// The SchemaName of a word that read_argument accepted.
static SchemaName schema_name_from_text(const std::string &text) {
    for (SchemaName name : schema_names()) {
        if (schema_name_text(name) == text) {
            return name;
        }
    }
    throw std::logic_error("the parser accepted a schema name that is not known: " + text);
}

// Removes the argument of `definition` from the start of `arguments` and returns it. Throws
// StartError if it is missing or is not one of the choices.
static std::string read_argument(const CommandDefinition &definition,
                                 std::vector<std::string> &arguments) {
    if (arguments.empty() || arguments[0].starts_with("--")) {
        throw StartError{"saml-glovebox " + words_text(definition) + " needs " +
                         definition.argument + ": " + choices_text(definition.argument_choices)};
    }
    std::string argument = arguments[0];
    if (!is_choice(definition.argument_choices, argument)) {
        throw StartError{definition.argument + " of saml-glovebox " + words_text(definition) +
                         " must be one of: " + choices_text(definition.argument_choices)};
    }
    arguments.erase(arguments.begin());
    return argument;
}

Command parse_command(const std::vector<std::string> &arguments) {
    const CommandDefinition &definition = definition_at_start(arguments);
    std::vector<std::string> rest(
        arguments.begin() + static_cast<std::ptrdiff_t>(definition.words.size()), arguments.end());
    if (rest.size() == 1 && rest[0] == "--help") {
        return PrintHelp{.command = definition.name};
    }

    if (definition.settings_mode.has_value()) {
        return ModeRun{
            .name = definition.name,
            .mode = definition.settings_mode.value(),
            .action = definition.action,
            .options = read_start_options(definition.settings_mode.value(), rest),
        };
    }
    switch (definition.name) {
    case CommandName::SP_SIGN_METADATA:
    case CommandName::IDP_SIGN_METADATA: {
        ListedOptions options = read_listed_options(definition, rest);
        int64_t now = options.contains("--now") ? time_option(one_value(options, "--now"), "--now")
                                                : now_seconds();
        std::string certificates_dir;
        if (options.contains("--certificates-dir")) {
            certificates_dir = one_value(options, "--certificates-dir");
        }
        return ModeSignMetadata{
            .name = definition.name,
            .mode = definition.name == CommandName::SP_SIGN_METADATA ? Mode::SP : Mode::IDP,
            .descriptor = one_value(options, "--descriptor"),
            .certificates_dir = certificates_dir,
            .key = one_value(options, "--signing-key"),
            .valid_until = valid_until_seconds(one_value(options, "--valid-until"), now),
            .now = now,
        };
    }
    case PrintSchema::name: {
        SchemaName schema = schema_name_from_text(read_argument(definition, rest));
        read_listed_options(definition, rest);
        return PrintSchema{.schema = schema};
    }
    case PrintMigrations::name:
        return PrintMigrations{.format = migrations_format(read_listed_options(definition, rest))};
    case PrintSqlSchemaVersion::name:
        read_listed_options(definition, rest);
        return PrintSqlSchemaVersion{};
    case PrintVersion::name:
        read_listed_options(definition, rest);
        return PrintVersion{};
    case PrintHelp::name:
        if (rest.empty()) {
            return PrintHelp{.command = std::nullopt};
        }
        return PrintHelp{.command = definition_of_words(rest).name};
    // The commands with settings returned above.
    case CommandName::SP_JSONRPC:
    case CommandName::SP_CHECK:
    case CommandName::SP_SELF_TEST:
    case CommandName::IDP_JSONRPC:
    case CommandName::IDP_CHECK:
    case CommandName::IDP_SELF_TEST:
    case CommandName::PEERS_JSONRPC:
    case CommandName::PEERS_CHECK:
    case CommandName::FEED_JSONRPC:
    case CommandName::FEED_CHECK:
    case CommandName::PUBLISH_JSONRPC:
    case CommandName::PUBLISH_CHECK:
    case CommandName::PUBLISH_SELF_TEST:
        break;
    }
    throw std::logic_error("a CommandName with no parser");
}

// ---- The help ----

// The usage line of a command, after "saml-glovebox ".
static std::string usage_text(const CommandDefinition &definition) {
    std::string text = words_text(definition);
    if (!definition.argument.empty()) {
        text += " " + definition.argument;
    }
    if (definition.settings_mode.has_value()) {
        std::string required = required_settings_usage(definition.settings_mode.value());
        if (!required.empty()) {
            text += " " + required;
        }
        text += " [OPTION VALUE ...]";
    }
    for (const OptionDefinition &option : definition.options) {
        const std::string value = option.value.empty() ? "" : " " + option.value;
        switch (option.count) {
        case OptionCount::REQUIRED:
            text += " " + option.name + value;
            break;
        case OptionCount::OPTIONAL:
            text += " [" + option.name + value + "]";
            break;
        case OptionCount::REPEATED:
            text += " [" + option.name + value + " ...]";
            break;
        }
    }
    return text;
}

// The description and the listed options of a command.
static std::string details_text(const CommandDefinition &definition) {
    std::string text = "saml-glovebox " + words_text(definition);
    if (!definition.argument_choices.empty()) {
        text += " " + definition.argument + "\n    " + definition.argument + ": " +
                choices_text(definition.argument_choices);
    }
    text += "\n    ";
    for (char character : definition.description) {
        text += character;
        if (character == '\n') {
            text += "    ";
        }
    }
    text += "\n";
    for (const OptionDefinition &option : definition.options) {
        const std::string value = option.value.empty() ? "" : " " + option.value;
        text += "  " + option.name + value + "\n      " + option.description;
        if (!option.choices.empty()) {
            text += " One of: " + choices_text(option.choices) + ".";
        }
        text += "\n";
    }
    return text;
}

std::string help_text(std::optional<CommandName> command) {
    std::vector<CommandDefinition> shown;
    for (const CommandDefinition &definition : command_definitions()) {
        if (!command.has_value() || command.value() == definition.name) {
            shown.push_back(definition);
        }
    }

    std::string text =
        "saml-glovebox: contains all SAML, XML and cryptography risk in one executable\n\n";
    std::string prefix = "usage: ";
    for (const CommandDefinition &definition : shown) {
        text += prefix + "saml-glovebox " + usage_text(definition) + "\n";
        prefix = "       ";
    }
    // The options of the shown commands with settings: the settings of the one mode that the
    // shown commands have, so that the help of a mode names no option that its parser
    // refuses; or each setting with its modes, for the help of all commands.
    std::vector<Mode> modes;
    for (const CommandDefinition &definition : shown) {
        text += "\n" + details_text(definition);
        if (definition.settings_mode.has_value() &&
            !std::ranges::contains(modes, definition.settings_mode.value())) {
            modes.push_back(definition.settings_mode.value());
        }
    }
    if (modes.size() == 1) {
        text += "\nThe options of the " + std::string(mode_text(modes[0])) + " mode:\n" +
                settings_help_text(modes[0]);
    } else if (!modes.empty()) {
        text += "\nThe options of the commands with settings:\n" + settings_help_text(std::nullopt);
    }
    return text;
}
