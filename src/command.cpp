#include "command.hpp"

#include <cstddef>
#include <map>
#include <stdexcept>

#include "refusal.hpp"

const std::vector<SchemaName> &schema_names() {
    static const std::vector<SchemaName> names = {
        SchemaName::OPENRPC,
        SchemaName::SETTINGS,
        SchemaName::DESCRIPTOR,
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

const std::vector<CommandDefinition> &command_definitions() {
    static const std::vector<CommandDefinition> definitions = {
        {
            .name = CommandName::JSONRPC_SERVE,
            .words = {"jsonrpc", "serve"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::SETTINGS,
            .options = {},
            .description = "Reads JSON-RPC 2.0 requests from stdin, one for each line, and writes\n"
                           "the responses to stdout.",
        },
        {
            .name = CommandName::JSONRPC_CHECK,
            .words = {"jsonrpc", "check"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::SETTINGS,
            .options = {},
            .description =
                "Does the start of jsonrpc serve: examines the settings, the descriptor\n"
                "and the keys, and stops.",
        },
        {
            .name = CommandName::JSONRPC_SELF_TEST,
            .words = {"jsonrpc", "self-test"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::SETTINGS,
            .options = {},
            .description = "Does the start of jsonrpc serve, verifies a fixed signature and signs\n"
                           "one message with the local key, and stops.",
        },
        {
            .name = CommandName::SCHEMA,
            .words = {"schema"},
            .argument = "NAME",
            .argument_choices = schema_name_texts(),
            .source = OptionSource::LISTED,
            .options = {},
            .description =
                "Writes a JSON Schema that the executable has: openrpc is the interface\n"
                "of jsonrpc serve (the method rpc.discover gives it too), settings is\n"
                "the settings file and descriptor is the descriptor file.",
        },
        {
            .name = CommandName::SQL_MIGRATIONS,
            .words = {"sql", "migrations"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::LISTED,
            .options =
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
            .description = "Writes the SQL that the gate installs. The process never runs SQL.",
        },
        {
            .name = CommandName::SQL_SCHEMA_VERSION,
            .words = {"sql", "schema-version"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::LISTED,
            .options = {},
            .description = "Writes the version of the embedded SQL schema.",
        },
        {
            .name = CommandName::VERSION,
            .words = {"version"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::LISTED,
            .options = {},
            .description = "Writes the version of the executable and of each library.",
        },
        {
            .name = CommandName::HELP,
            .words = {"help"},
            // The words of a command: parse_command reads them itself.
            .argument = "[COMMAND]",
            .argument_choices = {},
            .source = OptionSource::LISTED,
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

// The command words of a definition as one text: "jsonrpc serve".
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
    for (const CommandDefinition &definition : command_definitions()) {
        if (starts_with_words(arguments, definition)) {
            return definition;
        }
        if (definition.words.size() > 1 && definition.words[0] == arguments[0]) {
            next_words.push_back(definition.words[1]);
        }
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
            throw StartError{option.name + " is necessary (saml-glovebox " + words_text(definition) + ")"};
        }
    }
    return result;
}

// The MigrationsFormat of the option --format. No option: SQL.
static MigrationsFormat migrations_format(const ListedOptions &options) {
    if (!options.contains("--format")) {
        return MigrationsFormat::SQL;
    }
    const std::string &word = options.at("--format")[0];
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
        throw StartError{"saml-glovebox " + words_text(definition) + " needs " + definition.argument +
                         ": " + choices_text(definition.argument_choices)};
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

    switch (definition.name) {
    case JsonrpcServe::name:
        return JsonrpcServe{.settings = read_settings(rest)};
    case JsonrpcCheck::name:
        return JsonrpcCheck{.settings = read_settings(rest)};
    case JsonrpcSelfTest::name:
        return JsonrpcSelfTest{.settings = read_settings(rest)};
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
    switch (definition.source) {
    case OptionSource::SETTINGS:
        text += " --descriptor FILE --key FILE [OPTION VALUE ...]";
        break;
    case OptionSource::LISTED:
        break;
    }
    for (const OptionDefinition &option : definition.options) {
        switch (option.count) {
        case OptionCount::REQUIRED:
            text += " " + option.name + " " + option.value;
            break;
        case OptionCount::OPTIONAL:
            text += " [" + option.name + " " + option.value + "]";
            break;
        case OptionCount::REPEATED:
            text += " [" + option.name + " " + option.value + " ...]";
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
        text += "  " + option.name + " " + option.value + "\n      " + option.description;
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

    std::string text = "saml-glovebox: SAML to JSON Adapter\n\n";
    std::string prefix = "usage: ";
    for (const CommandDefinition &definition : shown) {
        text += prefix + "saml-glovebox " + usage_text(definition) + "\n";
        prefix = "       ";
    }
    bool has_settings = false;
    for (const CommandDefinition &definition : shown) {
        text += "\n" + details_text(definition);
        switch (definition.source) {
        case OptionSource::SETTINGS:
            has_settings = true;
            break;
        case OptionSource::LISTED:
            break;
        }
    }
    if (has_settings) {
        text += "\nThe options of the jsonrpc commands:\n" + settings_help_text();
    }
    return text;
}
