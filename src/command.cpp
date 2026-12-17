#include "command.hpp"

#include <cstddef>
#include <map>
#include <stdexcept>

#include "publish_common.hpp"
#include "refusal.hpp"
#include "times.hpp"

const std::vector<SchemaName> &schema_names() {
    static const std::vector<SchemaName> names = {
        SchemaName::OPENRPC,         SchemaName::SETTINGS,         SchemaName::DESCRIPTOR,
        SchemaName::PUBLISH_REQUEST, SchemaName::METADATA_METHODS, SchemaName::PUBLISH_METHODS,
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
    case SchemaName::PUBLISH_REQUEST:
        return "publish-request";
    case SchemaName::METADATA_METHODS:
        return "metadata-methods";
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
            .name = "--key",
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

// The descriptions of the key-bearing mode subcommands.
static const char *mode_description(Mode mode, ModeAction action) {
    bool sp = mode == Mode::SP;
    switch (action) {
    case ModeAction::SERVE:
        return sp ? "The local service provider mode. Reads JSON-RPC 2.0 requests from\n"
                    "stdin, one for each line, and writes the responses to stdout. The\n"
                    "mode has only the methods of the sp allowlist."
                  : "The local identity provider mode. Reads JSON-RPC 2.0 requests from\n"
                    "stdin, one for each line, and writes the responses to stdout. The\n"
                    "mode has only the methods of the idp allowlist.";
    case ModeAction::CHECK:
        return sp ? "Checks the sp context, the descriptor, the keys and the settings and\n"
                    "stops. It reads no request."
                  : "Checks the idp context, the descriptor, the keys and the settings and\n"
                    "stops. It reads no request.";
    case ModeAction::SELF_TEST:
        return sp ? "Checks the sp context and runs the known-answer signature test, then\n"
                    "stops. It reads no request."
                  : "Checks the idp context and runs the known-answer signature test, then\n"
                    "stops. It reads no request.";
    }
    return "";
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
            .name = CommandName::SP_JSONRPC,
            .words = {"sp", "jsonrpc"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::SETTINGS,
            .options = {},
            .description = mode_description(Mode::SP, ModeAction::SERVE),
        },
        {
            .name = CommandName::SP_CHECK,
            .words = {"sp", "check"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::SETTINGS,
            .options = {},
            .description = mode_description(Mode::SP, ModeAction::CHECK),
        },
        {
            .name = CommandName::SP_SELF_TEST,
            .words = {"sp", "self-test"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::SETTINGS,
            .options = {},
            .description = mode_description(Mode::SP, ModeAction::SELF_TEST),
        },
        {
            .name = CommandName::SP_SIGN_METADATA,
            .words = {"sp", "sign-metadata"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::LISTED,
            .options = sign_metadata_options(),
            .description = "Reads the sp descriptor, checks it with the rules of each profile\n"
                           "of conforms_to, writes its md:EntityDescriptor with validUntil,\n"
                           "signs the root, checks the result and writes the XML to stdout.\n"
                           "The key and conforms_to give the signature method. It reads no\n"
                           "settings.",
        },
        {
            .name = CommandName::IDP_JSONRPC,
            .words = {"idp", "jsonrpc"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::SETTINGS,
            .options = {},
            .description = mode_description(Mode::IDP, ModeAction::SERVE),
        },
        {
            .name = CommandName::IDP_CHECK,
            .words = {"idp", "check"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::SETTINGS,
            .options = {},
            .description = mode_description(Mode::IDP, ModeAction::CHECK),
        },
        {
            .name = CommandName::IDP_SELF_TEST,
            .words = {"idp", "self-test"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::SETTINGS,
            .options = {},
            .description = mode_description(Mode::IDP, ModeAction::SELF_TEST),
        },
        {
            .name = CommandName::IDP_SIGN_METADATA,
            .words = {"idp", "sign-metadata"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::LISTED,
            .options = sign_metadata_options(),
            .description = "Reads the idp descriptor, checks it with the rules of each profile\n"
                           "of conforms_to, writes its md:EntityDescriptor with validUntil,\n"
                           "signs the root, checks the result and writes the XML to stdout.\n"
                           "The key and conforms_to give the signature method. It reads no\n"
                           "settings.",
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
                "the settings file, descriptor is the descriptor file, publish-request is\n"
                "the request of feed verify and publish, metadata-methods has the\n"
                "parameters of feed.verify and publish-methods has the parameters of\n"
                "descriptor.sign.",
        },
        {
            .name = CommandName::FEED_VERIFY,
            .words = {"feed", "verify"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::LISTED,
            .options =
                {
                    {
                        .name = "--request",
                        .value = "FILE",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The request (schema publish-request).",
                    },
                    {
                        .name = "--url",
                        .value = "URL",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The URL of a source of the request.",
                    },
                    {
                        .name = "--body",
                        .value = "FILE",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The downloaded body of the source.",
                    },
                    {
                        .name = "--verified",
                        .value = "DIR",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The directory of the verified bodies.",
                    },
                    {
                        .name = "--now",
                        .value = "TIME",
                        .count = OptionCount::OPTIONAL,
                        .choices = {},
                        .description = "The present time as an absolute UTC time. Default: the\n"
                                       "      system clock.",
                    },
                },
            .description = "Stage A of the publication: verifies one body of one feed and writes\n"
                           "the result to the directory of the verified bodies.",
        },
        {
            .name = CommandName::PUBLISH,
            .words = {"publish"},
            .argument = "",
            .argument_choices = {},
            .source = OptionSource::LISTED,
            .options =
                {
                    {
                        .name = "--request",
                        .value = "FILE",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The request (schema publish-request).",
                    },
                    {
                        .name = "--downloads",
                        .value = "DIR",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The directory of the downloaded bodies.",
                    },
                    {
                        .name = "--verified",
                        .value = "DIR",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The directory of the verified bodies.",
                    },
                    {
                        .name = "--now",
                        .value = "TIME",
                        .count = OptionCount::OPTIONAL,
                        .choices = {},
                        .description = "The present time as an absolute UTC time. Default: the\n"
                                       "      system clock.",
                    },
                    {
                        .name = "--key",
                        .value = "FILE",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The PEM private key of the publisher.",
                    },
                    {
                        .name = "--certificate",
                        .value = "FILE",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The certificate of the publisher key.",
                    },
                    {
                        .name = "--out",
                        .value = "DIR",
                        .count = OptionCount::REQUIRED,
                        .choices = {},
                        .description = "The output directory.",
                    },
                    {
                        .name = "--channel",
                        .value = "NAME",
                        .count = OptionCount::REPEATED,
                        .choices = {},
                        .description = "A channel of the request to publish. None: each channel.",
                    },
                },
            .description = "Stage B of the publication: the signed descriptors and the manifest\n"
                           "of each channel, from verified bodies only.",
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
static int64_t time_option(const std::string &text, const std::string &name) {
    if (text.size() != 20 || text[4] != '-' || text[7] != '-' || text[10] != 'T' ||
        text[13] != ':' || text[16] != ':' || text[19] != 'Z') {
        throw StartError{name + " must be an absolute UTC time, for example 2030-01-01T00:00:00Z"};
    }
    if (text[17] == '6' && text[18] == '0') {
        throw StartError{name + " must not have a leap second"};
    }
    std::optional<int64_t> seconds = parse_utc_time(text);
    if (!seconds.has_value()) {
        throw StartError{name + " is not a correct UTC time"};
    }
    return seconds.value();
}

// The --now of a command, or the system clock.
static int64_t now_option(const ListedOptions &options) {
    if (!options.contains("--now")) {
        return now_seconds();
    }
    return time_option(one_value(options, "--now"), "--now");
}

// The --now of a command as a system time.
static std::chrono::sys_seconds run_time(const ListedOptions &options) {
    return std::chrono::sys_seconds(std::chrono::seconds(now_option(options)));
}

// The time of --valid-until, in seconds since 1970 (UTC). Throws StartError if it is not an
// absolute UTC time with no leap second, in the future and at most 366 days ahead.
static int64_t valid_until_seconds(const std::string &text, int64_t now) {
    int64_t seconds = time_option(text, "--valid-until");
    if (seconds <= now) {
        throw StartError{"--valid-until must be in the future"};
    }
    if (seconds > now + MAX_VALID_UNTIL_SECONDS) {
        throw StartError{"--valid-until must be at most 366 days after the start"};
    }
    return seconds;
}

// The values of a REPEATED option: empty if `options` does not have it.
static std::vector<std::string> all_values(const ListedOptions &options, const std::string &name) {
    if (!options.contains(name)) {
        return {};
    }
    return options.at(name);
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

    switch (definition.name) {
    case CommandName::SP_JSONRPC:
    case CommandName::SP_CHECK:
    case CommandName::SP_SELF_TEST:
    case CommandName::IDP_JSONRPC:
    case CommandName::IDP_CHECK:
    case CommandName::IDP_SELF_TEST: {
        bool sp = definition.name == CommandName::SP_JSONRPC ||
                  definition.name == CommandName::SP_CHECK ||
                  definition.name == CommandName::SP_SELF_TEST;
        ModeAction action = ModeAction::SERVE;
        if (definition.name == CommandName::SP_CHECK || definition.name == CommandName::IDP_CHECK) {
            action = ModeAction::CHECK;
        } else if (definition.name == CommandName::SP_SELF_TEST ||
                   definition.name == CommandName::IDP_SELF_TEST) {
            action = ModeAction::SELF_TEST;
        }
        return ModeRun{
            .name = definition.name,
            .mode = sp ? Mode::SP : Mode::IDP,
            .action = action,
            .settings = read_settings(rest),
        };
    }
    case CommandName::SP_SIGN_METADATA:
    case CommandName::IDP_SIGN_METADATA: {
        ListedOptions options = read_listed_options(definition, rest);
        int64_t now = now_option(options);
        return ModeSignMetadata{
            .name = definition.name,
            .mode = definition.name == CommandName::SP_SIGN_METADATA ? Mode::SP : Mode::IDP,
            .descriptor = one_value(options, "--descriptor"),
            .key = one_value(options, "--key"),
            .valid_until = valid_until_seconds(one_value(options, "--valid-until"), now),
            .now = now,
        };
    }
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
    case FeedVerify::name: {
        ListedOptions options = read_listed_options(definition, rest);
        return FeedVerify{
            .request = one_value(options, "--request"),
            .url = one_value(options, "--url"),
            .body = one_value(options, "--body"),
            .verified = one_value(options, "--verified"),
            .now = run_time(options),
        };
    }
    case Publish::name: {
        ListedOptions options = read_listed_options(definition, rest);
        return Publish{
            .request = one_value(options, "--request"),
            .downloads = one_value(options, "--downloads"),
            .verified = one_value(options, "--verified"),
            .key = one_value(options, "--key"),
            .certificate = one_value(options, "--certificate"),
            .out = one_value(options, "--out"),
            .channels = all_values(options, "--channel"),
            .now = run_time(options),
        };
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
