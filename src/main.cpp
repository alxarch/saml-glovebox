// saml-glovebox: all the XML work of SAML behind JSON-RPC on stdin and
// stdout.
// SPECIFICATION.md describes the program. This file runs the command of the command line
// (command.hpp), and has the request loop of the jsonrpc subcommand.
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <filesystem>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

#include "command.hpp"
#include "embedded.hpp"
#include "libraries.hpp"
#include "limits.hpp"
#include "log.hpp"
#include "memory_protection.hpp"
#include "metadata_command.hpp"
#include "migrations.hpp"
#include "process.hpp"
#include "refusal.hpp"
#include "rpc/dispatch.hpp"
#include "rpc/rpc.hpp"
#include "rpc/transport.hpp"
#include "sandbox.hpp"
#include "selftest.hpp"
#include "settings.hpp"
#include "version.hpp"

// The exit status for an error at start: a setting, the descriptor or a key is not correct.
static const int32_t EXIT_START_ERROR = 2;

// Writes text to stdout. Returns the exit status.
static int32_t print(const std::string &text) {
    size_t written = std::fwrite(text.data(), 1, text.size(), stdout);
    if (written != text.size()) {
        return 1;
    }
    if (std::fflush(stdout) != 0) {
        return 1;
    }
    return 0;
}

// The text of --version: the executable and each library, one for each line.
static std::string version_text() {
    std::string text = std::string("saml-glovebox ") + saml_glovebox_version() + "\n";
    for (const Library &library : library_versions()) {
        text += library.name + " " + library.version + "\n";
    }
    return text;
}

// One `weak_setting` log line if the mode uses the setting `path` and `value` is weaker
// than the default of the settings table: a larger number, or 0 where 0 is "no limit".
static void log_weak_setting(Mode mode, const std::string &path, int64_t value,
                             bool zero_is_no_limit) {
    if (!mode_uses_setting(mode, path)) {
        return;
    }
    for (const SettingDefinition &definition : setting_definitions()) {
        if (definition.path != path) {
            continue;
        }
        const int64_t usual = std::stoll(definition.default_value);
        const bool no_limit = zero_is_no_limit && value == 0;
        if (no_limit || value > usual) {
            log_event("warning", "weak_setting",
                      {
                          {.name = "setting", .text = path},
                          {.name = "value", .number = value},
                          {.name = "default", .number = usual},
                      });
        }
        return;
    }
    throw std::logic_error("no setting " + path);
}

// The settings that make a check weaker than its default. The process starts with them:
// the log says so, because process.describe is the only other place that shows them.
static void log_weak_settings(Mode mode) {
    const Settings &settings = process_state().settings;
    log_weak_setting(mode, "metadata.max_age_seconds", settings.metadata_max_age_seconds, true);
    log_weak_setting(mode, "checks.clock_skew_seconds", settings.clock_skew_seconds, false);
    log_weak_setting(mode, "checks.max_message_age_seconds", settings.max_message_age_seconds,
                     false);
}

// Reads requests from stdin and writes responses to stdout, to the end of stdin, or to the
// response of the last request of the setting process.max_requests. Returns the exit
// status.
static int32_t serve(Mode mode) {
    int64_t max_requests = process_state().settings.max_requests;
    // Each line that got a response counts: also a line that is too long, or that is not
    // JSON.
    int64_t requests = 0;
    rpc::load_schema();
    // The start is done: the descriptor, the keys, the settings and the schema are read.
    // From here the process reads lines that an attacker can write.
    const SandboxLevel sandbox = process_state().settings.sandbox;
    if (sandbox == SandboxLevel::FULL) {
        const ProcessState &state = process_state();
        // The files first: the filter refuses the system calls of Landlock.
        restrict_files({
            .read = {state.metadata_directory.value, state.feed_input_directory.value},
            .write = {state.store_directory.value},
        });
    }
    if (sandbox != SandboxLevel::OFF) {
        restrict_system_calls(mode);
    }
    // The modes `feed` and `publish` read no peer metadata, so they have no trust to report.
    std::optional<std::string_view> trust;
    if (mode != Mode::FEED && mode != Mode::PUBLISH) {
        trust = metadata_trust_text(process_state().settings.metadata_trust);
    }
    log_start(process_state().settings.file_sha256, trust, process_state().metadata_trust.size());
    log_weak_settings(mode);

    rpc::LineReader reader;
    std::string line;
    for (;;) {
        rpc::LineStatus status = rpc::read_line(reader, line);
        if (status == rpc::LINE_STATUS_ERROR) {
            log_stop("info", "stdin error");
            return 1;
        }
        if (status == rpc::LINE_STATUS_END) {
            log_stop("info", "end of stdin");
            return 0;
        }
        if (status == rpc::LINE_STATUS_CUT) {
            // The bytes can be a request that was cut. It is not done, and the caller must
            // not read the status of a clean end.
            log_stop("warning", "incomplete request");
            return 1;
        }

        // The time of the request for its log line starts here: the line is read.
        std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
        rpc::Handled handled;
        if (status == rpc::LINE_STATUS_TOO_LONG) {
            handled = rpc::handle_too_long_line();
        } else {
            handled = rpc::handle_line(line, mode);
        }
        std::chrono::steady_clock::duration duration = std::chrono::steady_clock::now() - start;
        int64_t milliseconds =
            std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();

        if (!rpc::write_line(handled.response)) {
            log_stop("info", "stdout is closed");
            return 1;
        }
        log_request(handled.id, handled.method, handled.code, milliseconds);

        // The process stops after the write of the last response, and does not read the
        // next line: a request after it gets no response from this process.
        requests = requests + 1;
        if (max_requests > 0 && requests >= max_requests) {
            log_max_requests(requests);
            return 0;
        }
    }
}

// The bytes of a JSON Schema of the executable.
static std::string schema_text(SchemaName name) {
    switch (name) {
    case SchemaName::OPENRPC:
        return rpc::schema_text();
    case SchemaName::SETTINGS:
        return settings_schema_text();
    case SchemaName::DESCRIPTOR:
        return std::string(descriptor_schema_bytes());
    case SchemaName::ENTITY:
        return std::string(entity_schema_bytes());
    case SchemaName::FEED_METHODS:
        return std::string(feed_methods_schema_bytes());
    case SchemaName::PUBLISH_METHODS:
        return std::string(publish_methods_schema_bytes());
    }
    throw std::logic_error("a SchemaName with no schema");
}

// The migrations that the gate installs, in the form that `saml-glovebox sql migrations` names.
static std::string migrations_output(MigrationsFormat format) {
    switch (format) {
    case MigrationsFormat::SQL:
        return migrations_text();
    case MigrationsFormat::JSON:
        return migrations_json();
    }
    throw std::logic_error("a MigrationsFormat with no output");
}

// The line of the check subcommand of a mode.
static std::string check_text(Mode mode) {
    switch (mode) {
    case Mode::SP:
    case Mode::IDP:
        return "saml-glovebox: the settings, the descriptor and the keys are correct\n";
    case Mode::PEERS:
        return "saml-glovebox: the peers settings and the metadata folder are correct\n";
    case Mode::FEED:
        return "saml-glovebox: the feed sources, the input folder and the store are correct\n";
    case Mode::PUBLISH:
        return "saml-glovebox: the publisher key and certificate, the store and the publisher "
               "policy are correct\n";
    }
    return "";
}

// Starts a role mode and does its action. Only the modes with a private key protect the
// memory of the process.
static int32_t run_mode(Mode mode, const StartOptions &options, ModeAction action) {
    if (mode != Mode::PEERS && mode != Mode::FEED) {
        protect_memory();
    }
    // The restrictions of the start, from the command line alone: before the process
    // opens the settings file, starts the libraries, or reads the descriptor or a key
    // file. serve() adds the restrictions of the requests.
    if (options.sandbox == SandboxLevel::FULL) {
        restrict_start_files(options, mode);
    }
    if (options.sandbox != SandboxLevel::OFF) {
        restrict_system_calls_of_start(mode);
    }
    const Settings settings = read_settings(mode, options);
    start_libraries();
    start_process(settings, mode);
    switch (action) {
    case ModeAction::SERVE:
        return serve(mode);
    case ModeAction::CHECK:
        return print(check_text(mode));
    case ModeAction::SELF_TEST:
        if (mode == Mode::PUBLISH) {
            run_publisher_self_test();
        } else {
            run_self_test();
        }
        return print("saml-glovebox: the self-test passed\n");
    }
    throw std::logic_error("a ModeAction with no work");
}

// Does the work of the command line. Returns the exit status. Each command starts only the
// parts that it uses: the help, the schemas and the SQL start no library. A command that reads
// a private key calls protect_memory first.
static int32_t run(const std::vector<std::string> &arguments) {
    Command command = parse_command(arguments);
    switch (name_of(command)) {
    case PrintHelp::name:
        return print(help_text(std::get<PrintHelp>(command).command));
    case PrintSchema::name:
        return print(schema_text(std::get<PrintSchema>(command).schema));
    case PrintVersion::name:
        start_libraries();
        return print(version_text());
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
    case CommandName::PUBLISH_SELF_TEST: {
        const ModeRun &mode = std::get<ModeRun>(command);
        return run_mode(mode.mode, mode.options, mode.action);
    }
    case CommandName::SP_SIGN_METADATA:
    case CommandName::IDP_SIGN_METADATA:
        protect_memory();
        start_libraries();
        return run_sign_metadata(std::get<ModeSignMetadata>(command));
    case PrintMigrations::name:
        return print(migrations_output(std::get<PrintMigrations>(command).format));
    case PrintSqlSchemaVersion::name:
        return print(std::to_string(sql_schema_version()) + "\n");
    }
    throw std::logic_error("a CommandName with no work");
}

int main(int argc, char **argv) {
    // A closed stdout or stderr is an EPIPE that write_line/write_log can report. The
    // default SIGPIPE would stop the process by signal before those checks run.
    std::signal(SIGPIPE, SIG_IGN);
    try {
        // argv[0] is the name of the program. The options start at argv[1].
        std::vector<std::string> arguments;
        for (int32_t i = 1; i < argc; i++) {
            arguments.push_back(argv[i]);
        }
        return run(arguments);
    } catch (const StartError &error) {
        std::fprintf(stderr, "saml-glovebox: %s\n", error.message.c_str());
        std::fputs("saml-glovebox: saml-glovebox help gives the commands and their options\n",
                   stderr);
        return EXIT_START_ERROR;
    } catch (const Refusal &refusal) {
        std::fprintf(stderr, "saml-glovebox: %s\n", refusal.message.c_str());
        return 1;
    } catch (const std::exception &error) {
        std::fprintf(stderr, "saml-glovebox: %s\n", error.what());
        return EXIT_UNEXPECTED;
    } catch (...) {
        std::fputs("saml-glovebox: an error of a type that is not known\n", stderr);
        return EXIT_UNEXPECTED;
    }
}
