// saml-glovebox, the SAML to JSON Adapter: all the XML work of SAML behind JSON-RPC on stdin and
// stdout.
// SPECIFICATION.md describes the program. This file has the command line and the request
// loop.
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <exception>
#include <string>
#include <vector>

#include "embedded.hpp"
#include "libraries.hpp"
#include "limits.hpp"
#include "log.hpp"
#include "process.hpp"
#include "refusal.hpp"
#include "rpc/dispatch.hpp"
#include "rpc/rpc.hpp"
#include "rpc/transport.hpp"
#include "selftest.hpp"
#include "settings.hpp"
#include "version.hpp"
#include "watchdog.hpp"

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

// Reads requests from stdin and writes responses to stdout, to the end of stdin, or to the
// response of the last request of the setting process.max_requests. Returns the exit
// status.
static int32_t serve() {
    int64_t request_ms = process_state().settings.request_ms;
    int64_t max_requests = process_state().settings.max_requests;
    // Each line that got a response counts: also a line that is too long, or that is not
    // JSON.
    int64_t requests = 0;
    rpc::load_schema();
    watchdog_start();
    log_start(request_ms, metadata_trust_text(process_state().settings.metadata_trust),
              process_state().metadata_trust.size());

    rpc::LineReader reader;
    std::string line;
    for (;;) {
        rpc::LineStatus status = rpc::read_line(reader, line);
        if (status == rpc::LINE_STATUS_ERROR) {
            log_stop("stdin error");
            return 1;
        }
        if (status == rpc::LINE_STATUS_END) {
            log_stop("end of stdin");
            return 0;
        }

        // The time of the request starts here: the line is read. The response write and
        // the request log are part of the request, so a blocked pipe stops the process
        // at the deadline instead of waiting with no end.
        std::chrono::steady_clock::time_point start = std::chrono::steady_clock::now();
        watchdog_begin(request_ms);
        rpc::Handled handled;
        if (status == rpc::LINE_STATUS_TOO_LONG) {
            handled = rpc::handle_too_long_line();
        } else {
            handled = rpc::handle_line(line);
        }
        std::chrono::steady_clock::duration duration = std::chrono::steady_clock::now() - start;
        int64_t milliseconds =
            std::chrono::duration_cast<std::chrono::milliseconds>(duration).count();

        if (!rpc::write_line(handled.response)) {
            watchdog_end();
            log_stop("stdout is closed");
            return 1;
        }
        log_request(handled.id, handled.method, handled.code, milliseconds);

        // The process stops after the write of the last response, and does not read the
        // next line: a request after it gets no response from this process.
        requests = requests + 1;
        if (max_requests > 0 && requests >= max_requests) {
            log_max_requests(requests);
            watchdog_end();
            return 0;
        }
        watchdog_end();
    }
}

// Does the work of the command line. Returns the exit status.
static int32_t run(std::vector<std::string> options) {
    // The commands that do no SAML work: one option, and no other option with it.
    if (options.size() == 1 && options[0] == "--help") {
        return print(help_text());
    }
    if (options.size() == 1 && options[0] == "--schema") {
        return print(rpc::schema_text());
    }
    if (options.size() == 1 && options[0] == "--settings-schema") {
        return print(settings_schema_text());
    }
    if (options.size() == 1 && options[0] == "--descriptor-schema") {
        return print(std::string(descriptor_schema_bytes()));
    }

    start_libraries();
    if (options.size() == 1 && options[0] == "--version") {
        return print(version_text());
    }

    // --check and --self-test can be at each place between the other options.
    bool check_only = false;
    bool self_test = false;
    for (size_t i = 0; i < options.size();) {
        if (options[i] == "--check") {
            check_only = true;
            options.erase(options.begin() + static_cast<int64_t>(i));
            continue;
        }
        if (options[i] == "--self-test") {
            self_test = true;
            options.erase(options.begin() + static_cast<int64_t>(i));
            continue;
        }
        i = i + 1;
    }

    start_process(options);
    if (check_only || self_test) {
        if (self_test) {
            run_self_test();
        }
        if (check_only) {
            return print("saml-glovebox: the settings, the descriptor and the keys are correct\n");
        }
        return print("saml-glovebox: the self-test passed\n");
    }
    return serve();
}

int main(int argc, char **argv) {
    // A closed stdout or stderr is an EPIPE that write_line/write_log can report. The
    // default SIGPIPE would stop the process by signal before those checks run.
    std::signal(SIGPIPE, SIG_IGN);
    try {
        // argv[0] is the name of the program. The options start at argv[1].
        std::vector<std::string> options;
        for (int32_t i = 1; i < argc; i++) {
            options.push_back(argv[i]);
        }
        return run(options);
    } catch (const StartError &error) {
        std::fprintf(stderr, "saml-glovebox: %s\n", error.message.c_str());
        std::fputs("saml-glovebox: --help gives the options\n", stderr);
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
