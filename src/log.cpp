#include "log.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>
#include <vector>

#include <unistd.h>

#include "version.hpp"
#include "json/log_lines.hpp"

// Text from a request (the ID, the method) can have this many bytes in a log line.
static const size_t MAX_LOG_TEXT_BYTES = 256;

// The present time in UTC, for example "2026-12-01T10:00:00Z".
static std::string utc_now() {
    std::time_t seconds = std::time(nullptr);
    std::tm parts = {};
    gmtime_r(&seconds, &parts);
    std::array<char, 32> text = {};
    std::strftime(text.data(), text.size(), "%Y-%m-%dT%H:%M:%SZ", &parts);
    return std::string(text.data());
}

// The head of a new log line.
static json::LogHead head(const char *level) {
    return json::LogHead{.time = utc_now(), .level = level};
}

// Text from a request, with MAX_LOG_TEXT_BYTES at most. It is a JSON string, so it cannot
// start a new log line.
static std::string request_text(const std::string &text) {
    return text.substr(0, MAX_LOG_TEXT_BYTES);
}

// Writes the JSON text of a line to stderr. "" writes nothing.
static void write_log(const std::string &text) {
    if (text.empty()) {
        return;
    }
    // Only the main thread writes log lines; a partial write must not lose the rest of
    // the line. A signal can stop a write and give EINTR.
    std::string line = text + "\n";
    size_t written = 0;
    while (written < line.size()) {
        ssize_t count = write(STDERR_FILENO, line.data() + written, line.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return;
        }
        written += static_cast<size_t>(count);
    }
}

void log_start(int64_t request_ms, std::string_view metadata_trust,
               size_t metadata_trust_certificates) {
    write_log(json::start_log_line(head("info"),
                                   {
                                       .version = saml_glovebox_version(),
                                       .request_ms = request_ms,
                                       .metadata_trust = std::string(metadata_trust),
                                       .metadata_trust_certificates = metadata_trust_certificates,
                                   }));
}

void log_request(const std::string &id, const std::string &method, int32_t code,
                 int64_t milliseconds) {
    const char *level = "info";
    if (code != 0) {
        level = "warning";
    }
    write_log(json::request_log_line(head(level), {
                                                      .id = request_text(id),
                                                      .method = request_text(method),
                                                      .code = code,
                                                      .ms = milliseconds,
                                                  }));
}

void log_stop(const std::string &cause) {
    write_log(json::stop_log_line(head("info"), {.cause = cause}));
}

void log_max_requests(int64_t requests) {
    write_log(json::max_requests_log_line(head("info"), {.requests = requests}));
}

void log_metadata_sign(const std::string &output, const std::string &sha256,
                       const std::vector<std::string> &conforms_to,
                       const std::string &valid_until) {
    write_log(json::metadata_sign_log_line(head("info"), {
                                                             .output = output,
                                                             .sha256 = sha256,
                                                             .conforms_to = conforms_to,
                                                             .valid_until = valid_until,
                                                         }));
}

void log_event(const char *level, const char *event, const std::vector<LogField> &fields) {
    std::vector<json::EventField> members;
    for (const LogField &field : fields) {
        members.push_back({
            .name = field.name,
            .text = request_text(field.text),
            .number = field.number,
        });
    }
    write_log(json::event_log_line(head(level), event, members));
}
