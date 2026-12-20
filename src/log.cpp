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

// The length in bytes of the UTF-8 character at `start`, or 0 if there is no valid
// character there.
static size_t utf8_character_length(const std::string &text, size_t start) {
    if (start >= text.size()) {
        return 0;
    }
    uint8_t first = static_cast<uint8_t>(text[start]);
    if (first < 0x80) {
        return 1;
    }
    size_t length = 0;
    if (first >= 0xC2 && first <= 0xDF) {
        length = 2;
    } else if (first >= 0xE0 && first <= 0xEF) {
        length = 3;
    } else if (first >= 0xF0 && first <= 0xF4) {
        length = 4;
    } else {
        return 0;
    }
    if (start + length > text.size()) {
        return 0;
    }
    for (size_t k = 1; k < length; k++) {
        uint8_t next = static_cast<uint8_t>(text[start + k]);
        if (next < 0x80 || next > 0xBF) {
            return 0;
        }
    }
    // The forms that are too long for their character, the surrogates, and the values over
    // the last character of Unicode.
    if (length > 2) {
        uint8_t second = static_cast<uint8_t>(text[start + 1]);
        if ((first == 0xE0 && second < 0xA0) || (first == 0xED && second > 0x9F) ||
            (first == 0xF0 && second < 0x90) || (first == 0xF4 && second > 0x8F)) {
            return 0;
        }
    }
    return length;
}

// A copy of `text` with each byte that is not part of a valid UTF-8 character replaced by
// U+FFFD. A log line is strict JSON, which is UTF-8.
static std::string valid_utf8(const std::string &text) {
    std::string result;
    result.reserve(text.size());
    size_t start = 0;
    while (start < text.size()) {
        size_t length = utf8_character_length(text, start);
        if (length == 0) {
            result += "\xEF\xBF\xBD";
            start = start + 1;
        } else {
            result.append(text, start, length);
            start = start + length;
        }
    }
    return result;
}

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

// Text from a request, with MAX_LOG_TEXT_BYTES at most, cut between UTF-8 characters so
// that the result is valid UTF-8. It is a JSON string, so it cannot start a new log line.
static std::string request_text(const std::string &text) {
    std::string valid = valid_utf8(text);
    size_t end = 0;
    while (end < valid.size()) {
        size_t length = utf8_character_length(valid, end);
        if (end + length > MAX_LOG_TEXT_BYTES) {
            break;
        }
        end = end + length;
    }
    return valid.substr(0, end);
}

// Writes the JSON text of a line to stderr. "" writes nothing.
static void write_log(const std::string &text) {
    if (text.empty()) {
        return;
    }
    // Only the request loop writes log lines; a partial write must not lose the rest of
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

void log_start(const std::optional<std::string> &settings_sha256,
               std::optional<std::string_view> metadata_trust, size_t metadata_trust_certificates) {
    std::optional<std::string> trust;
    if (metadata_trust.has_value()) {
        trust = valid_utf8(std::string(metadata_trust.value()));
    }
    write_log(json::start_log_line(head("info"),
                                   {
                                       .version = saml_glovebox_version(),
                                       .settings_sha256 = settings_sha256,
                                       .metadata_trust = trust,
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

void log_stop(const char *level, const std::string &cause) {
    write_log(json::stop_log_line(head(level), {.cause = valid_utf8(cause)}));
}

void log_exception(const std::string &id, const std::string &method, std::string_view message) {
    write_log(json::exception_log_line(
        head("error"), {
                           .id = request_text(id),
                           .method = request_text(method),
                           .message = valid_utf8(std::string(message.substr(0, 256))),
                       }));
}

void log_max_requests(int64_t requests) {
    write_log(json::max_requests_log_line(head("info"), {.requests = requests}));
}

void log_metadata_sign(const std::string &sha256, const std::vector<std::string> &conforms_to,
                       const std::string &valid_until) {
    std::vector<std::string> valid_conforms_to;
    for (const std::string &profile : conforms_to) {
        valid_conforms_to.push_back(valid_utf8(profile));
    }
    write_log(json::metadata_sign_log_line(head("info"), {
                                                             .sha256 = valid_utf8(sha256),
                                                             .conforms_to = valid_conforms_to,
                                                             .valid_until = valid_utf8(valid_until),
                                                         }));
}

void log_event(const char *level, const char *event, const std::vector<LogField> &fields) {
    std::vector<json::EventField> members;
    for (const LogField &field : fields) {
        members.push_back({
            .name = valid_utf8(field.name),
            .text = request_text(field.text),
            .number = field.number,
        });
    }
    write_log(json::event_log_line(head(level), valid_utf8(event), members));
}
