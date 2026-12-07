#include "log.hpp"

#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <ctime>
#include <string>

#include <unistd.h>

#include "handles.hpp"
#include "version.hpp"

// Text from a request (the ID, the method) can have this many bytes in a log line.
static const size_t MAX_LOG_TEXT_BYTES = 256;

// The present time in UTC, for example "2026-12-01T10:00:00Z".
static std::string utc_now() {
    std::time_t seconds = std::time(nullptr);
    std::tm parts = {};
    gmtime_r(&seconds, &parts);
    char text[32];
    std::strftime(text, sizeof(text), "%Y-%m-%dT%H:%M:%SZ", &parts);
    return text;
}

// A new log line with the fields that each line has. Returns the JSON object.
static yyjson_mut_val *new_line(yyjson_mut_doc *document, const char *level, const char *event) {
    yyjson_mut_val *line = yyjson_mut_obj(document);
    yyjson_mut_doc_set_root(document, line);
    yyjson_mut_obj_add_strcpy(document, line, "time", utc_now().c_str());
    yyjson_mut_obj_add_str(document, line, "level", level);
    yyjson_mut_obj_add_str(document, line, "event", event);
    return line;
}

// Adds text from a request. It is a JSON string, so it cannot start a new log line.
static void add_request_text(yyjson_mut_doc *document, yyjson_mut_val *line, const char *name,
                             const std::string &text) {
    std::string limited = text.substr(0, MAX_LOG_TEXT_BYTES);
    yyjson_mut_obj_add_strncpy(document, line, name, limited.data(), limited.size());
}

// Writes the line to stderr.
static void write_log(yyjson_mut_doc *document) {
    // YYJSON_WRITE_ALLOW_INVALID_UNICODE: text from a request can be cut in the middle of a
    // character. The line must still be written.
    MallocText text(yyjson_mut_write(document, YYJSON_WRITE_ALLOW_INVALID_UNICODE, nullptr));
    if (text == nullptr) {
        return;
    }
    // Only the main thread writes log lines; a partial write must not lose the rest of
    // the line. A signal can stop a write and give EINTR.
    std::string line = std::string(text.get()) + "\n";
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
    JsonMutDoc document(yyjson_mut_doc_new(nullptr));
    yyjson_mut_val *line = new_line(document.get(), "info", "start");
    yyjson_mut_obj_add_str(document.get(), line, "version", saml_glovebox_version());
    yyjson_mut_obj_add_int(document.get(), line, "request_ms", request_ms);
    yyjson_mut_obj_add_strncpy(document.get(), line, "metadata_trust", metadata_trust.data(),
                               metadata_trust.size());
    yyjson_mut_obj_add_uint(document.get(), line, "metadata_trust_certificates",
                            metadata_trust_certificates);
    write_log(document.get());
}

void log_request(const std::string &id, const std::string &method, int32_t code,
                 int64_t milliseconds) {
    JsonMutDoc document(yyjson_mut_doc_new(nullptr));
    const char *level = "info";
    if (code != 0) {
        level = "warning";
    }
    yyjson_mut_val *line = new_line(document.get(), level, "request");
    add_request_text(document.get(), line, "id", id);
    add_request_text(document.get(), line, "method", method);
    yyjson_mut_obj_add_int(document.get(), line, "code", code);
    yyjson_mut_obj_add_int(document.get(), line, "ms", milliseconds);
    write_log(document.get());
}

void log_stop(const std::string &cause) {
    JsonMutDoc document(yyjson_mut_doc_new(nullptr));
    yyjson_mut_val *line = new_line(document.get(), "info", "stop");
    yyjson_mut_obj_add_strcpy(document.get(), line, "cause", cause.c_str());
    write_log(document.get());
}

void log_max_requests(int64_t requests) {
    JsonMutDoc document(yyjson_mut_doc_new(nullptr));
    yyjson_mut_val *line = new_line(document.get(), "info", "max_requests");
    yyjson_mut_obj_add_int(document.get(), line, "requests", requests);
    write_log(document.get());
}
