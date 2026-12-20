// The log: one JSON object for each line on stderr. SPECIFICATION.md, section 12.3.
// A log line never has the content of a message or a key.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The process started and reads requests. `metadata_trust` is "signed" or "source", and
// `metadata_trust_certificates` is the number of trust certificates that it loaded. A mode
// that reads no peer metadata has no `metadata_trust`, and the line has neither.
// `settings_sha256` is the SHA-256 of the settings file, or nothing without one.
void log_start(const std::optional<std::string> &settings_sha256,
               std::optional<std::string_view> metadata_trust, size_t metadata_trust_certificates);

// One request is complete. `id` is the ID of the request as JSON text, or "" if the
// request had no ID that could be read. `code` is 0 for a result, or the error code.
void log_request(const std::string &id, const std::string &method, int32_t code,
                 int64_t milliseconds);

// The process stops for a cause that is not a request.
void log_stop(const char *level, const std::string &cause);

// The process stops in a request for an exception that no code catches: a "stop" line with
// the level "error" and the cause "exception". `id` and `method` are those of the request,
// or "" if the exception came before they were read. `message` is the text of the
// exception, 256 bytes at most.
void log_exception(const std::string &id, const std::string &method, std::string_view message);

// The process stops because it wrote the response of its last request: the setting
// process.max_requests. `requests` is the number of requests that it did.
void log_max_requests(int64_t requests);

// `saml-glovebox sp|idp sign-metadata` wrote signed XML to stdout: its SHA-256, the profiles
// of conforms_to and validUntil. The line has no key material.
void log_metadata_sign(const std::string &sha256, const std::vector<std::string> &conforms_to,
                       const std::string &valid_until);

// One field of a log line of a publication host: text, or a number if `number` has a value.
struct LogField {
    std::string name;
    std::string text;
    std::optional<int64_t> number;
};

// A log line of a publication host. `level` is "info", "warning" or "error". A field is never
// a key or the content of a feed.
void log_event(const char *level, const char *event, const std::vector<LogField> &fields);
