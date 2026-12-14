// The log: one JSON object for each line on stderr. SPECIFICATION.md, section 12.3.
// A log line never has the content of a message or a key.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// The process started and reads requests. `metadata_trust` is "signed" or "source", and
// `metadata_trust_certificates` is the number of trust certificates that it loaded.
void log_start(int64_t request_ms, std::string_view metadata_trust,
               size_t metadata_trust_certificates);

// One request is complete. `id` is the ID of the request as JSON text, or "" if the
// request had no ID that could be read. `code` is 0 for a result, or the error code.
void log_request(const std::string &id, const std::string &method, int32_t code,
                 int64_t milliseconds);

// The process stops for a cause that is not a request.
void log_stop(const std::string &cause);

// The process stops because it wrote the response of its last request: the setting
// process.max_requests. `requests` is the number of requests that it did.
void log_max_requests(int64_t requests);

// `saml-glovebox metadata sign` wrote `output`: its SHA-256, the profiles of conforms_to and
// validUntil. The line has no key material.
void log_metadata_sign(const std::string &output, const std::string &sha256,
                       const std::vector<std::string> &conforms_to, const std::string &valid_until);

// One field of a log line of `saml-glovebox publish`: text, or a number if `number` has a value.
struct LogField {
    std::string name;
    std::string text;
    std::optional<int64_t> number;
};

// A log line of `saml-glovebox publish`. `level` is "info", "warning" or "error". A field is never
// a key or the content of a feed.
void log_event(const char *level, const char *event, const std::vector<LogField> &fields);
