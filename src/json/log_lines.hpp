// The JSON text of the lines of the log (log.cpp). SPECIFICATION.md, section 12.3.
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace json {

// The members that each line has, in front of the members of its event.
struct LogHead {
    // The present time in UTC, for example "2026-12-01T10:00:00Z".
    std::string time;
    // "info" or "warning".
    std::string level;
};

struct StartLog {
    std::string version;
    // The SHA-256 of the settings file. Absent without --settings.
    std::optional<std::string> settings_sha256;
    // Absent in a mode that reads no peer metadata.
    std::optional<std::string> metadata_trust;
    size_t metadata_trust_certificates = 0;
};

// `id` and `method` are text from the request: they can be cut in the middle of a
// character, and the line is still written.
struct RequestLog {
    std::string id;
    std::string method;
    int32_t code = 0;
    int64_t ms = 0;
};

struct StopLog {
    std::string cause;
};

// The process stops in a request for an exception that no code catches.
struct ExceptionLog {
    std::string id;
    std::string method;
    std::string message;
};

struct MaxRequestsLog {
    int64_t requests = 0;
};

// `saml-glovebox sp|idp sign-metadata` wrote signed XML to stdout. The line has no key
// material.
struct MetadataSignLog {
    std::string sha256;
    std::vector<std::string> conforms_to;
    std::string valid_until;
};

// One member of a line of a publication host (event_log_line): text, or a number if `number`
// has a value.
struct EventField {
    std::string name;
    std::string text;
    std::optional<int64_t> number;
};

// The JSON text of a line with the event "start", "request", "stop", "max_requests" or
// "metadata_sign", with no line feed. "" if the line cannot be written.
std::string start_log_line(const LogHead &head, const StartLog &event);
std::string request_log_line(const LogHead &head, const RequestLog &event);
std::string stop_log_line(const LogHead &head, const StopLog &event);
// A "stop" line with the cause "exception".
std::string exception_log_line(const LogHead &head, const ExceptionLog &event);
std::string max_requests_log_line(const LogHead &head, const MaxRequestsLog &event);
std::string metadata_sign_log_line(const LogHead &head, const MetadataSignLog &event);

// The JSON text of a line of a publication host with the event `event` and the members
// `fields`, in this order, with no line feed. "" if the line cannot be written.
std::string event_log_line(const LogHead &head, const std::string &event,
                           const std::vector<EventField> &fields);

} // namespace json
