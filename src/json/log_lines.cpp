// The lines of the log with reflect-cpp: the head, the word of the event, and the members
// of the event, in this order.
#include "log_lines.hpp"

#include <optional>

#include "reflect.hpp"

namespace json {

template <rfl::internal::StringLiteral Event, class Members> struct LogLineJson {
    std::string time;
    std::string level;
    rfl::Literal<Event> event;
    rfl::Flatten<Members> members;
};

// The text of a line. Text from a request can be cut in the middle of a character, so the
// line is written with the bytes that are not UTF-8 (YYJSON_WRITE_ALLOW_INVALID_UNICODE).
template <rfl::internal::StringLiteral Event, class Members>
static std::string log_line(const LogHead &head, const Members &members) {
    const LogLineJson<Event, Members> line = {
        .time = head.time,
        .level = head.level,
        .members = members,
    };
    return write_json(line, YYJSON_WRITE_ALLOW_INVALID_UNICODE).value_or("");
}

std::string start_log_line(const LogHead &head, const StartLog &event) {
    return log_line<"start">(head, event);
}

std::string request_log_line(const LogHead &head, const RequestLog &event) {
    return log_line<"request">(head, event);
}

std::string stop_log_line(const LogHead &head, const StopLog &event) {
    return log_line<"stop">(head, event);
}

std::string max_requests_log_line(const LogHead &head, const MaxRequestsLog &event) {
    return log_line<"max_requests">(head, event);
}

std::string metadata_sign_log_line(const LogHead &head, const MetadataSignLog &event) {
    return log_line<"metadata_sign">(head, event);
}

} // namespace json
