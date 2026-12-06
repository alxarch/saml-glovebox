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

// The members of the event are known only at run time: the line is an object of generic
// values, in the order of the members.
std::string event_log_line(const LogHead &head, const std::string &event,
                           const std::vector<EventField> &fields) {
    rfl::Object<rfl::Generic> line;
    line["time"] = head.time;
    line["level"] = head.level;
    line["event"] = event;
    for (const EventField &field : fields) {
        if (field.number.has_value()) {
            line[field.name] = field.number.value();
        } else {
            line[field.name] = field.text;
        }
    }
    return write_json(line, YYJSON_WRITE_ALLOW_INVALID_UNICODE).value_or("");
}

} // namespace json
