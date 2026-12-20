// The lines of the log with yyjson: the head, the word of the event, and the members of
// the event, in this order.
#include "log_lines.hpp"

#include <string_view>
#include <utility>

#include "yy.hpp"

namespace json {

// A new line of `doc` with the members of the head and the word of the event.
static yyjson_mut_val *line_start(yyjson_mut_doc *doc, const LogHead &head,
                                  std::string_view event) {
    yyjson_mut_val *line = yyjson_mut_obj(doc);
    put_text(doc, line, "time", head.time);
    put_text(doc, line, "level", head.level);
    put_text(doc, line, "event", event);
    return line;
}

// The text of a line. The text of each member is valid UTF-8, so yyjson writes strict JSON.
static std::string line_text(yyjson_mut_doc *doc, yyjson_mut_val *line) {
    return write_document(doc, line).value_or("");
}

std::string start_log_line(const LogHead &head, const StartLog &event) {
    const MutDoc doc = new_document();
    yyjson_mut_val *line = line_start(doc.get(), head, "start");
    put_text(doc.get(), line, "version", event.version);
    put_optional_text(doc.get(), line, "settings_sha256", event.settings_sha256);
    if (event.metadata_trust.has_value()) {
        put_text(doc.get(), line, "metadata_trust", event.metadata_trust.value());
        yyjson_mut_obj_add_uint(doc.get(), line, "metadata_trust_certificates",
                                event.metadata_trust_certificates);
    }
    return line_text(doc.get(), line);
}

std::string request_log_line(const LogHead &head, const RequestLog &event) {
    const MutDoc doc = new_document();
    yyjson_mut_val *line = line_start(doc.get(), head, "request");
    put_text(doc.get(), line, "id", event.id);
    put_text(doc.get(), line, "method", event.method);
    put_integer(doc.get(), line, "code", event.code);
    put_integer(doc.get(), line, "ms", event.ms);
    return line_text(doc.get(), line);
}

std::string stop_log_line(const LogHead &head, const StopLog &event) {
    const MutDoc doc = new_document();
    yyjson_mut_val *line = line_start(doc.get(), head, "stop");
    put_text(doc.get(), line, "cause", event.cause);
    return line_text(doc.get(), line);
}

std::string exception_log_line(const LogHead &head, const ExceptionLog &event) {
    const MutDoc doc = new_document();
    yyjson_mut_val *line = line_start(doc.get(), head, "stop");
    put_text(doc.get(), line, "cause", "exception");
    put_text(doc.get(), line, "id", event.id);
    put_text(doc.get(), line, "method", event.method);
    put_text(doc.get(), line, "message", event.message);
    return line_text(doc.get(), line);
}

std::string max_requests_log_line(const LogHead &head, const MaxRequestsLog &event) {
    const MutDoc doc = new_document();
    yyjson_mut_val *line = line_start(doc.get(), head, "max_requests");
    put_integer(doc.get(), line, "requests", event.requests);
    return line_text(doc.get(), line);
}

std::string metadata_sign_log_line(const LogHead &head, const MetadataSignLog &event) {
    const MutDoc doc = new_document();
    yyjson_mut_val *line = line_start(doc.get(), head, "metadata_sign");
    put_text(doc.get(), line, "sha256", event.sha256);
    put_texts(doc.get(), line, "conforms_to", event.conforms_to);
    put_text(doc.get(), line, "valid_until", event.valid_until);
    return line_text(doc.get(), line);
}

// Sets the member `name` of `members` to `value`. A name that the list has keeps its
// place and gets the new value; a new name goes to the end.
static void set_member(std::vector<std::pair<std::string, yyjson_mut_val *>> &members,
                       const std::string &name, yyjson_mut_val *value) {
    for (std::pair<std::string, yyjson_mut_val *> &member : members) {
        if (member.first == name) {
            member.second = value;
            return;
        }
    }
    members.emplace_back(name, value);
}

// The members of the event are known only at run time. A line has each name one time: a
// field with the name of an earlier member (also "time", "level" and "event") gives that
// member its value.
std::string event_log_line(const LogHead &head, const std::string &event,
                           const std::vector<EventField> &fields) {
    const MutDoc doc = new_document();
    std::vector<std::pair<std::string, yyjson_mut_val *>> members;
    set_member(members, "time", text_value(doc.get(), head.time));
    set_member(members, "level", text_value(doc.get(), head.level));
    set_member(members, "event", text_value(doc.get(), event));
    for (const EventField &field : fields) {
        if (field.number.has_value()) {
            set_member(members, field.name, yyjson_mut_int(doc.get(), field.number.value()));
        } else {
            set_member(members, field.name, text_value(doc.get(), field.text));
        }
    }
    yyjson_mut_val *line = yyjson_mut_obj(doc.get());
    for (const std::pair<std::string, yyjson_mut_val *> &member : members) {
        // The name is not a text constant, so the document gets a copy of it.
        yyjson_mut_obj_add(line, text_value(doc.get(), member.first), member.second);
    }
    return line_text(doc.get(), line);
}

} // namespace json
