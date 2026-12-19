// Lines on stdin and stdout. One request is one line, and one response is one line.
#pragma once

#include <string>

namespace rpc {

// What read_line found.
enum class LineStatus {
    LINE,     // `line` has one full line, without its line feed.
    TOO_LONG, // A line of more than MAX_REQUEST_BYTES was read and discarded.
    END,      // stdin ended after a line feed, or with no byte.
    CUT,      // stdin ended in a line: bytes with no line feed after them.
    ERROR,    // Reading stdin failed; this is not a clean end of input.
};

// The same values at the top level of the namespace, for the code out of src/rpc/: it
// writes rpc::LINE_STATUS_END, with one `::`, and not rpc::LineStatus::END.
inline constexpr LineStatus LINE_STATUS_LINE = LineStatus::LINE;
inline constexpr LineStatus LINE_STATUS_TOO_LONG = LineStatus::TOO_LONG;
inline constexpr LineStatus LINE_STATUS_END = LineStatus::END;
inline constexpr LineStatus LINE_STATUS_CUT = LineStatus::CUT;
inline constexpr LineStatus LINE_STATUS_ERROR = LineStatus::ERROR;

// The state of the reader between calls: the bytes that were read and are not yet a line.
struct LineReader {
    std::string pending;
    // The position in `pending` from which no line feed was looked for.
    size_t searched = 0;
    // True while the reader discards a line that is too long.
    bool discarding = false;
    bool ended = false;
    // True if the end was a read error, not the end of stdin.
    bool error = false;
};

// Reads the next line from stdin into `line`. It waits for input. It never keeps more
// than MAX_REQUEST_BYTES and one read buffer in memory. Bytes after the last line feed at
// the end of stdin are not a line: a request that was cut is not done, and the status is
// CUT and not END.
LineStatus read_line(LineReader &reader, std::string &line);

// Writes `text` and a line feed to stdout. Returns false if stdout cannot take it.
bool write_line(const std::string &text);

} // namespace rpc
