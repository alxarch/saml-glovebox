#include "transport.hpp"

#include <array>
#include <cerrno>

#include <unistd.h>

#include "../limits.hpp"

namespace rpc {

static const size_t READ_BUFFER_BYTES = 65536;

// Reads more bytes from stdin to the end of reader.pending. Sets reader.ended at the end
// of stdin and reader.error for a read error.
static void read_more(LineReader &reader) {
    std::array<char, READ_BUFFER_BYTES> buffer = {};
    for (;;) {
        ssize_t count = read(STDIN_FILENO, buffer.data(), buffer.size());
        if (count > 0) {
            reader.pending.append(buffer.data(), static_cast<size_t>(count));
            return;
        }
        if (count < 0 && errno == EINTR) {
            // A signal stopped the read. Read again.
            continue;
        }
        reader.ended = true;
        reader.error = count < 0;
        return;
    }
}

LineStatus read_line(LineReader &reader, std::string &line) {
    for (;;) {
        size_t line_feed = reader.pending.find('\n', reader.searched);

        if (line_feed != std::string::npos) {
            bool too_long = reader.discarding || line_feed > MAX_REQUEST_BYTES;
            if (!too_long) {
                line = reader.pending.substr(0, line_feed);
            }
            reader.pending.erase(0, line_feed + 1);
            reader.searched = 0;
            reader.discarding = false;
            if (too_long) {
                return LineStatus::TOO_LONG;
            }
            return LineStatus::LINE;
        }

        // No line feed in the bytes that the reader has.
        bool in_line = reader.discarding || !reader.pending.empty();
        if (reader.discarding || reader.pending.size() > MAX_REQUEST_BYTES) {
            // The line is too long. Its bytes are not kept.
            reader.discarding = true;
            reader.pending.clear();
        }
        reader.searched = reader.pending.size();

        if (reader.error) {
            return LineStatus::ERROR;
        }
        if (reader.ended) {
            // The bytes of a cut line are not kept: the next call gives END.
            reader.pending.clear();
            reader.searched = 0;
            reader.discarding = false;
            if (in_line) {
                return LineStatus::CUT;
            }
            return LineStatus::END;
        }
        read_more(reader);
    }
}

bool write_line(const std::string &text) {
    std::string output = text + "\n";
    size_t written = 0;
    while (written < output.size()) {
        ssize_t count = write(STDOUT_FILENO, output.data() + written, output.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        written += static_cast<size_t>(count);
    }
    return true;
}

} // namespace rpc
