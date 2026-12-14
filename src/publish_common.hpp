// The code that `saml-glovebox feed verify` and `saml-glovebox publish` share: the command line,
// the request, times, files and locks. SPECIFICATION.md, section 13.5.
#pragma once

#include <map>
#include <optional>
#include <string>
#include <vector>

#include "handles.hpp"
#include "publish.hpp"

// Reads, decodes and checks the request (section 13.5.3). Throws StartError.
PublishRequest load_request(const std::string &path);

// The source with this URL. Throws StartError if the request has none.
const FeedSource &source_of(const PublishRequest &request, const std::string &url);

// ---- Times ----

// UTC text: "2026-12-05T12:00:00Z".
std::string time_text(Time time);
// A time from UTC text, or nothing.
std::optional<Time> parse_time(std::string_view text);
// Compact UTC text for a name: "20261205T120000Z".
std::string compact_time(Time time);
std::optional<Time> parse_compact_time(std::string_view text);

// ---- Files ----

std::string join(const std::string &directory, const std::string &name);
bool is_directory(const std::string &path);
bool path_exists(const std::string &path);
// The bytes of a file of at most `max_bytes`, or nothing if it does not exist, cannot be
// read, or is larger.
std::optional<std::string> read_limited(const std::string &path, size_t max_bytes);
// The names in a directory without "." and "..", in byte order. Empty if it does not exist.
std::vector<std::string> list_directory(const std::string &path);
// Each function below throws the internal error "io" when the system refuses.
void make_directory(const std::string &path);
void sync_directory(const std::string &path);
// Writes `bytes` to a new file (O_CREAT|O_EXCL) and syncs it.
void write_new_file(const std::string &path, const std::string &bytes);
// Writes `bytes` to `directory`/`name` with a temporary name and a rename.
void write_file_atomically(const std::string &directory, const std::string &name,
                           const std::string &bytes);
// Removes a directory and each file and directory in it.
void remove_tree(const std::string &path);
void rename_path(const std::string &from, const std::string &to);

// The SHA-256 of the bytes of a file as 64 hexadecimal digits, or nothing if it cannot be
// read.
std::optional<std::string> file_sha256_hex(const std::string &path);

// ---- Locks ----

// An exclusive lock of the file `path` (made if necessary), or nothing if a different
// process holds a lock of it. The lock ends with the descriptor.
std::optional<FileDescriptor> try_lock_exclusive(const std::string &path);
// An exclusive lock of the file `path`; waits for it.
FileDescriptor lock_exclusive(const std::string &path);
// A shared lock of the file `path`; waits for it.
FileDescriptor lock_shared(const std::string &path);

// ---- The Fil-C collector ----

// Asks the collector of Fil-C for a collection and gives the free pages back to the system.
void collect_garbage();

// The peak memory of the process in KiB.
int64_t peak_memory_kib();
