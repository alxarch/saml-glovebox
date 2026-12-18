// The folders of a process: each one is opened at start, and each file access of a request is
// beneath one of them, with openat2. A request names an entry inside a folder by a relative
// name, never by an absolute path. SPECIFICATION.md, section 4.1.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

#include "handles.hpp"

// The outcome of opening one file beneath a folder. MISSING is only the absence of the name.
// NOT_REGULAR is a directory, a pipe or another entry that is not a regular file, and
// UNREADABLE is each other file that cannot be opened.
enum class FolderOpen : std::uint8_t {
    OK,
    MISSING,
    NOT_REGULAR,
    UNREADABLE,
};

// The longest relative name of an entry of a folder.
const size_t MAX_FOLDER_NAME_BYTES = 4096;

// True if `name` can name an entry inside a folder: not empty, at most MAX_FOLDER_NAME_BYTES,
// no NUL byte, not absolute, and no empty, "." or ".." component.
bool is_folder_name(std::string_view name);

// Opens the folder at `path` at start, for the life of the process. `what` names it in the
// error. With `private_write`, the folder must be one that other users cannot write to.
// Throws StartError.
FileDescriptor open_start_folder(const std::string &path, const std::string &what,
                                 bool private_write);

// Opens the regular file `name` beneath `folder` for reading, with O_NONBLOCK, so the open of
// a pipe does not wait. The metadata files, the key files of a key directory, the feed bodies
// and the files of the store are opened with it. A symbolic link is followed only when it
// resolves inside the folder (RESOLVE_BENEATH), as a file of a Kubernetes ConfigMap or Secret
// volume does. With no openat2, as under Rosetta, the path is followed one component at a
// time with the same rule.
FolderOpen open_file_beneath(int32_t folder, const std::string &name, FileDescriptor &file);

// ---- The store: a folder that the process writes ----
//
// Each function below takes one directory of the store and one name with no slash, so a
// write never leaves the store: a directory is opened one component at a time with
// RESOLVE_NO_SYMLINKS, and no symbolic link is followed. Each one throws the internal error
// "io" when the system refuses.

// Opens the directory `name` (components with slashes) beneath `folder`, and makes each
// component that does not exist when `make` is true. Nothing if a component does not exist
// and `make` is false.
std::optional<FileDescriptor> open_store_directory(int32_t folder, const std::string &name,
                                                   bool make);

// True if `directory` has an entry `name` of any type. A symbolic link is not followed.
bool store_entry_exists(int32_t directory, const std::string &name);

// The bytes of the regular file `name` beneath `folder` with at most `max_bytes`, or
// nothing if it does not exist, cannot be read, or is larger.
std::optional<std::string> read_store_file(int32_t folder, const std::string &name,
                                           size_t max_bytes);

// A file to write. `bytes` is a view: it is for the argument of one call.
struct StoreFile {
    std::string name;
    std::string_view bytes;
};

// Writes a new file in `directory` and syncs it. Refuses an entry that exists.
void write_new_store_file(int32_t directory, const StoreFile &file);

// Writes a file in `directory` with a temporary file and a rename.
void write_store_file_atomically(int32_t directory, const StoreFile &file);

// Makes a new directory in `directory` with a name that starts with `prefix`, and returns
// its name.
std::string make_store_temporary_directory(int32_t directory, const std::string &prefix);

// Removes the entry `name` of `directory`, and all of its content if it is a directory.
void remove_store_tree(int32_t directory, const std::string &name);

// An entry of a directory.
struct StoreEntry {
    int32_t directory = -1;
    std::string name;
};

// Renames the entry `from` to `to`, which can be in a different directory.
void rename_store_entry(const StoreEntry &from, const StoreEntry &to);
