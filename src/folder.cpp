#include "folder.hpp"

#include <array>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <deque>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include <dirent.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "handles.hpp"
#include "refusal.hpp"

// Splits a relative name into components. Returns false when the name is empty, absolute,
// or has a ".." component.
static bool split_components(const std::string &path, std::vector<std::string> &parts) {
    parts.clear();
    if (path.empty() || path[0] == '/') {
        return false;
    }
    size_t start = 0;
    while (start < path.size()) {
        size_t end = path.find('/', start);
        if (end == std::string::npos) {
            end = path.size();
        }
        std::string part = path.substr(start, end - start);
        if (!part.empty() && part != ".") {
            if (part == "..") {
                return false;
            }
            parts.push_back(std::move(part));
        }
        if (end == path.size()) {
            break;
        }
        start = end + 1;
    }
    return !parts.empty();
}

bool is_folder_name(std::string_view name) {
    if (name.empty() || name.size() > MAX_FOLDER_NAME_BYTES || name[0] == '/' ||
        name.find('\0') != std::string_view::npos) {
        return false;
    }
    size_t start = 0;
    for (;;) {
        size_t end = name.find('/', start);
        if (end == std::string_view::npos) {
            end = name.size();
        }
        std::string_view part = name.substr(start, end - start);
        if (part.empty() || part == "." || part == "..") {
            return false;
        }
        if (end == name.size()) {
            return true;
        }
        start = end + 1;
    }
}

FileDescriptor open_start_folder(const std::string &path, const std::string &what) {
    FileDescriptor folder(open(path.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC));
    if (folder.value < 0) {
        throw StartError{what + " cannot be opened as a folder: " + path};
    }
    struct stat status = {};
    if (fstat(folder.value, &status) != 0 || !S_ISDIR(status.st_mode)) {
        throw StartError{what + " is not a folder: " + path};
    }
    return folder;
}

FileDescriptor open_start_store(const std::string &path) {
    FileDescriptor store = open_start_folder(path, "the store");
    struct stat status = {};
    if (fstat(store.value, &status) != 0) {
        throw StartError{"the store cannot be examined: " + path};
    }
    // The owner can change each file and the mode. Root can do this in each folder.
    if (status.st_uid != geteuid() && status.st_uid != 0) {
        throw StartError{"a different user owns the store: " + path};
    }
    if ((status.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
        throw StartError{"other users can write to the store: " + path};
    }
    return store;
}

// openat2 with `how`. Fil-C returns the error value as an unsigned 32-bit value, not -1:
// the result is -1 with errno for each error.
static int32_t call_openat2(int32_t directory, const std::string &name, const open_how &how) {
    errno = 0;
    int64_t opened = syscall(SYS_openat2, directory, name.c_str(), &how, sizeof(how));
    if (opened < 0 || opened > std::numeric_limits<int32_t>::max()) {
        if (errno == 0) {
            errno = EINVAL;
        }
        return -1;
    }
    return static_cast<int32_t>(opened);
}

// Follows a name beneath an open folder with openat when openat2 is not available, as under
// Rosetta. A symbolic link is followed only when its relative target stays beneath the
// folder.
static FolderOpen open_contained(int32_t directory, const std::string &name, FileDescriptor &file) {
    std::vector<std::string> parts;
    if (!split_components(name, parts)) {
        return FolderOpen::UNREADABLE;
    }
    std::deque<std::string> pending;
    for (std::string &part : parts) {
        pending.push_back(std::move(part));
    }
    int32_t current = directory;
    FileDescriptor owned;
    size_t symlinks = 0;
    while (!pending.empty()) {
        std::string part = std::move(pending.front());
        pending.pop_front();
        bool last = pending.empty();
        if (last) {
            int32_t opened =
                openat(current, part.c_str(), O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW);
            if (opened >= 0) {
                file = FileDescriptor(opened);
                return FolderOpen::OK;
            }
            if (errno == ENOENT) {
                return FolderOpen::MISSING;
            }
            if (errno != ELOOP) {
                return FolderOpen::UNREADABLE;
            }
        }
        int32_t opened = openat(current, part.c_str(), O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (opened < 0) {
            return errno == ENOENT ? FolderOpen::MISSING : FolderOpen::UNREADABLE;
        }
        FileDescriptor node(opened);
        struct stat status = {};
        if (fstat(node.value, &status) != 0) {
            return FolderOpen::UNREADABLE;
        }
        if (S_ISLNK(status.st_mode)) {
            symlinks++;
            if (symlinks > 40) {
                return FolderOpen::UNREADABLE;
            }
            std::array<char, 4096> target = {};
            ssize_t length = readlinkat(node.value, "", target.data(), target.size() - 1);
            if (length <= 0 || static_cast<size_t>(length) >= target.size()) {
                return FolderOpen::UNREADABLE;
            }
            std::string link(target.data(), static_cast<size_t>(length));
            std::vector<std::string> link_parts;
            if (!split_components(link, link_parts)) {
                return FolderOpen::UNREADABLE;
            }
            pending.insert(pending.begin(), link_parts.begin(), link_parts.end());
            continue;
        }
        if (last || !S_ISDIR(status.st_mode)) {
            return FolderOpen::UNREADABLE;
        }
        owned = std::move(node);
        current = owned.value;
    }
    return FolderOpen::UNREADABLE;
}

FolderOpen open_file_beneath(int32_t folder, const std::string &name, FileDescriptor &file) {
    if (!is_folder_name(name)) {
        return FolderOpen::UNREADABLE;
    }
    struct open_how how = {};
    how.flags = static_cast<uint64_t>(O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    // RESOLVE_BENEATH: a symbolic link is followed only if its target is under the folder.
    // A Kubernetes ConfigMap or Secret file is a link to ..data/<name>, and ..data is a link
    // to the directory of the present version: both are beneath it. RESOLVE_NO_MAGICLINKS: a
    // link of /proc, such as /proc/self/fd/N, is not followed.
    how.resolve = static_cast<uint64_t>(RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS);
    int32_t opened = call_openat2(folder, name, how);
    FileDescriptor candidate;
    if (opened < 0) {
        int32_t error = errno;
        if (error != ENOSYS) {
            return error == ENOENT ? FolderOpen::MISSING : FolderOpen::UNREADABLE;
        }
        FolderOpen fallback = open_contained(folder, name, candidate);
        if (fallback != FolderOpen::OK) {
            return fallback;
        }
    } else {
        candidate = FileDescriptor(opened);
    }
    struct stat status = {};
    if (fstat(candidate.value, &status) != 0) {
        return FolderOpen::UNREADABLE;
    }
    if (!S_ISREG(status.st_mode)) {
        return FolderOpen::NOT_REGULAR;
    }
    file = std::move(candidate);
    return FolderOpen::OK;
}

// ---- The store ----

// Throws the internal error "io" with the cause of errno.
static void throw_io(const std::string &what, const std::string &name) {
    throw internal_error(ErrorDetail::IO,
                         what + " " + name + " in the store: " + std::string(std::strerror(errno)));
}

// True if `name` is one component: not empty, no slash, not "." or "..".
static bool is_component(const std::string &name) {
    return !name.empty() && name != "." && name != ".." && name.find('/') == std::string::npos &&
           name.find('\0') == std::string::npos;
}

// Opens the one component `name` of `directory` with `flags`, and follows no symbolic link:
// openat2 with RESOLVE_NO_SYMLINKS, or openat with O_NOFOLLOW where openat2 is not available.
// Returns -1 with errno on an error.
static int32_t open_component(int32_t directory, const std::string &name, int32_t flags,
                              uint32_t mode) {
    if (!is_component(name)) {
        errno = EINVAL;
        return -1;
    }
    struct open_how how = {};
    how.flags = static_cast<uint64_t>(flags | O_CLOEXEC);
    how.mode = (flags & O_CREAT) != 0 ? mode : 0;
    how.resolve =
        static_cast<uint64_t>(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS);
    int32_t opened = call_openat2(directory, name, how);
    if (opened < 0 && errno == ENOSYS) {
        opened = openat(directory, name.c_str(), flags | O_CLOEXEC | O_NOFOLLOW, mode);
    }
    return opened;
}

void sync_store_directory(int32_t directory, const std::string &name) {
    // EINVAL: the file system has no sync of a directory.
    if (fsync(directory) != 0 && errno != EINVAL) {
        throw_io("cannot sync the directory of", name);
    }
}

FileDescriptor make_store_directory(int32_t folder, const std::string &name) {
    std::vector<std::string> parts;
    if (!split_components(name, parts)) {
        errno = EINVAL;
        throw_io("cannot open the directory", name);
    }
    FileDescriptor current(dup(folder));
    if (current.value < 0) {
        throw_io("cannot open the directory", name);
    }
    for (const std::string &part : parts) {
        if (mkdirat(current.value, part.c_str(), 0755) != 0 && errno != EEXIST) {
            throw_io("cannot make the directory", name);
        }
        // Also for a directory that exists: a process that stopped can have made it with no
        // sync.
        sync_store_directory(current.value, name);
        int32_t opened = open_component(current.value, part, O_RDONLY | O_DIRECTORY, 0);
        if (opened < 0) {
            throw_io("cannot open the directory", name);
        }
        current = FileDescriptor(opened);
    }
    return current;
}

bool store_entry_exists(int32_t directory, const std::string &name) {
    struct stat status = {};
    return is_component(name) &&
           fstatat(directory, name.c_str(), &status, AT_SYMLINK_NOFOLLOW) == 0;
}

std::optional<std::string> read_store_file(int32_t folder, const std::string &name,
                                           size_t max_bytes) {
    FileDescriptor file;
    if (open_file_beneath(folder, name, file) != FolderOpen::OK) {
        return std::nullopt;
    }
    std::string bytes;
    std::array<char, 65536> buffer = {};
    for (;;) {
        ssize_t count = read(file.value, buffer.data(), buffer.size());
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count < 0) {
            return std::nullopt;
        }
        if (count == 0) {
            return bytes;
        }
        bytes.append(buffer.data(), static_cast<size_t>(count));
        if (bytes.size() > max_bytes) {
            return std::nullopt;
        }
    }
}

// Writes all of `bytes` to an open file and syncs it. Returns false with errno on an error.
static bool write_and_sync(int32_t descriptor, std::string_view bytes) {
    size_t written = 0;
    while (written < bytes.size()) {
        ssize_t count = write(descriptor, bytes.data() + written, bytes.size() - written);
        if (count < 0 && errno == EINTR) {
            continue;
        }
        if (count <= 0) {
            return false;
        }
        written = written + static_cast<size_t>(count);
    }
    return fsync(descriptor) == 0;
}

// Removes the file `name` after an error, and keeps the errno of that error.
static void remove_failed_file(int32_t directory, const std::string &name) {
    int32_t error = errno;
    unlinkat(directory, name.c_str(), 0);
    errno = error;
}

void write_new_store_file(int32_t directory, const StoreFile &file) {
    int32_t opened = open_component(directory, file.name, O_WRONLY | O_CREAT | O_EXCL,
                                    static_cast<uint32_t>(0644));
    if (opened < 0) {
        throw_io("cannot make the file", file.name);
    }
    FileDescriptor descriptor(opened);
    if (!write_and_sync(descriptor.value, file.bytes)) {
        remove_failed_file(directory, file.name);
        throw_io("cannot write the file", file.name);
    }
}

void write_store_file_atomically(int32_t directory, const StoreFile &file) {
    std::string temporary = "." + file.name + "." + std::to_string(getpid()) + ".tmp";
    unlinkat(directory, temporary.c_str(), 0);
    write_new_store_file(directory, {.name = temporary, .bytes = file.bytes});
    if (renameat(directory, temporary.c_str(), directory, file.name.c_str()) != 0) {
        remove_failed_file(directory, temporary);
        throw_io("cannot rename the file", temporary);
    }
    sync_store_directory(directory, file.name);
}

std::string make_store_temporary_directory(int32_t directory, const std::string &prefix) {
    static uint64_t counter = 0;
    for (int32_t attempt = 0; attempt < 1000; attempt++) {
        counter = counter + 1;
        std::string name = prefix + "-" + std::to_string(getpid()) + "-" + std::to_string(counter);
        if (mkdirat(directory, name.c_str(), 0755) == 0) {
            return name;
        }
        if (errno != EEXIST) {
            throw_io("cannot make the directory", name);
        }
    }
    errno = EEXIST;
    throw_io("cannot make a temporary directory", prefix);
    return "";
}

void remove_store_tree(int32_t directory, const std::string &name) {
    if (!is_component(name)) {
        return;
    }
    int32_t opened = open_component(directory, name, O_RDONLY | O_DIRECTORY, 0);
    if (opened < 0) {
        unlinkat(directory, name.c_str(), 0);
        return;
    }
    // fdopendir owns the descriptor and closedir closes it.
    DIR *listing = fdopendir(opened);
    if (listing == nullptr) {
        close(opened);
        return;
    }
    std::vector<std::string> names;
    for (;;) {
        struct dirent *entry = readdir(listing);
        if (entry == nullptr) {
            break;
        }
        std::string child = entry->d_name;
        if (child != "." && child != "..") {
            names.push_back(child);
        }
    }
    FileDescriptor child_directory;
    int32_t listed = dirfd(listing);
    if (listed >= 0) {
        child_directory = FileDescriptor(dup(listed));
    }
    closedir(listing);
    if (child_directory.value >= 0) {
        for (const std::string &child : names) {
            struct stat status = {};
            if (fstatat(child_directory.value, child.c_str(), &status, AT_SYMLINK_NOFOLLOW) == 0 &&
                S_ISDIR(status.st_mode)) {
                remove_store_tree(child_directory.value, child);
            } else {
                unlinkat(child_directory.value, child.c_str(), 0);
            }
        }
    }
    unlinkat(directory, name.c_str(), AT_REMOVEDIR);
}

void rename_store_entry(const StoreEntry &from, const StoreEntry &to) {
    if (!is_component(from.name) || !is_component(to.name)) {
        errno = EINVAL;
        throw_io("cannot rename", from.name);
    }
    if (renameat(from.directory, from.name.c_str(), to.directory, to.name.c_str()) != 0) {
        throw_io("cannot rename", from.name);
    }
    sync_store_directory(to.directory, to.name);
    sync_store_directory(from.directory, from.name);
}
