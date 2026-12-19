// Tests of the system call filter of process.sandbox: SPECIFICATION.md, section 4.7.

#include <cerrno>
#include <csignal>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

#include <dirent.h>
#include <doctest/doctest.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "../mode.hpp"
#include "../sandbox.hpp"

// What a child process did after the filter.
struct ChildEnd {
    // The signal that stopped the child, or 0.
    int32_t signal = 0;
    // The exit status of a child that no signal stopped.
    int32_t status = 0;
};

// Runs `work` in a child process with the filter of `mode`. The child exits with the
// status 0 after `work`, and with 3 if the filter is not on it.
static ChildEnd after_filter(Mode mode, const std::function<void()> &work) {
    const pid_t child = fork();
    if (child < 0) {
        throw std::runtime_error("cannot fork for the sandbox test");
    }
    if (child == 0) {
        restrict_system_calls(mode);
        if (!system_calls_restricted()) {
            _exit(3);
        }
        work();
        _exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        throw std::runtime_error("cannot wait for the sandbox test");
    }
    ChildEnd end;
    if (WIFSIGNALED(status)) {
        end.signal = WTERMSIG(status);
    } else {
        end.status = WEXITSTATUS(status);
    }
    return end;
}

// Runs `work` in a child process with the filter of the start of `mode`, and also with
// the filter of the requests if `then_requests` is true.
static ChildEnd after_start_filter(Mode mode, bool then_requests,
                                   const std::function<void()> &work) {
    const pid_t child = fork();
    if (child < 0) {
        throw std::runtime_error("cannot fork for the sandbox test");
    }
    if (child == 0) {
        restrict_system_calls_of_start(mode);
        if (then_requests) {
            // The filter of the start permits the calls that install the second filter.
            restrict_system_calls(mode);
        }
        work();
        _exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        throw std::runtime_error("cannot wait for the sandbox test");
    }
    ChildEnd end;
    if (WIFSIGNALED(status)) {
        end.signal = WTERMSIG(status);
    } else {
        end.status = WEXITSTATUS(status);
    }
    return end;
}

// Reads the names of the working directory.
static void list_folder() {
    DIR *folder = opendir(".");
    if (folder == nullptr) {
        _exit(5);
    }
    (void)readdir(folder);
    (void)closedir(folder);
}

// The directory of a test that writes a file: the working directory of the unit tests.
static const char *const SCRATCH_FILE = "sandbox-test-scratch";

TEST_CASE("system call filter") {
    struct Case {
        std::string name;
        Mode mode = Mode::SP;
        std::function<void()> work;
        // SIGSYS if the kernel must stop the process, or 0.
        int32_t signal = 0;
    };
    // A file that is open before the filter: the filter is for what comes after it.
    const int scratch = open(SCRATCH_FILE, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    REQUIRE(scratch >= 0);

    const std::vector<Case> cases = {
        {.name = "work with no system call that the filter refuses",
         .work = [] { (void)getpid(); }},
        {.name = "a write to stdout and stderr",
         .work =
             [] {
                 (void)write(STDOUT_FILENO, "", 0);
                 (void)write(STDERR_FILENO, "", 0);
             }},
        {.name = "an open for reading", .work = [] { (void)open("/dev/null", O_RDONLY); }},
        {.name = "an open of a folder for reading",
         .work =
             [] {
                 // No O_CLOEXEC: the C library sets it with fcntl, which this filter
                 // does not have.
                 if (open(".", O_RDONLY | O_DIRECTORY) < 0) {
                     _exit(5);
                 }
             }},
        {.name = "memory that is not code",
         .work =
             [] {
                 (void)mmap(nullptr, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1,
                            0);
             }},
        {.name = "a socket",
         .work = [] { (void)socket(AF_INET, SOCK_STREAM, 0); },
         .signal = SIGSYS},
        {.name = "a socket of the local kind",
         .work = [] { (void)socket(AF_UNIX, SOCK_STREAM, 0); },
         .signal = SIGSYS},
        {.name = "a new process", .work = [] { (void)fork(); }, .signal = SIGSYS},
        {.name = "a new program",
         .work =
             [] {
                 char *const arguments[] = {nullptr};
                 (void)execve("/bin/true", arguments, arguments);
             },
         .signal = SIGSYS},
        {.name = "an open for writing",
         .work = [] { (void)open("/dev/null", O_WRONLY); },
         .signal = SIGSYS},
        {.name = "an open that makes a file",
         .work = [] { (void)open(SCRATCH_FILE, O_RDONLY | O_CREAT, 0600); },
         .signal = SIGSYS},
        {.name = "a write to a file that was open before",
         .work = [scratch] { (void)write(scratch, "x", 1); },
         .signal = SIGSYS},
        {.name = "a file removed", .work = [] { (void)unlink(SCRATCH_FILE); }, .signal = SIGSYS},
        // No case for memory that can run as code: the Fil-C runtime refuses that mmap
        // itself, and the call does not get to the kernel.
        {.name = "a mode with a store writes a file",
         .mode = Mode::FEED,
         .work = [scratch] { (void)write(scratch, "x", 1); }},
        {.name = "a mode with a store removes a file",
         .mode = Mode::PUBLISH,
         .work = [] { (void)unlink(SCRATCH_FILE); }},
        {.name = "a mode with a store has no socket",
         .mode = Mode::FEED,
         .work = [] { (void)socket(AF_INET, SOCK_STREAM, 0); },
         .signal = SIGSYS},
        {.name = "a mode with a store has no new process",
         .mode = Mode::PUBLISH,
         .work = [] { (void)fork(); },
         .signal = SIGSYS},
    };
    for (const Case &item : cases) {
        CAPTURE(item.name);
        const ChildEnd end = after_filter(item.mode, item.work);
        CHECK_EQ(end.signal, item.signal);
        CHECK_EQ(end.status, 0);
    }
    close(scratch);
    (void)unlink(SCRATCH_FILE);

    // The test process itself has no filter: only the children called the function.
    CHECK_FALSE(system_calls_restricted());
}

// Runs `work` in a child process after restrict_files with `folders`. The child exits with
// the status 0 if `work` returns true, with 1 if not, and with 4 if the kernel has no
// Landlock.
static int32_t after_file_restriction(const SandboxFolders &folders,
                                      const std::function<bool()> &work) {
    const pid_t child = fork();
    if (child < 0) {
        throw std::runtime_error("cannot fork for the sandbox test");
    }
    if (child == 0) {
        if (!restrict_files(folders)) {
            _exit(files_restricted() ? 5 : 4);
        }
        if (!files_restricted()) {
            _exit(5);
        }
        _exit(work() ? 0 : 1);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) {
        return -1;
    }
    return WEXITSTATUS(status);
}

static bool opens(int32_t folder, const char *name, int32_t flags) {
    const int opened = openat(folder, name, flags | O_CLOEXEC, 0600);
    if (opened < 0) {
        return false;
    }
    close(opened);
    return true;
}

TEST_CASE("file restriction") {
    REQUIRE(mkdir("sandbox-test-read", 0700) == 0);
    REQUIRE(mkdir("sandbox-test-write", 0700) == 0);
    REQUIRE(mkdir("sandbox-test-write/a", 0700) == 0);
    REQUIRE(mkdir("sandbox-test-write/b", 0700) == 0);
    REQUIRE(mkdir("sandbox-test-other", 0700) == 0);
    for (const char *name :
         {"sandbox-test-read/file", "sandbox-test-write/a/file", "sandbox-test-other/file"}) {
        const int made = open(name, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        REQUIRE(made >= 0);
        close(made);
    }
    const int read_folder = open("sandbox-test-read", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const int write_folder = open("sandbox-test-write", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const int other_folder = open("sandbox-test-other", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    REQUIRE(read_folder >= 0);
    REQUIRE(write_folder >= 0);
    REQUIRE(other_folder >= 0);
    // -1 is a mode with no such folder.
    const SandboxFolders folders = {.read = {read_folder, -1}, .write = {write_folder}};

    struct Case {
        std::string name;
        std::function<bool()> work;
    };
    const std::vector<Case> cases = {
        {"reads a file beneath a read folder",
         [=] { return opens(read_folder, "file", O_RDONLY); }},
        {"does not write a file beneath a read folder",
         [=] { return !opens(read_folder, "file", O_WRONLY) && errno == EACCES; }},
        {"does not make a file beneath a read folder",
         [=] { return !opens(read_folder, "new", O_WRONLY | O_CREAT) && errno == EACCES; }},
        {"reads and writes a file beneath a write folder",
         [=] { return opens(write_folder, "a/file", O_RDWR); }},
        {"makes a file and a directory beneath a write folder",
         [=] {
             return opens(write_folder, "a/new", O_WRONLY | O_CREAT | O_EXCL) &&
                    mkdirat(write_folder, "c", 0700) == 0;
         }},
        {"renames a file between two directories of a write folder",
         [=] { return renameat(write_folder, "a/file", write_folder, "b/file") == 0; }},
        {"removes a file beneath a write folder",
         [=] { return unlinkat(write_folder, "b/file", 0) == 0; }},
        {"does not read a file of a different folder that is open",
         [=] { return !opens(other_folder, "file", O_RDONLY) && errno == EACCES; }},
        {"does not read a file by its path",
         [] { return !opens(AT_FDCWD, "sandbox-test-other/file", O_RDONLY) && errno == EACCES; }},
        {"does not read a file of the system",
         [] { return !opens(AT_FDCWD, "/etc/passwd", O_RDONLY) && errno == EACCES; }},
        {"does not list the directory above a folder",
         [] { return !opens(AT_FDCWD, ".", O_RDONLY | O_DIRECTORY) && errno == EACCES; }},
        {"does not move a file out of a write folder",
         [=] { return renameat(write_folder, "a/new", other_folder, "moved") != 0; }},
        {"does not remove a file of a different folder",
         [=] { return unlinkat(other_folder, "file", 0) != 0 && errno == EACCES; }},
    };
    bool has_landlock = true;
    for (const Case &item : cases) {
        CAPTURE(item.name);
        const int32_t status = after_file_restriction(folders, item.work);
        if (status == 4) {
            // The kernel has no Landlock: restrict_files says so and restricts nothing.
            has_landlock = false;
            break;
        }
        CHECK_EQ(status, 0);
    }
    MESSAGE("Landlock of the kernel: " << std::string(has_landlock ? "on" : "not available"));

    close(read_folder);
    close(write_folder);
    close(other_folder);
    // The test process itself has no restriction: only the children called the function.
    CHECK_FALSE(files_restricted());
    std::filesystem::remove_all("sandbox-test-read");
    std::filesystem::remove_all("sandbox-test-write");
    std::filesystem::remove_all("sandbox-test-other");
}

TEST_CASE("system call filter of the start") {
    struct Case {
        std::string name;
        Mode mode = Mode::SP;
        // True if the filter of the requests is also on the child.
        bool then_requests = false;
        std::function<void()> work;
        // SIGSYS if the kernel must stop the process, or 0.
        int32_t signal = 0;
    };
    const std::vector<Case> cases = {
        {.name = "the names of a folder, as for the key files", .work = list_folder},
        {.name = "the state of a file by its path",
         .work =
             [] {
                 struct stat state = {};
                 (void)stat(".", &state);
             }},
        {.name = "the question if stdout is a terminal",
         .work =
             [] {
                 struct winsize size = {};
                 (void)ioctl(STDOUT_FILENO, TIOCGWINSZ, &size);
             }},
        {.name = "a different ioctl",
         .work =
             [] {
                 int count = 0;
                 (void)ioctl(STDIN_FILENO, FIONREAD, &count);
             },
         .signal = SIGSYS},
        {.name = "a socket",
         .work = [] { (void)socket(AF_INET, SOCK_STREAM, 0); },
         .signal = SIGSYS},
        {.name = "a new process", .work = [] { (void)fork(); }, .signal = SIGSYS},
        {.name = "a new program",
         .work =
             [] {
                 char *const arguments[] = {nullptr};
                 (void)execve("/bin/true", arguments, arguments);
             },
         .signal = SIGSYS},
        {.name = "an open for writing",
         .work = [] { (void)open("/dev/null", O_WRONLY); },
         .signal = SIGSYS},
        {.name = "a file removed in a mode with no store",
         .work = [] { (void)unlink("sandbox-test-absent"); },
         .signal = SIGSYS},
        {.name = "a file removed in a mode with a store",
         .mode = Mode::PUBLISH,
         .work = [] { (void)unlink("sandbox-test-absent"); }},
        {.name = "the filter of the requests goes on after it",
         .then_requests = true,
         .work = [] { (void)getpid(); }},
        {.name = "the names of a folder after the filter of the requests",
         .then_requests = true,
         .work = list_folder,
         .signal = SIGSYS},
        {.name = "a third filter after the filter of the requests",
         .then_requests = true,
         .work = [] { restrict_system_calls(Mode::SP); },
         .signal = SIGSYS},
    };
    for (const Case &item : cases) {
        CAPTURE(item.name);
        const ChildEnd end = after_start_filter(item.mode, item.then_requests, item.work);
        CHECK_EQ(end.signal, item.signal);
        CHECK_EQ(end.status, 0);
    }
}

// Runs `work` in a child process after restrict_files_of_start with `paths`, and after
// restrict_files with `folders` if `then_requests` is true. The child exits with the
// status 0 if `work` returns true, with 1 if not, and with 4 if the kernel has no
// Landlock.
static int32_t after_start_file_restriction(const SandboxPaths &paths, bool then_requests,
                                            const SandboxFolders &folders,
                                            const std::function<bool()> &work) {
    const pid_t child = fork();
    if (child < 0) {
        throw std::runtime_error("cannot fork for the sandbox test");
    }
    if (child == 0) {
        if (!restrict_files_of_start(paths)) {
            _exit(4);
        }
        if (then_requests && !restrict_files(folders)) {
            _exit(5);
        }
        _exit(work() ? 0 : 1);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status)) {
        return -1;
    }
    return WEXITSTATUS(status);
}

TEST_CASE("file restriction of the start") {
    for (const char *name : {"sandbox-start-keys", "sandbox-start-metadata", "sandbox-start-files",
                             "sandbox-start-store", "sandbox-start-other"}) {
        REQUIRE(mkdir(name, 0700) == 0);
    }
    for (const char *name :
         {"sandbox-start-keys/key", "sandbox-start-metadata/peer", "sandbox-start-files/named",
          "sandbox-start-files/beside", "sandbox-start-other/file"}) {
        const int made = open(name, O_WRONLY | O_CREAT | O_CLOEXEC, 0600);
        REQUIRE(made >= 0);
        close(made);
    }
    const int metadata = open("sandbox-start-metadata", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    const int other = open("sandbox-start-other", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    REQUIRE(metadata >= 0);
    REQUIRE(other >= 0);
    // The start: a key folder, the metadata folder, one named file, a path that does not
    // exist, and the store.
    const SandboxPaths paths = {
        .read = {"sandbox-start-keys", "sandbox-start-metadata", "sandbox-start-files/named",
                 "sandbox-start-absent"},
        .write = {"sandbox-start-store"},
    };
    // The requests: the metadata folder, and a folder that the start did not have.
    const SandboxFolders folders = {.read = {metadata, other}, .write = {}};

    struct Case {
        std::string name;
        bool then_requests = false;
        std::function<bool()> work;
    };
    const std::vector<Case> cases = {
        {"reads a file of a key folder by its path", false,
         [] { return opens(AT_FDCWD, "sandbox-start-keys/key", O_RDONLY); }},
        {"lists a key folder", false,
         [] { return opens(AT_FDCWD, "sandbox-start-keys", O_RDONLY | O_DIRECTORY); }},
        {"reads a named file", false,
         [] { return opens(AT_FDCWD, "sandbox-start-files/named", O_RDONLY); }},
        {"does not read the file beside a named file", false,
         [] {
             return !opens(AT_FDCWD, "sandbox-start-files/beside", O_RDONLY) && errno == EACCES;
         }},
        {"does not write a named file", false,
         [] { return !opens(AT_FDCWD, "sandbox-start-files/named", O_WRONLY) && errno == EACCES; }},
        {"does not read a file of a different folder", false,
         [] { return !opens(AT_FDCWD, "sandbox-start-other/file", O_RDONLY) && errno == EACCES; }},
        {"does not read a file of the system", false,
         [] { return !opens(AT_FDCWD, "/etc/passwd", O_RDONLY) && errno == EACCES; }},
        {"does not make a folder outside the store", false,
         [] { return mkdir("sandbox-start-new", 0700) != 0 && errno == EACCES; }},
        {"makes a file in the store", false,
         [] { return opens(AT_FDCWD, "sandbox-start-store/new", O_WRONLY | O_CREAT | O_EXCL); }},
        {"reads the metadata folder after the restriction of the requests", true,
         [=] { return opens(metadata, "peer", O_RDONLY); }},
        {"does not read a key file after the restriction of the requests", true,
         [] { return !opens(AT_FDCWD, "sandbox-start-keys/key", O_RDONLY) && errno == EACCES; }},
        {"does not read a named file after the restriction of the requests", true,
         [] { return !opens(AT_FDCWD, "sandbox-start-files/named", O_RDONLY) && errno == EACCES; }},
        {"does not write the store after a restriction of the requests with no store", true,
         [] {
             return !opens(AT_FDCWD, "sandbox-start-store/later", O_WRONLY | O_CREAT) &&
                    errno == EACCES;
         }},
        // The second restriction cannot give what the first one refused.
        {"does not read a folder that only the restriction of the requests has", true,
         [=] { return !opens(other, "file", O_RDONLY) && errno == EACCES; }},
    };
    bool has_landlock = true;
    for (const Case &item : cases) {
        CAPTURE(item.name);
        const int32_t status =
            after_start_file_restriction(paths, item.then_requests, folders, item.work);
        if (status == 4) {
            has_landlock = false;
            break;
        }
        CHECK_EQ(status, 0);
    }
    MESSAGE("Landlock of the kernel, two restrictions: "
            << std::string(has_landlock ? "on" : "not available"));

    close(metadata);
    close(other);
    CHECK_FALSE(files_restricted());
    for (const char *name : {"sandbox-start-keys", "sandbox-start-metadata", "sandbox-start-files",
                             "sandbox-start-store", "sandbox-start-other"}) {
        std::filesystem::remove_all(name);
    }
}
