// Tests of the system call filter of process.sandbox: SPECIFICATION.md, section 4.7.

#include <csignal>
#include <cstdint>
#include <functional>
#include <stdexcept>
#include <string>

#include <doctest/doctest.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/socket.h>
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
