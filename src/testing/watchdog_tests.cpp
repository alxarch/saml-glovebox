// The C++ tests of the request watchdog. The watchdog stops the process from a second
// thread, so the check runs it in a child process.
#include <chrono>
#include <stdexcept>
#include <string>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#include "../limits.hpp"
#include "../watchdog.hpp"
#include "unit_tests.hpp"

namespace {
int run_child(void (*body)()) {
    const pid_t child = fork();
    if (child < 0) {
        throw std::runtime_error("cannot fork for the watchdog test");
    }
    if (child == 0) {
        body();
        _exit(0);
    }
    int status = 0;
    if (waitpid(child, &status, 0) != child) {
        throw std::runtime_error("cannot wait for the watchdog test");
    }
    if (!WIFEXITED(status)) {
        return -1;
    }
    return WEXITSTATUS(status);
}

void miss_deadline() {
    watchdog_start();
    watchdog_begin(20);
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
}

void meet_deadline() {
    watchdog_start();
    watchdog_begin(20);
    watchdog_end();
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
}
} // namespace

void run_watchdog_tests() {
    run_test("watchdog exits with the time limit status", {},
             [] { CHECK(run_child(miss_deadline) == EXIT_TIME_LIMIT); });
    run_test("watchdog_end cancels the deadline", {}, [] { CHECK(run_child(meet_deadline) == 0); });
}
