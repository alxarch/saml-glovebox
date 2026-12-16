// The C++ tests of the request watchdog. The watchdog stops the process from a second
// thread, so the check runs it in a child process.
#include <doctest/doctest.h>

#include <chrono>
#include <stdexcept>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#include "../limits.hpp"
#include "../watchdog.hpp"

TEST_CASE("watchdog") {
    SUBCASE("watchdog exits with the time limit status") {
        const pid_t child = fork();
        if (child < 0) {
            throw std::runtime_error("cannot fork for the watchdog test");
        }
        if (child == 0) {
            watchdog_start();
            watchdog_begin(20);
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            _exit(0);
        }
        int status = 0;
        CHECK_EQ(waitpid(child, &status, 0), child);
        if (WIFEXITED(status)) {
            CHECK_EQ(WEXITSTATUS(status), EXIT_TIME_LIMIT);
        } else {
            CHECK(false);
        }
    }

    SUBCASE("watchdog_end cancels the deadline") {
        const pid_t child = fork();
        if (child < 0) {
            throw std::runtime_error("cannot fork for the watchdog test");
        }
        if (child == 0) {
            watchdog_start();
            watchdog_begin(20);
            watchdog_end();
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            _exit(0);
        }
        int status = 0;
        CHECK_EQ(waitpid(child, &status, 0), child);
        if (WIFEXITED(status)) {
            CHECK_EQ(WEXITSTATUS(status), 0);
        } else {
            CHECK(false);
        }
    }
}
