#include "watchdog.hpp"

#include <atomic>
#include <chrono>
#include <cstdint>
#include <thread>

#include <unistd.h>

#include "limits.hpp"

// The time of the deadline in milliseconds, on the clock of now_ms(). 0 is "no request".
// The main thread writes it and the watchdog thread reads it, so it is atomic.
static std::atomic<int64_t> deadline_ms = 0;

// How often the watchdog looks at the clock.
static const int32_t CHECK_EVERY_MS = 5;

// Milliseconds on a clock that only goes forward. A change of the system time does not
// change it.
static int64_t now_ms() {
    std::chrono::steady_clock::duration since_start =
        std::chrono::steady_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::milliseconds>(since_start).count();
}

// The function of the watchdog thread. It does not return.
static void watch() {
    for (;;) {
        std::this_thread::sleep_for(std::chrono::milliseconds(CHECK_EVERY_MS));
        int64_t deadline = deadline_ms.load();
        if (deadline != 0 && now_ms() >= deadline) {
            // _exit stops the process at once. It does not run the cleanup of the main
            // thread, which can be in a loop with no end. The thread writes no log line:
            // a write to a full stderr pipe waits, and the exit status tells the caller.
            _exit(EXIT_TIME_LIMIT);
        }
    }
}

void watchdog_start() {
    std::thread thread(watch);
    thread.detach();
}

void watchdog_begin(int64_t limit_ms) {
    deadline_ms.store(now_ms() + limit_ms);
}

void watchdog_end() {
    deadline_ms.store(0);
}
