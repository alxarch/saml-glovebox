// The time limit of a request. SPECIFICATION.md, section 4.3.
//
// A second thread, the watchdog, looks at the clock. If a request is not complete at its
// deadline, the watchdog stops the process with the status EXIT_TIME_LIMIT. The process
// writes no response: its state after a message that takes too long is not known.
#pragma once
#include <cstdint>

// Starts the watchdog thread. Call it one time, before the first request.
void watchdog_start();

// The work of a request starts: it must be complete in `limit_ms` milliseconds.
void watchdog_begin(int64_t limit_ms);

// The work of the request is complete: there is no deadline.
void watchdog_end();
