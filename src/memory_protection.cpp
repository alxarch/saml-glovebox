#include "memory_protection.hpp"

#include <cstdint>

#include <sys/prctl.h>

#include "refusal.hpp"

void protect_memory() {
    // PR_SET_DUMPABLE stops the two forms of a core dump: a file, and a program that gets the
    // dump (a core_pattern that starts with "|", for example systemd-coredump). RLIMIT_CORE
    // stops only the file, so it adds nothing here. The process uses no setrlimit: the
    // limits do not work well with the Fil-C runtime (SPECIFICATION.md, section 4.6).
    int32_t changed = prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    if (changed != 0) {
        throw StartError{"the process cannot make its memory private (PR_SET_DUMPABLE)"};
    }
}
