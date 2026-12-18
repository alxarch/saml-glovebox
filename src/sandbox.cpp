#include "sandbox.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#include "refusal.hpp"

#if defined(__aarch64__)
static const uint32_t SANDBOX_ARCHITECTURE = AUDIT_ARCH_AARCH64;
#elif defined(__x86_64__)
static const uint32_t SANDBOX_ARCHITECTURE = AUDIT_ARCH_X86_64;
#else
#error "the system call filter knows only aarch64 and x86_64"
#endif

#if defined(__x86_64__)
// The first system call number of the x32 form of x86_64. The filter has the numbers of
// the 64-bit form only.
static const uint32_t X32_SYSTEM_CALL_BIT = 0x40000000;
#endif

// The flags of an open that can change a file. With none of them the open is for reading.
static const uint32_t OPEN_WRITE_FLAGS =
    O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | O_TMPFILE;

static const uint32_t FILTER_ALLOW = SECCOMP_RET_ALLOW;
static const uint32_t FILTER_STOP = SECCOMP_RET_KILL_PROCESS;

// One instruction of the filter. `if_true` and `if_false` are the numbers of instructions
// to skip.
static sock_filter instruction(uint16_t code, uint8_t if_true, uint8_t if_false, uint32_t value) {
    return {.code = code, .jt = if_true, .jf = if_false, .k = value};
}

static sock_filter load(uint32_t offset) {
    return instruction(BPF_LD | BPF_W | BPF_ABS, 0, 0, offset);
}

static sock_filter answer(uint32_t action) {
    return instruction(BPF_RET | BPF_K, 0, 0, action);
}

// The offset of the low 32 bits of an argument of the system call. The two architectures
// are little-endian. The arguments that the filter reads are 32-bit values.
static uint32_t argument_offset(uint32_t index) {
    return static_cast<uint32_t>(offsetof(seccomp_data, args)) + index * 8;
}

// Permits a system call with each value of its arguments. The number of the system call
// is loaded before and after these instructions.
static void permit(std::vector<sock_filter> &filter, int64_t number) {
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, static_cast<uint32_t>(number)));
    filter.push_back(answer(FILTER_ALLOW));
}

// Permits a system call only if no bit of `mask` is in its argument `index`.
static void permit_without_bits(std::vector<sock_filter> &filter, int64_t number, uint32_t index,
                                uint32_t mask) {
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, static_cast<uint32_t>(number)));
    filter.push_back(load(argument_offset(index)));
    filter.push_back(instruction(BPF_JMP | BPF_JSET | BPF_K, 0, 1, mask));
    filter.push_back(answer(FILTER_STOP));
    filter.push_back(answer(FILTER_ALLOW));
}

// Permits a system call only if each bit of `mask` is in its argument `index`.
static void permit_with_bits(std::vector<sock_filter> &filter, int64_t number, uint32_t index,
                             uint32_t mask) {
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 0, 5, static_cast<uint32_t>(number)));
    filter.push_back(load(argument_offset(index)));
    filter.push_back(instruction(BPF_ALU | BPF_AND | BPF_K, 0, 0, mask));
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, mask));
    filter.push_back(answer(FILTER_STOP));
    filter.push_back(answer(FILTER_ALLOW));
}

// Permits a system call only if its first argument is stdout or stderr.
static void permit_to_output(std::vector<sock_filter> &filter, int64_t number) {
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 0, 5, static_cast<uint32_t>(number)));
    filter.push_back(load(argument_offset(0)));
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 2, 0, 1));
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, 2));
    filter.push_back(answer(FILTER_STOP));
    filter.push_back(answer(FILTER_ALLOW));
}

// The system calls of each mode, with each value of their arguments. The list is what the
// process and the Fil-C runtime use after the start in the tests, and the calls that a
// signal, a stop or a new thread can need.
static const std::vector<int64_t> BASE_SYSTEM_CALLS = {
    // Input, and the files that a request reads.
    SYS_read,
    SYS_close,
    SYS_fstat,
    SYS_lseek,
    // openat2 gives its flags in memory, where a filter cannot read them: see
    // restrict_system_calls.
    SYS_openat2,
    // Memory. mmap and mprotect are in the filter with a rule for their arguments.
    SYS_munmap,
    SYS_mremap,
    SYS_madvise,
    SYS_brk,
    // Threads of the Fil-C runtime. clone is in the filter with a rule.
    SYS_futex,
    SYS_sched_yield,
    SYS_sched_getaffinity,
    SYS_set_robust_list,
    SYS_rseq,
    SYS_membarrier,
    SYS_gettid,
    SYS_getpid,
    // Signals, also for a stop of the process by the runtime.
    SYS_rt_sigprocmask,
    SYS_rt_sigaction,
    SYS_rt_sigreturn,
    SYS_restart_syscall,
    SYS_sigaltstack,
    SYS_tgkill,
    // Time and random bytes.
    SYS_clock_gettime,
    SYS_clock_nanosleep,
    SYS_nanosleep,
    SYS_getrandom,
    // The check of the owner of a file.
    SYS_getuid,
    SYS_geteuid,
    SYS_getgid,
    SYS_getegid,
    // The end of a thread and of the process.
    SYS_exit,
    SYS_exit_group,
};

// The system calls that only a mode with a store uses: it writes files there.
static const std::vector<int64_t> STORE_SYSTEM_CALLS = {
    SYS_write,     SYS_writev,   SYS_dup,      SYS_fcntl,      SYS_fsync,      SYS_fdatasync,
    SYS_mkdirat,   SYS_renameat, SYS_unlinkat, SYS_getdents64, SYS_newfstatat,
#ifdef SYS_renameat2
    SYS_renameat2,
#endif
};

static bool has_store(Mode mode) {
    // The compiler stops if a mode has no `case` here.
    switch (mode) {
    case Mode::FEED:
    case Mode::PUBLISH:
        return true;
    case Mode::SP:
    case Mode::IDP:
    case Mode::PEERS:
        return false;
    }
    return false;
}

// Set one time, by restrict_system_calls. A filter cannot be removed.
static bool restricted = false;

bool system_calls_restricted() {
    return restricted;
}

void restrict_system_calls(Mode mode) {
    std::vector<sock_filter> filter;
    // A system call of a different architecture has different numbers.
    filter.push_back(load(offsetof(seccomp_data, arch)));
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, SANDBOX_ARCHITECTURE));
    filter.push_back(answer(FILTER_STOP));
    filter.push_back(load(offsetof(seccomp_data, nr)));
#if defined(__x86_64__)
    filter.push_back(instruction(BPF_JMP | BPF_JGE | BPF_K, 0, 1, X32_SYSTEM_CALL_BIT));
    filter.push_back(answer(FILTER_STOP));
#endif

    for (int64_t number : BASE_SYSTEM_CALLS) {
        permit(filter, number);
    }
    // A new thread, and not a new process.
    permit_with_bits(filter, SYS_clone, 0, CLONE_VM | CLONE_THREAD);
    // No memory that can run as code.
    permit_without_bits(filter, SYS_mmap, 2, PROT_EXEC);
    permit_without_bits(filter, SYS_mprotect, 2, PROT_EXEC);
    // An open for reading. The process opens most files with openat2, which the filter
    // cannot examine. A mode with no store has no call that writes to such a file.
    permit_without_bits(filter, SYS_openat, 2, OPEN_WRITE_FLAGS);
#ifdef SYS_open
    permit_without_bits(filter, SYS_open, 1, OPEN_WRITE_FLAGS);
#endif

    if (has_store(mode)) {
        for (int64_t number : STORE_SYSTEM_CALLS) {
            permit(filter, number);
        }
    } else {
        permit_to_output(filter, SYS_write);
        permit_to_output(filter, SYS_writev);
    }
    filter.push_back(answer(FILTER_STOP));

    sock_fprog program = {
        .len = static_cast<uint16_t>(filter.size()),
        .filter = filter.data(),
    };
    // A process with no privilege can install a filter only with no_new_privs.
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0) != 0) {
        throw StartError{"the process cannot restrict its system calls (seccomp). The setting "
                         "process.sandbox=false starts it with no restriction"};
    }
    restricted = true;
}
