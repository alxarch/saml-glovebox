#include "sandbox.hpp"

#include <cstddef>
#include <cstdint>
#include <limits>
#include <string>
#include <utility>
#include <vector>

#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#include "handles.hpp"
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
// O_TMPFILE has also the bit of O_DIRECTORY, which an open of a folder for reading has: only
// its own bit is in the list.
static const uint32_t OPEN_WRITE_FLAGS =
    O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND | (O_TMPFILE & ~O_DIRECTORY);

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

// A rule for one argument of a system call. The function that takes the rule tells how it
// compares the argument with `value`.
struct ArgumentRule {
    // The number of the system call.
    int64_t number = 0;
    // The position of the argument. The first argument is 0.
    uint32_t index = 0;
    uint32_t value = 0;
};

// Permits a system call only if no bit of `rule.value` is in its argument
// `rule.index`.
static void permit_without_bits(std::vector<sock_filter> &filter, const ArgumentRule &rule) {
    filter.push_back(
        instruction(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, static_cast<uint32_t>(rule.number)));
    filter.push_back(load(argument_offset(rule.index)));
    filter.push_back(instruction(BPF_JMP | BPF_JSET | BPF_K, 0, 1, rule.value));
    filter.push_back(answer(FILTER_STOP));
    filter.push_back(answer(FILTER_ALLOW));
}

// Permits a system call only if each bit of `rule.value` is in its argument
// `rule.index`.
static void permit_with_bits(std::vector<sock_filter> &filter, const ArgumentRule &rule) {
    filter.push_back(
        instruction(BPF_JMP | BPF_JEQ | BPF_K, 0, 5, static_cast<uint32_t>(rule.number)));
    filter.push_back(load(argument_offset(rule.index)));
    filter.push_back(instruction(BPF_ALU | BPF_AND | BPF_K, 0, 0, rule.value));
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, rule.value));
    filter.push_back(answer(FILTER_STOP));
    filter.push_back(answer(FILTER_ALLOW));
}

// Permits a system call only if its argument `rule.index` is `rule.value`.
static void permit_with_value(std::vector<sock_filter> &filter, const ArgumentRule &rule) {
    filter.push_back(
        instruction(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, static_cast<uint32_t>(rule.number)));
    filter.push_back(load(argument_offset(rule.index)));
    filter.push_back(instruction(BPF_JMP | BPF_JEQ | BPF_K, 1, 0, rule.value));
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
// x86_64 has also the older calls that take a path with no folder. The C library uses
// them there. aarch64 does not have them.
#ifdef SYS_mkdir
    SYS_mkdir,
#endif
#ifdef SYS_rename
    SYS_rename,
#endif
#ifdef SYS_unlink
    SYS_unlink,
#endif
#ifdef SYS_rmdir
    SYS_rmdir,
#endif
#ifdef SYS_stat
    SYS_stat,
#endif
#ifdef SYS_lstat
    SYS_lstat,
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

// The Landlock interface of the kernel. The values are in this file because the headers of
// the Fil-C toolchain can be older than the kernel.
struct LandlockRuleset {
    uint64_t handled_access_fs = 0;
};

// The layout of the kernel: packed, 12 bytes.
struct [[gnu::packed]] LandlockPathBeneath {
    uint64_t allowed_access = 0;
    int32_t parent_fd = -1;
};

static const uint32_t LANDLOCK_VERSION_FLAG = 1;
static const uint32_t LANDLOCK_RULE_PATH = 1;

static const uint64_t LANDLOCK_FS_WRITE_FILE = 1ULL << 1;
static const uint64_t LANDLOCK_FS_READ_FILE = 1ULL << 2;
static const uint64_t LANDLOCK_FS_READ_DIR = 1ULL << 3;
static const uint64_t LANDLOCK_FS_REMOVE_DIR = 1ULL << 4;
static const uint64_t LANDLOCK_FS_REMOVE_FILE = 1ULL << 5;
static const uint64_t LANDLOCK_FS_MAKE_DIR = 1ULL << 7;
static const uint64_t LANDLOCK_FS_MAKE_REG = 1ULL << 8;
static const uint64_t LANDLOCK_FS_REFER = 1ULL << 13;
static const uint64_t LANDLOCK_FS_TRUNCATE = 1ULL << 14;

// Each file access right of a version of Landlock: the ruleset refuses each of them where
// no rule permits it. Version 1 has the bits 0 to 12, version 2 adds REFER (13), version 3
// TRUNCATE (14) and version 5 IOCTL_DEV (15).
static uint64_t landlock_rights_of(int64_t version) {
    uint64_t rights = (1ULL << 13) - 1;
    if (version >= 2) {
        rights |= 1ULL << 13;
    }
    if (version >= 3) {
        rights |= 1ULL << 14;
    }
    if (version >= 5) {
        rights |= 1ULL << 15;
    }
    return rights;
}

// The result of a Landlock system call. Fil-C can give an error as a large value and not
// as -1: each value that is negative or not a small number is an error.
static int64_t landlock_result(int64_t result) {
    if (result < 0 || result > std::numeric_limits<int32_t>::max()) {
        return -1;
    }
    return result;
}

// The version of Landlock of the kernel. 0 if the kernel has none, or has it turned off.
static int64_t landlock_version() {
    const int64_t version = landlock_result(syscall(SYS_landlock_create_ruleset, nullptr,
                                                    static_cast<size_t>(0), LANDLOCK_VERSION_FLAG));
    return version < 0 ? 0 : version;
}

bool kernel_has_landlock(bool with_store) {
    return landlock_version() >= (with_store ? 2 : 1);
}

// One rule of a restriction: an open file or folder, and what the process can do with it
// and beneath it.
struct LandlockRule {
    int32_t file = -1;
    uint64_t rights = 0;
};

// The rights of a file that the process reads.
static const uint64_t LANDLOCK_READ_FILE_RIGHTS = LANDLOCK_FS_READ_FILE;
// The rights of a folder where the process reads files.
static const uint64_t LANDLOCK_READ_FOLDER_RIGHTS = LANDLOCK_FS_READ_FILE | LANDLOCK_FS_READ_DIR;
// The rights of a folder where the process also makes, writes, renames and removes files.
// Some of them are only in a later version of Landlock: see landlock_rights_of.
static const uint64_t LANDLOCK_WRITE_FOLDER_RIGHTS =
    LANDLOCK_READ_FOLDER_RIGHTS | LANDLOCK_FS_WRITE_FILE | LANDLOCK_FS_REMOVE_DIR |
    LANDLOCK_FS_REMOVE_FILE | LANDLOCK_FS_MAKE_DIR | LANDLOCK_FS_MAKE_REG | LANDLOCK_FS_REFER |
    LANDLOCK_FS_TRUNCATE;

// The start error of a file restriction that the kernel does not give.
static StartError no_landlock(const std::string &reason) {
    return StartError{"the process cannot restrict its files (Landlock): " + reason +
                      ". The option --sandbox syscalls starts it with the system call "
                      "filter only, and --sandbox off with no restriction"};
}

// Puts one restriction with these rules on the thread. `has_write_folder` is true if a
// rule is for a folder where the process writes. Throws StartError if the kernel has no
// Landlock or refuses a step: the process does not go on with no restriction.
static void restrict_to_rules(const std::vector<LandlockRule> &rules, bool has_write_folder) {
    const int64_t version = landlock_version();
    if (version < 1) {
        throw no_landlock("the kernel has no Landlock, or has it turned off");
    }
    // Version 1 refuses each rename between two directories, also beneath one folder.
    if (has_write_folder && version < 2) {
        throw no_landlock("the store needs version 2 of Landlock (Linux 5.19)");
    }
    const uint64_t handled = landlock_rights_of(version);
    const LandlockRuleset attributes = {.handled_access_fs = handled};
    const int64_t made = landlock_result(syscall(SYS_landlock_create_ruleset, &attributes,
                                                 sizeof(attributes), static_cast<uint32_t>(0)));
    if (made < 0) {
        throw no_landlock("the kernel refuses the set of rules");
    }
    const FileDescriptor ruleset(static_cast<int32_t>(made));
    for (const LandlockRule &item : rules) {
        const LandlockPathBeneath rule = {
            .allowed_access = item.rights & handled,
            .parent_fd = item.file,
        };
        if (landlock_result(syscall(SYS_landlock_add_rule, ruleset.value, LANDLOCK_RULE_PATH, &rule,
                                    static_cast<uint32_t>(0))) != 0) {
            throw no_landlock("the kernel refuses a rule");
        }
    }
    // A process with no privilege can restrict itself only with no_new_privs.
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        landlock_result(
            syscall(SYS_landlock_restrict_self, ruleset.value, static_cast<uint32_t>(0))) != 0) {
        throw no_landlock("the kernel refuses the restriction");
    }
}

// Set one time, by restrict_files_of_start.
static bool files_are_restricted_at_start = false;

bool files_restricted_at_start() {
    return files_are_restricted_at_start;
}

void restrict_files_of_start(const SandboxPaths &paths) {
    // The open files of the rules: closed at the end of the function.
    std::vector<FileDescriptor> opened;
    std::vector<LandlockRule> rules;
    bool has_write_folder = false;
    for (const std::string &path : paths.read) {
        // O_PATH: the file is not read, it only names the place of the rule.
        FileDescriptor file(open(path.c_str(), O_PATH | O_CLOEXEC));
        struct stat status = {};
        if (file.value < 0 || fstat(file.value, &status) != 0) {
            continue;
        }
        // A rule of a file cannot have a right of a folder.
        rules.push_back({
            .file = file.value,
            .rights =
                S_ISDIR(status.st_mode) ? LANDLOCK_READ_FOLDER_RIGHTS : LANDLOCK_READ_FILE_RIGHTS,
        });
        opened.push_back(std::move(file));
    }
    for (const std::string &path : paths.write) {
        FileDescriptor folder(open(path.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC));
        if (folder.value < 0) {
            continue;
        }
        rules.push_back({.file = folder.value, .rights = LANDLOCK_WRITE_FOLDER_RIGHTS});
        opened.push_back(std::move(folder));
        has_write_folder = true;
    }
    restrict_to_rules(rules, has_write_folder);
    files_are_restricted_at_start = true;
}

// Set one time, by restrict_files. A Landlock restriction cannot be removed.
static bool files_are_restricted = false;

bool files_restricted() {
    return files_are_restricted;
}

void restrict_files(const SandboxFolders &folders) {
    std::vector<LandlockRule> rules;
    bool has_write_folder = false;
    for (int32_t folder : folders.read) {
        if (folder >= 0) {
            rules.push_back({.file = folder, .rights = LANDLOCK_READ_FOLDER_RIGHTS});
        }
    }
    for (int32_t folder : folders.write) {
        if (folder >= 0) {
            rules.push_back({.file = folder, .rights = LANDLOCK_WRITE_FOLDER_RIGHTS});
            has_write_folder = true;
        }
    }
    restrict_to_rules(rules, has_write_folder);
    files_are_restricted = true;
}

// Set one time, by restrict_system_calls. A filter cannot be removed.
static bool restricted = false;

bool system_calls_restricted() {
    return restricted;
}

// The system calls that only the start uses: it reads the settings, the descriptor and the
// key folders, prepares the metadata folder, and installs the restrictions of the requests.
static const std::vector<int64_t> START_SYSTEM_CALLS = {
    SYS_readv,
    SYS_fcntl,
    SYS_getdents64,
    SYS_newfstatat,
    SYS_readlinkat,
    // realpath of a relative path of an option.
    SYS_getcwd,
    SYS_mkdirat,
// The older calls of x86_64 for the same work: see STORE_SYSTEM_CALLS.
#ifdef SYS_stat
    SYS_stat,
#endif
#ifdef SYS_lstat
    SYS_lstat,
#endif
#ifdef SYS_readlink
    SYS_readlink,
#endif
#ifdef SYS_mkdir
    SYS_mkdir,
#endif
    // The restrictions of the requests: restrict_files and restrict_system_calls.
    SYS_prctl,
    SYS_landlock_create_ruleset,
    SYS_landlock_add_rule,
    SYS_landlock_restrict_self,
};

// The part of the process that a filter is for.
enum class FilterStage : uint8_t { START, REQUESTS };

static void install_filter(Mode mode, FilterStage stage) {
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
    if (stage == FilterStage::START) {
        for (int64_t number : START_SYSTEM_CALLS) {
            permit(filter, number);
        }
        // The C library asks one time if stdout is a terminal, at the first line that the
        // check and self-test commands print.
        permit_with_value(filter, {.number = SYS_ioctl, .index = 1, .value = TIOCGWINSZ});
    }
    // A new thread, and not a new process.
    permit_with_bits(filter, {.number = SYS_clone, .index = 0, .value = CLONE_VM | CLONE_THREAD});
    // No memory that can run as code.
    permit_without_bits(filter, {.number = SYS_mmap, .index = 2, .value = PROT_EXEC});
    permit_without_bits(filter, {.number = SYS_mprotect, .index = 2, .value = PROT_EXEC});
    // An open for reading. The process opens most files with openat2, which the filter
    // cannot examine. A mode with no store has no call that writes to such a file.
    permit_without_bits(filter, {.number = SYS_openat, .index = 2, .value = OPEN_WRITE_FLAGS});
#ifdef SYS_open
    permit_without_bits(filter, {.number = SYS_open, .index = 1, .value = OPEN_WRITE_FLAGS});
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
        throw StartError{"the process cannot restrict its system calls (seccomp): the kernel "
                         "refuses the filter, or the executable runs under a translator such "
                         "as Rosetta. The option --sandbox off starts it with no restriction"};
    }
}

void restrict_system_calls_of_start(Mode mode) {
    install_filter(mode, FilterStage::START);
}

void restrict_system_calls(Mode mode) {
    install_filter(mode, FilterStage::REQUESTS);
    restricted = true;
}
