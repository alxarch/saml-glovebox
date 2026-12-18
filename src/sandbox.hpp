// The restriction of the files and the system calls of the process. SPECIFICATION.md,
// section 4.7.
#pragma once

#include <cstdint>
#include <vector>

#include "mode.hpp"

// Restricts the process to the system calls that a mode needs to answer requests. The
// kernel stops the process with the signal SIGSYS at a different call. The process calls
// it one time, after the start and before it reads the first request: the start reads the
// descriptor, the keys and the settings, and no request needs them again.
//
// After the call the process cannot open a socket, start a process or a program, map
// memory that can run as code, or use a system call that is not in the list of the mode.
// The modes sp, idp and peers write only to stdout and stderr. The modes feed and
// publish also write the files of their store.
//
// The restriction is a seccomp filter. It does not restrict the files that the process
// can read. The Fil-C runtime puts the filter on the threads that it made. The first
// thread of the process, which the runtime keeps, does not get it.
//
// Throws StartError if the kernel refuses the filter.
void restrict_system_calls(Mode mode);

// True after restrict_system_calls: the filter is on the process.
bool system_calls_restricted();

// The open folders that the process can use after restrict_files. -1 is no folder.
struct SandboxFolders {
    // Folders where the process reads files.
    std::vector<int32_t> read;
    // Folders where the process also makes, writes, renames and removes files.
    std::vector<int32_t> write;
};

// Restricts the files of the process to the files beneath `folders`, with Landlock. A
// different file cannot be opened, made, renamed or removed: the call gives EACCES. The
// process calls it one time, before restrict_system_calls.
//
// The restriction is on the thread that calls it and on each thread that this thread
// starts later.
//
// Returns false, with no restriction, if the kernel has no Landlock or refuses a step.
// A version of Landlock that cannot permit a rename between two directories (ABI 1) is
// not sufficient for `folders.write`.
bool restrict_files(const SandboxFolders &folders);

// True after restrict_files returned true.
bool files_restricted();
