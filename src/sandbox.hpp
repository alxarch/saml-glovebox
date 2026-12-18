// The restriction of the system calls of the process. SPECIFICATION.md, section 4.7.
#pragma once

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
