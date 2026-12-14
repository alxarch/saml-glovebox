// The protection of the memory of a process that has a private key. SPECIFICATION.md,
// section 10.4.
#pragma once

// Makes the memory of the process private: the kernel writes no core dump of it, and a
// different process of the same user cannot read it (ptrace, /proc/PID/mem). A process with
// the capability CAP_SYS_PTRACE still can. Throws StartError if the kernel refuses. A
// command calls it before it reads a private key.
void protect_memory();
