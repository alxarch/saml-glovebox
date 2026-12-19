"""Settings of the tests with the real executable (SAML_GLOVEBOX)."""

import ctypes
import os
import shlex
import tempfile

# The number of the system call landlock_create_ruleset, on each architecture.
LANDLOCK_CREATE_RULESET = 444

# A program in front of the executable for a kernel with no Landlock. The default
# `--sandbox full` does not start there, so it gives `--sandbox syscalls` to each command
# of a mode that does not name the option itself. EXECUTABLE is the path of the executable.
WITHOUT_LANDLOCK = """#!/bin/sh
real=EXECUTABLE
case "$2" in
jsonrpc | check | self-test) ;;
*) exec "$real" "$@" ;;
esac
for argument in "$@"; do
    case "$argument" in
    --sandbox | --help) exec "$real" "$@" ;;
    esac
done
mode="$1"
command="$2"
shift 2
exec "$real" "$mode" "$command" --sandbox syscalls "$@"
"""


def landlock_is_on() -> bool:
    """True if the kernel has Landlock: the system call gives the version of it."""
    libc = ctypes.CDLL(None, use_errno=True)
    return libc.syscall(LANDLOCK_CREATE_RULESET, None, 0, 1) >= 1


def use_executable_without_landlock(directory: str) -> None:
    """On a kernel with no Landlock, puts WITHOUT_LANDLOCK in `directory` and names it in
    SAML_GLOVEBOX. SAML_GLOVEBOX_REAL then names the executable."""
    executable = os.environ.get("SAML_GLOVEBOX", "")
    if not executable or landlock_is_on() or "SAML_GLOVEBOX_REAL" in os.environ:
        return
    path = os.path.join(directory, "saml-glovebox-without-landlock")
    with open(path, "w") as file:
        # The path is in the program: a test can start it with an empty environment.
        file.write(WITHOUT_LANDLOCK.replace("EXECUTABLE", shlex.quote(executable)))
    os.chmod(path, 0o755)
    os.environ["SAML_GLOVEBOX_REAL"] = executable
    os.environ["SAML_GLOVEBOX"] = path


# Before the test modules read SAML_GLOVEBOX. The folder stays to the end of the process.
_DIRECTORY = tempfile.TemporaryDirectory(prefix="saml-glovebox-tests-")
os.chmod(_DIRECTORY.name, 0o755)
use_executable_without_landlock(_DIRECTORY.name)
