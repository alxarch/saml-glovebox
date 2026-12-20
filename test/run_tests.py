"""Runs the tests of this directory: each module in its own process.

The modules run at the same time, one process for each CPU. The modules in TIMED measure
the time of the executable, so they run after the others, one at a time, on a machine
that does nothing else. The output of each module comes after the module ends, in the
order of the names.

The arguments are the modules to run, for example `test_protocol.py test_start.py`, or
the groups in GROUPS. With no arguments, all the modules run.

The last lines are "Ran N tests" and "OK", or "FAILED" with the names of the modules that
failed. The exit status is 0 only if each module passed.

On a kernel with no Landlock, the tests use `--sandbox syscalls`. With REQUIRE_LANDLOCK=1 in
the environment, as in the Docker build, no test runs there and the exit status is 1.

    python3 -I test/run_tests.py
    python3 -I test/run_tests.py test_protocol.py test_start.py
"""

import ctypes
import os
import shlex
import re
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

DIRECTORY = os.path.dirname(os.path.abspath(__file__))

# The modules with limits for the time of the executable.
TIMED = ["test_time_limit.py", "test_worst.py"]

# The groups of the tests. The Dockerfile runs each group as its own stage, and the
# groups without limits run at the same time when BuildKit has the CPUs for them.
GROUPS = {
    "core": [
        "test_protocol.py",
        "test_start.py",
        "test_modes.py",
        "test_version.py",
        "test_max_requests.py",
        "test_sandbox.py",
        "test_replay.py",
        "test_key_files.py",
        "test_schema_checker.py",
    ],
    "saml": [
        "test_requests.py",
        "test_response.py",
        "test_decrypt.py",
        "test_create.py",
        "test_advisories.py",
        "test_hostile_xml.py",
        "test_profile_eidas.py",
        "test_profile_saml2int.py",
        "test_restrictions.py",
    ],
    "metadata": [
        "test_descriptor.py",
        "test_descriptor_schema.py",
        "test_descriptor_xml.py",
        "test_metadata_describe.py",
        "test_metadata_self.py",
        "test_metadata_sign.py",
        "test_publication_methods.py",
    ],
    "limits": ["test_time_limit.py", "test_worst.py"],
    "mutation": ["test_mutation.py"],
    "load": ["test_feed_load.py"],
}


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


def run_module(module: str) -> tuple[str, int, str]:
    """Runs one test module. Returns its name, its exit status and its output."""
    process = subprocess.run(
        [
            sys.executable,
            "-I",
            "-m",
            "unittest",
            "discover",
            "--start-directory",
            DIRECTORY,
            "--pattern",
            module,
            "--verbose",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    return module, process.returncode, process.stdout + process.stderr


def main() -> None:
    available = sorted(
        name
        for name in os.listdir(DIRECTORY)
        if name.startswith("test_") and name.endswith(".py")
    )
    requested = []
    for argument in sys.argv[1:]:
        if argument in GROUPS:
            requested.extend(GROUPS[argument])
        else:
            requested.append(argument if argument.endswith(".py") else argument + ".py")
    unknown = [name for name in requested if name not in available]
    if unknown:
        print("Unknown test modules or groups: " + ", ".join(unknown), file=sys.stderr)
        sys.exit(2)
    modules = requested if requested else available
    parallel = [name for name in modules if name not in TIMED]
    timed = [name for name in modules if name in TIMED]

    if os.environ.get("REQUIRE_LANDLOCK") == "1" and not landlock_is_on():
        print(
            "The kernel has no Landlock, so the tests cannot test --sandbox full. To run "
            "them without it, build with --build-arg REQUIRE_LANDLOCK=0.",
            file=sys.stderr,
        )
        sys.exit(1)

    results = []
    with tempfile.TemporaryDirectory(prefix="saml-glovebox-tests-") as directory:
        os.chmod(directory, 0o755)
        use_executable_without_landlock(directory)
        with ThreadPoolExecutor(max_workers=os.cpu_count()) as pool:
            results.extend(pool.map(run_module, parallel))
        for module in timed:
            results.append(run_module(module))

    total = 0
    failed = []
    for module, status, output in results:
        print(output, end="")
        match = re.search(r"^Ran (\d+) tests?", output, re.MULTILINE)
        if match is not None:
            total = total + int(match.group(1))
        if status != 0 or match is None:
            failed.append(module)

    print(f"\nRan {total} tests in {len(results)} modules")
    if failed:
        print("FAILED: " + ", ".join(failed))
        sys.exit(1)
    print("OK")


if __name__ == "__main__":
    main()
