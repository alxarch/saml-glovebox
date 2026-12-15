"""Runs the tests of this directory: each module in its own process.

The modules run at the same time, one process for each CPU. The modules in TIMED measure
the time of the executable, so they run after the others, one at a time, on a machine
that does nothing else. The output of each module comes after the module ends, in the
order of the names.

The arguments are the modules to run, for example `test_protocol.py test_start.py`. With
no arguments, all the modules run. The CI jobs use this to run each group of modules in
its own job.

The last lines are "Ran N tests" and "OK", or "FAILED" with the names of the modules that
failed. The exit status is 0 only if each module passed.

    python3 -I test/run_tests.py
    python3 -I test/run_tests.py test_protocol.py test_start.py
"""

import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

DIRECTORY = os.path.dirname(os.path.abspath(__file__))

# The modules with limits for the time of the executable.
TIMED = ["test_time_limit.py", "test_worst.py"]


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
    requested = [
        name if name.endswith(".py") else name + ".py" for name in sys.argv[1:]
    ]
    unknown = [name for name in requested if name not in available]
    if unknown:
        print("Unknown test modules: " + ", ".join(unknown), file=sys.stderr)
        sys.exit(2)
    modules = requested if requested else available
    parallel = [name for name in modules if name not in TIMED]
    timed = [name for name in modules if name in TIMED]

    results = []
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
