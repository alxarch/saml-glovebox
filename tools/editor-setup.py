#!/usr/bin/env python3
"""Gives an editor the headers and the compiler options of the build.

The libraries and the Fil-C C++ library are in the build image. In the dev container they
are at their paths, so this script writes `compile_commands.json` (git ignores it) with the
compiler options of `make editor-flags`. Outside the container, the script builds the
Dockerfile target `headers` into `.headers/` (git ignores it), with the headers of the
libraries and of Fil-C at their paths in the image and `flags.txt`, the compiler options of
`make lint`; it writes `compile_commands.json` with each path of the image changed to its
path in `.headers/`.

An editor with clangd, or the Microsoft C/C++ extension with the setting
"compileCommands", reads `compile_commands.json`. Run the script again when the version of
a library or of Fil-C changes. Outside the dev container it needs `docker` and `tar`.

    python3 tools/editor-setup.py
"""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
HEADERS = PROJECT / ".headers"
COMMANDS = PROJECT / "compile_commands.json"


def build_headers() -> None:
    """Builds the target `headers` into HEADERS. The build context goes through stdin."""
    if HEADERS.exists():
        shutil.rmtree(HEADERS)
    environment = dict(os.environ, COPYFILE_DISABLE="1")
    context = subprocess.Popen(
        ["tar", "-c", "--no-xattrs", "--exclude", "._*", "--exclude", ".headers", "."],
        cwd=PROJECT,
        env=environment,
        stdout=subprocess.PIPE,
    )
    build = subprocess.run(
        [
            "docker",
            "build",
            "--target",
            "headers",
            "--output",
            f"type=local,dest={HEADERS}",
            "-",
        ],
        stdin=context.stdout,
        check=False,
    )
    context.stdout.close()
    if context.wait() != 0 or build.returncode != 0:
        sys.exit("the build of the target `headers` failed")


def local_path(path: str) -> str:
    """The path in HEADERS of a path in the image."""
    return os.path.normpath(str(HEADERS) + path)


def local_flags() -> list[str]:
    """The options of flags.txt, with each path of the image changed to its path in HEADERS."""
    flags = []
    for line in (HEADERS / "flags.txt").read_text().splitlines():
        if line.startswith("/"):
            flags.append(local_path(line))
        elif line.startswith("-I/"):
            flags.append("-I" + local_path(line[2:]))
        elif line != "":
            flags.append(line)
    return flags


def project_flags() -> list[str]:
    """The compiler options of `make editor-flags` in the dev container."""
    result = subprocess.run(
        ["make", "--silent", "editor-flags"],
        cwd=PROJECT,
        check=False,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        sys.stderr.write(result.stderr)
        sys.exit("`make editor-flags` failed")
    return [line for line in result.stdout.splitlines() if line]


def write_commands(flags: list[str]) -> None:
    """Writes one compile command for each source file of src/ and src/testing/."""
    sources = sorted(PROJECT.glob("src/*.cpp")) + sorted(
        PROJECT.glob("src/testing/*.cpp")
    )
    commands = []
    for source in sources:
        commands.append(
            {
                "directory": str(PROJECT),
                "file": str(source),
                "arguments": ["clang++", *flags, "-c", str(source)],
            }
        )
    COMMANDS.write_text(json.dumps(commands, indent=2) + "\n")


def main() -> None:
    if Path("/etc/filc-triple").exists():
        flags = project_flags()
    else:
        build_headers()
        flags = local_flags()
    write_commands(flags)
    print(f"wrote {COMMANDS}")


if __name__ == "__main__":
    main()
