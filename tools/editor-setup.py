#!/usr/bin/env python3
"""Gives an editor the headers and the compiler options of the build.

The libraries and the Fil-C C++ library are only in the build image, so an editor on the
machine of a developer cannot find their headers. This script:

1. builds the Dockerfile target `headers` and writes it to `.headers/` (git ignores it):
   the headers of the libraries and of Fil-C at their paths in the image, and
   `flags.txt`, the compiler options of `make lint`;
2. writes `compile_commands.json` (git ignores it) with these options for each source
   file of `src/`, with each path of the image changed to its path in `.headers/`.

An editor with clangd, or the Microsoft C/C++ extension with the setting
"compileCommands", reads `compile_commands.json`. Run the script again when the version of
a library or of Fil-C changes. It needs `docker` and `tar`.

    python3 projects/saml-glovebox/tools/editor-setup.py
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
    build_headers()
    write_commands(local_flags())
    print(f"wrote {COMMANDS}")


if __name__ == "__main__":
    main()
