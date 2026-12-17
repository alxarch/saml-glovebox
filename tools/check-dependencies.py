#!/usr/bin/env python3
# Checks the dependency boundaries of src/ that the code-style document states:
#
# - The XML layer uses only the low headers and the XML layer itself.
# - The process state and the JSON edge are visible only to the edge files.
# - The lower layers use only the low profile policy, not the profile rule checks.
#
# The script is run by the `dependencies` job of the test workflow and by
# `make check-dependencies`. It exits nonzero and prints each offending include.

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")

# Headers that the XML layer may include from the root of src/. The rest of its includes
# are in src/xml/ only.
XML_ROOT_HEADERS = {
    "algorithms.hpp",
    "handles.hpp",
    "limits.hpp",
    "refusal.hpp",
    "text.hpp",
    "words.hpp",
    "xml_shape.hpp",
}

# The files that may include process.hpp, the only header of the mutable process state.
PROCESS_HEADER_FILES = {
    "src/create_metadata.cpp",
    "src/main.cpp",
    "src/methods.cpp",
    "src/methods_metadata.cpp",
    "src/process.cpp",
    "src/process.hpp",
    "src/publication_methods.cpp",
    "src/rpc/dispatch.cpp",
    "src/selftest.cpp",
}

# The files that may call process_state(). The state stays at the command and method edge.
PROCESS_STATE_FILES = {
    "src/create_metadata.cpp",
    "src/main.cpp",
    "src/methods.cpp",
    "src/methods_metadata.cpp",
    "src/process.cpp",
    "src/process.hpp",
}

# The files that may use JSON. JSON is an edge layer: it may include the core, but the core
# does not include it. The adapters here read and write files or command settings at the
# boundary.
JSON_FILES = {
    "src/descriptor_file.cpp",
    "src/descriptor_read.cpp",
    "src/feed_verify.cpp",
    "src/log.cpp",
    "src/migrations.cpp",
    "src/publication_methods.cpp",
    "src/publish.cpp",
    "src/publish_common.cpp",
    "src/settings.cpp",
}

# The lower layers may use the low profile policy (profiles/profiles.hpp) but not the
# higher profile rule checks (profiles/profile_rules.hpp).
PROFILE_RULES_EXCLUDED = (
    "src/xml/",
    "src/signature.cpp",
    "src/signature.hpp",
    "src/verify.cpp",
    "src/verify.hpp",
    "src/decrypt.cpp",
    "src/decrypt.hpp",
    "src/algorithms.cpp",
    "src/algorithms.hpp",
    "src/keys.cpp",
    "src/keys.hpp",
    "src/limits.hpp",
    "src/words.cpp",
    "src/words.hpp",
    "src/types.hpp",
)


def relative(path):
    return os.path.relpath(path, ROOT).replace(os.sep, "/")


def source_files(directory):
    for base, names, files in os.walk(directory):
        names.sort()
        for name in sorted(files):
            if name.endswith((".cpp", ".hpp", ".h")):
                yield os.path.join(base, name)


def includes(path):
    with open(path, encoding="utf-8") as file:
        for line in file:
            line = line.strip()
            if not line.startswith('#include "'):
                continue
            end = line.find('"', len('#include "'))
            if end < 0:
                continue
            target = line[len('#include "') : end]
            yield os.path.normpath(os.path.join(os.path.dirname(path), target))


def under(prefix, path):
    return path == prefix or path.startswith(prefix + "/")


def main():
    problems = []
    for path in source_files(SRC):
        relative_path = relative(path)
        if relative_path.startswith("src/testing/"):
            continue
        with open(path, encoding="utf-8") as file:
            text = file.read()

        if "process_state()" in text and relative_path not in PROCESS_STATE_FILES:
            problems.append(
                f"{relative_path}: calls process_state(); the state belongs at the edge"
            )

        for target in includes(path):
            target_relative = relative(target)
            target_name = os.path.basename(target)

            if relative_path.startswith("src/xml/"):
                allowed = (
                    target_relative.startswith("src/xml/")
                    and target_relative != "src/xml/"
                )
                if target_relative == "src/" + target_name:
                    allowed = target_name in XML_ROOT_HEADERS
                if not os.path.commonpath([target, SRC]) == SRC or not allowed:
                    problems.append(
                        f"{relative_path}: includes {target_relative}, outside the XML layer"
                    )

            if target_name == "process.hpp" and relative_path not in PROCESS_HEADER_FILES:
                problems.append(
                    f"{relative_path}: includes the process state; it is not an edge file"
                )

            json_source = (
                relative_path in JSON_FILES
                or relative_path.startswith("src/json/")
                or relative_path.startswith("src/rpc/")
            )
            if under("src/json", target_relative) and not json_source:
                problems.append(
                    f"{relative_path}: includes JSON; JSON is an edge layer"
                )

            if (
                target_relative == "src/profiles/profile_rules.hpp"
                and any(relative_path.startswith(prefix) for prefix in PROFILE_RULES_EXCLUDED)
            ):
                problems.append(
                    f"{relative_path}: includes the higher profile rules from a lower layer"
                )

    if problems:
        print("\n".join(problems))
        return 1
    print("dependencies: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
