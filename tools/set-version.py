#!/usr/bin/env python3
"""Sets or checks the executable or Python SDK version.

The executable and the Python SDK are versioned independently:

  tools/set-version.py binary 0.2.0
  tools/set-version.py binary --bump minor
  tools/set-version.py binary --current
  tools/set-version.py binary --check 0.2.0

  tools/set-version.py sdk 0.2.0
  tools/set-version.py sdk --bump minor
  tools/set-version.py sdk --current
  tools/set-version.py sdk --check 0.2.0

The binary version lives in VERSION and the process.describe examples in
openrpc.json. The SDK version lives in python/pyproject.toml and python/uv.lock.
This script never creates a tag or a release.
"""

import argparse
import datetime
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BINARY_VERSION = ROOT / "VERSION"
CHANGELOG = ROOT / "CHANGELOG.md"
OPENRPC = ROOT / "openrpc.json"
PYPROJECT = ROOT / "python" / "pyproject.toml"
UV_LOCK = ROOT / "python" / "uv.lock"
SDK_CHANGELOG = ROOT / "python" / "CHANGELOG.md"

VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
OPENRPC_RE = re.compile(r'("name": "saml-glovebox",\n\s+"version": ")[^"]+(")')
UV_LOCK_RE = re.compile(
    r'(\[\[package\]\]\nname = "saml-glovebox"\nversion = ")[^"]+(")'
)


def normalize(value):
    return value.removeprefix("v")


def validate(value):
    if not VERSION_RE.fullmatch(value):
        sys.exit(f"the version must be MAJOR.MINOR.PATCH: {value}")
    return value


def bump(value, part):
    major, minor, patch = (int(item) for item in value.split("."))
    if part == "major":
        return f"{major + 1}.0.0"
    if part == "minor":
        return f"{major}.{minor + 1}.0"
    return f"{major}.{minor}.{patch + 1}"


def replace_project_version(text, version):
    project = re.search(r"(?ms)^\[project\]\n(.*?)(?=^\[|\Z)", text)
    if project is None:
        sys.exit("python/pyproject.toml has no [project] table")
    body, count = re.subn(
        r'(?m)^version = "[^"]+"$',
        f'version = "{version}"',
        project.group(1),
    )
    if count != 1:
        sys.exit("python/pyproject.toml must have exactly one project version")
    return text[: project.start(1)] + body + text[project.end(1) :]


def replace_uv_lock_version(text, version):
    new, count = UV_LOCK_RE.subn(rf"\g<1>{version}\g<2>", text)
    if count != 1:
        sys.exit("python/uv.lock must have exactly one saml-glovebox package")
    return new


def replace_openrpc_versions(text, version):
    new, count = OPENRPC_RE.subn(rf"\g<1>{version}\g<2>", text)
    if count != 4:
        sys.exit(f"openrpc.json: expected 4 saml-glovebox examples, found {count}")
    json.loads(new)
    return new


def read_binary_version():
    if not BINARY_VERSION.exists():
        sys.exit("VERSION does not exist")
    return validate(normalize(BINARY_VERSION.read_text().strip()))


def read_sdk_version():
    text = PYPROJECT.read_text()
    project = re.search(r"(?ms)^\[project\]\n(.*?)(?=^\[|\Z)", text)
    match = (
        None
        if project is None
        else re.search(r'(?m)^version = "([^"]+)"$', project.group(1))
    )
    if match is None:
        sys.exit("python/pyproject.toml has no project version")
    return validate(normalize(match.group(1)))


def changelog_has_version(path, version):
    """True if the changelog has a section for the version, dated or not."""
    text = path.read_text()
    return re.search(rf"(?m)^## {re.escape(version)}(?: \(.*\))?$", text) is not None


def changelog_has_release(path, version):
    """True if the section of the version has its release date: `## 0.2.0 (2026-01-31)`."""
    heading = re.search(
        rf"(?m)^## {re.escape(version)} \((\d{{4}}-\d{{2}}-\d{{2}})\)$",
        path.read_text(),
    )
    if heading is None:
        return False
    try:
        datetime.date.fromisoformat(heading.group(1))
    except ValueError:
        return False
    return True


BINARY_TRANSFORMS = [(OPENRPC, replace_openrpc_versions)]
SDK_TRANSFORMS = [
    (PYPROJECT, replace_project_version),
    (UV_LOCK, replace_uv_lock_version),
]


def update_file(path, transform, version):
    original = path.read_text()
    updated = transform(original, version)
    if updated != original:
        path.write_text(updated)
        print(f"updated {path.relative_to(ROOT)}")


def check_files(transforms, changelog, version, extra_problems=()):
    problems = list(extra_problems)
    for path, transform in transforms:
        original = path.read_text()
        if transform(original, version) != original:
            problems.append(str(path.relative_to(ROOT)))
    if not changelog_has_release(changelog, version):
        problems.append(
            f"{changelog.relative_to(ROOT)} (missing '## {version} (YYYY-MM-DD)')"
        )
    if problems:
        print("version is not consistent:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        sys.exit(1)
    print(f"version {version} is consistent")


def set_component(component, version):
    if component == "binary":
        current = read_binary_version()
        if current != version:
            BINARY_VERSION.write_text(version + "\n")
            print("updated VERSION")
        for path, transform in BINARY_TRANSFORMS:
            update_file(path, transform, version)
        if not changelog_has_version(CHANGELOG, version):
            print(
                f"note: add a '## {version} (unreleased)' section to CHANGELOG.md",
                file=sys.stderr,
            )
        return

    for path, transform in SDK_TRANSFORMS:
        update_file(path, transform, version)
    if not changelog_has_version(SDK_CHANGELOG, version):
        print(
            f"note: add a '## {version} (unreleased)' section to python/CHANGELOG.md",
            file=sys.stderr,
        )


def check_component(component, version):
    if component == "binary":
        problems = [] if read_binary_version() == version else ["VERSION"]
        check_files(BINARY_TRANSFORMS, CHANGELOG, version, problems)
        return
    check_files(SDK_TRANSFORMS, SDK_CHANGELOG, version)


def current_version(component):
    return read_binary_version() if component == "binary" else read_sdk_version()


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("component", choices=("binary", "sdk"))
    parser.add_argument("version", nargs="?", help="release version, for example 0.2.0")
    parser.add_argument(
        "--bump",
        choices=("major", "minor", "patch"),
        help="increment the current version of the component",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="check the component files and changelog without changing them",
    )
    parser.add_argument(
        "--current",
        action="store_true",
        help="print the current version of the component and exit",
    )
    return parser.parse_intermixed_args()


def main():
    args = parse_args()
    if args.current:
        if args.version or args.bump or args.check:
            sys.exit("--current cannot be combined with another argument")
        print(current_version(args.component))
        return
    if args.check:
        if args.bump or not args.version:
            sys.exit("--check needs VERSION and cannot use --bump")
        check_component(args.component, validate(normalize(args.version)))
        return
    if bool(args.version) == bool(args.bump):
        sys.exit("give VERSION or --bump")
    if args.bump:
        version = bump(current_version(args.component), args.bump)
    else:
        version = normalize(args.version)
    set_component(args.component, validate(version))


if __name__ == "__main__":
    main()
