#!/usr/bin/env python3
"""Sets or checks the release version in the repository.

The executable version is supplied by the release tag. The Python package,
lockfile, OpenRPC examples and test fixture carry the version in the source
tree. This script keeps those values in one place.

  tools/set-version.py 0.2.0
  tools/set-version.py --bump minor
  tools/set-version.py --current
  tools/set-version.py --check 0.2.0
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
PYPROJECT = ROOT / "python" / "pyproject.toml"
UV_LOCK = ROOT / "python" / "uv.lock"
OPENRPC = ROOT / "openrpc.json"
TESTS = ROOT / "python" / "tests" / "test_saml_glovebox_client.py"
CHANGELOG = ROOT / "CHANGELOG.md"

VERSION_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
OPENRPC_RE = re.compile(r'("name": "saml-glovebox",\n\s+"version": ")[^"]+(")')
UV_LOCK_RE = re.compile(
    r'(\[\[package\]\]\nname = "saml-glovebox"\nversion = ")[^"]+(")'
)
TEST_VERSION_RE = re.compile(r'(?m)^VERSION = "[^"]+"$')


def normalize(value):
    return value.removeprefix("v")


def validate(value):
    if not VERSION_RE.fullmatch(value):
        sys.exit(f"the version must be MAJOR.MINOR.PATCH: {value}")
    return value


def version_key(value):
    return tuple(int(part) for part in value.split("."))


def current_version():
    text = PYPROJECT.read_text()
    project = re.search(r"(?ms)^\[project\]\n(.*?)(?=^\[|\Z)", text)
    match = (
        None
        if project is None
        else re.search(r'(?m)^version = "([^"]+)"$', project.group(1))
    )
    if match is None:
        sys.exit("python/pyproject.toml has no project version")
    return normalize(match.group(1))


def latest_version():
    result = subprocess.run(
        [
            "git",
            "tag",
            "--list",
            "v*",
            "--merged",
            "HEAD",
            "--sort=-version:refname",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=True,
    )
    for tag in result.stdout.splitlines():
        version = normalize(tag)
        if VERSION_RE.fullmatch(version):
            return version
    return None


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


def replace_test_version(text, version):
    new, count = TEST_VERSION_RE.subn(f'VERSION = "{version}"', text)
    if count != 1:
        sys.exit("the Python client tests must have exactly one VERSION constant")
    return new


TRANSFORMS = [
    (PYPROJECT, replace_project_version),
    (UV_LOCK, replace_uv_lock_version),
    (OPENRPC, replace_openrpc_versions),
    (TESTS, replace_test_version),
]


def changelog_has_version(version):
    text = CHANGELOG.read_text()
    return re.search(rf"(?m)^## {re.escape(version)}$", text) is not None


def set_version(version):
    for path, transform in TRANSFORMS:
        original = path.read_text()
        updated = transform(original, version)
        if updated != original:
            path.write_text(updated)
            print(f"updated {path.relative_to(ROOT)}")
    if not changelog_has_version(version):
        print(
            f"note: add a '## {version}' section to CHANGELOG.md",
            file=sys.stderr,
        )


def check_version(version):
    problems = []
    for path, transform in TRANSFORMS:
        original = path.read_text()
        if transform(original, version) != original:
            problems.append(str(path.relative_to(ROOT)))
    if not changelog_has_version(version):
        problems.append(f"CHANGELOG.md (missing '## {version}')")
    if problems:
        print("version is not consistent:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        sys.exit(1)
    print(f"version {version} is consistent")


def parse_args():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", nargs="?", help="release version, for example 0.2.0")
    parser.add_argument(
        "--bump",
        choices=("major", "minor", "patch"),
        help="calculate the version from the latest release tag",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="check the version files and CHANGELOG without changing them",
    )
    parser.add_argument(
        "--current",
        action="store_true",
        help="print the version in python/pyproject.toml and exit",
    )
    return parser.parse_args()


def main():
    args = parse_args()
    if args.current:
        if args.version or args.bump or args.check:
            sys.exit("--current cannot be combined with another argument")
        print(current_version())
        return
    if args.check:
        if args.bump or not args.version:
            sys.exit("--check needs VERSION and cannot use --bump")
        version = validate(normalize(args.version))
        check_version(version)
        return
    if bool(args.version) == bool(args.bump):
        sys.exit("give VERSION or --bump")
    if args.bump:
        current = latest_version()
        if current is None:
            sys.exit("there is no stable release tag to bump")
        version = bump(current, args.bump)
        source = current_version()
        if version_key(version) < version_key(source):
            sys.exit(
                f"the computed version {version} is older than the source version {source}"
            )
    else:
        version = normalize(args.version)
    version = validate(version)
    set_version(version)


if __name__ == "__main__":
    main()
