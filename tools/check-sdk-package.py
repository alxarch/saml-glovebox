#!/usr/bin/env python3
"""Checks the wheel and the source distribution of the Python SDK before an upload.

    (cd python && uv build --out-dir ../dist-sdk)
    tools/check-sdk-package.py dist-sdk

PyPI never replaces a file, so a wrong one needs a new version. The checks are:

- the directory has one wheel and one source distribution, with the same version;
- the two have each file of `python/saml_glovebox/`, `py.typed` too, and no other code;
- the README, which is the page on PyPI, has no relative link: PyPI does not have the files
  of the repository.
"""

import email
import pathlib
import re
import sys
import tarfile
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "python" / "saml_glovebox"

# The target of a Markdown link or image. A target in the page starts with `#`.
LINK_RE = re.compile(r"\]\(\s*<?([^)\s>]+)")


def one_file(directory, pattern):
    files = sorted(directory.glob(pattern))
    if len(files) != 1:
        sys.exit(f"{directory} must have one {pattern}, and has {len(files)}")
    return files[0]


def package_files():
    return {
        path.relative_to(PACKAGE.parent).as_posix()
        for path in PACKAGE.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts
    }


def read_wheel(path):
    """The names of the files that are not metadata, and the metadata."""
    with zipfile.ZipFile(path) as wheel:
        names = [name for name in wheel.namelist() if ".dist-info/" not in name]
        metadata = [
            name for name in wheel.namelist() if name.endswith(".dist-info/METADATA")
        ]
        return set(names), wheel.read(metadata[0]).decode()


def read_sdist(path):
    """The names of the Python files and `py.typed`, and the metadata."""
    with tarfile.open(path) as archive:
        files = [member.name for member in archive.getmembers() if member.isfile()]
        top = files[0].split("/")[0]
        metadata = archive.extractfile(f"{top}/PKG-INFO").read().decode()
    names = {name.removeprefix(top + "/") for name in files}
    return {name for name in names if name.endswith((".py", "py.typed"))}, metadata


def relative_links(text):
    return [
        target
        for target in LINK_RE.findall(text)
        if not target.startswith(("https://", "#"))
    ]


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: tools/check-sdk-package.py DIRECTORY")
    directory = pathlib.Path(sys.argv[1])
    expected = package_files()
    problems = []
    versions = set()
    for path, read in (
        (one_file(directory, "*.whl"), read_wheel),
        (one_file(directory, "*.tar.gz"), read_sdist),
    ):
        names, text = read(path)
        metadata = email.message_from_string(text)
        versions.add(metadata["Version"])
        problems += [f"{path.name} does not have {n}" for n in expected - names]
        problems += [f"{path.name} has {n}" for n in names - expected]
        problems += [
            f"{path.name}: the README has the relative link {target}"
            for target in relative_links(metadata.get_payload())
        ]
    if len(versions) != 1:
        problems.append(f"the versions are different: {sorted(versions)}")
    if problems:
        print("SDK package:", file=sys.stderr)
        for problem in sorted(problems):
            print(f"  {problem}", file=sys.stderr)
        sys.exit(1)
    print(f"SDK package: OK ({versions.pop()})")


if __name__ == "__main__":
    main()
