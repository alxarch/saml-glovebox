#!/usr/bin/env python3
# Checks that the third-party notices agree with the library versions of mk/filc.mk and
# mk/deps/:
#
# - THIRD_PARTY_NOTICES has one heading `<title> <version>` for each library.
# - Each `Notice:` line is below a heading, names a file of licenses/ that exists and is
#   not empty, and the file name has the version of that heading.
# - Each file of licenses/ has a `Notice:` line.
#
# The script does not compare the license texts with the texts of the libraries:
# tools/update-library.py writes them when a version changes, and a person reads a change. The `notices` job of the release and test workflows and
# `make check-notices` run it. It exits nonzero and prints each problem.

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The version variables of mk/, and the titles in THIRD_PARTY_NOTICES.
TITLES = {
    "FILC": "Fil-C",
    "OPENSSL": "OpenSSL",
    "LIBXML2": "libxml2",
    "XMLSEC1": "xmlsec",
    "ZLIB": "zlib",
    "YYJSON": "yyjson",
}

# Libraries that are not in the executable, so they need no notice.
NOT_SHIPPED = {"DOCTEST"}


def check(root: Path) -> list[str]:
    problems = []
    notices = (root / "THIRD_PARTY_NOTICES").read_text(encoding="utf-8")

    pins = {}
    for path in [root / "mk" / "filc.mk", *sorted((root / "mk" / "deps").glob("*.mk"))]:
        text = path.read_text(encoding="utf-8")
        for name, version in re.findall(r"^([A-Z0-9]+)_VERSION := (\S+)$", text, re.MULTILINE):
            if name in pins:
                problems.append(f"mk/: two lines `{name}_VERSION :=`")
            pins[name] = version
    for name in sorted(pins.keys() - TITLES.keys() - NOT_SHIPPED):
        problems.append(
            f"mk/: {name}_VERSION is not in TITLES or NOT_SHIPPED of check-notices.py"
        )
    for name in sorted(TITLES.keys() - pins.keys()):
        problems.append(f"mk/: no line `{name}_VERSION :=`")

    # The sections: heading title -> (version, files of the `Notice:` lines).
    sections = {}
    files = None
    for line in notices.splitlines():
        heading = re.fullmatch(r"(\S+) (\d\S*)", line)
        if heading:
            title, version = heading.groups()
            if title in sections:
                problems.append(f"THIRD_PARTY_NOTICES: two headings for {title}")
            files = []
            sections[title] = (version, files)
            continue
        notice = re.fullmatch(r"\s+Notice:\s+(\S+)", line)
        if notice:
            if files is None:
                problems.append(f"THIRD_PARTY_NOTICES: {notice[1]} is below no heading")
            else:
                files.append(notice[1])

    for title in sorted(sections.keys() - set(TITLES.values())):
        problems.append(f"THIRD_PARTY_NOTICES: {title} is not a library of the executable")
    for name, title in TITLES.items():
        if name not in pins:
            continue
        if title not in sections:
            problems.append(f"THIRD_PARTY_NOTICES: no heading `{title} {pins[name]}`")
            continue
        version, files = sections[title]
        if version != pins[name]:
            problems.append(
                f"THIRD_PARTY_NOTICES: {title} {version}, but mk/ has {pins[name]}"
            )
        if not files:
            problems.append(f"THIRD_PARTY_NOTICES: {title} has no `Notice:` line")

    listed = set()
    for title, (version, files) in sections.items():
        for name in files:
            listed.add(name)
            path = root / name
            if not re.search(rf"-{re.escape(version)}[-.][^/]*$", name):
                problems.append(f"THIRD_PARTY_NOTICES: {name} is not for {title} {version}")
            if Path(name).parent != Path("licenses") or not path.is_file():
                problems.append(f"THIRD_PARTY_NOTICES: {name} is not a file of licenses/")
            elif not path.read_text(encoding="utf-8").strip():
                problems.append(f"{name}: the file is empty")
    for path in sorted((root / "licenses").iterdir()):
        name = f"licenses/{path.name}"
        if name not in listed:
            problems.append(f"{name}: THIRD_PARTY_NOTICES has no `Notice:` line for it")
    return problems


def main() -> int:
    problems = check(ROOT)
    if problems:
        print("\n".join(problems))
        return 1
    print("notices: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
