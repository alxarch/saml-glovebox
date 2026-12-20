#!/usr/bin/env python3
"""Sets the version of a library in its file of mk/ to the newest release of the library,
or the digest of a base image in the Dockerfile to the digest that its tag has now.

    python3 tools/update-library.py openssl
    python3 tools/update-library.py libxml2
    python3 tools/update-library.py xmlsec1
    python3 tools/update-library.py zlib
    python3 tools/update-library.py yyjson
    python3 tools/update-library.py filc
    python3 tools/update-library.py debian
    python3 tools/update-library.py python
    python3 tools/update-library.py dockerfile

The workflow `update` runs this each day and opens a pull request with the change. The
script:

1. reads the list of the releases. The newest release with the same MAJOR.MINOR as now has
   priority, because a security fix must not wait for the work on a new series. If there is
   none, the script takes the newest release of all;
2. downloads the archives and checks them. OpenSSL, xmlsec and zlib sign their archives: the
   signature must be from the key whose fingerprint is in LIBRARIES. libxml2 has no
   signature, only the SHA-256 that GNOME publishes beside the archive. yyjson and Fil-C
   publish nothing to check: the SHA-256 only fixes the archive that the script got;
3. writes the version and the SHA-256 to the file of the library: mk/filc.mk for Fil-C,
   and mk/deps/NAME.mk for the others;
4. deletes each patches/NAME-*.patch that the new release already has;
5. writes the license files of licenses/ again from the new release, and the version to
   THIRD_PARTY_NOTICES. The summary names each license whose text changed: a person reads it.

For an image (`debian`, `python`, `dockerfile`) the script asks the registry for the digest
of the tag and writes it to the Dockerfile. The tag does not change. The registry signs
nothing that the script checks: the digest only fixes the image that the tag had.

The last line of stdout is `VERSION` after an update, and stdout is empty if there is no
newer release. For an image, `VERSION` is the first 12 characters of the new digest. `--summary FILE` writes the text of the pull request. The script needs `gpg`,
`patch` and `tar`, and reads the token of the GitHub API from GH_TOKEN if it is set.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

PROJECT = Path(__file__).resolve().parent.parent
DOCKERFILE = PROJECT / "Dockerfile"
MK = PROJECT / "mk"
PATCHES = PROJECT / "patches"
NOTICES = PROJECT / "THIRD_PARTY_NOTICES"
LICENSES = PROJECT / "licenses"
GNOME = "https://download.gnome.org/sources/libxml2"


@dataclass(frozen=True)
class Signer:
    """The primary key that signs the releases. Its subkeys can change: the script reads the
    key again from key_url, and only the fingerprint decides."""

    key_url: str
    fingerprint: str


@dataclass(frozen=True)
class Library:
    """Each URL has the places {version} and {series}."""

    title: str
    # The make variable of the version is ARGUMENT_VERSION (pins_file).
    argument: str
    # The make variable of each SHA-256, and the URL of its archive.
    archives: dict
    notes: str
    # Each file of licenses/, and the files of the sources that it has the text of. For a C
    # file, the text is the comment with its copyright notice.
    licenses: dict
    # The repository on GitHub, and the tag of a stable release. None: releases of GNOME.
    repository: Optional[str] = None
    tag: str = ""
    # The check of the archive: a signature with its signer, or a file of SHA-256 sums.
    signature: Optional[str] = None
    signer: Optional[Signer] = None
    sums: Optional[str] = None
    # How many numbers of the version are its series.
    series_parts: int = 2
    # The URL of a file of the sources, for a release archive that has no license files.
    # None: the archive has them.
    source_file: Optional[str] = None


OPENSSL = "https://github.com/openssl/openssl/releases"
XMLSEC = "https://github.com/lsh123/xmlsec/releases"
ZLIB = "https://github.com/madler/zlib/releases"
YYJSON = "https://github.com/ibireme/yyjson"
FILC = "https://github.com/pizlonator/fil-c/releases"

LIBRARIES = {
    "openssl": Library(
        title="OpenSSL",
        argument="OPENSSL",
        archives={
            "OPENSSL_SHA256": OPENSSL
            + "/download/openssl-{version}/openssl-{version}.tar.gz"
        },
        notes=OPENSSL + "/tag/openssl-{version}",
        licenses={"openssl-{version}.txt": ["LICENSE.txt"]},
        repository="openssl/openssl",
        tag="openssl-{version}",
        signature=OPENSSL + "/download/openssl-{version}/openssl-{version}.tar.gz.asc",
        signer=Signer(
            key_url="https://openssl-library.org/source/pubkeys.asc",
            fingerprint="B146647E45A7B33947AB226B2A2C87D161692D40",
        ),
    ),
    "libxml2": Library(
        title="libxml2",
        argument="LIBXML2",
        archives={"LIBXML2_SHA256": GNOME + "/{series}/libxml2-{version}.tar.xz"},
        notes=GNOME + "/{series}/libxml2-{version}.news",
        licenses={
            "libxml2-{version}.txt": ["Copyright", "dict.c", "list.c", "timsort.h"]
        },
        sums=GNOME + "/{series}/libxml2-{version}.sha256sum",
    ),
    "xmlsec1": Library(
        title="xmlsec",
        argument="XMLSEC1",
        archives={
            "XMLSEC1_SHA256": XMLSEC + "/download/{version}/xmlsec1-{version}.tar.gz"
        },
        notes=XMLSEC + "/tag/{version}",
        licenses={"xmlsec-{version}.txt": ["Copyright"]},
        repository="lsh123/xmlsec",
        tag="{version}",
        signature=XMLSEC + "/download/{version}/xmlsec1-{version}.sig",
        signer=Signer(
            key_url="https://www.aleksey.com/xmlsec/download/aleksey%40aleksey.com.gpg",
            fingerprint="00FDD6A7DFB81C88F34B9BF0E63ECDEF9E1D829E",
        ),
    ),
    "zlib": Library(
        title="zlib",
        argument="ZLIB",
        archives={"ZLIB_SHA256": ZLIB + "/download/v{version}/zlib-{version}.tar.xz"},
        notes=ZLIB + "/tag/v{version}",
        licenses={"zlib-{version}.txt": ["LICENSE"]},
        repository="madler/zlib",
        tag="v{version}",
        signature=ZLIB + "/download/v{version}/zlib-{version}.tar.xz.asc",
        signer=Signer(
            key_url="https://madler.net/madler/pgp.html",
            fingerprint="5ED46A6721D365587791E2AA783FCD8E58BCAFBA",
        ),
    ),
    "yyjson": Library(
        title="yyjson",
        argument="YYJSON",
        archives={"YYJSON_SHA256": YYJSON + "/archive/refs/tags/{version}.tar.gz"},
        notes=YYJSON + "/releases/tag/{version}",
        licenses={"yyjson-{version}.txt": ["LICENSE"]},
        repository="ibireme/yyjson",
        tag="{version}",
    ),
    "filc": Library(
        title="Fil-C",
        argument="FILC",
        archives={
            "FILC_SHA256_AMD64": FILC
            + "/download/v{version}/filc-{version}-linux-x86_64.tar.xz",
            "FILC_SHA256_ARM64": FILC
            + "/download/v{version}/filc-{version}-linux-aarch64.tar.xz",
        },
        notes=FILC + "/tag/v{version}",
        licenses={
            "fil-c-{version}-llvm.txt": ["llvm/LICENSE.TXT"],
            "fil-c-{version}-libpas.txt": ["libpas/LICENSE.txt"],
            "fil-c-{version}-musl.txt": ["projects/usermusl/COPYRIGHT"],
        },
        repository="pizlonator/fil-c",
        tag="v{version}",
        series_parts=1,
        source_file="https://raw.githubusercontent.com/pizlonator/fil-c/v{version}/{path}",
    ),
}


@dataclass(frozen=True)
class Image:
    """A base image of the Dockerfile: REPOSITORY:TAG@sha256:DIGEST."""

    title: str
    # The repository on Docker Hub.
    repository: str
    # The line of the Dockerfile, with the places {reference} for REPOSITORY:TAG@DIGEST.
    line: str


IMAGES = {
    "debian": Image(
        title="The Debian image",
        repository="library/debian",
        line="ARG DEBIAN_IMAGE={reference}",
    ),
    "python": Image(
        title="The Python image",
        repository="library/python",
        line="ARG PYTHON_IMAGE={reference}",
    ),
    "dockerfile": Image(
        title="The Dockerfile frontend",
        repository="docker/dockerfile",
        line="# syntax={reference}",
    ),
}

# What a registry can answer for a tag: an index of images, or one image.
MANIFEST_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "update-library"})
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        # Not sent again after a redirect to another host.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def tag_digest(repository: str, tag: str) -> str:
    """The digest that the tag of a repository on Docker Hub has now."""
    token = json.loads(
        fetch(
            "https://auth.docker.io/token?service=registry.docker.io"
            f"&scope=repository:{repository}:pull"
        )
    )["token"]
    request = urllib.request.Request(
        f"https://registry-1.docker.io/v2/{repository}/manifests/{tag}",
        method="HEAD",
        headers={
            "User-Agent": "update-library",
            "Authorization": f"Bearer {token}",
            "Accept": ", ".join(MANIFEST_TYPES),
        },
    )
    with urllib.request.urlopen(request, timeout=120) as response:
        digest = response.headers.get("Docker-Content-Digest", "")
    if DIGEST.fullmatch(digest) is None:
        sys.exit(f"{repository}:{tag}: the registry gave no SHA-256 digest")
    return digest


def update_image(name: str, summary_file: Optional[Path]) -> None:
    """Writes the digest that the tag of an image has now to the Dockerfile."""
    image = IMAGES[name]
    pattern = re.escape(image.line).replace(
        r"\{reference\}",
        r"(?P<name>[^:@\s]+):(?P<tag>[^@\s]+)@(?P<digest>sha256:[0-9a-f]{64})",
    )
    dockerfile = DOCKERFILE.read_text()
    matches = list(re.finditer(rf"^{pattern}$", dockerfile, re.MULTILINE))
    if len(matches) != 1:
        sys.exit(
            f"the Dockerfile has {len(matches)} lines `{image.line}` with a digest, "
            "and not 1"
        )
    match = matches[0]
    current = match.group("digest")
    digest = tag_digest(image.repository, match.group("tag"))
    if digest == current:
        print(f"{image.title} has the digest of its tag", file=sys.stderr)
        return
    start, end = match.span("digest")
    DOCKERFILE.write_text(dockerfile[:start] + digest + dockerfile[end:])
    reference = f"{match.group('name')}:{match.group('tag')}"
    if summary_file is not None:
        summary_file.write_text(
            f"{image.title} `{reference}` has a new digest.\n\n"
            f"- Before: `{current}`\n"
            f"- Now: `{digest}`\n"
            "- The registry publishes no signature that the script checks. The digest "
            "only fixes the image that the tag had.\n"
            "- The image is for the build and for the tests. It is not in the "
            "executable.\n\n"
            "The merge makes no release.\n"
        )
    print(digest.removeprefix("sha256:")[:12])


def numbers(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def series(library: Library, version: str) -> str:
    """The first numbers of a version: MAJOR.MINOR, but for Fil-C only MAJOR."""
    return ".".join(version.split(".")[: library.series_parts])


def fill(library: Library, url: str, version: str) -> str:
    return url.format(version=version, series=series(library, version))


def stable_versions(library: Library) -> list:
    """The versions of the stable releases: only numbers, and no alpha, beta or candidate."""
    if library.repository is None:
        # cache.json of GNOME: [format, files by version, versions, ...].
        names = json.loads(fetch(f"{GNOME}/cache.json"))[2]["libxml2"]
        pattern = r"(\d+(?:\.\d+)+)"
    else:
        releases = json.loads(
            fetch(
                f"https://api.github.com/repos/{library.repository}/releases?per_page=100"
            )
        )
        names = [
            release["tag_name"]
            for release in releases
            if not release["prerelease"] and not release["draft"]
        ]
        pattern = re.escape(library.tag).replace(r"\{version\}", r"(\d+(?:\.\d+)+)")
    matches = [re.fullmatch(pattern, name) for name in names]
    versions = [match.group(1) for match in matches if match]
    if not versions:
        sys.exit(f"{library.title}: the list of the releases has no stable version")
    return versions


def choose(library: Library, current: str, versions: list) -> Optional[str]:
    """The version to update to, or None."""
    newer = [version for version in versions if numbers(version) > numbers(current)]
    now = series(library, current)
    same_series = [version for version in newer if series(library, version) == now]
    return max(same_series or newer, key=numbers, default=None)


def check_signature(signer: Signer, archive: Path, signature: Path) -> None:
    """Stops the script if the signature is not a good one of the key of the signer."""
    with tempfile.TemporaryDirectory() as home:
        key = Path(home) / "key"
        key.write_bytes(fetch(signer.key_url))
        gpg = ["gpg", "--homedir", home, "--batch", "--quiet"]
        subprocess.run([*gpg, "--import", key], check=True, stderr=subprocess.DEVNULL)
        result = subprocess.run(
            [*gpg, "--status-fd", "1", "--verify", signature, archive],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    # VALIDSIG is only there for a good signature. Its last field is the primary key.
    valid = [
        line.split()[-1]
        for line in result.stdout.decode(errors="replace").splitlines()
        if line.startswith("[GNUPG:] VALIDSIG ")
    ]
    if result.returncode != 0 or valid != [signer.fingerprint]:
        sys.stderr.write(result.stderr.decode(errors="replace"))
        sys.exit(f"{archive.name}: no good signature of the key {signer.fingerprint}")


def download(library: Library, version: str, directory: Path) -> dict:
    """The archives in the directory by make variable, after the check of their origin."""
    archives = {}
    for argument, url in library.archives.items():
        url = fill(library, url, version)
        archives[argument] = directory / url.rsplit("/", 1)[1]
        archives[argument].write_bytes(fetch(url))
    for archive in archives.values():
        if library.signature is not None and library.signer is not None:
            signature = directory / "signature"
            signature.write_bytes(fetch(fill(library, library.signature, version)))
            check_signature(library.signer, archive, signature)
        elif library.sums is not None:
            sums = fetch(fill(library, library.sums, version)).decode().splitlines()
            if f"{sha256(archive)}  {archive.name}" not in sums:
                sys.exit(f"{archive.name}: the SHA-256 is not the published one")
    return archives


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pins_file(name: str) -> Path:
    """The file of mk/ with the version and the SHA-256 of the library NAME."""
    return MK / "filc.mk" if name == "filc" else MK / "deps" / f"{name}.mk"


def get_pin(text: str, name: str, path: Path) -> str:
    """The value of the one line `NAME := VALUE` of a file of mk/."""
    values = re.findall(rf"^{name} := (\S+)$", text, re.MULTILINE)
    if len(values) != 1:
        sys.exit(f"{path.relative_to(PROJECT)} has {len(values)} lines `{name} :=`, and not 1")
    return values[0]


def set_pin(text: str, name: str, value: str, path: Path) -> str:
    text, count = re.subn(rf"^{name} := .*$", f"{name} := {value}", text, flags=re.MULTILINE)
    if count != 1:
        sys.exit(f"{path.relative_to(PROJECT)} has {count} lines `{name} :=`, and not 1")
    return text


def patch_applies(patch: Path, tree: Path, *options: str) -> bool:
    command = ["patch", "--strip=1", "--dry-run", "--force", *options]
    with patch.open("rb") as content:
        result = subprocess.run(
            command, cwd=tree, stdin=content, stdout=subprocess.DEVNULL, check=False
        )
    return result.returncode == 0


def update_patches(name: str, archive: Path, directory: Path) -> list:
    """Deletes the patches that the release has. Returns a line of text for each patch."""
    patches = sorted(PATCHES.glob(f"{name}-*.patch"))
    if not patches:
        return []
    tree = directory / "tree"
    tree.mkdir()
    subprocess.run(
        ["tar", "-x", "--strip-components=1", "-C", tree, "-f", archive], check=True
    )
    lines = []
    for patch in patches:
        if patch_applies(patch, tree, "--reverse"):
            patch.unlink()
            lines.append(f"Deleted `patches/{patch.name}`: the release has the change.")
        elif patch_applies(patch, tree):
            lines.append(f"Kept `patches/{patch.name}`: the release still needs it.")
        else:
            lines.append(
                f"**`patches/{patch.name}` does not apply, so the build fails.** "
                "Change the patch, or delete it if the release has the change."
            )
    return lines


def read_source(library: Library, version: str, archive: Path, path: str) -> str:
    """One file of the sources of a release."""
    if library.source_file is not None:
        return fetch(library.source_file.format(version=version, path=path)).decode()
    with tarfile.open(archive) as sources:
        for member in sources:
            # The first directory of the archive has the name of the release.
            if member.isfile() and member.name.partition("/")[2] == path:
                return sources.extractfile(member).read().decode()
    raise FileNotFoundError(path)


def license_text(library: Library, version: str, archive: Path, paths: list) -> str:
    """The text of one file of licenses/."""
    texts = []
    for path in paths:
        text = read_source(library, version, archive, path)
        if path.endswith((".c", ".h")):
            comments = re.findall(r"/\*.*?\*/", text, re.DOTALL)
            notices = [comment for comment in comments if "Copyright (" in comment]
            if not notices:
                raise ValueError(f"{path} has no copyright notice")
            text = f"{path}:\n{notices[0]}\n"
        texts.append(text)
    return "\n".join(texts)


def set_notice_version(
    library: Library, notices: str, current: str, version: str
) -> str:
    """THIRD_PARTY_NOTICES with the new version in the section of the library."""
    section = re.search(
        rf"^{re.escape(f'{library.title} {current}')}\n(?:.+\n)*", notices, re.MULTILINE
    )
    if section is None:
        raise ValueError(f"no heading `{library.title} {current}`")
    lines = section[0].splitlines(keepends=True)
    for index, line in enumerate(lines):
        # Only these lines have the version: `Apache License 2.0` is not one of them.
        if index == 0 or re.match(r"\s+(Source|Notice):", line):
            line = re.sub(rf"(?<![\d.]){re.escape(current)}(?!\.?\d)", version, line)
            old, new = series(library, current), series(library, version)
            lines[index] = line.replace(f"/{old}/", f"/{new}/")
    return notices[: section.start()] + "".join(lines) + notices[section.end() :]


def update_licenses(
    library: Library, current: str, version: str, archive: Path
) -> list:
    """Writes licenses/ and THIRD_PARTY_NOTICES for the new version. Returns the lines of text
    for the summary. An error here changes neither of them and does not stop the update: a
    security fix must not wait for a license file that moved, and `make check-notices` stops
    the release until a person has corrected the files."""
    try:
        texts = {
            name: license_text(library, version, archive, paths)
            for name, paths in library.licenses.items()
        }
        notices = set_notice_version(library, NOTICES.read_text(), current, version)
    except (OSError, ValueError) as error:
        return [
            f"**The license files are not updated: {error}.** Update "
            "`THIRD_PARTY_NOTICES` and `licenses/` before the merge."
        ]
    lines = []
    for name, text in texts.items():
        old = LICENSES / name.format(version=current)
        new = LICENSES / name.format(version=version)
        before = old.read_text() if old.exists() else None
        old.unlink(missing_ok=True)
        new.write_text(text)
        if text == before:
            lines.append(f"`licenses/{new.name}` has the same text as before.")
        else:
            lines.append(
                f"**The text of `licenses/{new.name}` changed.** Read the change, and "
                "correct the `License:` line of `THIRD_PARTY_NOTICES` if it is different."
            )
    NOTICES.write_text(notices)
    return lines


def summary(library: Library, current: str, version: str, changes: list) -> str:
    notes = fill(library, library.notes, version)
    if library.signer is not None:
        origin = f"The archive has a good signature of `{library.signer.fingerprint}`."
    elif library.sums is not None:
        origin = "The archive has the SHA-256 that the project publishes. No signature."
    else:
        origin = (
            f"**{library.title} publishes no signature and no SHA-256.** The file of mk/ "
            "has the SHA-256 of the archive that the script got: examine the release."
        )
    lines = [
        f"{library.title} {current} → {version}: [release notes]({notes}).",
        "",
        f"- {origin}",
    ]
    old, new = series(library, current), series(library, version)
    if old != new:
        lines.append(
            f"- **This is a new series, {new}**: read its incompatible changes. There is "
            f"no newer release of {old}."
        )
    lines += [f"- {line}" for line in changes]
    lines.append(
        "- A library can add a source file with its own copyright notice: the script reads "
        "only the files that `LIBRARIES` names."
    )
    lines += [
        "",
        "The merge makes no release. For a release, set the next version with "
        "`make binary-version RELEASE_BUMP=patch`, add its section to `CHANGELOG.md`, "
        "and run the workflow `release` by hand.",
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Updates a library in mk/ or a base image in the Dockerfile."
    )
    parser.add_argument("name", choices=[*LIBRARIES, *IMAGES])
    parser.add_argument("--version", help="this version, and not the newest one")
    parser.add_argument("--summary", type=Path, metavar="FILE")
    arguments = parser.parse_args()

    if arguments.name in IMAGES:
        if arguments.version is not None:
            sys.exit("--version is for a library: an image gets the digest of its tag")
        update_image(arguments.name, arguments.summary)
        return

    library = LIBRARIES[arguments.name]
    path = pins_file(arguments.name)
    pins = path.read_text()
    current = get_pin(pins, f"{library.argument}_VERSION", path)
    version = arguments.version or choose(library, current, stable_versions(library))
    if version is None or version == current:
        print(f"{library.title} {current} is the newest release", file=sys.stderr)
        return

    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        archives = download(library, version, directory)
        pins = set_pin(pins, f"{library.argument}_VERSION", version, path)
        for argument, archive in archives.items():
            pins = set_pin(pins, argument, sha256(archive), path)
        changes = update_patches(arguments.name, archive, directory)
        changes += update_licenses(library, current, version, archive)
    path.write_text(pins)
    if arguments.summary is not None:
        arguments.summary.write_text(summary(library, current, version, changes))
    print(version)


if __name__ == "__main__":
    main()
