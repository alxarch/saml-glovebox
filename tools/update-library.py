#!/usr/bin/env python3
"""Sets the version of a library in the Dockerfile to the newest release of the library.

    python3 tools/update-library.py openssl
    python3 tools/update-library.py libxml2
    python3 tools/update-library.py xmlsec1

The workflow `update` runs this each day and opens a pull request with the change. The
script:

1. reads the list of the releases. The newest release with the same MAJOR.MINOR as now has
   priority, because a security fix must not wait for the work on a new series. If there is
   none, the script takes the newest release of all;
2. downloads the source archive and checks it. OpenSSL and xmlsec sign their archives: the
   signature must be from the key whose fingerprint is in LIBRARIES. libxml2 has no
   signature, only the SHA-256 that GNOME publishes beside the archive;
3. writes the version and the SHA-256 to the Dockerfile;
4. deletes each patches/NAME-*.patch that the new release already has.

The last line of stdout is `VERSION` after an update, and stdout is empty if there is no
newer release. `--summary FILE` writes the text of the pull request. The script needs `gpg`,
`patch` and `tar`, and reads the token of the GitHub API from GH_TOKEN if it is set.
"""

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

PROJECT = Path(__file__).resolve().parent.parent
DOCKERFILE = PROJECT / "Dockerfile"
PATCHES = PROJECT / "patches"
GNOME = "https://download.gnome.org/sources/libxml2"


@dataclass(frozen=True)
class Signer:
    """The primary key that signs the releases. Its subkeys can change: the script reads the
    key again from key_url, and only the fingerprint decides."""

    key_url: str
    fingerprint: str


@dataclass(frozen=True)
class Library:
    title: str
    # The build arguments are ARGUMENT_VERSION and ARGUMENT_SHA256.
    argument: str
    # The repository on GitHub, and the tag of a stable release. None: releases of GNOME.
    repository: Optional[str]
    tag: str
    archive: str
    signature: Optional[str]
    signer: Optional[Signer]
    notes: str


LIBRARIES = {
    "openssl": Library(
        title="OpenSSL",
        argument="OPENSSL",
        repository="openssl/openssl",
        tag="openssl-{version}",
        archive="openssl-{version}.tar.gz",
        signature="openssl-{version}.tar.gz.asc",
        signer=Signer(
            key_url="https://openssl-library.org/source/pubkeys.asc",
            fingerprint="B146647E45A7B33947AB226B2A2C87D161692D40",
        ),
        notes="https://github.com/openssl/openssl/releases/tag/openssl-{version}",
    ),
    "libxml2": Library(
        title="libxml2",
        argument="LIBXML2",
        repository=None,
        tag="",
        archive="libxml2-{version}.tar.xz",
        signature=None,
        signer=None,
        notes=GNOME + "/{series}/libxml2-{version}.news",
    ),
    "xmlsec1": Library(
        title="xmlsec",
        argument="XMLSEC1",
        repository="lsh123/xmlsec",
        tag="{version}",
        archive="xmlsec1-{version}.tar.gz",
        signature="xmlsec1-{version}.sig",
        signer=Signer(
            key_url="https://www.aleksey.com/xmlsec/download/aleksey%40aleksey.com.gpg",
            fingerprint="00FDD6A7DFB81C88F34B9BF0E63ECDEF9E1D829E",
        ),
        notes="https://github.com/lsh123/xmlsec/releases/tag/{version}",
    ),
}


def fetch(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "update-library"})
    token = os.environ.get("GH_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        # Not sent again after a redirect to another host.
        request.add_unredirected_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=120) as response:
        return response.read()


def numbers(version: str) -> tuple:
    return tuple(int(part) for part in version.split("."))


def series(version: str) -> str:
    """MAJOR.MINOR of a version."""
    return ".".join(version.split(".")[:2])


def stable_versions(library: Library) -> list:
    """The versions of the stable releases: X.Y.Z, and no alpha, beta or candidate."""
    if library.repository is None:
        # cache.json of GNOME: [format, files by version, versions, ...].
        names = json.loads(fetch(f"{GNOME}/cache.json"))[2]["libxml2"]
        pattern = r"(\d+\.\d+\.\d+)"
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
        pattern = re.escape(library.tag).replace(r"\{version\}", r"(\d+\.\d+\.\d+)")
    matches = [re.fullmatch(pattern, name) for name in names]
    versions = [match.group(1) for match in matches if match]
    if not versions:
        sys.exit(f"{library.title}: the list of the releases has no stable version")
    return versions


def choose(current: str, versions: list) -> Optional[str]:
    """The version to update to, or None."""
    newer = [version for version in versions if numbers(version) > numbers(current)]
    same_series = [version for version in newer if series(version) == series(current)]
    return max(same_series or newer, key=numbers, default=None)


def download_url(library: Library, version: str, name: str) -> str:
    name = name.format(version=version)
    if library.repository is None:
        return f"{GNOME}/{series(version)}/{name}"
    tag = library.tag.format(version=version)
    return f"https://github.com/{library.repository}/releases/download/{tag}/{name}"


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


def download(library: Library, version: str, directory: Path) -> Path:
    """The source archive in the directory, after the check of its origin."""
    archive = directory / library.archive.format(version=version)
    archive.write_bytes(fetch(download_url(library, version, library.archive)))
    if library.signer is not None and library.signature is not None:
        signature = directory / "signature"
        signature.write_bytes(fetch(download_url(library, version, library.signature)))
        check_signature(library.signer, archive, signature)
    else:
        sums = fetch(download_url(library, version, "libxml2-{version}.sha256sum"))
        expected = f"{sha256(archive)}  {archive.name}"
        if expected not in sums.decode().splitlines():
            sys.exit(f"{archive.name}: the SHA-256 is not the one that GNOME publishes")
    return archive


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def set_argument(dockerfile: str, name: str, value: str) -> str:
    text, count = re.subn(
        rf"^ARG {name}=.*$", f"ARG {name}={value}", dockerfile, flags=re.MULTILINE
    )
    if count != 1:
        sys.exit(f"the Dockerfile has {count} lines `ARG {name}=`, and not 1")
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


def summary(library: Library, current: str, version: str, patches: list) -> str:
    notes = library.notes.format(version=version, series=series(version))
    if library.signer is not None:
        origin = f"a good signature of the key `{library.signer.fingerprint}`"
    else:
        origin = "the SHA-256 that GNOME publishes (libxml2 has no signature)"
    lines = [
        f"{library.title} {current} → {version}: [release notes]({notes}).",
        "",
        f"- The source archive has {origin}.",
    ]
    if series(current) != series(version):
        lines.append(
            f"- **This is a new series, {series(version)}**: read its incompatible "
            f"changes. There is no newer release of {series(current)}."
        )
    lines += [f"- {line}" for line in patches]
    lines += [
        "",
        "After the merge, and after the tests on `main` pass, the workflow `tag` releases "
        "`main` with the next patch version.",
    ]
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Updates a library in the Dockerfile to its newest release."
    )
    parser.add_argument("name", choices=LIBRARIES)
    parser.add_argument("--version", help="this version, and not the newest one")
    parser.add_argument("--summary", type=Path, metavar="FILE")
    arguments = parser.parse_args()

    library = LIBRARIES[arguments.name]
    dockerfile = DOCKERFILE.read_text()
    match = re.search(
        rf"^ARG {library.argument}_VERSION=(.+)$", dockerfile, re.MULTILINE
    )
    if match is None:
        sys.exit(f"the Dockerfile has no line `ARG {library.argument}_VERSION=`")
    current = match.group(1)
    version = arguments.version or choose(current, stable_versions(library))
    if version is None or version == current:
        print(f"{library.title} {current} is the newest release", file=sys.stderr)
        return

    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        archive = download(library, version, directory)
        dockerfile = set_argument(dockerfile, f"{library.argument}_VERSION", version)
        dockerfile = set_argument(
            dockerfile, f"{library.argument}_SHA256", sha256(archive)
        )
        patches = update_patches(arguments.name, archive, directory)
    DOCKERFILE.write_text(dockerfile)
    if arguments.summary is not None:
        arguments.summary.write_text(summary(library, current, version, patches))
    print(version)


if __name__ == "__main__":
    main()
