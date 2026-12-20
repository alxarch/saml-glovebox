#!/usr/bin/env python3
"""Writes the wheel of the package saml-glovebox-bin, which has an executable of a release.

    tools/make-executable-wheel.py 0.2.0 amd64 saml_glovebox_0.2.0_linux_amd64 dist

The wheel has the bytes of the file that the tests of the release used: nothing is compiled
or changed. It also has the module of `python-bin/`, the license texts, and the bill of
materials of `tools/make-sbom.py` (PEP 770). The same sources and the same executable give the
same wheel, because the times in it are constant.

The tags of the wheel say that it runs with each glibc and each musl. That is correct only for a
static executable, so the script refuses a file that needs a loader, or that is for another
architecture.

A wheel for a rehearsal has a development version, for example 0.2.0.dev3, and the executable and
the bill of materials have the version 0.2.0.
"""

import argparse
import base64
import hashlib
import pathlib
import re
import struct
import subprocess
import sys
import zipfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "python-bin"
REPOSITORY = "https://github.com/alxarch/saml-glovebox"
VERSION = re.compile(
    r"((?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))(?:\.dev(?:0|[1-9][0-9]*))?"
)

# The name in the tags, and e_machine of the ELF header.
ARCHITECTURES = {"amd64": ("x86_64", 62), "arm64": ("aarch64", 183)}
PT_INTERP = 3

# The licenses of THIRD_PARTY_NOTICES, with the one of the project.
LICENSES = (
    "Apache-2.0 AND Apache-2.0 WITH LLVM-exception AND BSD-2-Clause AND BSD-3-Clause"
    " AND MIT AND Zlib"
)


def check_executable(data: bytes, arch: str) -> None:
    """Stops if `data` is not a static 64-bit ELF executable for `arch`."""
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01":
        sys.exit("the executable is not a 64-bit little-endian ELF file")
    (machine,) = struct.unpack_from("<H", data, 18)
    if machine != ARCHITECTURES[arch][1]:
        sys.exit(f"the executable is not for {arch}: e_machine is {machine}")
    (offset,) = struct.unpack_from("<Q", data, 32)
    size, count = struct.unpack_from("<HH", data, 54)
    for index in range(count):
        (kind,) = struct.unpack_from("<I", data, offset + index * size)
        if kind == PT_INTERP:
            sys.exit("the executable is not static: it needs a loader")


def license_files() -> list[pathlib.Path]:
    names = [ROOT / name for name in ("LICENSE", "NOTICE", "THIRD_PARTY_NOTICES")]
    return names + sorted((ROOT / "licenses").glob("*.txt"))


def metadata(version: str) -> str:
    fields = [
        ("Metadata-Version", "2.4"),
        ("Name", "saml-glovebox-bin"),
        ("Version", version),
        ("Summary", "The saml-glovebox executable for Linux: SAML 2.0 over JSON-RPC"),
        ("Author", "Alexandros Sigalas"),
        ("License-Expression", LICENSES),
    ]
    fields += [
        ("License-File", path.relative_to(ROOT).as_posix()) for path in license_files()
    ]
    fields += [
        ("Keywords", "saml,saml2,sso,single-sign-on,authentication"),
        ("Classifier", "Development Status :: 4 - Beta"),
        ("Classifier", "Intended Audience :: Developers"),
        ("Classifier", "Operating System :: POSIX :: Linux"),
        ("Classifier", "Programming Language :: C++"),
        ("Classifier", "Programming Language :: Python :: 3"),
        ("Classifier", "Topic :: Security"),
        ("Classifier", "Typing :: Typed"),
        ("Project-URL", f"Repository, {REPOSITORY}"),
        ("Project-URL", f"Changelog, {REPOSITORY}/blob/main/CHANGELOG.md"),
        ("Project-URL", f"Issues, {REPOSITORY}/issues"),
        ("Requires-Python", ">=3.10"),
        ("Description-Content-Type", "text/markdown"),
    ]
    head = "".join(f"{name}: {value}\n" for name, value in fields)
    return head + "\n" + (PACKAGE / "README.md").read_text()


def make_wheel(
    version: str, arch: str, executable: bytes, output: pathlib.Path
) -> pathlib.Path:
    machine = ARCHITECTURES[arch][0]
    platforms = [
        f"manylinux_2_17_{machine}",
        f"manylinux2014_{machine}",
        f"musllinux_1_1_{machine}",
    ]
    name = f"saml_glovebox_bin-{version}"
    info = f"{name}.dist-info"
    release = VERSION.fullmatch(version).group(1)
    sbom = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "make-sbom.py"), release, arch],
        check=True,
        stdout=subprocess.PIPE,
    ).stdout
    wheel = "Wheel-Version: 1.0\nGenerator: saml-glovebox make-executable-wheel\n"
    wheel += "Root-Is-Purelib: false\n"
    wheel += "".join(f"Tag: py3-none-{platform}\n" for platform in platforms)

    # The path in the wheel, the bytes and the mode of each file.
    files = [
        (path.relative_to(PACKAGE).as_posix(), path.read_bytes(), 0o644)
        for path in sorted((PACKAGE / "saml_glovebox_bin").iterdir())
        if path.is_file()
    ]
    files.append((f"{name}.data/scripts/saml-glovebox", executable, 0o755))
    files += [
        (
            f"{info}/licenses/{path.relative_to(ROOT).as_posix()}",
            path.read_bytes(),
            0o644,
        )
        for path in license_files()
    ]
    files.append((f"{info}/sboms/saml-glovebox.cdx.json", sbom, 0o644))
    files.append((f"{info}/WHEEL", wheel.encode(), 0o644))
    files.append((f"{info}/METADATA", metadata(version).encode(), 0o644))
    record = ""
    for path, data, _ in files:
        digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
        record += f"{path},sha256={digest.decode()},{len(data)}\n"
    record += f"{info}/RECORD,,\n"
    files.append((f"{info}/RECORD", record.encode(), 0o644))

    output.mkdir(parents=True, exist_ok=True)
    target = output / f"{name}-py3-none-{'.'.join(platforms)}.whl"
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as archive:
        for path, data, mode in files:
            entry = zipfile.ZipInfo(path, (1980, 1, 1, 0, 0, 0))
            entry.create_system = 3
            entry.external_attr = (0o100000 | mode) << 16
            entry.compress_type = zipfile.ZIP_DEFLATED
            archive.writestr(entry, data, compresslevel=9)
    return target


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Writes the wheel of saml-glovebox-bin with an executable."
    )
    parser.add_argument("version", help="the version of the package")
    parser.add_argument("arch", choices=sorted(ARCHITECTURES))
    parser.add_argument("executable", type=pathlib.Path)
    parser.add_argument("output", type=pathlib.Path, help="the directory of the wheel")
    arguments = parser.parse_args()
    if VERSION.fullmatch(arguments.version) is None:
        sys.exit(
            f"the version must be MAJOR.MINOR.PATCH or MAJOR.MINOR.PATCH.devN: {arguments.version}"
        )
    executable = arguments.executable.read_bytes()
    check_executable(executable, arguments.arch)
    print(make_wheel(arguments.version, arguments.arch, executable, arguments.output))


if __name__ == "__main__":
    main()
