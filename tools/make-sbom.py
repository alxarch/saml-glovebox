#!/usr/bin/env python3
"""Writes the software bill of materials of an executable to stdout, as CycloneDX JSON.

    python3 tools/make-sbom.py 0.2.0 amd64 >saml_glovebox_0.2.0_linux_amd64.cdx.json

The executable is static: it has its own code, the Fil-C runtime and five libraries, and
nothing else. The components are the ones whose versions and SHA-256 are in the
Dockerfile, so the list is the list that the build used. The SHA-256 of a component is the
one of its source archive, and for Fil-C the one of its archive for the architecture. A
patch of patches/ is named with its component.

The output has no time and no random number: the same sources give the same bytes. The
serial number is a UUID that is made from the content. `actions/attest` needs one. The
licenses are in THIRD_PARTY_NOTICES and licenses/, not here. The workflow `release`
attaches the file to the release and signs an attestation that binds it to the executable.
"""

import argparse
import importlib.util
import json
import re
import sys
import uuid
from pathlib import Path

PROJECT = Path(__file__).resolve().parent.parent
DOCKERFILE = PROJECT / "Dockerfile"
PATCHES = PROJECT / "patches"
REPOSITORY = "alxarch/saml-glovebox"
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)")

# The components of the executable, by their name in tools/update-library.py. doctest is
# only in the unit tests.
COMPONENTS = ["filc", "openssl", "libxml2", "xmlsec1", "zlib", "yyjson"]
# The build argument of the SHA-256 of the Fil-C archive of each architecture.
FILC_ARCHIVES = {"amd64": "FILC_SHA256_AMD64", "arm64": "FILC_SHA256_ARM64"}


def libraries() -> dict:
    """LIBRARIES of tools/update-library.py: the URL of each source archive."""
    path = PROJECT / "tools" / "update-library.py"
    spec = importlib.util.spec_from_file_location("update_library", path)
    module = importlib.util.module_from_spec(spec)
    # dataclass needs the module in sys.modules while the classes are made.
    sys.modules["update_library"] = module
    spec.loader.exec_module(module)
    return module


def argument(dockerfile: str, name: str) -> str:
    """The value of the one line `ARG NAME=` of the Dockerfile."""
    values = re.findall(rf"^ARG {name}=(\S+)$", dockerfile, re.MULTILINE)
    if len(values) != 1:
        sys.exit(f"the Dockerfile has {len(values)} lines `ARG {name}=`, and not 1")
    return values[0]


def component(module, name: str, arch: str, dockerfile: str) -> dict:
    library = module.LIBRARIES[name]
    version = argument(dockerfile, f"{library.argument}_VERSION")
    if name == "filc":
        archive = FILC_ARCHIVES[arch]
    else:
        (archive,) = library.archives
    sha256 = argument(dockerfile, archive)
    if re.fullmatch(r"[0-9a-f]{64}", sha256) is None:
        sys.exit(f"{archive} is not a SHA-256")
    url = module.fill(library, library.archives[archive], version)
    if library.repository is not None:
        tag = library.tag.format(version=version)
        purl = f"pkg:github/{library.repository}@{tag}"
    else:
        purl = f"pkg:generic/{name}@{version}?download_url={url}"
    result = {
        "type": "library",
        "bom-ref": name,
        "name": name,
        "version": version,
        "scope": "required",
        "purl": purl,
        "hashes": [{"alg": "SHA-256", "content": sha256}],
        "externalReferences": [{"type": "distribution", "url": url}],
    }
    patches = sorted(patch.name for patch in PATCHES.glob(f"{name}-*.patch"))
    if patches:
        result["properties"] = [
            {"name": "saml-glovebox:patch", "value": f"patches/{patch}"}
            for patch in patches
        ]
    return result


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Writes the CycloneDX bill of materials of an executable to stdout."
    )
    parser.add_argument(
        "version", help="the version of the executable, MAJOR.MINOR.PATCH"
    )
    parser.add_argument("arch", choices=sorted(FILC_ARCHIVES))
    arguments = parser.parse_args()
    if VERSION.fullmatch(arguments.version) is None:
        sys.exit(f"the version must be MAJOR.MINOR.PATCH: {arguments.version}")

    module = libraries()
    dockerfile = DOCKERFILE.read_text()
    components = [
        component(module, name, arguments.arch, dockerfile) for name in COMPONENTS
    ]
    file_name = f"saml_glovebox_{arguments.version}_linux_{arguments.arch}"
    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": "saml-glovebox",
                "name": "saml-glovebox",
                "version": arguments.version,
                "purl": f"pkg:github/{REPOSITORY}@v{arguments.version}",
                "properties": [
                    {"name": "saml-glovebox:file", "value": file_name},
                    {"name": "saml-glovebox:linking", "value": "static"},
                ],
            }
        },
        "components": components,
        "dependencies": [
            {"ref": "saml-glovebox", "dependsOn": COMPONENTS},
            # xmlsec uses libxml2 and OpenSSL. libxml2 is built with no zlib.
            {"ref": "xmlsec1", "dependsOn": ["libxml2", "openssl"]},
        ],
    }
    # The same content gives the same serial number.
    content = json.dumps(bom, sort_keys=True)
    serial = uuid.uuid5(
        uuid.NAMESPACE_URL, f"https://github.com/{REPOSITORY}/{content}"
    )
    bom = {
        "bomFormat": bom.pop("bomFormat"),
        "specVersion": bom.pop("specVersion"),
        "serialNumber": f"urn:uuid:{serial}",
        **bom,
    }
    json.dump(bom, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
