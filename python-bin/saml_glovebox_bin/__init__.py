"""The saml-glovebox executable for Linux, as a Python package. `find_executable` gives its path."""

import os
from importlib.metadata import PackageNotFoundError, files

__all__ = ["find_executable"]

_NAME = "saml-glovebox"


def find_executable() -> str:
    """Returns the absolute path of the executable that this package installed.

    It does not search `PATH`, so it never gives a different saml-glovebox. It raises
    `FileNotFoundError` if the file is not there.
    """
    candidates = []
    # The installer writes where it put each file, for example `../../../bin/saml-glovebox`.
    try:
        installed = files("saml-glovebox-bin") or []
    except PackageNotFoundError:
        installed = []
    for file in installed:
        if file.name == _NAME:
            candidates.append(os.path.abspath(str(file.locate())))
    # `pip install --target DIR` moves the file to `DIR/bin` after it writes that list.
    site = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates.append(os.path.join(site, "bin", _NAME))
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    raise FileNotFoundError(
        "the package saml-glovebox-bin has no executable: " + ", ".join(candidates)
    )
