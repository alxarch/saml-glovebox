# saml-glovebox-bin

The executable of [saml-glovebox](https://github.com/alxarch/saml-glovebox) for Linux on x86_64
and arm64, as a Python package. The client is the package
[saml-glovebox](https://pypi.org/project/saml-glovebox/), whose extra `bin` installs this one:

```sh
pip install "saml-glovebox[bin]"
```

The package puts the command `saml-glovebox` in the folder of the scripts of the environment,
for example `.venv/bin`. A service often does not have that folder in its `PATH`, so give the
path to the client:

```python
from saml_glovebox import ProcessTransport, SpClient
from saml_glovebox_bin import find_executable

client = SpClient(
    ProcessTransport([find_executable(), "sp", "jsonrpc", *options], slots_dir=slots_dir),
    timeout=5.0,
)
```

## What is in it

The file is the one of the GitHub release with the same version, byte for byte, so its
attestation is valid for the installed file too:

```sh
gh attestation verify .venv/bin/saml-glovebox --repo alxarch/saml-glovebox
```

The executable is static and needs no library of the system: the same wheel is for
distributions with glibc and with musl. It needs a kernel with Landlock, or the option
`--sandbox syscalls`. The metadata of the package has the licenses of the libraries in the
executable and its bill of materials (CycloneDX).

There is no source distribution. On another system, pip finds no matching distribution.

## Security

- The version of the package is the version of the executable. A fix of the executable or of one
  of its libraries is a new version: update it as you update a library with native code. A lock
  file keeps the old one until you change it.
- Who can write to the environment can replace the executable. Do not let the user of the service
  write there.

The [operator guide](https://github.com/alxarch/saml-glovebox/blob/main/docs/operator-guide.md)
says how to run it, and the
[changelog](https://github.com/alxarch/saml-glovebox/blob/main/CHANGELOG.md) has the changes.
