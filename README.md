<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="logo-dark.svg">
    <img src="logo.svg" alt="saml-glovebox" width="560">
  </picture>
</h1>

**Confines SAML XML parsing, signature and encryption work to one statically linked,
memory-safe executable with no networking code.**

SAML needs an XML parser, canonicalization, XML Signature and XML Encryption, and all of
them work on input that anyone can send. `saml-glovebox` does that work, with the private
keys it needs, in a process of its own. The application exchanges JSON-RPC with it over stdin
and stdout, and needs no XML or SAML library.

`saml-glovebox` is a component, not a complete SAML service. It verifies, decodes, creates,
signs and encrypts SAML messages and metadata. The caller owns the HTTP transport, the
metadata source, replay protection, request rate, memory limits, the user interface and the
decision to log in. [docs/assumptions-of-use.md](docs/assumptions-of-use.md) lists these
obligations. Some of them are necessary for security: a deployment that misses one is not
safe. The process defends against the message. It does not defend against a hostile
caller.

- **Statically linked.** One file for Linux on x86_64 or arm64, with xmlsec, libxml2 and
  OpenSSL in it.
- **Memory-safe.** The C++ code of the executable and the C code of its libraries are
  compiled with [Fil-C](https://fil-c.org/). A memory error stops the process. The Fil-C
  runtime is not: it is ordinary C, and the safety depends on it. The libraries are the
  released sources, with one change of xmlsec that is not in a release yet
  ([patches/](patches/README.md)).
- **No networking code.** No mode opens a socket. libxml2 is built with no HTTP code and
  OpenSSL with no socket code. Each build checks that the executable has no function of
  the C library for sockets, name resolution or a second process, and that no code
  outside the Fil-C runtime reaches a runtime entry for them. This is a property of the
  executable: it is true for each command and each setting. The `sp` and `idp` modes
  read peer metadata from a directory that the application fills. The `feed` and
  `publish` modes write only fixed content-addressed paths in a store folder that they
  open at start. No mode makes a folder: `--metadata-dir` names the metadata directory.
- **Restricts itself.** A process of a mode puts a seccomp filter on itself before it
  reads its settings file, its descriptor or a key file: the kernel then stops it at a
  call for a socket, a new process or a new program. Before the first request a second
  filter leaves only the system calls that the requests of its mode need. With
  Landlock, the process can also open only the files that its command line
  names, from before it reads the settings file, and after the start only the files
  beneath the folders of its mode. A settings file names no path, so the command line
  states each file that the process reads. This is the default (`--sandbox full`), and it
  fails closed: on a kernel with no Landlock the process does not start, and the
  operator gives `--sandbox syscalls` for the filters only. `process.describe` reports
  the two. It limits what the
  compiled code can do. It is not a full boundary against a defect of the Fil-C runtime:
  the first thread of the runtime has no filter
  ([SPECIFICATION.md](SPECIFICATION.md), section 4.7).
- **Strict output.** A verified response contains only data that a signature covers. The
  rest is left out or refused.

It has five fixed role modes: `sp` and `idp` for local entities, `peers` for keyless
peer metadata, `feed` for keyless feed verification, and `publish` for descriptor
signing. Each mode has one secret, at most one source of trust anchors and its own
settings; a request carries one item of work. The required
subcommand selects `jsonrpc` or an offline operation. [openrpc.json](openrpc.json)
describes each method, [python/](python/README.md) has a typed Python client, and
[go/glovebox/](go/glovebox/README.md) has a Go module.
[DEVELOPMENT.md](DEVELOPMENT.md) has the build instructions. The `docker build --output
type=local,dest=dist .` command makes the executable.

```sh
saml-glovebox help
saml-glovebox sp check --descriptor sp.json --active-keys keys/active --metadata-dir metadata --metadata-trust source
saml-glovebox sp self-test --descriptor sp.json --active-keys keys/active --metadata-dir metadata --metadata-trust source
echo '{"jsonrpc":"2.0","id":1,"method":"process.describe"}' | saml-glovebox sp jsonrpc --descriptor sp.json --active-keys keys/active --metadata-dir metadata --metadata-trust source
```

## Status

`saml-glovebox` is new software. Read this section before you use it for the logins of
real users.

- **Before version 1.0.** A minor release, for example from 0.2 to 0.3, can change the
  command line, the settings, the descriptor and the JSON-RPC methods.
  [CHANGELOG.md](CHANGELOG.md) lists each breaking change. A patch release, for example
  from 0.2.0 to 0.2.1, has fixes and updates of the libraries. It has no breaking change,
  unless a security fix needs one, and the changelog then states it.
- **The interface number.** `process.describe` reports `interface`, currently `1`. A
  release that changes the JSON-RPC methods in an incompatible way has a new number. A
  caller reads the number at start and stops if it does not know it. The Python SDK does
  this in `get_process_info()`, or before the first other call, and the Go SDK in `Describe`.
- **No independent audit.** No independent party examined the design, the code or the
  build. The documents in [docs/assurance/](docs/assurance/traceability.md) are the work
  of the project itself: they show which rule has which test, and they are not an audit.
- **One maintainer.** Support is best effort, with no promised response time.
  [SECURITY.md](SECURITY.md) says how to report a vulnerability. Only the current minor
  release gets security fixes.
- **Dependence on Fil-C.** The memory safety is from [Fil-C](https://fil-c.org/), which is
  itself before version 1.0. A defect of its compiler or of its runtime can remove the
  memory safety of the executable. The executable is only for Linux on x86_64 and arm64,
  because Fil-C and the restrictions of the process need them.

## Releases

The package [saml-glovebox-bin](https://pypi.org/project/saml-glovebox-bin/) on PyPI has the
executable of each release for Python environments, with the same bytes as the file of the GitHub
release (`pip install "saml-glovebox[bin]"`).

Each GitHub release contains:

- `saml_glovebox_<version>_linux_amd64` and `saml_glovebox_<version>_linux_arm64`:
  statically linked executables for Linux;
- `saml_glovebox_<version>_linux_<arch>.cdx.json`: the bill of materials of each
  executable, as CycloneDX JSON: Fil-C and each library, with its version and the SHA-256
  of its source archive;
- `saml_glovebox_<version>_provenance.sigstore.json` and
  `saml_glovebox_<version>_linux_<arch>.cdx.sigstore.json`: the signed attestations;
- `SHA256SUMS`: SHA-256 hashes of the files above;
- `LICENSE`, `NOTICE`, `THIRD_PARTY_NOTICES` and `licenses.tar.gz`: the project and
  third-party license notices. The container image of the `Dockerfile` has the same files
  in `/usr/share/doc/saml-glovebox`.

Each executable has two signed attestations. The provenance says that the workflow
`release` of this repository built the file from a commit of `main`. The second one binds
the bill of materials to the file. Verify them with the GitHub CLI:

```sh
gh attestation verify saml_glovebox_<version>_linux_amd64 --repo alxarch/saml-glovebox
gh attestation verify saml_glovebox_<version>_linux_amd64 --repo alxarch/saml-glovebox \
  --predicate-type https://cyclonedx.org/bom
```

With no access to GitHub, add `--bundle` with the `.sigstore.json` file of the release.
`sha256sum --check SHA256SUMS` only finds a damaged download: a person who can change a
release can change `SHA256SUMS` too.

The executables are built on machines of GitHub that are new for each job. The attestation
proves which workflow and which commit made the file. It does not prove that the source or
the libraries have no defect. A person starts each release by hand; no push makes one. The executable reports its version
with `saml-glovebox version`.

The executable and the SDKs are versioned independently. The executable version is in
[VERSION](VERSION); the SDK version is in [python/pyproject.toml](python/pyproject.toml)
with its own [changelog](python/CHANGELOG.md), and the Go module has the versions of
[go/glovebox/CHANGELOG.md](go/glovebox/CHANGELOG.md). The shared compatibility boundary is the
JSON-RPC `interface` reported by `process.describe`, currently `1`.

`response.verify` gets the value of the form field `SAMLResponse` as it came, and the ID
of the request of the caller. It gives the verified content as JSON, or an error. If the
error is `metadata`, `error.data.path` is the file where the caller writes the metadata of
the issuer before it sends the request again.

```json
{"jsonrpc":"2.0","id":1,"method":"response.verify","params":{"message":{"binding":"post","encoded":"PHNhbWxwOl..."},"require":{"mode":"solicited","request_id":"_3f...","issuer":"https://idp.example.edu/idp","recipient":"https://sp.example.org/acs"}}}
```

`metadata.describe` gives the facts of the metadata file of a peer that the verification
does not return: the endpoints, the name ID formats, the requested attributes, the
organization, the contacts, and the elements of `md:Extensions` that the caller names. The
caller does not parse the XML of the metadata.

For the `sp` and `idp` modes, the process starts with the descriptor of its entity
(`--descriptor`, a JSON file of [descriptor.schema.json](descriptor.schema.json)) and the
private keys of the certificates in it, from a key directory (`--active-keys`, and
`--retired-keys` for keys that only decrypt). Each key file is named
`spki-sha256-<SHA-256 of its public key>.pem`. It refuses to start if a key and the
descriptor do not agree. Each setting is an option, and `--settings FILE` can give the settings
that are not a path as JSON ([settings.schema.json](settings.schema.json)); the file names
its mode, as in `{"mode": "sp"}`, and each path of a file or a folder is only an option. The `peers`, `feed`
and `publish` modes take only the settings of their own column and no descriptor: a
setting of another mode stops the start.

The metadata trust decision is explicit. `--metadata-trust signed` with one or more
`--metadata-trust-certificate` files checks every peer document against those
certificates. `--metadata-trust source` trusts the caller's source and is for a source that
does not sign. With certificates and no setting the mode is `signed`;
with neither the process refuses to start. `process.describe` gives the effective
`metadata_trust` and the certificate count, and the start log line has the same fields.

## Documentation

### Start here

| File | Content |
| --- | --- |
| [CHANGELOG.md](CHANGELOG.md) | Release changes and breaking-change notes |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting and supported versions |
| [docs/getting-started.md](docs/getting-started.md) | Descriptor, keys, metadata trust, first process and first verified response |
| [docs/integration-guide.md](docs/integration-guide.md) | Login and logout flow, metadata reconciliation, errors and replay protection |
| [docs/operator-guide.md](docs/operator-guide.md) | Process pools, timeouts, stderr, memory limits, file permissions, logs and upgrades |
| [docs/cli-reference.md](docs/cli-reference.md) | Modes, subcommands, options, settings and limits |
| [docs/publication-guide.md](docs/publication-guide.md) | `feed.verify`, `descriptor.sign`, the CAS layout and the host workflow |
| [docs/profiles.md](docs/profiles.md) | `web_sso`, `saml2int` and `eidas` configuration, rules and caller duties |
| [docs/assumptions-of-use.md](docs/assumptions-of-use.md) | What the caller must do (stderr, memory, rate, replay, UI, trust) and how each obligation is verified |

### Interface and reference

| File | Content |
| --- | --- |
| [openrpc.json](openrpc.json) | The JSON-RPC interface as an [OpenRPC](https://spec.open-rpc.org/) document: each method, its parameters, its result and its errors as JSON Schema, with descriptions |
| [descriptor.schema.json](descriptor.schema.json) | The JSON Schema of the local entity descriptor (`--descriptor`) |
| [settings.schema.json](settings.schema.json) | The JSON Schema of the settings file. The executable has the file as bytes, `saml-glovebox schema settings` writes it, and a test checks that it states the table of the settings |
| [entity.schema.json](entity.schema.json) | The JSON Schema of the facts of an entity that `feed.verify` and `descriptor.sign` write in the store |
| [python/README.md](python/README.md) | The typed Python client, the replay-protected client, the PostgreSQL replay guard, the publication module and the host publish scripts |
| [SPECIFICATION.md](SPECIFICATION.md) | The reference for what the executable does, each security rule and limit, the threat model, the test plan and the implementation steps |

### Assurance

| File | Content |
| --- | --- |
| [docs/assurance/conformance-web-sso.md](docs/assurance/conformance-web-sso.md) | The SAML V2.0 Web Browser SSO and Single Logout baseline, and where `saml-glovebox` is stricter |
| [docs/assurance/conformance-saml2int.md](docs/assurance/conformance-saml2int.md) | The `saml2int` profile rules and their tests |
| [docs/assurance/conformance-eidas.md](docs/assurance/conformance-eidas.md) | The `eidas` profile rules, the reduced profile and their tests |
| [docs/assurance/advisories.md](docs/assurance/advisories.md) | The published security advisories that the tests reproduce, and the test for each one |
| [docs/assurance/dependencies.md](docs/assurance/dependencies.md) | The published advisories for the libraries of the executable, and why they do not affect it |
| [docs/assurance/traceability.md](docs/assurance/traceability.md) | Each rule and limit of the specification, and the tests that exercise it |

### Design and development

| File | Content |
| --- | --- |
| [docs/design/go-sdk.md](docs/design/go-sdk.md) | The process model and the API of the Go SDK |
| [docs/design/code-style.md](docs/design/code-style.md) | The rules that keep the C++ plain for a reader who does not write C++ |
| [DEVELOPMENT.md](DEVELOPMENT.md) | The development environment, build, test, source-check, editor, CI and release instructions |
| [docs/check-schema.py](docs/check-schema.py) | Checks `openrpc.json`: references, and each example against its schema |
| [docs/render-docs.py](docs/render-docs.py) | Writes one HTML page that shows `openrpc.json` for a person to read, from `docs/docs-template.html` |

`openrpc.json` is in the executable: `saml-glovebox schema openrpc` and the method `rpc.discover` give
it. The first command checks the document, and the second makes a page to read:

```sh
uv run --with jsonschema docs/check-schema.py
python3 docs/render-docs.py /tmp/saml-glovebox-interface.html
```

## Sources

| Directory | Namespace | Content |
| --- | --- | --- |
| `src/` | none | The SAML logic: the verification of a message (`verify`, `signature`, `decrypt`, `checks`), its content as structs (`content`, `types`), the making of a message (`create`, `build`), the metadata, the settings, the command line (`command`), and `main` |
| `src/xml/` | `xml` | The reading of XML (`xml::Node`, `xml::parse`), the names of the elements, and the writing of XML from a declared tree (`xml::Element`, `xml::build_document`) |
| `src/json/` | `json` | The JSON of a request to a parameter struct, and a result struct to JSON. Only this directory and `src/rpc/` use the JSON library |
| `src/rpc/` | `rpc` | JSON-RPC: the lines of stdin and stdout, the request loop, the methods by name |
| `src/testing/` | none | The C++ unit tests of the executable's functions and their private test fixtures |
| `test/` | | The tests, in Python. They start the executable and speak JSON-RPC with it |

[docs/design/code-style.md](docs/design/code-style.md) has the rules for the C++. Their purpose is code that
a reviewer who writes Go, Python or JavaScript can read: plain structs, `std::optional`
chains, an `enum class` for each list of fixed words and permitted algorithms, and a
namespace for each directory with its prefix at each use.

## Python SDK

[python/](python/README.md) has the Python package `saml-glovebox` (`pip install "saml-glovebox[bin]"`):
a typed client for each role mode of the JSON-RPC interface and the publication artifact module.
The extra `bin` installs the executable for Linux. The directory also has three host scripts. The clients need only pydantic; the publication scripts also use `httpx`. The optional
`postgres` extra adds the replay guard. `saml-glovebox sql migrations` writes the SQL for the
replay function.

## Go SDK

[go/glovebox/](go/glovebox/README.md) has the Go module `github.com/alxarch/saml-glovebox/go/glovebox`: a pool of
processes for all the role modes, and the types of the feed and publish modes. It needs only the standard library.
The module is experimental: its versions are 0.0.x, and each one can change the API.
It has no typed methods for the `sp`, `idp` and `peers` modes: a host sends them with its own types.

## Development

[DEVELOPMENT.md](DEVELOPMENT.md) has the development environment, build, test, source-check,
editor, CI and release instructions. [CONTRIBUTING.md](CONTRIBUTING.md) says how to report a
problem and what a pull request needs.

## License

Copyright 2026 Alexandros Sigalas.

The repository is licensed under the [Apache License, Version 2.0](LICENSE). Third-party
components included in release binaries remain under their own licenses; see
[THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES) and the license texts in [licenses/](licenses/).
