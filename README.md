<h1 align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="logo-dark.svg">
    <img src="logo.svg" alt="saml-glovebox" width="560">
  </picture>
</h1>

**Contains all SAML, XML and cryptography risk in one statically linked, memory-safe,
no-network executable.**

SAML needs an XML parser, canonicalization, XML Signature and XML Encryption, and all of
them work on input that anyone can send. `saml-glovebox` contains that work, and the private
keys it needs, in a process of its own. The application exchanges JSON-RPC with it over stdin
and stdout, and needs no XML or SAML library.

- **Statically linked.** One file for Linux on x86_64 or arm64, with xmlsec, libxml2 and
  OpenSSL in it.
- **Memory-safe.** All the C and C++ code, also the libraries, is compiled with
  [Fil-C](https://fil-c.org/). A memory error stops the process.
- **No network.** The process opens no socket. It reads the metadata of other entities from a
  directory that the application fills.
- **Strict output.** A verified response contains only data that a signature covers. The
  rest is left out or refused.

It supports login and logout, for service providers and identity providers.
[openrpc.json](openrpc.json) describes each method, and [python/](python/README.md) has a
typed Python client.

```sh
saml-glovebox help
saml-glovebox jsonrpc check --descriptor sp.json --key sp.key --metadata-trust source
saml-glovebox jsonrpc self-test --descriptor sp.json --key sp.key --metadata-trust source
echo '{"jsonrpc":"2.0","id":1,"method":"process.info"}' | saml-glovebox jsonrpc serve --descriptor sp.json --key sp.key --metadata-trust source
```

`response.verify` gets the value of the form field `SAMLResponse` as it came, and the ID
of the request of the caller. It gives the verified content as JSON, or an error. If the
error is `metadata`, `error.data.path` is the file where the caller writes the metadata of
the issuer before it sends the request again.

```json
{"jsonrpc":"2.0","id":1,"method":"response.verify","params":{"message":{"binding":"post","encoded":"PHNhbWxwOl..."},"require":{"mode":"solicited","request_id":"_3f...","issuer":"https://idp.example.edu/idp"}}}
```

`metadata.describe` gives the facts of the metadata file of a peer that the verification
does not return: the endpoints, the name ID formats, the requested attributes, the
organization, the contacts, and the elements of `md:Extensions` that the caller names. The
caller does not parse the XML of the metadata.

The process starts with the descriptor of its entity (`--descriptor`, a JSON file of
[descriptor.schema.json](descriptor.schema.json)) and the private keys of the certificates
in it (`--key`). It refuses to start if a key and the
descriptor do not agree. Each other setting is an option, and `--settings FILE` can give
the same settings as JSON ([settings.schema.json](settings.schema.json)).

The metadata trust decision is explicit. `--metadata-trust signed` with one or more
`--metadata-trust-certificate` files checks every peer document against those
certificates. `--metadata-trust source` trusts the caller's source and is for a source that
does not sign. With certificates and no setting the mode is `signed`;
with neither the process refuses to start. `process.info` gives the effective
`metadata_trust` and the certificate count, and the start log line has the same fields.

| File | Content |
| --- | --- |
| [SPECIFICATION.md](SPECIFICATION.md) | What the executable does, each security rule and limit, the threat model, the test plan and the implementation steps |
| [docs/assumptions-of-use.md](docs/assumptions-of-use.md) | What the caller must do (stderr, memory, rate, replay, UI, trust) and how each obligation is verified |
| [docs/traceability.md](docs/traceability.md) | Each rule and limit of the specification, and the tests that exercise it |
| [openrpc.json](openrpc.json) | The JSON-RPC interface as an [OpenRPC](https://spec.open-rpc.org/) document: each method, its parameters, its result and its errors as JSON Schema, with descriptions |
| [settings.schema.json](settings.schema.json) | The JSON Schema of the settings file. The executable has the file as bytes, `saml-glovebox schema settings` writes it, and a test checks that it states the table of the settings |
| [docs/feasibility.md](docs/feasibility.md) | The measurements that show that C++ with Fil-C can do this work |
| [docs/code-style.md](docs/code-style.md) | The rules that keep the C++ plain for a reader who does not write C++ |
| [docs/check-schema.py](docs/check-schema.py) | Checks `openrpc.json`: references, and each example against its schema |
| [docs/render-docs.py](docs/render-docs.py) | Writes one HTML page that shows `openrpc.json` for a person to read, from `docs/docs-template.html` |
| [tools/editor-setup.py](tools/editor-setup.py) | Gives an editor the headers and the compiler options of the build (section Editor) |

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

[docs/code-style.md](docs/code-style.md) has the rules for the C++. Their purpose is code that
a reviewer who writes Go, Python or JavaScript can read: plain structs, `std::optional`
chains, an `enum class` for each list of fixed words and permitted algorithms, and a
namespace for each directory with its prefix at each use.

## Python SDK

[python/](python/README.md) has the Python package `saml_glovebox`: a typed client of the JSON-RPC
interface, and the transport that starts the processes. It needs only pydantic.

## Development

The development environment is the dev container of `.devcontainer/devcontainer.json`. It
has the Fil-C compiler, the libraries, the headers, the lint tools, Python and the packages
of the tests. The working tree is mounted at `/project`, so the container does not copy the
sources.

`./dev` is the host entry point of the environment:

```sh
./dev                    # a shell in the dev container (`./dev shell` is the same)
./dev build              # make a target in the dev container
./dev unit-tests
./dev check              # the fast checks of `make check` (lint-fast)
./dev format             # apply clang-format
./dev lint               # the full check, as CI runs it
./dev image              # build the tested Docker image on the host
./dev test               # the tested image, the Python SDK tests and PostgreSQL
./dev dist               # dist/saml_glovebox_$(VERSION)_linux_<arch> and SHA256SUMS
```

With no command, or with `shell`, `./dev` opens a shell in the dev container. Any other
command is a make target, with its options, run in the dev container. These commands need
the [Dev Containers CLI](https://github.com/devcontainers/cli):

```sh
curl -fsSL https://raw.githubusercontent.com/devcontainers/cli/main/scripts/install.sh | sh
export PATH="$HOME/.devcontainers/bin:$PATH"
```

An editor with the Dev Containers extension opens the same environment from
`.devcontainer/devcontainer.json`. The `dev` stage of the Dockerfile is its image. The
commands `image`, `untested-image`, `test-python`, `test-postgres`, `test` and `dist` use
Docker on the host and do not need the devcontainer CLI.

`VERSION`, `IMAGE`, `UNTESTED_IMAGE`, `POSTGRES_VERSIONS` and `DIST` change the image and
artifact commands; for example `VERSION=1.2.3 ./dev dist`. The Makefile runs in the dev
container and has no Docker commands.

## Build

```sh
docker build .
docker build --output type=local,dest=dist .
docker build --target test .
docker build --target untested --platform linux/arm64 --output type=local,dest=dist .
```

The image is a scratch image with only `/usr/bin/saml-glovebox`: one static executable
(approximately 40 MB, aarch64) that needs no other file. It starts in less than 10 ms and
uses 26 MB of memory at start. The build uses the standalone Fil-C toolchain. It
compiles OpenSSL, libxml2, zlib, yyjson and xmlsec (as a
library, without the `xmlsec1` command) with Fil-C, checks the SHA-256 of each source
archive, and compiles `src/` with the Fil-C C++ compiler. A compiler warning in `src/`
stops the build.

libxml2 has only the parts that saml-glovebox and xmlsec use: the tree, the push parser, the
reader, XPath, XPointer, canonicalization and output. Catalogs, XInclude, DTD validation,
XML Schemas, RELAX NG, Schematron, HTML, SAX1, the xmlWriter, ICU and iconv are not in the
library, and xmlsec has no reader of file URIs (`--disable-files`). At run time the parser
does not substitute entities or load a DTD, and the entity loader refuses each resource
(SPECIFICATION.md, section 6.3).

The `build` stage compiles through ccache, with a BuildKit cache (id `saml-glovebox-ccache`) that
the builds of one builder share: a build compiles again only the files that changed. The
dev container also has ccache; in its shell, `make -j"$(nproc)" COMPILER_LAUNCHER=ccache`
uses the cache in the home directory. To share one cache between containers, give each
container the same named volume:

```sh
docker run -d --init -v saml-glovebox-ccache:/var/cache/ccache -e CCACHE_DIR=/var/cache/ccache \
  -e CCACHE_COMPILERTYPE=clang IMAGE sleep infinity
make -j"$(nproc)" COMPILER_LAUNCHER=ccache
```

ccache gives an object again only for the same compiler, flags, sources and paths, so give
each container the libraries at the same paths.

The compiler always runs on the build machine and compiles for `--platform`, without
emulation. The default target runs the tests and copies the executable from the `test`
stage; `--target untested` builds the executable without the tests. The `test` stage runs
the executable, so the tests of another architecture need emulation.

The Dockerfile `test` target has the group stages `test-core`, `test-saml`, `test-metadata`,
`test-mutation` and `test-limits`, and the C++ unit-test stage `test-unit`. The stages
without limits run at the same time when BuildKit has the CPUs for them; `test-limits`
waits for the others, because it measures time. BuildKit builds a single group with
`docker build --target test-core .` and the other group names. The `test-runtime` stage
has only the executable and Python 3, no Fil-C files and no network. The `test-unit` stage
builds the C++ tests of `src/testing/` against the objects of the executable and runs them
in an image without the Fil-C files. Those tests call the functions directly, including the
signature examination and the signed-message verification. The fixture files are in
`src/testing/fixtures/` and are embedded with `#embed`; a table test passes a name to
`run_test` so that a failure names the row.
`test/run_tests.py` runs each module in its own process, and the modules that measure time
after the others; an argument names a group or a module. The tests are for:

- the command line, each rule of the transport, the time limit, and the stop after
  `process.max_requests` responses;
- 4000 changed requests and 1500 changed messages with a fixed seed;
- each signature rule, each decryption rule and each SAML check;
- the JSON of the content against the schema;
- the facts of a metadata file that `metadata.describe` gives, and its selection of
  extensions;
- signature wrapping, and the hostile messages of the published security advisories for
  other SAML implementations ([docs/advisories.md](docs/advisories.md) has the table with
  the links);
- the worst message of each shape, with a limit for its time and memory.

The replay DDL and function, and the Python SDK's optional `PostgresReplayGuard`, are
tested outside the sealed stage, against a real PostgreSQL 16, 17 or 18 server:

```sh
docker build --target test-postgres -t saml-glovebox-test-postgres .
docker build --target test-python-postgres -t saml-glovebox-test-python-postgres .
docker network create saml-glovebox-pg-net
docker run -d --name saml-glovebox-pg --network saml-glovebox-pg-net \
  -e POSTGRES_USER=saml_glovebox -e POSTGRES_PASSWORD=saml_glovebox -e POSTGRES_DB=saml_glovebox \
  postgres:16
docker run --rm --network saml-glovebox-pg-net \
  -e SAML_GLOVEBOX_POSTGRES_URL=postgresql://saml_glovebox:saml_glovebox@saml-glovebox-pg:5432/saml_glovebox \
  saml-glovebox-test-postgres
docker run --rm --network saml-glovebox-pg-net \
  -e PGUSER=saml_glovebox -e PGPASSWORD=saml_glovebox \
  -e PGHOST=saml-glovebox-pg -e PGPORT=5432 -e PGDATABASE=saml_glovebox \
  saml-glovebox-test-python-postgres
```

The CI job `postgres` runs the same tests against PostgreSQL 16, 17 and 18 on the
self-hosted runner. The test images and the PostgreSQL container share a Docker network.

The tests sign and encrypt their messages with the `xmlsec1` command of Debian, which is a
different build than the libraries of the executable. The Python tests call the production
executable through its JSON-RPC and CLI interfaces. The C++ unit tests call its functions
directly. The final image copies the executable from the test stage, so a build fails if a
test fails.

| Build argument | Default |
| --- | --- |
| `VERSION` | `0.0.0`: the version that `saml-glovebox version` gives |
| `FILC_VERSION`, `FILC_SHA256_AMD64`, `FILC_SHA256_ARM64` | In the `Dockerfile` |
| `OPENSSL_VERSION`, `OPENSSL_SHA256` | In the `Dockerfile` |
| `LIBXML2_VERSION`, `LIBXML2_SHA256` | In the `Dockerfile` |
| `ZLIB_VERSION`, `ZLIB_SHA256` | In the `Dockerfile` |
| `YYJSON_VERSION`, `YYJSON_SHA256` | In the `Dockerfile` |
| `XMLSEC1_VERSION`, `XMLSEC1_SHA256` | In the `Dockerfile` |

[patches/](patches/README.md) has the changes of xmlsec that are not in a release. The start
of each file states its reason.

## Tests

```sh
./dev test
```

`./dev test` builds the tested image, runs the Python SDK tests in a Python image with the
production executable, and runs the PostgreSQL replay tests against PostgreSQL 16, 17 and
18 in containers on a Docker network. The Python tests include the
`ReplayProtectedClient` tests (the replay-guarded client) and the tests that start the real
executable.

The parts are also available as `./dev image`, `./dev untested-image`, `./dev test-python`
and `./dev test-postgres`. `./dev image` builds the tested image (the default target);
`./dev untested-image` builds the executable without running the tests. The image targets
tag `saml-glovebox:latest` and `saml-glovebox:untested`. `POSTGRES_VERSIONS` selects the
PostgreSQL versions. These commands need Docker; the first Python test build gets pydantic
and pytest from PyPI. `./dev unit-tests` runs the C++ unit tests in the dev container. The
Python tests also run in the dev container, with the executable of `build/saml-glovebox`.

## Checks of the sources

```sh
docker build --target lint .
```

The `lint` stage runs `make lint`: the format (`clang-format`), the static analyzer of the
Fil-C compiler (`fil++ --analyze`), `clang-tidy` 22 with the checks of `.clang-tidy`, and
`cppcheck`. They read `src/` with the headers of the libraries and compile nothing that
runs. A finding stops the build.

In `make lint` the analyzer does not go into the code of the templates, which takes about
half of the time. The `analyze` stage (`docker build --target analyze .`, `make analyze`)
runs the analyzer on all the files without this limit and with no records. The workflow
`analyze` builds it each night.

A file that passed the analyzer and `clang-tidy` is not checked again while nothing that
they read has changed: the source, each header and `#embed` file that it includes, the
options and the versions of the tools (`tools/lint-file.sh`). `--build-arg LINT_CACHE=`
checks all the files. `--build-arg LINT_PART=1 --build-arg LINT_PARTS=4` checks a quarter of
the files. These records and the compiler cache (ccache) are caches of BuildKit, and the CI
jobs save them for the next run. BuildKit deletes such caches first when the disk has little
free space, and a build then compiles and checks all the files again.

In the dev container, `./dev check` (the target `check`, the same as `lint-fast`) runs the
analyzer and a lighter `clang-tidy` profile
(`.clang-tidy-fast`) only for changed files. The lighter profile keeps the `bugprone` and
`performance` families and drops the broad `cert` and `misc` families and the dataflow-heavy
checks. The analyzer and `clang-tidy` check
only the files that changed after their last pass, or that read a header that changed. A
change of one `.cpp` file takes seconds, not minutes. CI runs `make lint`, in four parts at
the same time. `lint-full` is the other name for the full `lint` check. `./dev format`
writes the layout of `.clang-format`.

Coverage is not measured: the Fil-C distribution has no profile runtime library, so an
instrumented executable does not link (SPECIFICATION.md, section 15.5).

## Editor

The headers of the libraries and of Fil-C are in the dev container and in the build image.
To write `compile_commands.json`, run:

```sh
python3 tools/editor-setup.py
```

In the dev container, the script obtains the compiler options of `make editor-flags`. The
dev container configuration runs the script when it creates the container and installs the
clangd extension for VS Code. For an editor outside the container, the script builds the
Dockerfile target `headers` into `.headers/` and writes `compile_commands.json` with the
compiler options of `make lint`, with each image path changed to its path in `.headers/`.

Git ignores `.headers/` and `compile_commands.json`. An editor with clangd finds
`compile_commands.json` by itself. For the Microsoft C/C++
extension of VS Code, add this line to the configuration in `.vscode/c_cpp_properties.json`:

```json
"compileCommands": "${workspaceFolder}/compile_commands.json"
```

Run the script again when the version of a library or of Fil-C changes.

## CI and releases

| Workflow, job | When | What |
| --- | --- | --- |
| `test`, `test` | By hand | The default target, on amd64 and on arm64 |
| `test`, `lint` | By hand | The `lint` stage, in four parts at the same time |
| `test`, `postgres` | By hand | The replay tests against PostgreSQL 16, 17 and 18 |
| `test`, `schema` | By hand | `docs/check-schema.py` |
| `test`, `python` | By hand | The tests of the Python SDK, with the executable of the job `test` |
| `fuzz` | Each week, or by hand | The `test` stage with many more changed requests and messages |
| `analyze` | Each night, or by hand | The `analyze` stage: the analyzer on all the files, with the code of the templates |
| `update` | Each day, or by hand | A pull request for each new release of OpenSSL, libxml2, xmlsec, zlib, yyjson and Fil-C |
| `release` | A push to `main` that changes the `Dockerfile`, or by hand | The default target on amd64 and arm64 and the postgres tests; then the tag and the release |

The workflow `release` creates a tag `vX.Y.Z` on `main` and the GitHub release when the
version of a library in the `Dockerfile` is not the one of the last release. It tests
before it creates the tag. `saml-glovebox version` gives the version without the `v`.

### Updates of the libraries and of Fil-C

A new release of OpenSSL, libxml2, xmlsec, zlib, yyjson or Fil-C becomes a release of
`saml-glovebox` in three steps. Only the second one needs a person:

1. The workflow `update` runs `tools/update-library.py` for each library. The script checks
   the archive, writes the version and the SHA-256 to the `Dockerfile`, and deletes a patch
   that the release has. The workflow opens the pull request.
2. A person reads the release notes and checks the pull request locally, and merges.
3. The workflow `release` runs the default target on amd64 and arm64 and the postgres tests.
   If they pass, it makes the tag of the next patch version and the release. The release has
   all of `main`, not only the update.

| Library | Check of the archive |
| --- | --- |
| OpenSSL, xmlsec, zlib | The signature of the project, with the fingerprint of its key in the script |
| libxml2 | The SHA-256 that GNOME publishes. There is no signature |
| yyjson, Fil-C | None: the projects publish no signature. The SHA-256 only fixes the archive that the script got, so the review of the pull request is the check |

A newer release of the same series (`MAJOR.MINOR`) has priority over a new series, and the
pull request says when the series changes. To refuse a version, close its pull request: the
workflow does not open it again. A check of one library on your machine, with `gpg`:

```sh
python3 tools/update-library.py openssl
```

The workflow needs the setting "Allow GitHub Actions to create and approve pull requests"
(Settings, Actions, General). The first release of a repository is made by hand; after
that the workflow `release` makes the tags. The script stops if a project changes its
signing key: compare the new fingerprint with the one that the project publishes, and then
write it to `LIBRARIES` in the script. reflect-cpp has no automatic update.
