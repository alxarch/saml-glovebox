# saml-glovebox

**SAML to JSON Adapter.** The name is a relation of SATOSA: SATOSA goes from SAML to SAML,
and saml-glovebox goes from SAML to JSON and back.

One static executable that does all the XML work of SAML behind a JSON-RPC interface on
stdin and stdout. The program that calls it reads and writes JSON only. It does not parse
XML and it does not write XML.

The executable is C++ compiled with [Fil-C](https://fil-c.org/), a memory-safe
implementation of C and C++. It uses libxmlsec1, libxml2, OpenSSL, zlib and yyjson as
static libraries, also compiled with Fil-C. It uses no network: it reads the metadata of
other entities from a directory that the caller fills.

State: each method of [openrpc.json](openrpc.json) is in the executable. A local entity with
the role `sp` has `authn_request.create` and `response.verify`. A local entity with the role
`idp` has `authn_request.decode` and `response.create`.
Each role has the four logout methods, `metadata.describe`, `rpc.discover` and
`process.info`. No program uses the executable yet: a SATOSA backend and a SATOSA frontend
that call it are the next step.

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
does not sign, such as `mdstore`. With certificates and no setting the mode is `signed`;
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
uv run --with jsonschema projects/saml-glovebox/docs/check-schema.py
python3 projects/saml-glovebox/docs/render-docs.py /tmp/saml-glovebox-interface.html
```

## Sources

| Directory | Namespace | Content |
| --- | --- | --- |
| `src/` | none | The SAML logic: the verification of a message (`verify`, `signature`, `decrypt`, `checks`), its content as structs (`content`, `types`), the making of a message (`create`, `build`), the metadata, the settings, the command line (`command`), and `main` |
| `src/xml/` | `xml` | The reading of XML (`xml::Node`, `xml::parse`), the names of the elements, and the writing of XML from a declared tree (`xml::Element`, `xml::build_document`) |
| `src/json/` | `json` | The JSON of a request to a parameter struct, and a result struct to JSON. Only this directory and `src/rpc/` use the JSON library |
| `src/rpc/` | `rpc` | JSON-RPC: the lines of stdin and stdout, the request loop, the methods by name |
| `src/testing/` | none | The methods that only the test executable has |
| `test/` | | The tests, in Python. They start the executable and speak JSON-RPC with it |

[docs/code-style.md](docs/code-style.md) has the rules for the C++. Their purpose is code that
a reviewer who writes Go, Python or JavaScript can read: plain structs, `std::optional`
chains, an `enum class` for each list of fixed words and permitted algorithms, and a
namespace for each directory with its prefix at each use.

## Python package

`python/` has the SATOSA frontend and backend that call saml-glovebox, and the JSON-RPC client,
the process transport and the metadata directory that they use. The package is `saml-glovebox`
in `python/saml_glovebox/`. It is a separate distribution. The client, the transport and the models
need no SATOSA; the SATOSA modules need the extra `satosa`. `satosa-serve` installs it with a
path dependency as `saml-glovebox[satosa]` and keeps only the SATOSA modules that are not specific
to saml-glovebox. Run its tests from `python/`:

```sh
uv run --group dev pytest
```

## Build

```sh
docker build projects/saml-glovebox
docker build --output type=local,dest=dist projects/saml-glovebox
docker build --target untested --platform linux/arm64 --output type=local,dest=dist projects/saml-glovebox
```

The image is a scratch image with only `/usr/bin/saml-glovebox`: one static executable
(approximately 40 MB, aarch64) that needs no other file. It starts in less than 10 ms and
uses 26 MB of memory at start. The build uses the standalone Fil-C toolchain, as
`projects/xmlsec1-filc` does. It compiles OpenSSL, libxml2, zlib, yyjson and xmlsec (as a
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
the builds of one builder share: a build compiles again only the files that changed. In a
development container, give each container the same named volume, so that the containers
share one cache:

```sh
docker run -d --init -v saml-glovebox-ccache:/var/cache/ccache -e CCACHE_DIR=/var/cache/ccache \
  -e CCACHE_COMPILERTYPE=clang IMAGE sleep infinity
make -j"$(nproc)" COMPILER_LAUNCHER=ccache
```

ccache gives an object again only for the same compiler, flags, sources and paths, so give
each container the libraries at the same paths.

The compiler always runs on the build machine and compiles for `--platform`, without
emulation. The `test` stage runs the executable, so the default target for another
architecture needs emulation. The `untested` target has no tests.

The `test` stage has only the executable and Python 3, no Fil-C files and no network. It
runs the tests of `test/`. `test/run_tests.py` runs each module in its own process, and
the modules that measure time after the others. The tests are for:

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

The replay DDL and function are tested outside the sealed stage, against a real
PostgreSQL 16, 17 or 18 server:

```sh
docker build --target test-postgres -t saml-glovebox-test-postgres projects/saml-glovebox
docker network create saml-glovebox-pg-net
docker run -d --name saml-glovebox-pg --network saml-glovebox-pg-net \
  -e POSTGRES_USER=saml_glovebox -e POSTGRES_PASSWORD=saml_glovebox -e POSTGRES_DB=saml_glovebox \
  postgres:16
docker run --rm --network saml-glovebox-pg-net \
  -e SAML_GLOVEBOX_POSTGRES_URL=postgresql://saml_glovebox:saml_glovebox@saml-glovebox-pg:5432/saml_glovebox \
  saml-glovebox-test-postgres
```

The CI job `test:saml-glovebox:postgres` runs the same test against PostgreSQL 16, 17 and 18.

The tests sign and encrypt their messages with the `xmlsec1` command of Debian, which is a
different build than the libraries of the executable. A second executable, `saml-glovebox-test`,
has methods that only the tests use (`src/testing/`). It is not in the image. The final
image copies the executable from the test stage, so a build fails if a test fails.

| Build argument | Default |
| --- | --- |
| `VERSION` | `0.0.0`: the version that `saml-glovebox version` gives |
| `FILC_VERSION`, `FILC_SHA256_AMD64`, `FILC_SHA256_ARM64` | `0.687` and the SHA-256 of the two `filc-*` archives |
| `OPENSSL_VERSION`, `OPENSSL_SHA256` | `3.6.5` |
| `LIBXML2_VERSION`, `LIBXML2_SHA256` | `2.15.4` |
| `ZLIB_VERSION`, `ZLIB_SHA256` | `1.4` |
| `YYJSON_VERSION`, `YYJSON_SHA256` | `0.13.0` |
| `XMLSEC1_VERSION`, `XMLSEC1_SHA256` | `1.3.13` |

`patches/xmlsec1-1.3.13-encryptedkey-key-search.patch` is the change of the xmlsec commit
`a288006e`, which is not in a release. Without it xmlsec 1.3.13 cannot write an encrypted
key for the certificate of a peer. Remove it with the first release that has the commit.

## Checks of the sources

```sh
docker build --target lint projects/saml-glovebox
```

The `lint` stage runs `make lint`: the format (`clang-format`), the static analyzer of the
Fil-C compiler (`fil++ --analyze`), `clang-tidy` with the checks of `.clang-tidy`, and
`cppcheck`. They read `src/` with the headers of the libraries and compile nothing that
runs. A finding stops the build.

In a development container (the `lint` stage with the sources), `make -j"$(nproc)"
--output-sync lint-changed` does the same checks, but the analyzer and `clang-tidy` check
only the files that changed after their last pass, or that read a header that changed. A
change of one `.cpp` file takes seconds, not minutes. CI runs `make lint`.

Coverage is not measured: the Fil-C distribution has no profile runtime library, so an
instrumented executable does not link (SPECIFICATION.md, section 15.5).

## Editor

The headers of the libraries and of Fil-C are only in the build image. To give them to an
editor:

```sh
python3 projects/saml-glovebox/tools/editor-setup.py
```

The script builds the Dockerfile target `headers` into `.headers/` and writes
`compile_commands.json` with the compiler options of `make lint`. Git ignores the two. An
editor with clangd finds `compile_commands.json` by itself. For the Microsoft C/C++
extension of VS Code, add this line to the configuration in `.vscode/c_cpp_properties.json`:

```json
"compileCommands": "${workspaceFolder}/projects/saml-glovebox/compile_commands.json"
```

Run the script again when the version of a library or of Fil-C changes.

## CI and releases

| Job | When | What |
| --- | --- | --- |
| `test:saml-glovebox` | A merge request that changes this directory | The `test` stage, on amd64 |
| `check:saml-glovebox` | The same | The `lint` stage |
| `check:saml-glovebox:schema` | A merge request that changes `openrpc.json` | `docs/check-schema.py` |
| `release:binaries:saml-glovebox` | A protected `saml-glovebox-v*` tag on the default branch | The executable for Linux amd64 (with the tests) and arm64 (compiled on amd64, not run), with SHA-256 files, as a generic package and a GitLab release |

`cog bump` makes the tag: `cog.toml` has the package `saml-glovebox`. The tag pattern
`saml-glovebox-v*` must be a protected tag in the settings of the GitLab project, or the
release job does not start.
