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
- **No network.** No mode opens a socket. The `sp` and `idp` modes read peer metadata from
  a directory that the application fills. The `metadata` and `publish` modes write only
  fixed content-addressed paths under `out_dir`.
- **Strict output.** A verified response contains only data that a signature covers. The
  rest is left out or refused.

It has four fixed role modes: `sp` and `idp` for local entities, `metadata` for keyless
peer metadata and feed verification, and `publish` for descriptor signing. The required
subcommand selects `jsonrpc` or an offline operation. [openrpc.json](openrpc.json)
describes each method, and [python/](python/README.md) has a typed Python client.

```sh
saml-glovebox help
saml-glovebox sp check --descriptor sp.json --key sp.key --metadata-trust source
saml-glovebox sp self-test --descriptor sp.json --key sp.key --metadata-trust source
echo '{"jsonrpc":"2.0","id":1,"method":"process.describe"}' | saml-glovebox sp jsonrpc --descriptor sp.json --key sp.key --metadata-trust source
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
with neither the process refuses to start. `process.describe` gives the effective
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
interface, the publication artifact module, and three host scripts. The client needs only
pydantic; the publication scripts also use `httpx`.

## Development

[DEVELOPMENT.md](DEVELOPMENT.md) has the development environment, build, test, source-check,
editor, CI and release instructions.
