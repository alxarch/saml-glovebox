# CLI reference

The command line has one form for each command. There is no alias and no default
subcommand. `saml-glovebox help` and `saml-glovebox COMMAND --help` show the same
command table that the parser uses.

Exit status:

| Status | Meaning |
| --- | --- |
| 0 | Success, or end of stdin for `jsonrpc` |
| 1 | File or I/O failure, for example closed stdout or a stdin read error |
| 2 | Refused input: command, option, descriptor, key, certificate, setting or time |
| 133 | Fil-C safety stop or an exception that no code catches |

A command that refuses input writes one line to stderr and no result.

## Role modes

| Mode | Context | Subcommands |
| --- | --- | --- |
| `sp` | Local service provider descriptor, keys, settings, metadata directory | `jsonrpc`, `check`, `self-test`, `sign-metadata` |
| `idp` | Local identity provider descriptor, keys, settings, metadata directory | `jsonrpc`, `check`, `self-test`, `sign-metadata` |
| `metadata` | Metadata directory, trust settings and limits. No private key | `jsonrpc`, `check` |
| `publish` | Publisher key and certificate | `jsonrpc`, `check`, `self-test` |

The mode word selects the capability context. The subcommand selects the request
loop (`jsonrpc`), an offline check, or `sign-metadata`. Inside `jsonrpc`, the
JSON-RPC method selects the operation from the mode allowlist.

## `sp` and `idp`

### `jsonrpc`

```sh
saml-glovebox sp jsonrpc --descriptor FILE --active-keys DIR [--retired-keys DIR]
                     [--settings FILE] [--SETTING VALUE ...]
saml-glovebox idp jsonrpc --descriptor FILE --active-keys DIR [--retired-keys DIR]
                      [--settings FILE] [--SETTING VALUE ...]
```

Reads JSON-RPC 2.0 requests from stdin, one request per line, and writes one response
per line to stdout. The mode has the methods of its allowlist only. See
`docs/integration-guide.md` for the methods and result shapes and `openrpc.json`
for the full interface.

Options and settings:

- `--descriptor FILE`: descriptor JSON (`descriptor.schema.json`). Necessary. The
  descriptor role must match the mode.
- `--active-keys DIR`: directory of the private keys of the certificates of the
  descriptor. Necessary, with one key at least. A signing certificate and an
  encryption certificate can share one `signing_and_encryption` key.
- `--retired-keys DIR`: directory of the private keys that only decrypt and that no
  certificate of the descriptor has. Optional. Move a key file here after its
  encryption certificate leaves the descriptor.

Each file of a key directory is named `spki-sha256-HASH.pem`, where `HASH` is the
SHA-256 of the DER SubjectPublicKeyInfo of its key as 64 lowercase hexadecimal digits:

```sh
name="spki-sha256-$(openssl pkey -in sp.key -pubout -outform DER | sha256sum | cut -c1-64).pem"
install -m 0600 sp.key "keys/active/$name"
```

The start refuses any other name, except names that start with `..` (the
`..data` entries of a Kubernetes secret volume), a file whose name is not the hash
of its key, a symbolic link that resolves outside the directory, and a key that is
in both directories. `SPECIFICATION.md`, section 10.1.1, has the rules.
- `--settings FILE`: JSON settings file (`settings.schema.json`). A relative path in
  the file is relative to the directory of the file.
- `--SETTING VALUE`: one setting as an option. An option overrides the same setting
  in the file. The option name is the setting path with `-` in the place of `.` and
  `_`. For example, `limits.request_ms` is `--limits-request-ms 500` and
  `metadata.trust` is `--metadata-trust signed`.

A list setting (`metadata.trust_certificate`) accepts more than one option. An option value replaces the list in the file. A repeated
single-valued option is a start error.

### `check` and `self-test`

```sh
saml-glovebox sp check --descriptor FILE --active-keys DIR [--retired-keys DIR]
                    [--settings FILE] [--SETTING VALUE ...]
saml-glovebox sp self-test --descriptor FILE --active-keys DIR [--retired-keys DIR]
                        [--settings FILE] [--SETTING VALUE ...]
```

`check` validates the descriptor, keys, certificates and settings and stops.
`self-test` runs the same checks and then signs and verifies a small message with
the local signing key. Both read no stdin. The options are those of `jsonrpc`.

The metadata trust decision is necessary for every command that reads peer
metadata: `--metadata-trust signed` with one or more `--metadata-trust-certificate`
files, or `--metadata-trust source` with no certificate. Certificates without
`--metadata-trust` mean `signed`. No trust setting and no certificate is a start
error. See `SPECIFICATION.md`, section 13.3.

### `sign-metadata`

```sh
saml-glovebox sp|idp sign-metadata --descriptor FILE --signing-key FILE
                    --valid-until TIME [--now TIME]
```

Writes the signed `md:EntityDescriptor` of the local entity to stdout and writes no
file. It reads no settings, no metadata directory and no stdin.

| Option | Meaning |
| --- | --- |
| `--descriptor FILE` | Descriptor JSON of the local entity. Necessary |
| `--signing-key FILE` | PEM private key that signs the metadata. Necessary |
| `--valid-until TIME` | `validUntil` as an absolute UTC time, for example `2030-01-01T00:00:00Z`. Necessary |
| `--now TIME` | Present time for certificate and validity checks. Default: the system clock. Optional |

`--valid-until` must be after `--now` and at most 366 days after `--now`. The
signature method comes from the key type and `conforms_to`: RSA-SHA256 without
`eidas`, RSA-PSS-SHA256 with `eidas`, ECDSA-SHA256 for an EC key. The key must
belong to exactly one signing certificate of the descriptor.

## `metadata`

```sh
saml-glovebox metadata jsonrpc [--settings FILE] [--SETTING VALUE ...]
saml-glovebox metadata check [--settings FILE] [--SETTING VALUE ...]
```

The keyless metadata mode. `jsonrpc` serves `metadata.describe` and `feed.verify`
in addition to `rpc.discover` and `process.describe`. `check` validates the
settings and stops. It has no descriptor, no key option and no `self-test`.

The mode reads the metadata settings only: `metadata.*`, `limits.*`, `checks.*` (the
checks that apply to metadata reads), `process.max_requests`, `verification.*` and
`profile`. A `descriptor`, `active_keys` or `retired_keys` setting is refused. The metadata
trust decision is necessary, as for `sp` and `idp`.

## `publish`

```sh
saml-glovebox publish jsonrpc --publisher-key FILE --certificate FILE
saml-glovebox publish check --publisher-key FILE --certificate FILE
saml-glovebox publish self-test --publisher-key FILE --certificate FILE
```

The publisher mode. `jsonrpc` serves `descriptor.sign` in addition to
`rpc.discover` and `process.describe`. `check` validates the key and certificate.
`self-test` also signs and verifies a fixed document with the publisher key. The
mode reads no settings file.

## Utility commands

```sh
saml-glovebox schema openrpc|settings|descriptor|metadata-methods|publish-methods
saml-glovebox sql migrations [--format sql|json]
saml-glovebox sql schema-version
saml-glovebox version
saml-glovebox help [COMMAND]
saml-glovebox COMMAND --help
```

| Command | Content |
| --- | --- |
| `schema openrpc` | The OpenRPC document of the interface, the bytes of `openrpc.json` |
| `schema settings` | The JSON Schema of the settings file |
| `schema descriptor` | The JSON Schema of the descriptor file |
| `schema metadata-methods` | The closed parameter objects of `feed.verify` |
| `schema publish-methods` | The closed parameter objects of `descriptor.sign` |
| `sql migrations` | The SQL that the gate installs. `--format sql` (default) writes the migration bytes; `--format json` writes an array with version, name, SHA-256 and SQL |
| `sql schema-version` | The version of the embedded SQL schema |
| `version` | The executable version and the versions of its libraries |
| `help` | The help of all commands or of one command |

The process never runs SQL and never connects to a database.

## Settings

Each setting is a command line option and a member of the `--settings` file. The
file schema is `settings.schema.json`. A setting that is absent uses its default.
The process refuses an unknown setting, a wrong type and an out-of-range value. A
relative path in a settings file is relative to the directory of that file.

Grouped setting names and their CLI forms:

| Settings path | CLI option | Notes |
| --- | --- | --- |
| `descriptor` | `--descriptor` | Descriptor file |
| `active_keys` | `--active-keys` | Directory of the active private keys |
| `retired_keys` | `--retired-keys` | Directory of the retired decryption keys. Optional |
| `profile` | none | File only. Default profile and exact peer map |
| `limits.*` | `--limits-...` | Request and parser limits. See `SPECIFICATION.md`, section 11 |
| `process.max_requests` | `--process-max-requests` | Stop after N requests. 0 is no limit |
| `metadata.dir` | `--metadata-dir` | Metadata directory |
| `metadata.max_age_seconds` | `--metadata-max-age-seconds` | Default 3600; 0 is no limit |
| `metadata.require_valid_until` | `--metadata-require-valid-until` | Default false |
| `metadata.trust` | `--metadata-trust` | `signed` or `source` |
| `metadata.trust_certificate` | `--metadata-trust-certificate` | List of PEM certificate files. Refused with `source` |
| `checks.*` | `--checks-...` | Clock skew, message age, unsolicited responses and compatibility checks |
| `verification.signature_policy` | `--verification-signature-policy` | `response` or `assertions` |
| `signature.rsa_padding` | `--signature-rsa-padding` | `pkcs1` or `pss` |
| `response.*` | `--response-...` | `idp` mode only. `sp` refuses this setting |
| `self_metadata.valid_for_seconds` | `--self-metadata-valid-for-seconds` | Enables `metadata.sign`. No default |
| `decryption.signed_only` | `--decryption-signed-only` | Decrypt only signed encrypted elements |

`settings.schema.json` gives every field, type, range, default and description.

## Limits

Fixed limits from `SPECIFICATION.md`, section 11:

| Limit | Default |
| --- | --- |
| Request line | 4 MiB |
| Response line | 8 MiB |
| Message after decoding | 2 MiB |
| Attributes of one element | 64 |
| Levels of elements | 64 |
| Encrypted keys in one encrypted element | 8 |
| Private key operations for one message | 64 |
| Transforms in a reference | 2 |
| ID of a signed element | 256 bytes |
| Metadata document | 1 MiB |
| Entity ID | 1024 bytes |
| `relay_state` of a created message | 80 bytes |
| Names in `extension_names` | 64 names, each 2048 bytes |
| Depth of the JSON of a request | 64 |

The configurable limits are in `settings.schema.json` under `limits`.
