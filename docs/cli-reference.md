# CLI reference

The command line has one form for each command. There is no alias and no default
subcommand. `saml-glovebox help` and `saml-glovebox COMMAND --help` show the same
command table that the parser uses.

Exit status:

| Status | Meaning |
| --- | --- |
| 0 | Success, or end of stdin after a line feed for `jsonrpc` |
| 1 | I/O failure: a closed stdout, a stdin read error, or stdin that ends in a line with no line feed (a request that was cut) |
| 2 | Refused input: command, option, descriptor, key, certificate, setting or time, and a file that the command cannot read. For a role mode also a self-test that fails |
| 133 | An exception that no code catches |

A Fil-C safety stop is not an exit status: the signal SIGTRAP (signal 5) stops the
process. A shell shows 133 for it (128 + 5). A program that starts the process itself gets
the signal: `WTERMSIG` of `waitpid`, or the return code -5 of Python's `subprocess`.

A command that refuses input writes the cause to stderr, then a line that names
`saml-glovebox help`, and no result.

## Role modes

| Mode | Context | Subcommands |
| --- | --- | --- |
| `sp` | Local service provider descriptor, keys, settings, metadata directory | `jsonrpc`, `check`, `self-test`, `sign-metadata` |
| `idp` | Local identity provider descriptor, keys, settings, metadata directory | `jsonrpc`, `check`, `self-test`, `sign-metadata` |
| `peers` | Peer metadata folder, its trust, the profiles and the limits. No private key | `jsonrpc`, `check` |
| `feed` | Feed sources with their pinned certificates, the feed input folder and the store. No private key | `jsonrpc`, `check` |
| `publish` | Publisher key and certificate, the store and the publisher policy | `jsonrpc`, `check`, `self-test` |

The mode word selects the capability context. The subcommand selects the request
loop (`jsonrpc`), an offline check, or `sign-metadata`. Inside `jsonrpc`, the
JSON-RPC method selects the operation from the mode allowlist.

Each mode reads only its own settings. A setting of another mode, from an option or
from the settings file, stops the start with "the setting X is not for the Y mode".
`saml-glovebox MODE jsonrpc --help` lists the settings of the mode;
`saml-glovebox help` lists every setting with its modes. The online modes (`sp`,
`idp`, `peers`) read the clock; the batch modes (`feed`, `publish`) read none.

## `sp` and `idp`

### `jsonrpc`

```sh
saml-glovebox sp jsonrpc --descriptor FILE --active-key FILE --metadata-dir DIR
                     [--active-key FILE ...] [--retired-key SHA256:FILE ...]
                     [--certificates-dir DIR] [--settings FILE] [--SETTING VALUE ...]
saml-glovebox idp jsonrpc --descriptor FILE --active-key FILE --metadata-dir DIR
                      [--active-key FILE ...] [--retired-key SHA256:FILE ...]
                      [--certificates-dir DIR] [--settings FILE] [--SETTING VALUE ...]
```

Reads JSON-RPC 2.0 requests from stdin, one request per line, and writes one response
per line to stdout. The mode has the methods of its allowlist only. See
`docs/integration-guide.md` for the methods and result shapes and `openrpc.json`
for the full interface.

Options and settings:

- `--descriptor FILE`: descriptor JSON (`descriptor.schema.json`). Necessary. The
  descriptor role must match the mode.
- `--certificates-dir DIR`: folder of the certificate files that the descriptor names. A
  relative path is relative to it, and each file must be beneath it. Optional. Default:
  the directory of the descriptor.
- `--active-key FILE`: private key of a certificate of the descriptor. Necessary, and it
  can be given more than one time. A signing certificate and an encryption certificate can
  share one `signing_and_encryption` key.
- `--retired-key SHA256:FILE`: private key that only decrypts and that no certificate of
  the descriptor has. Optional, and it can be given more than one time. Give a key with it
  after its encryption certificate leaves the descriptor.
- `--settings FILE`: JSON settings file (`settings.schema.json`). Its `mode` field is
  the mode of the command, as in `{"mode": "sp"}`. The file names no path of a file
  or a folder: each path is an option.
- `--SETTING VALUE`: one setting as an option. An option overrides the same setting
  in the file. The option name is the setting path with `-` in the place of `.` and
  `_`. For example, `limits.elements` is `--limits-elements 10000` and
  `metadata.trust` is `--metadata-trust signed`.

A key file can have any name and be in any folder, and a symbolic link to it can resolve
anywhere. The process reads no other file of the folder. `SHA256` is the SHA-256 of the DER
SubjectPublicKeyInfo of the retired key as 64 hexadecimal digits:

```sh
openssl pkey -in old.key -pubout -outform DER | sha256sum
```

The start refuses a retired key with a different hash, and the error gives the hash of the
file. It also refuses the same key two times, in one option or in the two options.
`SPECIFICATION.md`, section 10.1.1, has the rules.

A list option (`--active-key`, `--retired-key`, `--metadata-trust-certificate`) accepts more than one option. A repeated
single-valued option is a start error.

### `check` and `self-test`

```sh
saml-glovebox sp check --descriptor FILE --active-key FILE --metadata-dir DIR
                    [--active-key FILE ...] [--retired-key SHA256:FILE ...]
                    [--certificates-dir DIR] [--settings FILE] [--SETTING VALUE ...]
saml-glovebox sp self-test --descriptor FILE --active-key FILE --metadata-dir DIR
                        [--active-key FILE ...] [--retired-key SHA256:FILE ...]
                        [--certificates-dir DIR] [--settings FILE] [--SETTING VALUE ...]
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
                    --valid-until TIME [--now TIME] [--certificates-dir DIR]
```

Writes the signed `md:EntityDescriptor` of the local entity to stdout and writes no
file. It reads no settings, no metadata directory and no stdin.

| Option | Meaning |
| --- | --- |
| `--descriptor FILE` | Descriptor JSON of the local entity. Necessary |
| `--certificates-dir DIR` | Folder of the certificate files of the descriptor. Default: the directory of the descriptor. Optional |
| `--signing-key FILE` | PEM private key that signs the metadata. Necessary |
| `--valid-until TIME` | `validUntil` as an absolute UTC time, for example `2030-01-01T00:00:00Z`. Necessary |
| `--now TIME` | Present time for certificate and validity checks. Default: the system clock. Optional |

`--valid-until` must be after `--now` and at most 366 days after `--now`. The
signature method comes from the key type and `conforms_to`: RSA-SHA256 without
`eidas`, RSA-PSS-SHA256 with `eidas`, ECDSA-SHA256 for an EC key. The key must
belong to exactly one signing certificate of the descriptor.

## `peers`

```sh
saml-glovebox peers jsonrpc --metadata-dir DIR --metadata-trust signed|source [--settings FILE] [--SETTING VALUE ...]
saml-glovebox peers check --metadata-dir DIR --metadata-trust signed|source [--settings FILE] [--SETTING VALUE ...]
```

The keyless peer metadata mode. `jsonrpc` serves `metadata.describe` in addition to
`rpc.discover` and `process.describe`; `metadata.describe` needs its `role`
argument. `check` validates the settings and stops. It has no descriptor, no key
option and no `self-test`.

The mode reads `metadata.*`, `profile`, `process.max_requests`, `--sandbox` and its limits. The
metadata trust decision is necessary, as for `sp` and `idp`.

## `feed`

```sh
saml-glovebox feed jsonrpc --settings FILE --feed-input-dir DIR --store-dir DIR \
    [--feed-certificates-dir DIR] [--SETTING VALUE ...]
saml-glovebox feed check --settings FILE --feed-input-dir DIR --store-dir DIR \
    [--feed-certificates-dir DIR] [--SETTING VALUE ...]
```

The keyless feed mode. `jsonrpc` serves `feed.verify` in addition to `rpc.discover`
and `process.describe`. `check` loads the sources and opens the folders, and stops.

| Setting | Meaning |
| --- | --- |
| `feed.sources` | The sources by exact URL, each with its trust: `signature` with 1 to 16 pinned certificates, or `configured`, and `require_valid_until`. A pinned certificate is `{"sha256": FINGERPRINT, "path": FILE}`. Only in the settings file. Necessary |
| `--feed-certificates-dir` | The folder of the pinned certificate files. Each `path` of `feed.sources` is beneath it. Necessary if a source has the mode `signature` |
| `--feed-input-dir` | The folder of the downloaded feed bodies, read only. Necessary |
| `--store-dir` | The content-addressed store, written. The group and other users must not write it. Necessary |

The fingerprint is the SHA-256 of the certificate, as 64 hexadecimal digits or as 32
pairs with colons:

```sh
openssl x509 -in federation.pem -noout -fingerprint -sha256
```

The start refuses a file that is absent, that is outside the folder, or that has a
certificate with a different fingerprint. The process does not check the validity dates
of a pinned certificate; `process.describe` gives the end date of each one.

The mode also reads `process.max_requests`, `--sandbox` and its limits. The process reads no clock.

## `publish`

```sh
saml-glovebox publish jsonrpc --publisher-key FILE --publisher-certificate FILE
                     --store-dir DIR --publish-max-validity-seconds NUMBER
                     [--mdrpi-publisher TEXT] [--assets-base-url URL]
                     [--settings FILE] [--SETTING VALUE ...]
saml-glovebox publish check ...
saml-glovebox publish self-test ...
```

The publisher mode. `jsonrpc` serves `descriptor.sign` in addition to
`rpc.discover` and `process.describe`. `check` validates the key, the certificate,
the store and the policy. `self-test` also signs and verifies a fixed document with
the publisher key.

| Setting | Meaning |
| --- | --- |
| `--publisher-key`, `--publisher-certificate` | The publisher key and its certificate. Necessary |
| `--store-dir` | The content-addressed store of the feed bundles and the signature bundles. Necessary |
| `publish.max_validity_seconds` | The longest validity of a signed descriptor after `now`, 3600 to 31622400. Necessary |
| `mdrpi.publisher` | The publisher of the `mdrpi:PublicationInfo`. With it, each request gives `publication_id` and `creation_instant` |
| `assets_base_url` | The `http` or `https` URL, ending with `/`, of the published logos |

The mode also reads `process.max_requests`, `--sandbox` and its limits. The process reads no
clock: a request gives `now`. The signature method comes from the key type and the
computed profiles, as for `sign-metadata`.

## Utility commands

```sh
saml-glovebox schema openrpc|settings|descriptor|entity|feed-methods|publish-methods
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
| `schema entity` | The JSON Schema of the facts of an entity in the store: `descriptors/<descriptor_sha256>.json` of `feed.verify` and `facts` in `result.json` of `descriptor.sign` |
| `schema feed-methods` | The closed parameter objects of `feed.verify` |
| `schema publish-methods` | The closed parameter objects of `descriptor.sign` |
| `sql migrations` | The SQL that the gate installs. `--format sql` (default) writes the migration bytes; `--format json` writes an array with version, name, SHA-256 and SQL |
| `sql schema-version` | The version of the embedded SQL schema |
| `version` | The executable version and the versions of its libraries |
| `help` | The help of all commands or of one command |

The process never runs SQL and never connects to a database.

## Settings

Each setting is a command line option, a member of the `--settings` file, or the
two. A path of a file or a folder and `--sandbox` are only options: the process
restricts itself to the files of its command line before it reads the settings file,
and a file with one of them stops the start. The
file schema is `settings.schema.json`: one branch for each mode, picked by the
necessary `mode` field of the file, with only the settings of that mode. A file
without `mode`, or with the mode of another command, stops the start. A setting
that is absent uses its default.
The process refuses an unknown setting, a wrong type and an out-of-range value. A
relative path of an option is relative to the working directory.

Grouped setting names and their CLI forms:

| Settings path | CLI option | Notes |
| --- | --- | --- |
| none | `--descriptor` | Option only. Descriptor file. A certificate file of the descriptor is beneath its directory, or beneath the folder of `--certificates-dir` |
| none | `--certificates-dir` | Option only. Folder of the certificate files of the descriptor. Optional |
| none | `--active-key` | Option only, repeatable. File of an active private key |
| none | `--retired-key` | Option only, repeatable. `SHA256:FILE`: hash and file of a retired decryption key. Optional |
| `profile` | none | File only. Default profile and exact peer map |
| `restrictions` | none | File only. `sp` and `idp`. The permitted algorithms of incoming messages: default lists and an exact peer map. See `SPECIFICATION.md`, section 10.5 |
| `limits.*` | `--limits-...` | Request and parser limits. See `SPECIFICATION.md`, section 11 |
| `process.max_requests` | `--process-max-requests` | Stop after N requests. 0 is no limit |
| none | `--sandbox` | Option only. `full` (default): the system call filters and the Landlock file restrictions, from before the process reads the settings file. `syscalls`: the filters only, for a kernel with no Landlock. `off`: no restriction. The process does not start if the kernel refuses a restriction of the value. See `SPECIFICATION.md`, section 4.7 |
| none | `--metadata-dir` | Option only. Metadata directory |
| `metadata.max_age_seconds` | `--metadata-max-age-seconds` | Default 3600; 0 is no limit |
| `metadata.require_valid_until` | `--metadata-require-valid-until` | Default false |
| `metadata.trust` | `--metadata-trust` | `signed` or `source` |
| `metadata.signature_algorithms`, `metadata.digest_algorithms` | `--metadata-signature-algorithms`, `--metadata-digest-algorithms` | The permitted algorithms of the metadata signature. An option can be given more than one time; the file has a list. Refused with `source` |
| none | `--metadata-trust-certificate` | Option only. List of PEM certificate files. Refused with `source` |
| `checks.*` | `--checks-...` | Clock skew, message age, unsolicited responses and compatibility checks. `allow_unsolicited`, `enforce_audience` and `enforce_authn_statement` are for `sp` only: `idp` refuses them |
| `verification.signature_policy` | `--verification-signature-policy` | `response` or `assertions`. `sp` only: `idp` refuses it |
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
