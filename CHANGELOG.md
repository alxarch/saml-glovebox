# Changelog

## 0.3.1 (2026-12-30)

### Dependencies

- xmlsec 1.3.14. The release includes the encrypted-key KeyInfo fix that saml-glovebox applied
  as a patch to 1.3.13.

## 0.3.0 (2026-12-21)

### Breaking changes

- `--active-keys DIR` and `--retired-keys DIR` are removed. Give each private key with an
  option of its own: `--active-key FILE`, one time at least, and `--retired-key SHA256:FILE`,
  where `SHA256` is the SHA-256 of the DER SubjectPublicKeyInfo of the key as 64 hexadecimal
  digits. A key file can have any name and be in any folder, and a symbolic link to it can
  resolve anywhere.
- To migrate, replace `--active-keys DIR` with one `--active-key` for each file of the
  folder, and `--retired-keys DIR` with one `--retired-key` for each file. The hash of a
  retired key is in its old file name, `spki-sha256-HASH.pem`:
  `--retired-key HASH:DIR/spki-sha256-HASH.pem`. A key no longer needs a copy with that name.

### Features

- `--certificates-dir DIR` for `sp` and `idp`, also for `sign-metadata`: the folder of the
  certificate files of the descriptor. A relative path is relative to it, and each file must
  be beneath it. Without the option, the folder is the directory of the descriptor, as
  before.
- With `--sandbox full`, the process can read only the key files that the options name, and
  no other file of their folders. With `--certificates-dir`, it can read the descriptor file
  and no other file of its directory.

## 0.2.0 (2026-12-20)

The first public release. This release is not compatible with the 0.1.x command line,
settings or JSON-RPC interface. The Python SDK is versioned independently; see
[python/CHANGELOG.md](python/CHANGELOG.md).

### Breaking changes

- The executable now uses five explicit role modes: `sp`, `idp`, `peers`, `feed` and
  `publish`. Replace `saml-glovebox jsonrpc ...` with the mode-specific form, such as
  `saml-glovebox sp jsonrpc ...` or `saml-glovebox idp jsonrpc ...`.
- Local entity keys are read from `--active-keys DIR` and optional `--retired-keys DIR`.
  The single-file `--key` option is removed. Each key file is named
  `spki-sha256-<SHA-256 of its public key>.pem`.
- Settings and descriptor files are mode-specific. A setting from another mode is refused.
- `process.info` is replaced by `process.describe`. The JSON-RPC interface adds metadata,
  feed verification and descriptor signing methods; see `openrpc.json`.
- The `limits.request_ms` setting and its option `--limits-request-ms` are removed, and
  `process.describe` and the `start` log line do not have `request_ms`. The process never
  enforced the value. A settings file that has it is refused. The caller must have its own
  timer for each request; 500 ms is the recommended value.
- The element names in `signatures[].element` and `removed[].name` of a result are in Clark
  notation, `{urn:oasis:names:tc:SAML:2.0:assertion}Assertion`, and not the local name
  `Assertion`. The value `query`, for the signature of a redirect query string, does not
  change.
- A settings file names no path. Each path of a file or a folder is only a command line
  option: `--descriptor`, `--active-keys`, `--retired-keys`, `--metadata-dir`,
  `--metadata-trust-certificate`, `--feed-input-dir`, `--store-dir`, `--publisher-key` and
  `--publisher-certificate`. `--sandbox` is only an option too. A settings file
  with one of them is refused. The process restricts itself to the files of its command
  line before it reads the settings file.
- A settings file gives a setting only as a field in the object of its group:
  `{"limits": {"elements": 10000}}`. A file with the path of the setting as the name of a
  field, `{"limits.elements": 10000}`, is refused, as `settings.schema.json` already did.
- A pinned certificate of `feed.sources` is `{"sha256": FINGERPRINT, "path": FILE}` and
  not a path alone. The file is beneath the folder of the new option
  `--feed-certificates-dir`, and the start refuses a file with a different certificate.
- A certificate file of a descriptor (`"source": "file"`) must be beneath the directory
  of the descriptor.
- The option `--sandbox full|syscalls|off` gives the restrictions that a process puts on
  itself. The default `full` needs a kernel with Landlock, and the process does not start
  without it: give `--sandbox syscalls` on a kernel with no Landlock.
- `--metadata-dir` is necessary in the modes `sp`, `idp` and `peers`. The default folder
  `saml-glovebox-UID/metadata` beneath `TMPDIR` or `/tmp` is removed, and the process
  reads no environment variable and makes no folder.
- `sp sign-metadata` and `idp sign-metadata` exit with status 2, and not 1, for a
  descriptor or a key file that they cannot read, as each other command does.
- `jsonrpc` exits with status 1, and not 0, if stdin ends in a line with no line feed. The
  bytes are not run, as before. The `stop` log line has the cause `incomplete request`.
- `response.create` refuses an assertion that is not for the service provider of the
  response: an item of `audiences` without the entity ID `sp`, and a `recipient` that is not
  an HTTP-POST assertion consumer service in its metadata.
- `logout_request.verify` has no `issuer` parameter, and a request that has it is refused.
  The caller could not know the sender before the verification. The result gives the
  verified `issuer`: end a session only if the issuer, the name ID and the session index
  match it.
- The key of a peer that signs a message must be RSA of 2048 bits or EC of 256 bits at least
  under each profile, also `web_sso`. A signature with a smaller key is not valid, and the
  log has the new warning `certificate_key_too_small`. A trust certificate of the metadata
  and a pinned certificate of a feed with a smaller key refuse the start.
- For a peer with the profile `saml2int` or `eidas`, signed metadata with SHA-1 or SHA-224 in
  its signature is refused.

### Features

- The executable is on PyPI too, as the package `saml-glovebox-bin` for Linux on x86_64 and
  arm64. The extra `bin` of the Python SDK installs it.
- A decision can be traced to its metadata and its configuration: `metadata` of each result
  has `sha256`, the SHA-256 of the metadata file that the process read. `process.describe`
  and the `start` log line have `settings_sha256`, the SHA-256 of the settings file, if the
  process has `--settings`.
- The log has a `weak_setting` warning at start for each of `metadata.max_age_seconds`,
  `checks.clock_skew_seconds` and `checks.max_message_age_seconds` that is weaker than its
  default.
- The setting `restrictions` gives the algorithms that the incoming messages of each peer can
  have, in addition to its profile: a deployment can refuse SHA-1, AES-CBC and RSA
  PKCS #1 v1.5. `metadata.signature_algorithms` and `metadata.digest_algorithms` do this for
  the signature of the metadata. `process.describe` gives the lists.
- Each release has a signed build provenance for its executables, and a CycloneDX bill of
  materials with a signed attestation for each executable. `gh attestation verify` checks
  them.
- The container image has the license notices of the project and of its libraries in
  `/usr/share/doc/saml-glovebox`.
- `peers` mode for keyless peer metadata lookup (`metadata.describe`).
- `feed` mode for verified metadata feed processing (`feed.verify`).
- `publish` mode and host scripts for descriptor signing and content-addressed publication.
- `sp` and `idp` modes support login, logout, metadata signing and explicit metadata trust.
