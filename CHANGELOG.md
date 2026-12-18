# Changelog

## 0.2.0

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

### Features

- `peers` mode for keyless peer metadata lookup (`metadata.describe`).
- `feed` mode for verified metadata feed processing (`feed.verify`).
- `publish` mode and host scripts for descriptor signing and content-addressed publication.
- `sp` and `idp` modes support login, logout, metadata signing and explicit metadata trust.
