# Changelog

## 0.2.0

The first public release. This release is not compatible with the 0.1.x command line,
settings or JSON-RPC interface.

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
- The Python SDK provides one client for each role mode: `SpClient`, `IdpClient`,
  `PeersClient`, `FeedClient` and `PublishClient`. The former `GloveboxClient` entry point
  is removed.
- The Python package version is 0.2.0 and requires Python 3.13 or later.

### Features

- `peers` mode for keyless peer metadata lookup (`metadata.describe`).
- `feed` mode for verified metadata feed processing (`feed.verify`).
- `publish` mode and host scripts for descriptor signing and content-addressed publication.
- `sp` and `idp` modes support login, logout, metadata signing and explicit metadata trust.
