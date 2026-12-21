# Changelog

## 0.3.0 (2026-12-21)

### Breaking changes

- `publication.RpcPool` is removed. Use one `publication.RpcClient` for each thread, with a
  part of the work each.
- `publication.RpcClient` does not start a new process after a failure: the client takes no
  more calls, and each later call raises `HostError`. It has no `starts`, `lock` and
  `closed`, and it is for one thread.
- A `with` block of `RpcClient` raises `HostError` if the process stops with a status that is
  not 0 at the end of the block.
- The extra `bin` installs saml-glovebox 0.3 (`>=0.3,<0.4`), and not 0.2. That version has
  `--active-key FILE` and `--retired-key SHA256:FILE` in the place of the key directories:
  change the options that the host gives to the `sp` and `idp` modes. See the
  [changelog of the executable](https://github.com/alxarch/saml-glovebox/blob/main/CHANGELOG.md).

### Features

- `CommandLine.sign_metadata` has the argument `certificates_dir`, for the option
  `--certificates-dir` of saml-glovebox 0.3.0.

### Changes

- `scripts/prepare.py` verifies each feed body in a process of its own: no state of one feed
  is there for the next, and the failure of a process has an effect on its body only.
- `scripts/publish.py` signs the descriptors of a channel in chunks of 100, with one process
  for each chunk, and starts no process for a channel that did not change.

### Fixes

- `verify_key_for` gives the key of `feed.verify` for a source URL with characters that are
  not ASCII. `prepare.py` and `publish.py` find the bundle of such a source.

## 0.2.0 (2026-12-20)

The first public Python SDK release. The SDK version is independent of the executable
version. The package requires Python 3.13 or later and supports saml-glovebox JSON-RPC
interface 1.

### Breaking changes

- The extra `publish` is removed. Nothing in the package used it: the host scripts declare
  `httpx` themselves.
- `scripts/prepare.py` exits with status 1, and not 0, if a source was not downloaded or
  not verified. The other sources are still prepared.
- `publication.public_host` returns the checked addresses. `publication.pinned_request`
  gives the URL, the `Host` header and the TLS name for a request to the first of them,
  and `prepare.py` and `images.py` use it: the HTTP client resolves no name, so a second
  answer of the DNS cannot pass the check of the address.
- `publication.RpcClient` and `RpcPool` have a time limit for each call (`timeout`, 300
  seconds by default), the byte limit of a reply, and the check that a reply is JSON-RPC
  2.0 with the `id` of the request. A process that fails one is killed with its process
  group, the call raises `HostError`, and the next call starts a new process.
- `publication.HostError` and `PublishError` are `GloveboxError`.
- `transport._result` is `transport.reply_result`.
- The SDK provides one client for each role mode: `SpClient`, `IdpClient`,
  `PeersClient`, `FeedClient` and `PublishClient`.
- The former `GloveboxClient` entry point is removed.
- `get_process_info()` raises `InterfaceMismatch` when the executable reports an interface
  that the installed SDK does not support.
- The limits of the process information do not have `request_ms`: the executable has no such
  setting. The `timeout` of a client is the time limit of a call, as before.
- `VerifiedSignature.element` and `RemovedElement.name` have the element name in Clark
  notation, `{urn:oasis:names:tc:SAML:2.0:assertion}Assertion`, and not the local name
  `Assertion`. The value `query`, for the signature of a redirect query string, does not
  change.
- `ProcessTransport` and the publication pool give a process only the variable `PATH` of
  the environment of the caller, and not its secrets or its `TMPDIR`. A wrapper that needs other
  variables must get them with the argument `env`; `env=os.environ` passes all of them.
- `FeedSourceInfo` has `certificates`: each pinned certificate with its `sha256` and its
  `not_after`. `scripts/prepare.py` writes the fingerprint and the file name of each pinned
  certificate, and gives the folders of the feed process as options.
- `verify_logout_request` has no `issuer` argument. `VerifiedLogoutRequest.issuer` is the
  verified sender: end a session only if the issuer, the name ID and the session index
  match it.
- The first call of a client reads the interface of the executable, if the host did not call
  `get_process_info()`, and raises `InterfaceMismatch` before it sends the request.
- An `OSError` in a call raises the new `TransportError`, and not `UsageError`. `NoSlot` is
  also a `GloveboxError`.
- `ReplayGuard.lock` must return `None`. `ReplayProtectedClient` refuses the login for each
  other value, for example `False` or the coroutine of an `async` method.
- The process information of `SpClient` and `IdpClient` has `restrictions`: the lists of
  algorithms of the setting with that name. The process information of these two clients and
  of `PeersClient` has `metadata_signature_algorithms` and `metadata_digest_algorithms`, if
  the settings have them.
- The models are strict and frozen. A value must have the JSON type of its member: `"12"`
  and `12.0` are not integers, and a tuple is not a list. A member of a model cannot get
  another value: `model_copy(update=...)` makes a changed copy.
- `ProcessTransport` raises `ValueError` for a number of slots that is not a positive integer.
  It also refuses a `slots_dir` that is a symbolic link, that belongs to a different user, or
  where the group or others can write. Use a folder with the mode `0700`: for example, a new
  folder in a shared volume, and not the volume itself.
- `verify_key_for` has the rules version 3, as `feed.verify` of the executable of the same
  change. `publish.py` does not use a bundle of an earlier version: run `prepare.py` again.

### Additions

- The extra `bin` installs the executable for Linux on x86_64 and arm64, as the package
  `saml-glovebox-bin`. `saml_glovebox_bin.find_executable` gives its path.
- The package is on PyPI as `saml-glovebox`. It has type information (`py.typed`). The host
  scripts and the tests are only in the repository.
- `MetadataUse.sha256` is the SHA-256 of the metadata file of a result. `settings_sha256` of
  the process information of each mode is the SHA-256 of the settings file, or `None`
  without `--settings`.
- `GloveboxRefusal` and `ErrorData` have `rule`: the stable ID of the rule that caused the
  error. `MetadataCause` and `ConditionCheck` are the known words of `cause` and `check`.
- `version` of `verify_feed` and `sign_descriptor` has the default `1`.
- Each model is a name of the package: `from saml_glovebox import PostMessage`.
- `saml_glovebox.files` has the descriptor, the settings file of each mode and the entity file
  of the store as models, with `json_text`, `read_descriptor`, `read_settings` and
  `read_entity`.
- `saml_glovebox.commands` has `CommandLine`, for the commands `check`, `self-test`,
  `sign-metadata`, `version`, `schema` and `sql`. A failed command raises `CommandFailed`.
- The settings file models have `restrictions` (`RestrictionSettings`), and
  `MetadataSettings` has `signature_algorithms` and `digest_algorithms`.
