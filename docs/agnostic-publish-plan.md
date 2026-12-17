# Plan for role modes and agnostic publication methods

## 1. Purpose

Before the role modes, the `jsonrpc serve` command served the union of SP, IdP and metadata
methods and checked the local role inside each handler. The publication commands added
separate CLI shapes for feed verification and descriptor signing. The result was a wide
dispatch surface and several inconsistent process contracts.

The design has four role modes:

- `sp`: the local service provider.
- `idp`: the local identity provider.
- `metadata`: peer metadata lookup and feed verification.
- `publish`: descriptor signing for a metadata publisher.

Each mode word selects a fixed capability context. A required subcommand selects the
operation. The `jsonrpc` subcommand handles multiple JSON-RPC 2.0 requests on stdin and
stdout; its closed method allowlist selects each service operation. Other subcommands are
offline operations that read no stdin and do not duplicate a JSON-RPC method.

The `sp` and `idp` modes have a `sign-metadata` subcommand for the local descriptor JSON.
The signer needs the local entity key, and only these modes have it. It writes signed XML
to stdout and no file. The `metadata sign` command is removed.

The host program owns transport, cache layout, time policy, selection, channels, release
layout, manifests, image work and registry state. saml-glovebox owns all XML parsing,
canonicalization, signature checks, XML changes, signed output checks and descriptor fact
extraction. The host program does not parse or build XML.

## 2. Unified model

The rule is:

> **The mode word selects the capability context. The subcommand selects the offline
> operation or the JSON-RPC service. Inside `jsonrpc`, the JSON-RPC method selects the
> service operation.**

This removes the earlier conflicts:

- No subcommand and JSON-RPC method are two interfaces for one operation.
- `jsonrpc` is required, so a mode call has one form.
- No CLI flag depends on the JSON payload.
- No mode exposes a method from another role.
- Key capabilities stay with the mode that needs them.
- One `jsonrpc` process handles multiple requests with one loaded context.
- `rpc.discover` and `process.describe.methods` report the method set of the current mode.

## 3. Mode summary

| Mode | Process context | Subcommands | Allowed methods in `jsonrpc` |
| --- | --- | --- | --- |
| `sp` | Local SP descriptor, SP keys, settings, metadata directory | `jsonrpc`, `check`, `self-test`, `sign-metadata` | `rpc.discover`, `process.describe`, `response.verify`, `authn_request.create`, all four logout methods, `metadata.describe`, `metadata.sign` when configured |
| `idp` | Local IdP descriptor, IdP keys, settings, metadata directory | `jsonrpc`, `check`, `self-test`, `sign-metadata` | `rpc.discover`, `process.describe`, `authn_request.decode`, `response.create`, all four logout methods, `metadata.describe`, `metadata.sign` when configured |
| `metadata` | Metadata directory, trust settings, limits. No local entity key. | `jsonrpc`, `check` | `rpc.discover`, `process.describe`, `metadata.describe`, `feed.verify` |
| `publish` | Publisher key and certificate, output settings | `jsonrpc`, `check`, `self-test` | `rpc.discover`, `process.describe`, `descriptor.sign` |

The `jsonrpc` subcommand has the mode CLI options and the closed method allowlist. The
other subcommands have fixed options for their offline operation. No offline subcommand is
a JSON-RPC method.

The global utility commands stay outside the role modes:

```text
version
schema openrpc|settings|descriptor|metadata-methods|publish-methods
sql migrations
sql schema-version
help
```

The `metadata sign` command is removed. Callers use `sp sign-metadata` or
`idp sign-metadata`.

## 4. SATOSA plugin fit

The SATOSA plugin does not use the full method union in one process.

- The SP side uses the `sp` mode. It needs SP-side login and logout methods and metadata
  reads.
- The IdP side uses the `idp` mode. It needs IdP-side request, response and logout
  methods and metadata reads.
- Metadata discovery or feed verification uses the `metadata` mode. That process has no
  entity private key.
- The publisher host uses `metadata` for feed verification and `publish` for descriptor
  signing. These are separate processes. The process that parses feed XML has no
  publisher key.

A deployment can run one or more processes for each local entity and role. Each process
handles multiple requests. The caller controls the number of processes, the memory
budget and the deadline for each process.

## 5. Process lifecycle and CLI contract

A mode invocation names its subcommand. The `jsonrpc` subcommand reads JSON-RPC 2.0
requests from stdin, one request for each line. It writes one JSON-RPC 2.0 response for
each line to stdout. It stays alive until the end of stdin or until a fatal error. stderr
contains bounded JSON log lines only.

```sh
saml-glovebox sp jsonrpc --descriptor sp.json --key sp.key --metadata-dir /run/metadata
saml-glovebox idp jsonrpc --descriptor idp.json --key idp.key --metadata-dir /run/metadata
saml-glovebox metadata jsonrpc --metadata-dir /run/metadata --metadata-trust-certificate feed.crt
saml-glovebox publish jsonrpc --publisher-key publisher.key --certificate publisher.crt
saml-glovebox sp sign-metadata --descriptor sp.json --signing-key sp.key --valid-until TIME [--now TIME]
```

Rules:

- The mode and subcommand fix the process context at start.
- `jsonrpc` is necessary. There is no default subcommand.
- A mode does not change context from a request.
- A request cannot add a key, descriptor, settings file or metadata directory.
- The method allowlist is fixed for the mode.
- A method outside the mode allowlist fails before parameter decoding.
- `sp` and `idp` refuse a descriptor whose role does not match the mode.
- `sp` and `idp` load the local entity keys at start.
- `metadata` has no private key option and opens no private key.
- `metadata` and `publish` handle multiple requests in one process.
- A refused request writes no output and changes no existing output.
- A request that takes too long stops the caller's process as today. The process does not
  stop itself.
- The process exits 0 when stdin ends. A read error or closed stdout exits with 1.
- A fatal build error exits with 133.

The caller uses one process type for one capability context. It does not pass
method-specific CLI flags.

## 6. Startup checks

The old `jsonrpc check` and `jsonrpc self-test` commands became mode subcommands:

```sh
saml-glovebox sp check --descriptor sp.json --key sp.key
saml-glovebox sp self-test --descriptor sp.json --key sp.key
saml-glovebox idp check --descriptor idp.json --key idp.key
saml-glovebox metadata check --metadata-dir /run/metadata
saml-glovebox publish check --publisher-key publisher.key --certificate publisher.crt
saml-glovebox publish self-test --publisher-key publisher.key --certificate publisher.crt
```

- `check` validates the context, keys, certificates and settings and exits.
- `self-test` runs the same validation and a fixed known-answer signature check and
  exits.
- `metadata` has no `self-test` because it has no signing key.
- `check` and `self-test` read no request.

### 6.1 `sign-metadata`

```sh
saml-glovebox sp sign-metadata --descriptor FILE --signing-key FILE --valid-until TIME [--now TIME]
saml-glovebox idp sign-metadata --descriptor FILE --signing-key FILE --valid-until TIME [--now TIME]
```

- The subcommand writes the signed XML to stdout and no file. It has no `--out` option.
- It reads no settings and no metadata directory. It reads the descriptor, the key and
  each certificate file of the descriptor.
- The descriptor role must match the mode.
- `--now` is an absolute UTC time for the certificate and validity checks. Without it,
  the process uses its system clock. `--valid-until` must be after `--now` and at most 366
  days after `--now`.
- It writes one `metadata_sign` log line on stderr with the SHA-256, `conforms_to` and
  `validUntil`. The line has no output path and no key material.
- Other offline commands with a time decision take optional `--now` too. JSON-RPC
  publication methods take explicit `now` parameters in the request.

## 7. Method and parameter schemas

The method name is one namespace. Existing names stay unchanged:

- `rpc.discover`
- `process.describe`
- `response.verify`
- `response.create`
- `authn_request.create`
- `authn_request.decode`
- `logout_request.create`
- `logout_request.verify`
- `logout_response.create`
- `logout_response.verify`
- `metadata.describe`
- `metadata.sign`
- `feed.verify`
- `descriptor.sign`

Each method has one closed parameter object. Unknown members are refused. No member has
an implicit default. `additionalProperties` is false for every object. Required members
are explicit. Unused nullable policy objects use explicit `null`.

Existing SP and IdP methods keep their OpenRPC schemas. `rpc.discover` returns an OpenRPC
document with only the methods of the mode that handles the request.

The new method parameter schemas are `metadata-methods.schema.json` and
`publish-methods.schema.json`. They give the method parameter objects for `metadata` and
`publish`:

- `FeedVerifyParams` for `feed.verify` in `metadata` mode.
- `DescriptorSignParams` for `descriptor.sign` in `publish` mode.

### 7.1 Strict JSON rules

The request decoder follows these rules:

- strict JSON with no comments, no NaN and no Infinity.
- no duplicate member names.
- a size limit, a depth limit, a string limit and a number format rule.
- `jsonrpc` is `"2.0"`, `id` is present, `method` is a known mode method, and `params`
  is one closed object.
- the method allowlist check runs before parameter decoding.
- all file paths are absolute.
- the executable validates every path before it reads or writes.
- a request does not change the mode context.
- private key bytes are never in a request, response or log.

### 7.2 `feed.verify` in `metadata` mode

`feed.verify` verifies one feed body and writes a content-addressed bundle. It needs feed
trust and no publisher key. The method has no clock.

```json
{"jsonrpc":"2.0","id":"1","method":"feed.verify","params":{
  "version": 1,
  "input": "/var/lib/mdx/downloads/bodies/abc.xml",
  "out_dir": "/var/lib/mdx/cas",
  "source": {
    "url": "https://feed.example.org/feed.xml",
    "trust": {
      "mode": "signature",
      "certificates": ["-----BEGIN CERTIFICATE-----\n..."],
      "require_valid_until": true
    }
  }
}}
```

Output layout:

```text
<out_dir>/feeds/<feed_sha256>/<verify_key>/
  verified.json
  descriptors.jsonl
  descriptors/<descriptor_sha256>.xml
  descriptors/<descriptor_sha256>.json
  logos.jsonl
<out_dir>/logos/<logo_path>.source
```

- `feed_sha256` is the SHA-256 of the feed body bytes.
- `verify_key` is the SHA-256 of canonical JSON with `rules_version`, `source.url` and
  the trust record.
- `descriptors.jsonl` has one JSON object for each descriptor with `entity_id`,
  `sha256`, `valid_until`, `roles` and `logos`.
- `descriptors/<hash>.json` has the descriptor facts. The host reads this JSON directly.
- `logos/<path>.source` stores each logo source text one time.
- `verified.json` has the URL, trust record, `feed_valid_until`, root publication, skip
  counts and file hashes.

`feed.verify` verifies the XML and signature trust and extracts the data. It reports
`feed_valid_until` and each descriptor `valid_until`. The host checks expiry,
`max_validity_seconds` and `max_stale_seconds` with its clock. This makes the output a
pure function of the feed bytes and trust policy.

The result contains only the small summary:

```json
{"jsonrpc":"2.0","id":"1","result":{
  "version": 1,
  "body_sha256": "...",
  "verify_key": "...",
  "out": "feeds/<feed_sha256>/<verify_key>",
  "descriptor_count": 12345,
  "descriptors_sha256": "...",
  "verified_sha256": "...",
  "feed_valid_until": "2026-12-13T12:00:00Z"
}}
```

### 7.3 `descriptor.sign` in `publish` mode

`descriptor.sign` changes and signs one descriptor XML document. The publisher key and
certificate come from the mode CLI flags. They are not in the request.

```sh
saml-glovebox publish jsonrpc --publisher-key publisher.key --certificate publisher.crt
```

```json
{"jsonrpc":"2.0","id":"2","method":"descriptor.sign","params":{
  "version": 1,
  "input": "/var/lib/mdx/cas/feeds/abc/def/descriptors/0123.xml",
  "out_dir": "/var/lib/mdx/cas",
  "now": "2026-12-09T12:00:00Z",
  "max_valid_until": "2026-12-13T12:00:00Z",
  "signature_method": "rsa-sha256",
  "mdrpi": {
    "publisher": "https://mdq.example.org/",
    "creation_instant": "2026-12-09T12:00:00Z",
    "publication_id": "20261209T120000Z-0123456789ab-01234567"
  },
  "feed_publication": null,
  "assets_base_url": "https://mdq.example.org/channel/default/logos/"
}}
```

Output layout:

```text
<out_dir>/signatures/<descriptor_sha256>/<sign_inputs_key>/
  signed.xml
  result.json
```

- `descriptor_sha256` is the SHA-256 of the input descriptor XML bytes.
- `sign_inputs_key` is the SHA-256 of canonical JSON with the rules version, descriptor
  hash, publisher certificate hash, signature method, effective `valid_until`, `mdrpi`,
  `feed_publication` and `assets_base_url`.
- `signed.xml` is the signed descriptor.
- `result.json` has `signed_sha256`, `valid_until`, `certificate_sha256`,
  `certificate_not_after`, `removed_publication`, `facts` and `logos`.
- The JSON-RPC result is a small summary with paths and hashes.

Different channel inputs produce different `sign_inputs_key` values. Channels with the
same inputs share one signed file. ECDSA and RSA-PSS signatures can change bytes for the
same inputs. The output rule is create-once. A later request at the same
`sign_inputs_key` reuses the existing output. A policy change changes the address.

The result is:

```json
{"jsonrpc":"2.0","id":"2","result":{
  "version": 1,
  "descriptor_sha256": "...",
  "certificate_sha256": "...",
  "sign_inputs_key": "...",
  "out": "signatures/<descriptor_sha256>/<sign_inputs_key>",
  "signed_sha256": "...",
  "valid_until": "2026-12-13T12:00:00Z",
  "result_sha256": "..."
}}
```

## 8. Boundary

| Responsibility | Host program | saml-glovebox |
| --- | --- | --- |
| Network fetch, redirects and TLS | Yes | No |
| Download cache and conditional requests | Yes | No |
| Cache layout and body names | Yes | No |
| Source, channel and publication configuration | Yes | No |
| Time policy and expiry decisions | Yes | No hidden clock |
| Feed trust decision | Selects the policy | Enforces the policy |
| Feed signature and XML checks | Calls `feed.verify` in `metadata` | Yes |
| Descriptor XML extraction | No | Yes |
| Descriptor facts and logos as JSON | Reads JSON | Yes |
| Entity selection, priority and omit | Yes | No |
| Effective `validUntil` calculation | Yes, gives a cap | Caps at certificate end |
| XML changes for publication | Selects the inputs | Yes |
| Descriptor signature | No | Yes |
| Signed output check | No | Yes |
| Content-addressed output layout | Sets `out_dir` and reads results | Writes fixed CAS paths |
| Manifest and release directory layout | Yes | No |
| Store, hard links and `current` link | Yes | No |
| Logo URL rewrite in XML | Gives the base URL | Yes |
| Logo text extraction | Reads JSON | Yes |
| Logo download, data URL decode and limits | Yes | No |
| Image normalization to bounded PNG | Yes | No |
| Logo state, refresh and logos artifact | Yes | No |
| Release and logos artifact files in out_dir | Yes | No |
| OCI packaging, tags, push and registry state | Separate packager | No |
| Retention and pruning | Yes | No |

## 9. Host workflow

1. The host downloads each unique source into its own cache.
2. The host starts `metadata` mode processes for feed verification.
3. The host sends one `feed.verify` request for each new body.
4. The host reads `descriptors.jsonl` and `descriptors/*.json` from the CAS.
5. The host selects one descriptor for each entity and publication channel.
6. The host calculates `max_valid_until` for each selected descriptor.
7. The host starts `publish` mode processes for descriptor signing.
8. The host sends one `descriptor.sign` request for each distinct signing input.
9. The host copies or hard-links signed XML and facts into its own release layout.
10. The host builds its manifest, entity list and `logos.jsonl`.
11. The host image phase reads CAS logo sources, fetches or decodes them, normalizes
    them to PNG and writes a separate logos artifact.
12. The host pushes releases and logos to its registries and prunes unreferenced CAS
    paths.

Channels remain a host concept. The host verifies each unique source one time in the
`metadata` mode and uses the result in each channel. Two channels that need different
signatures send two `descriptor.sign` requests with different inputs and get different
`sign_inputs_key` paths. Two channels with the same sign inputs share one path.

The host can run several `metadata` processes in parallel for large feeds. It can run
several `publish` processes in parallel for signing. The CAS paths make concurrent writes
safe. The host controls the memory budget and the process count.

The reference host uses the `metadata` and `publish` modes. It keeps long-running
processes for each mode and sends one request for each line. The common artifact module is
`saml_glovebox.publication`, and the capability split is `python/scripts/prepare.py`,
`publish.py` and `images.py`.

## 10. Security and safety properties

- Each mode has one fixed capability context.
- Each subcommand has fixed options and does not read stdin unless it is `jsonrpc`.
- The JSON-RPC `sp` and `idp` modes have no file-write path. `sign-metadata` writes only
  signed XML to stdout.
- The method allowlist is part of the mode.
- A method outside the mode allowlist fails before parameter decoding.
- The `metadata` mode has no private key option and no signing code path in its method
  allowlist.
- The `publish` mode does not accept feed bodies, peer metadata or local entity
  message methods.
- The `sp` and `idp` modes accept only their role methods.
- No CLI flag depends on the JSON payload.
- The method is the only operation selector inside a mode.
- `rpc.discover` and `process.describe.methods` report the mode method set.
- Strict JSON rules and closed schemas apply to every method.
- Private key paths are process arguments. Private key bytes are never in a request,
  response or log.
- A refusal writes no output and changes no existing output.
- Large XML stays in files. Small results stay in JSON responses.
- CAS writes use a temporary name and one rename. Signing output uses create-once
  semantics.
- Logs stay on stderr. Responses stay on stdout.

## 11. Migration steps

### Step 1: Define the mode table and schemas

- Add the four mode commands and their fixed flag sets to the command table.
- Add the mode-to-method allowlist table.
- Add mode tags to `openrpc.json`, or split the OpenRPC documents by mode.
- Make `rpc.discover` return only the current mode methods.
- Add `metadata-methods.schema.json` and `publish-methods.schema.json` from the draft
  parameter schema.
- Add tests for method allowlists, unknown members, wrong versions, duplicate keys,
  relative paths, path traversal, oversized requests and mode-filtered discovery.

### Step 2: Split the current serve dispatch

- Move `jsonrpc serve` into the `sp` and `idp` modes.
- Refuse a descriptor role that does not match the mode.
- Keep the existing SP and IdP parameter and result schemas.
- Remove the role checks from handlers that the allowlist now selects.
- Load keys and settings once for the mode.
- Add tests that each wrong-role method fails before parameter decoding.
- Add tests for multiple requests in one process, EOF exit, closed stdout and read error.

### Step 3: Add the metadata mode

- Add a keyless metadata process context with the metadata directory, trust settings and
  limits.
- Allow `metadata.describe`, `feed.verify`, `process.describe` and `rpc.discover`.
- Implement `feed.verify` with absolute `input` and `out_dir`, inline source trust,
  content-addressed output, shared logo source files and a small result.
- Remove channels, publication settings and time policy from feed verification.
- Remove the hidden verified and refused cache. The host checks CAS paths.
- Remove the IdP and SP role filter. Report roles in JSON metadata.
- Remove the `feed verify` command. `feed.verify` replaces it.

### Step 4: Add the publish mode

- Add a publisher process context with `--publisher-key` and `--certificate`.
- Allow only `descriptor.sign`, `process.describe` and `rpc.discover`.
- Implement `descriptor.sign` with explicit `now`, `max_valid_until`,
  `signature_method`, `mdrpi`, `feed_publication` and `assets_base_url`.
- Compute `sign_inputs_key` from the canonical signing inputs.
- Write the CAS bundle with create-once semantics.
- Return the small summary and sidecar hashes.
- Remove the `publish` command. `descriptor.sign` replaces it.
- Add the `sign-metadata` subcommand to the `sp` and `idp` modes and use the shared
  signer core. It writes signed XML to stdout.
- Remove the `metadata sign` command. `sign-metadata` replaces it.

### Step 5: Add startup checks and retire old commands

- Add `check` and `self-test` subcommands to the key-bearing modes.
- Add the `check` subcommand to `metadata`.
- Remove the `jsonrpc serve|check|self-test` commands.
- Remove `publish-request.schema.json`.
- Do not add `descriptor.inspect`. The host reads the JSON from `feed.verify` and
  `descriptor.sign`.

### Step 6: Complete the Python host and the artifact boundary

- Complete the Python PoC as the reference host for the whole host boundary. It does
  conditional downloads, parallel feed verification, selection, channel releases,
  manifests, logo normalization, retention and pruning.
- Split the host into three `uv` scripts by capability. `prepare.py` does fetch and
  verify with `httpx` and no publisher key setting. `publish.py` reads verified CAS
  bodies and starts only `publish` mode processes. `images.py` downloads or decodes
  local sources, uses a command or local-filesystem `imgproxy`, and writes the logos
  artifact. The common artifact contract is in `saml_glovebox.publication`.
- Do not port the flow to `projects/mdx/publish`. The PoC is the reference host.
- End the PoC at the artifact directory. It writes immutable channel releases, normalized
  logos and index files under `out`. A separate process packages those directories into
  OCI artifacts and pushes them.
- Keep OCI push, tags, registry state and state restore out of the PoC and out of
  saml-glovebox.
- Update the SATOSA plugin integration:
  - SP side uses `sp` mode.
  - IdP side uses `idp` mode.
  - Metadata reads and feed verification use `metadata` mode.
  - Publisher signing uses `publish` mode.
- Keep conformance tests with the mdx channel files, feeds and release checks.

## 12. Open decisions

- Whether `metadata.sign` stays in `sp` and `idp` only, or also has a metadata context
  with a local entity key.
- Whether `publish` later gets a local metadata signing subcommand for publisher-signed
  metadata.

The mode option names, the `check`/`self-test` subcommands, the single OpenRPC document
with mode tags, and the publication host boundary are decided in sections 3, 6 and 11.
