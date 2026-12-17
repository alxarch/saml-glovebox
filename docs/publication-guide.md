# Publication guide

`saml-glovebox` supports a metadata publisher with two JSON-RPC methods in two
separate role modes:

- `feed.verify` runs in the keyless `metadata` mode and verifies one feed body.
- `descriptor.sign` runs in the `publish` mode and signs one descriptor with the
  publisher key.

The host program owns the network, download cache, selection, channels, release
layout, manifests, image work and registry state. `saml-glovebox` owns all XML
parsing, signature checks, XML changes, signed output checks and descriptor fact
extraction. The host does not parse or build XML.

`SPECIFICATION.md`, section 13.5, is the normative contract. The parameter schemas
are `metadata-methods.schema.json` and `publish-methods.schema.json`.

## `feed.verify` in `metadata` mode

Start a keyless `metadata` process:

```sh
saml-glovebox metadata jsonrpc --metadata-trust-certificate feed.crt
```

Send one request for each feed body. All paths are absolute.

```json
{"jsonrpc":"2.0","id":1,"method":"feed.verify","params":{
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

The `source.trust` is one of:

- `{"mode": "signature", "certificates": [...], "require_valid_until": bool}`:
  the feed root must have a signature from one of one to 16 pinned PEM
  certificates. The certificate material goes in the request.
- `{"mode": "configured", "require_valid_until": bool}`: the operator vouches for
  the source. The process examines no feed signature.

The method has no clock. It reports `feed_valid_until` and each descriptor
`valid_until`. The host checks expiry, `max_validity_seconds` and
`max_stale_seconds` with its own clock.

Output layout:

```text
<out_dir>/feeds/<body_sha256>/<verify_key>/
  verified.json
  descriptors.jsonl
  descriptors/<descriptor_sha256>.xml
  descriptors/<descriptor_sha256>.json
  logos.jsonl
<out_dir>/logos/<logo_path>.source
```

- `body_sha256` is the SHA-256 of the feed body bytes.
- `verify_key` is the SHA-256 of canonical JSON with the rules version,
  `source.url` and the trust record.
- `descriptors.jsonl` has one line per descriptor with `entity_id`, `sha256`,
  `valid_until`, `roles` and `logos`.
- `descriptors/<descriptor_sha256>.json` has the descriptor facts. The host reads
  this JSON directly.
- `logos.jsonl` has the logo path and source text.
- `logos/<logo_path>.source` stores each logo source text one time.
- `verified.json` has the URL, trust record, `feed_valid_until`, root publication,
  skip counts and file hashes.

The result is a small summary:

```json
{"version": 1, "body_sha256": "...", "verify_key": "...",
 "out": "feeds/<body_sha256>/<verify_key>", "descriptor_count": 1,
 "descriptors_sha256": "...", "verified_sha256": "...",
 "feed_valid_until": "2026-12-13T12:00:00Z"}
```

A refusal writes no bundle and changes no existing output. A later request with the
same inputs returns the same result.

## `descriptor.sign` in `publish` mode

Start a `publish` process with the publisher key and certificate:

```sh
saml-glovebox publish jsonrpc --publisher-key publisher.key --certificate publisher.crt
```

Send one request for each descriptor to sign:

```json
{"jsonrpc":"2.0","id":2,"method":"descriptor.sign","params":{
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

The publisher key and certificate are process arguments, not request parameters.
`signature_method` is `rsa-sha256`, `rsa-pss-sha256` or `ecdsa-sha256`. `mdrpi`,
`feed_publication` and `assets_base_url` are nullable policy members.
Send an explicit `null` for no value.

The method:

1. Caps the effective `validUntil` at the earlier of `max_valid_until` and the
   certificate end.
2. Adds or updates the MDRPI publication.
3. Removes the old publication that `feed_publication` names.
4. Rewrites each logo path to `assets_base_url` plus the logo path.
5. Signs the root with the publisher key and checks the signed metadata before it
   writes.

The method also removes an existing conformance claim and writes the computed peer
metadata conformance claim for each SAML 2.0 role. The claim is `sg:ConformsTo` in the role
`md:Extensions` (namespace `urn:saml-glovebox:metadata:profiles:1`, `version="1"`, one or
two `sg:Profile` children: `web_sso`, `saml2int`, `eidas`, or `saml2int` then `eidas`).
The same list is in each role object of the facts JSON `conforms_to`.

Output layout:

```text
<out_dir>/signatures/<descriptor_sha256>/<sign_inputs_key>/
  signed.xml
  result.json
```

- `descriptor_sha256` is the SHA-256 of the input descriptor XML bytes.
- `sign_inputs_key` is the SHA-256 of canonical JSON with the rules version,
  descriptor hash, publisher certificate hash, signature method, effective
  `valid_until`, `mdrpi`, `feed_publication` and `assets_base_url`.
- `signed.xml` is the signed descriptor.
- `result.json` has `signed_sha256`, `valid_until`, `certificate_sha256`,
  `certificate_not_after`, `removed_publication`, `facts` and `logos`.

The result is a small summary with paths and hashes. The output rule is
create-once: a later request with the same `sign_inputs_key` reuses the existing
bundle. A policy change gives a different key.

## Host workflow

The reference host is split into three `uv` scripts in `python/scripts/` with
three capability profiles. They share the artifact contract in
`saml_glovebox.publication`. See `python/README.md` for configuration and use.

| Script | Network | Publisher key | Writes |
| --- | --- | --- | --- |
| `prepare.py` | `httpx` with timeouts and conditional requests | No | download cache and CAS feed bundles |
| `publish.py` | No | Yes | immutable channel releases, `channels.json`, CAS pruning |
| `images.py` | `httpx` for sources and imgproxy | No | `logos/` and `logos.json` |

Suggested sequence:

1. Download each unique source into the host cache.
2. Start `metadata` processes and send one `feed.verify` request for each new body.
3. Read `descriptors.jsonl` and `descriptors/*.json` from the CAS.
4. Select one descriptor for each entity and channel.
5. Calculate `max_valid_until` for each selected descriptor.
6. Start `publish` processes and send one `descriptor.sign` request for each distinct
   signing input.
7. Copy or hard-link signed XML and facts into the release layout.
8. Build the manifest and `logos.jsonl`.
9. Run the image phase: fetch or decode logo sources, normalize them to bounded
   PNG files and write `logos/`.
10. Package the artifact directories under `out` into OCI artifacts, push them and
    prune unreferenced CAS paths with a separate packager.

Channels are a host concept. One feed body is verified one time in `metadata` mode
and the result serves each channel. Two channels with the same signing inputs share
one signed bundle. Two channels with different inputs get different
`sign_inputs_key` paths.

The process that parses feed XML has no publisher key. The process that signs
descriptors accepts no feed bodies or peer metadata. Keep both modes in separate
processes.

## Refusal and safety rules

- Unknown members, missing members, a wrong `version`, a duplicate member and a
  path with `..` are refused before any file is read or written.
- All file paths are absolute.
- Private key bytes never appear in a request, response or log.
- A refusal writes no output and changes no existing output.
- CAS writes use a temporary name and one rename. Signing output uses create-once
  semantics.
- `feed.verify` accepts one to 16 trust certificates.
- The process never connects to a network. A host script that uses `httpx` is the
  only network user.

## Tests and reference files

- `test/test_publication_methods.py` covers both modes, method allowlists,
  discovery, the CAS layout, refusal rules, signature and result checks, the
  certificate cap, MDRPI and logo changes, signing input addresses and bundle
  reuse.
- `python/saml_glovebox/publication.py` is the shared artifact module.
- `python/tests/test_saml_glovebox_publication.py` tests the host helpers.
