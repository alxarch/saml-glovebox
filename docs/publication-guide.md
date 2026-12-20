# Publication guide

`saml-glovebox` supports a metadata publisher with two JSON-RPC methods in two
separate role modes:

- `feed.verify` runs in the keyless `feed` mode and verifies one feed body.
- `descriptor.sign` runs in the `publish` mode and signs one descriptor with the
  publisher key.

The host program owns the network, download cache, selection, channels, release
layout, manifests, image work and registry state. `saml-glovebox` owns all XML
parsing, signature checks, XML changes, signed output checks and descriptor fact
extraction. The host does not parse or build XML.

Both modes follow the three rules of the role modes (`SPECIFICATION.md`, section
4.1.1): a request carries one item of work; the trust, the policy and the folders are
settings fixed at start; and every file access goes through a folder that the process
opens at start. A request has no file path and no trust data. Both modes are batch
modes: they read no clock, and `descriptor.sign` takes `now` from the request.

`SPECIFICATION.md`, section 13.5, is the normative contract. The parameter schemas
are `feed-methods.schema.json` and `publish-methods.schema.json`.

## `feed.verify` in `feed` mode

Write the feed sources to a settings file. The trust of each source is a setting of
the process, keyed by the exact URL:

```json
{
  "mode": "feed",
  "feed": {
    "sources": {
      "https://feed.example.org/feed.xml": {
        "mode": "signature",
        "certificates": [
          {
            "sha256": "3F:9A:1C:0E:5B:7D:2A:4F:6E:8C:0B:1D:3F:5A:7C:9E:1B:3D:5F:7A:9C:0E:2B:4D:6F:8A:1C:3E:5B:7D:9F:02",
            "path": "federation.pem"
          }
        ],
        "require_valid_until": true
      },
      "file:///srv/local/feed.xml": {"mode": "configured", "require_valid_until": false}
    }
  }
}
```

- `{"mode": "signature", "certificates": [...], "require_valid_until": bool}`: the
  feed root must have a signature from one of one to 16 pinned certificates. Each
  entry has the SHA-256 fingerprint of the certificate (`openssl x509 -noout
  -fingerprint -sha256`) and the path of its PEM file beneath the folder of
  `--feed-certificates-dir`. The fingerprint states the certificate: the start refuses
  a file that is absent or that has a different certificate. The process does not
  check the validity dates of a pinned certificate; `process.describe` gives the end
  date of each one, for an alert of the host.
- `{"mode": "configured", "require_valid_until": bool}`: the operator vouches for
  the source. The process examines no feed signature.

The settings file names no folder: each folder is an option. `--feed-input-dir` is the
folder of the downloaded bodies, which the process reads. `--store-dir` is the
content-addressed store, which the process writes; its owner must be the user of the
process or root, and it must not be writable by the group or other users. `--feed-certificates-dir` is the folder of the pinned certificate
files. Start a keyless `feed` process:

```sh
saml-glovebox feed jsonrpc --settings feed.json \
    --feed-input-dir /var/lib/mdx/downloads --store-dir /var/lib/mdx/cas \
    --feed-certificates-dir /etc/mdx/feed-certificates
```

Send one request for each feed body. `url` selects the source of the settings and
`input` names the body inside the input folder:

```json
{"jsonrpc":"2.0","id":1,"method":"feed.verify","params":{
  "version": 1,
  "url": "https://feed.example.org/feed.xml",
  "input": "bodies/abc.xml"
}}
```

A URL that the settings do not name is refused with `not_permitted`. `input` is a
relative name with no `.` or `..` component; the process opens it beneath the input
folder, so a symbolic link that leaves the folder is refused. A member such as
`source`, `trust` or `out_dir` is an unknown parameter.

The method has no clock. It reports `feed_valid_until` and each descriptor
`valid_until`. The host checks expiry, `max_validity_seconds` and
`max_stale_seconds` with its own clock. The stored descriptor carries the validity of
the feed: its root `validUntil` is the earliest of its own and those of the
`md:EntitiesDescriptor` elements around it.

Output layout:

```text
<store>/feeds/<body_sha256>/<verify_key>/
  verified.json
  descriptors.jsonl
  descriptors/<descriptor_sha256>.xml
  descriptors/<descriptor_sha256>.json
  logos.jsonl
  skipped.jsonl
<store>/logos/<logo_path>.source
```

- `body_sha256` is the SHA-256 of the feed body bytes.
- `verify_key` is the SHA-256 of canonical JSON with the rules version, the source
  URL and the trust record of its settings.
- `descriptors.jsonl` has one line per descriptor with `entity_id`, `sha256`,
  `valid_until`, `roles` and `logos`.
- `descriptors/<descriptor_sha256>.json` has the descriptor facts. The host reads
  this JSON directly.
- `logos.jsonl` has the logo path and source text.
- `logos/<logo_path>.source` stores each logo source text one time. A body with no
  logo writes nothing under `logos/`.
- `skipped.jsonl` has one line for each descriptor of the feed that is not in the
  bundle, with `entity_id`, `reason` and `message`.
- `verified.json` has the URL, trust record, `feed_valid_until`, root publication,
  skip counts and file hashes.

The result is a small summary:

```json
{"version": 1, "body_sha256": "...", "verify_key": "...",
 "out": "feeds/<body_sha256>/<verify_key>", "descriptor_count": 1,
 "descriptors_sha256": "...", "skipped_count": 0, "verified_sha256": "...",
 "feed_valid_until": "2026-12-13T12:00:00Z"}
```

### Skipped entities

One descriptor with a fault does not stop the feed. The process leaves it out of the
bundle and writes a line in `skipped.jsonl`:

```json
{"entity_id": "https://idp.example.org/idp", "reason": "endpoint",
 "message": "an endpoint of the metadata has no Location"}
```

`skipped_count` in the result is the number of lines. No descriptor is left out with no
line. The process does not decide what a skipped entity means for the publication: the
host does. From the bundle alone, an entity that the feed removed and an entity that the
process skipped look the same, so a host that ignores `skipped.jsonl` removes an entity
from the publication because of a fault in its new descriptor.

The reason `no_role` is no fault: the descriptor has no SAML 2.0 IdP or SP role, and the
entity is not one for the publication. Each other reason is a fault of the descriptor.

The reference host logs each line as `entity_skipped`. The other entities of the feed
are published from the new body. For a line with a fault, `publish.py` uses the setting
`on_skipped` of the source:

| `on_skipped` | What the host does for the entity |
| --- | --- |
| `fallback` (default) | Copies its signed descriptor from the previous release of the channel, as it is (log event `entity_carried`). If that release does not have the entity from the same source, or the signed file is expired or changed, the entity is not published (`entity_dropped`) |
| `drop` | Does not publish the entity (`entity_dropped`) |

The host does not sign a carried descriptor again. It keeps its `validUntil`, so an
entity is carried for the signed validity of its last good release at most
(`valid_for_seconds`), and no setting can make this longer. The manifest names these
entities in `carried`; its `valid_until` does not count them, and `entities.jsonl` has
the `valid_until` of each. Know the risk of `fallback`: if the skipped descriptor had a
new key, the old key stays in the publication for that time.

## `descriptor.sign` in `publish` mode

Start a `publish` process with the publisher key and certificate, the store and the
publisher policy:

```sh
saml-glovebox publish jsonrpc --publisher-key publisher.key \
    --publisher-certificate publisher.crt --store-dir /var/lib/mdx/cas \
    --publish-max-validity-seconds 345600 \
    --mdrpi-publisher https://mdq.example.org/ \
    --assets-base-url https://mdq.example.org/channel/default/logos/
```

| Setting | Meaning |
| --- | --- |
| `--publisher-key`, `--publisher-certificate` | The publisher key and its certificate. Necessary |
| `--store-dir` | The content-addressed store of the `feed` processes. Necessary |
| `publish.max_validity_seconds` | The longest validity after `now`, 3600 to 31622400. Necessary |
| `mdrpi.publisher` | The publisher of the `mdrpi:PublicationInfo` that the method adds. Optional |
| `assets_base_url` | The URL, ending with `/`, of the published logos. Optional |

A host with channels that have different assets base URLs runs different
processes for each.
Send one request for each descriptor to sign. The request names the descriptor of the
store by the addresses of a `feed.verify` result:

```json
{"jsonrpc":"2.0","id":2,"method":"descriptor.sign","params":{
  "version": 1,
  "body_sha256": "<body_sha256>",
  "verify_key": "<verify_key>",
  "descriptor_sha256": "<descriptor_sha256>",
  "now": "2026-12-09T12:00:00Z",
  "publication_id": "20261209T120000Z-0123456789ab-01234567",
  "creation_instant": "2026-12-09T12:00:00Z"
}}
```

`publication_id` and `creation_instant` are the values of this release. They are
necessary with `mdrpi.publisher` and refused without it. The publisher key, the
certificate and the policy are settings, not request parameters: `signature_method`,
`mdrpi`, `feed_publication`, `assets_base_url`, `max_valid_until`, `input` and
`out_dir` are unknown parameters. A bundle or a descriptor that is not in the store is
refused with `missing`.

The method:

1. Caps the effective `validUntil` at the earliest of `now` plus
   `publish.max_validity_seconds`, the certificate end and the `validUntil` of the
   stored descriptor.
2. Adds or updates the MDRPI publication with `mdrpi.publisher`.
3. Removes the root publication of the feed, which `verified.json` gives.
4. Rewrites each logo path to `assets_base_url` plus the logo path.
5. Signs the root with the publisher key and checks the signed metadata before it
   writes. The key type and the computed conformance claims give the signature
   method, with the table of `SPECIFICATION.md`, section 13.4.3: ECDSA-SHA256 for an
   EC key, RSA-PSS-SHA256 for an RSA key when a role conforms to `eidas`, RSA-SHA256
   otherwise.

The host's stale bound (`confirmed_at` plus `max_stale_seconds`) does not cap the
signed validity: set `valid_for_seconds` at most `max_stale_seconds`.

The method also removes an existing conformance claim and writes the computed peer
metadata conformance claim for each SAML 2.0 role. The claim is `sg:ConformsTo` in the role
`md:Extensions` (namespace `urn:saml-glovebox:metadata:1`, `version="1"`, one or
two `sg:Profile` children: `web_sso`, `saml2int`, `eidas`, or `saml2int` then `eidas`).
The same list is in each role object of the facts JSON `conforms_to`.

Output layout:

```text
<store>/signatures/<descriptor_sha256>/<sign_inputs_key>/
  signed.xml
  result.json
```

- `descriptor_sha256` is the SHA-256 of the stored descriptor XML bytes.
- `sign_inputs_key` is the SHA-256 of canonical JSON with the rules version,
  descriptor hash, publisher certificate hash, signature method, effective
  `valid_until`, the MDRPI values, the feed publication and `assets_base_url`.
- `signed.xml` is the signed descriptor.
- `result.json` has `signed_sha256`, `valid_until`, `certificate_sha256`,
  `certificate_not_after`, `removed_publication`, `facts` and `logos`.

The result is a small summary with the names in the store and the hashes. The output rule is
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

The download scripts connect to the address that they checked: a host name is resolved
one time for each request, each address must be public, and the HTTP client gets the
address and not the name. `prepare.py` exits with status 1 if a source was not downloaded
or not verified, and still prepares the others. Each call to a process has a time
limit and the reply checks of the SDK transport, and a process that fails them is killed.
`prepare.py` starts a process for each feed body, and `publish.py` one for each chunk of 100
descriptors.

Suggested sequence:

1. Download each unique source into the host cache.
2. Write the sources to the settings of the `feed` mode, and start one process with
   one `feed.verify` request for each new body.
3. Read `descriptors.jsonl` and `descriptors/*.json` from the CAS.
4. Select one descriptor for each entity and channel.
5. Start the `publish` processes with the publisher policy of the channel (its assets base
   URL). A process that signs many descriptors saves the start of one for each.
6. Send one `descriptor.sign` request for each selected descriptor, with the time of
   the run and the MDRPI values of the release.
7. Copy or hard-link signed XML and facts into the release layout.
8. Build the manifest and `logos.jsonl`.
9. Run the image phase: fetch or decode logo sources, normalize them to bounded
   PNG files and write `logos/`.
10. Package the artifact directories under `out` into OCI artifacts, push them and
    prune unreferenced CAS paths with a separate packager.

Channels are a host concept. One feed body is verified one time in `feed` mode
and the result serves each channel. Two channels with the same signing inputs share
one signed bundle. Two channels with different inputs get different
`sign_inputs_key` paths.

The process that parses feed XML has no publisher key. The process that signs
descriptors accepts no feed bodies or peer metadata. Keep both modes in separate
processes.

A Go host uses the module in `go/glovebox/`: `FeedVerify` with a pool that has `MaxCalls` 1,
`DescriptorSign` with a pool for each publisher policy, and the types of the files. See `go/glovebox/README.md`.

## Refusal and safety rules

- Unknown members, missing members, a wrong `version`, a duplicate member and a
  name with `..` are refused before any file is read or written.
- A request has no file path: `feed.verify` names a file of the input folder, and
  `descriptor.sign` names entries of the store by their hashes.
- A request has no trust data and no policy: they are settings of the process.
- Private key bytes never appear in a request, response or log.
- A refusal writes no output and changes no existing output.
- CAS writes use a temporary name and one rename. Signing output uses create-once
  semantics.
- A feed source has one to 16 pinned certificates.
- The process never connects to a network. A host script that uses `httpx` is the
  only network user.

## Tests and reference files

- `test/test_publication_methods.py` covers the `peers`, `feed` and `publish`
  modes, their settings and help, method allowlists, discovery, the per-mode
  `process.describe`, the locked folders, the source map, the CAS layout, refusal
  rules, the signature method table, signature and result checks, the validity
  bounds, MDRPI and logo changes, signing input addresses and bundle reuse.
- `python/saml_glovebox/publication.py` is the shared artifact module.
- `python/tests/test_saml_glovebox_publication.py` tests the host helpers.
