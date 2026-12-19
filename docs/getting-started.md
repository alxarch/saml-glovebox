# Getting started

This guide shows the shortest path from zero to a verified SAML response.
`SPECIFICATION.md` is the normative reference. The JSON Schemas are
`descriptor.schema.json`, `settings.schema.json` and `openrpc.json`.

## 1. Get the executable

`saml-glovebox` is one static Linux executable for x86_64 or arm64. It needs no
runtime files and no network.

The software is before version 1.0 and has no independent audit. The section "Status" of
`README.md` says what that means for a deployment.

A release has the executable. To build it from the repository:

```sh
docker build --output type=local,dest=dist .
```

`DEVELOPMENT.md` has the build, test and development environment details.

## 2. Create the descriptor and keys

The process reads a descriptor of the local entity (`--descriptor`) and the private
keys of its certificates from a key directory (`--active-keys`). The descriptor is JSON
that follows `descriptor.schema.json`. The certificates are files or inline base64 DER
data. The private keys are unencrypted PEM files. Each key file in the directory is
named by the SHA-256 of its public key; the commands are after the descriptor example.

The process refuses a key that does not match a certificate of the descriptor. An
encryption certificate needs its key. A signing certificate without a key is
permitted with the log line `certificate_without_key`, but one signing certificate needs a key.

Example service provider descriptor (`sp.json`):

```json
{
  "document": "saml-glovebox-descriptor",
  "version": 1,
  "protocol": "saml",
  "conforms_to": ["web_sso"],
  "role": "sp",
  "entity_id": "https://sp.example.org/metadata",
  "authn_requests_signed": true,
  "want_assertions_signed": false,
  "keys": [
    {"use": "signing",
     "certificate": {"source": "file", "path": "certs/sp-signing.pem"}},
    {"use": "encryption",
     "certificate": {"source": "file", "path": "certs/sp-encryption.pem"},
     "content_encryption_methods": ["aes256-gcm", "aes128-gcm"],
     "key_transport_methods": ["rsa-oaep-mgf1p"]}
  ],
  "assertion_consumer_services": {
    "default_index": 1,
    "endpoints": [
      {"index": 1, "binding": "post", "location": "https://sp.example.org/acs"}
    ]
  },
  "single_logout_services": [
    {"binding": "redirect", "location": "https://sp.example.org/slo"}
  ]
}
```

A certificate file is beneath the directory of the descriptor file, and a relative
path is relative to that directory.
Create certificates and keys with your usual PKI, or with OpenSSL for a test:

```sh
mkdir -p certs
openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -subj "/CN=sp.example.org" \
  -keyout certs/sp-signing.key -out certs/sp-signing.pem
openssl req -x509 -newkey rsa:3072 -nodes -days 365 \
  -subj "/CN=sp.example.org encryption" \
  -keyout certs/sp-encryption.key -out certs/sp-encryption.pem
```

Then put the two keys in the active key directory, each named by the SHA-256 of its
public key:

```sh
mkdir -m 0700 -p keys/active
for key in certs/sp-signing.key certs/sp-encryption.key; do
  hash=$(openssl pkey -in "$key" -pubout -outform DER | sha256sum | cut -c1-64)
  install -m 0600 "$key" "keys/active/spki-sha256-$hash.pem"
done
```

The descriptor does not hold a validity time or a signature. The process reads the
descriptor at start. `saml-glovebox sp sign-metadata` or `metadata.sign` writes the
signed XML metadata for peers.

All descriptor members are documented in `SPECIFICATION.md`, section 13.1. Choose
`conforms_to` from `web_sso`, `saml2int` and `eidas`. See `docs/profiles.md`.

## 3. Choose the metadata trust mode

The process reads the metadata of each peer from one directory that the caller
fills. The trust decision is necessary and explicit:

- `--metadata-trust source`: the caller's metadata source is trusted. Use this for
  a source that does not sign metadata, for example an HTTPS endpoint that the
  caller verifies. The caller writes the raw `md:EntityDescriptor` bytes to the
  path that the process names.
- `--metadata-trust signed --metadata-trust-certificate FILE [--metadata-trust-certificate FILE ...]`:
  each peer metadata file must have a valid root signature from one of the given
  certificates.

If a trust certificate is set and `--metadata-trust` is omitted, the mode is
`signed`. If neither is set, the process refuses to start.

`--metadata-dir` names the metadata directory. It is necessary: there is no default
directory. The caller can write it. It must not be writable by group or other
users.

## 4. Check the process

```sh
saml-glovebox version
mkdir -m 700 metadata
saml-glovebox sp check \
  --descriptor sp.json \
  --active-keys keys/active \
  --metadata-dir metadata \
  --metadata-trust source
saml-glovebox sp self-test \
  --descriptor sp.json \
  --active-keys keys/active \
  --metadata-dir metadata \
  --metadata-trust source
```

`check` validates the descriptor, the keys and the settings, then exits. `self-test`
also signs and verifies a small message with the local signing key. Both exit with
status 0 on success and 2 on a refusal.

## 5. Start the process

`sp jsonrpc` serves the local service provider. `idp jsonrpc` serves the local
identity provider. Each process has one fixed context and one method allowlist.

```sh
echo '{"jsonrpc":"2.0","id":1,"method":"process.describe"}' | \
  saml-glovebox sp jsonrpc \
    --descriptor sp.json \
    --active-keys keys/active \
    --metadata-dir metadata \
    --metadata-trust source
```

The request is one JSON object on one line. The response is one JSON object on one
line. Stderr has one JSON log object per line. The process handles one request at a
time and stops at the end of stdin.

`process.describe` gives the effective settings, the mode, the metadata trust mode,
the method list and the metadata directory. `rpc.discover` gives the OpenRPC
document for the current mode.

## 6. Verify a response

`response.verify` takes the raw value of the `SAMLResponse` form field and the
expectations that the caller kept from its own `authn_request.create` call. The request
is wrapped here for reading. Send it as one line with a line feed at the end: the process
answers each line, and it does not run bytes with no line feed after them.

```json
{"jsonrpc":"2.0","id":1,"method":"response.verify","params":{
  "message":{"binding":"post","encoded":"PHNhbWxwOl..."},
  "require":{
    "mode":"solicited",
    "request_id":"_3f...",
    "issuer":"https://idp.example.edu/idp",
    "recipient":"https://sp.example.org/acs"
  }}}
```

Every member of a solicited requirement is necessary.
The caller writes the metadata file only when the error is `metadata`.
It retries the same request only for the causes `missing`, `stale` and `expired`. See
`docs/integration-guide.md` for the full login flow, error handling and replay
protection.

## Next steps

- `docs/integration-guide.md`: login, logout, metadata reconciliation and errors.
- `docs/operator-guide.md`: process pools, timeouts, memory, logs and deployment.
- `docs/cli-reference.md`: all commands and options.
- `docs/publication-guide.md`: feed verification and descriptor signing.
- `docs/profiles.md`: `web_sso`, `saml2int` and `eidas`.
- `python/README.md`: the typed Python client and host scripts.
