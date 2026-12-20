# Assumptions of use

A component that is safe on its own can still fail in a system that uses it
incorrectly. This file lists what the caller must do, what goes wrong if it does
not, and how the caller proves that it does. `saml-glovebox` cannot enforce these
things: they need state or authority that the process deliberately does not
have.

The caller, the descriptor and key files, the settings, and the metadata
source are trusted (`SPECIFICATION.md`, section 14.1). The process defends
against the message. It does not defend against a hostile caller.

| Obligation | If it is missed | Verification |
| --- | --- | --- |
| Drain `stderr` while the process runs | A full pipe blocks the process in a log write; the next request waits until the caller's timer kills it | Test with a pipe that is not read; the caller's timer must restart the process and report the failure |
| Put a memory limit outside the process | Fil-C reserves about 1.25 GB of address space; the process cannot bound its own memory | Container or `systemd-run --property=MemoryMax=...` limit; test that exceeding it stops the process and the caller restarts |
| Limit concurrent processes and the request rate | An attacker can make one process per request; CPU and memory cost | Process-slot pool and ingress rate limit; load test at the configured limit |
| Reserve each `replay` entry of `response.verify` in the gate's PostgreSQL function, in the transaction that accepts the login | A replayed assertion is accepted; the root maximum age does not cover an old assertion inside a fresh root | Call `saml_glovebox.lock_replay_v1(namespace, replay)` before the commit, use the entry's `expires_at_ms`, roll back and refuse the login on `P0001`, on a version mismatch or when the database is unavailable. Integration tests that the same response twice gives one login and one refusal, including a race, and a database-outage test. The saml-glovebox repository tests the array, the contract, the DDL and the function against PostgreSQL 16, 17 and 18, including concurrent separate processes; the gate's connection and transaction handling remain its acceptance tests |
| Use only `response.verify` results for a login | Unsigned data could be used. `response.verify` now returns only signed data; `authn_request.decode` returns `unsigned_request`, which has no identity field | Typed client models that do not expose unsigned data to the login path; a lint or test |
| Show the same page for each refusal | Error differences help an attacker; the detail is for the operator | UI test for each error class; never show `error.message` to a user |
| Treat `Element` values and `metadata.describe` facts as presentation data, with the one exception of `scopes` in the next row | A host that makes a security decision on extension content can be misled | Code review/lint: they are not an authorization input |
| Compare the scope of each scoped attribute (for example `eduPersonPrincipalName`) with `scopes` of `metadata.describe` for the verified issuer, or with a list of the operator | The process does not examine scopes: one identity provider of a federation can claim a user of the domain of another one | Test with a response whose scope is not in the list, and with a peer that has no `scopes`: the login is refused |
| Apply the rules that one peer needs in addition to the settings of the process: see "Policy for each peer" in `docs/integration-guide.md` | The process accepts each message that its settings and the profile of the peer permit, for example a plain assertion | For each rule and peer, a test with a correct message that does not obey the rule: the login is refused |
| Keep `message.encoded` and `message.query` opaque | Re-encoding or re-parsing XML changes the signed bytes or creates a second reader | Code review: no XML parser in the host; the raw value is passed unchanged |
| Restart the process after exit status 1 or 133, after a stop by SIGTRAP (a Fil-C safety stop), or after the caller's time limit | The I/O stream is broken, the process was killed at its time limit, a memory error stopped it, or the state after an exception is not known; the process is not reused | Pool test: each status or timeout, replace the process, report the request as failed |
| Keep the descriptor, keys, settings, and metadata directory private | They are the identity, signing material, and trust anchor | Secret/config management; directory permissions (the process refuses a directory writable by group or other users) |
| Give the key files to the user of the process only (mode 0400 or 0600), or to a group that only the process has | A different user of the machine or of the container reads the key. The process continues with the warning `key_permissions`, because a Kubernetes secret has the mode 0644 by default | No `key_permissions` event in the log. In Kubernetes the files of a secret belong to root: a process that is not root needs `fsGroup` with `defaultMode: 0440`. That form gives the warning, and it is then correct to ignore it |
| Keep the memory of the process off the disk, and give no process `CAP_SYS_PTRACE` near it | The process blocks core dumps and reads by its own user, but it does not lock its memory: a key can be in the swap. A process with the capability can read the key | No swap, or an encrypted swap; a container with all capabilities dropped |
| Choose `metadata.trust`: `signed` with a trust certificate, or `source` | The process refuses an implicit trust decision at start. A false source, or a file written by another process, becomes an identity provider in `source` mode | Source TLS verification or an internal service for `source`; trust certificate profile for `signed`; `process.describe.metadata_trust` must be the intended mode |
| Give the caller its own request timeout | The process has no time limit of its own; a blocked write or a slow library can keep it alive with no end | Caller timer (500 ms is the recommended value), then `SIGKILL` to the process group and restart |
| Do not resend the same message automatically after a dead process | The process may have produced a response that the caller did not read; a create retry makes a new message. A verify has no effect in the process, but the message that stopped one process can stop the next one | Client behavior test; a create retry must use a new message ID |

## Process lifecycle

These rules apply to the `jsonrpc` subcommand of every mode.

- The recommended mode is one process for one request. The process starts in
  about 10 ms and uses about 25 MB, and no state of one message is there for the next.
- A process that stays keeps no data of a message for the next request. It does keep the
  index of the decryption key that worked last, which it tries first, and the state of the
  libraries. The index changes the order in which the process tries the keys: the time of a
  decryption depends on it and, with many keys, if the limit of key operations is reached.
- A process that stays handles one request at a time; `process.max_requests` can bound its
  memory growth.
- The caller kills a process that does not answer in its own time limit. The
  process does not stop itself at a deadline. Do not parse stdout for a
  response that is not there; start a new process for the next request.

## Trust boundary

The trusted computing base is the process, the host code that calls it, the
descriptor and key files, the settings, and, in `metadata.trust: source` mode,
the metadata source. In `metadata.trust: signed` mode the metadata source is not
trusted to choose a peer; only a document with a signature of a trust certificate
is used. A compromise of the host defeats the component. The host must not treat
the message string as XML and must not parse it.

## What the component owns

- XML parsing, canonicalization, signature and encryption checks.
- Tree, time, size, algorithm, and depth limits.
- Uniform refusal of message faults and uniform decryption failure.
- Fail-stop on an exception that is not a `Refusal`.
- No networking code in the executable. This is a property of the build, which each
  build checks. It is true for each command and each setting.
- A system call filter on a process of a mode before it reads the settings file, the
  descriptor and the key files, and a smaller one before the first request
  (`--sandbox`, default `full`; a settings file cannot turn it off).
  The kernel enforces it. It is not on the first thread, which the Fil-C runtime keeps,
  so it is not a boundary against a defect of the runtime.
- A Landlock restriction of the files of the process, with the default `--sandbox full`.
  A kernel with no Landlock refuses the start. With `--sandbox syscalls` the process has
  the filter only: `sandbox.files` of `process.describe` is `false`, and the deployment
  restricts the files that the user of the process can read.
- No file writes in the `sp`, `idp` and `peers` modes. If no option names the metadata
  directory, the start makes the default one, and that is the only change. The `feed` and
  `publish` JSON-RPC modes
  write only their fixed content-addressed paths in the store folder that they open at
  start. `sign-metadata` writes only stdout.

The caller owns the system around it: transport, source, secrets, replay,
rate, memory, UI, the time limit of each request (section 4.3), and the
decision to log in.
