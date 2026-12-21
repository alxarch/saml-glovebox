# Operator guide

This guide covers deployment of `saml-glovebox`. The process is one static
executable. It needs no network and opens no socket in any mode.

`docs/assumptions-of-use.md` lists the caller obligations and the verification of
each one.

## Process model

Each mode has a fixed context:

- `sp` and `idp`: local descriptor, local private keys, settings and metadata
  directory. The process reads these files at start. It reads no configuration file
  again after start.
- `peers`: metadata directory, trust settings and limits. No private key.
- `feed`: feed sources with their pinned certificates, the feed input folder and the
  store. No private key.
- `publish`: publisher key and certificate, the store and the publisher policy.

The settings file of a mode names that mode, as in `{"mode": "feed"}`, and has only
the settings of that mode (`saml-glovebox schema settings`).

The `jsonrpc` subcommand reads one JSON-RPC request per line from stdin and writes
one response per line to stdout. It handles one request at a time and writes no
request state between calls.

Two deployment forms are supported:

1. **One process for each request.** Start the process, write one request line,
   close stdin, read one response line and wait for exit. This is the simplest
   form, and that of the Python SDK. Start takes about 10 ms and 25 MB, plus key loading.
   A hostile message stops only its own process.
2. **A process that stays.** Send one request at a time to each process. Replace a
   process that exits. Set `process.max_requests` to a finite value (for example
   10000) to bound memory growth. The pool of the Go SDK has this form, and counts the
   requests itself (`MaxCalls`).

The caller limits the number of processes that run at the same time. For one
process for each request, a slot pool with `flock` across threads and workers is
simple. A useful value is the number of CPU cores available to the service.

All processes that use one metadata directory share it. A caller writes a file one
time for all of them.

## Time limit and process failures

The process has no time limit of its own and no setting for one. The caller must enforce
a limit. The recommended value is 500 ms: the default limits of the input keep the worst
messages below it. If you raise an input limit, measure again.

For each request:

- Start the timer when the request line is sent.
- If no complete response arrives before the timer ends, send SIGKILL to the
  process group and report the request as failed.
- Report a process exit with status 1 (I/O failure) or status 133 (uncaught exception),
  or a process that SIGTRAP stopped (Fil-C safety stop; a shell shows status 133) or
  that SIGSYS stopped (a system call that the filter refuses; a shell shows status 159),
  as a failed request, then start a new process.
- Do not parse a partial stdout line as a response.
- A response with an ID that is not the request ID is a protocol error. Stop the
  process.

A request that waits for a process slot is not in the request timer. Limit the wait
for a slot separately and refuse the login when the wait ends.

The process does not resend requests. A caller must not send a message again after
a dead process. A create retry must use a new message ID.

## stderr and logs

stderr has one JSON object per line. The caller must read stderr continuously, send
it to a file, or log it. A pipe that no one reads fills and blocks the process.

Log events:

| Event | Level | Fields |
| --- | --- | --- |
| `start` | `info` | `version`, and `settings_sha256` with `--settings`: the SHA-256 of the settings file. In the modes `sp`, `idp` and `peers` also `metadata_trust` and `metadata_trust_certificates` |
| `request` | `info`, or `warning` for an error response | `id`, `method`, `code`, `ms` |
| `key_permissions` | `warning` | `path`, `message`; emitted before `start` when group or other users have permission on a key file |
| `certificate_without_key` | `info` | `certificate` (its SHA-256), `message`; emitted before `start` for each signing certificate of the descriptor with no key |
| `certificate_key_too_small` | `warning` | `entity`, `certificates`; the number of signing certificates of the peer with a key smaller than RSA 2048 bits or EC 256 bits. No signature is valid with them |
| `certificates_ignored` | `warning` | `entity`, `certificates`; the metadata of the peer has more certificates for signing or for encryption than `limits.certificates`, and this number is ignored |
| `weak_setting` | `warning` | `setting`, `value`, `default`; emitted after `start`, one line for each of `metadata.max_age_seconds`, `checks.clock_skew_seconds` and `checks.max_message_age_seconds` that is weaker than its default: a larger value, or 0 (no limit) for the metadata age |
| `stop` | `info`, `warning` for a request that was cut, or `error` for an exception | `cause`: `end of stdin`, `stdin error`, `stdout is closed`, `incomplete request` or `exception`. `incomplete request`: stdin ended in a line with no line feed; the bytes are not run and the exit status is 1. With `exception` also `id`, `method` and `message`: an exception that no code catches, before exit status 133 |
| `max_requests` | `info` | `requests`; emitted before exit with status 0 |
| `metadata_sign` | `info` | `sha256`, `conforms_to`, `valid_until` |

To trace a decision later, keep the `start` line of the process, the options of its command
line, and `metadata.sha256` of the result. `sha256sum` of a settings file or of a metadata file
gives the same values. `settings_sha256` does not cover the options, which override the
file. `metadata.sha256` is of the file at the time of the request: keep the old files if you
must show the metadata itself.

Private key bytes, decrypted session keys and key file paths do not appear in
results or in logs. An error at start and a `key_permissions` warning can show a
key file path on stderr.

Show the same page to the user for every refusal of a SAML message. Send
`error.message` and the error detail to the operator log only.

## Memory and sandbox

The process cannot limit its own memory. Fil-C reserves about 1.25 GB of address
space at start, and `RLIMIT_AS` and `RLIMIT_DATA` do not work with the Fil-C
runtime.

The process restricts its own system calls before it reads the settings file, the
descriptor and the key files, and again with a smaller list before the first request
(`--sandbox`, default `full`; `SPECIFICATION.md`, section 4.7). It has no
socket call, cannot start a process or a program, and in the `sp`, `idp` and `peers`
modes writes only to stdout and stderr. With Landlock, the process
can open only the files and the folders that its command line names, from before it
reads the settings file, and after the start only the files beneath its metadata
directory, its input folder and its store. The settings file names no path, and a
certificate file of the descriptor is beneath the directory of the descriptor or the
folder of `--certificates-dir`, so the command line states each file that the process
reads. Each key file has a rule of its own: a different file in its folder cannot be read.
`process.describe` reports the two in `sandbox.system_calls` and `sandbox.files`.

- `--sandbox` has three values: `full` (the filters and Landlock), `syscalls` (the
  filters only) and `off`. The process fails closed: it does not start if the kernel
  does not give a restriction of the value, and it never goes on with less.
- The default `full` needs a kernel with Landlock (Linux 5.13; 5.19 for the `feed` and
  `publish` modes). On a kernel with no Landlock the process does not start, and the
  message names `--sandbox syscalls`. Give that option there. The process can then read
  each file that its user can read: run it as a user that can read only its descriptor,
  keys and metadata, or give it a mount namespace or a container with only those files.
- `sandbox.files` of `process.describe` is `true` with `full` and `false` with the
  other values. Stop the process if your deployment needs the restriction.
- A supervisor that puts its own seccomp filter on the process must permit the
  Landlock system calls, or the process does not start with `full`. The default
  profile of Docker permits them.
- The restrictions limit the compiled code. They are not a full boundary against a
  defect of the Fil-C runtime, because the first thread of the runtime has none. A
  container or a namespace of the deployment is still a good addition.
- A process does not start if the kernel refuses the filter. Give
  `--sandbox off` only where seccomp is not available, and record the reason.
  It is only an option: a settings file cannot turn the restrictions off.
- A supervisor that puts its own seccomp filter on the process must permit `prctl`
  at the start.
- The x86_64 executable cannot restrict itself under Rosetta, for example in a
  `linux/amd64` container on a Mac with Apple silicon. Rosetta refuses the seccomp
  filter (`prctl` gives `EINVAL`) and has no Landlock system calls (`ENOSYS`), also
  where the kernel of the virtual machine has the two. The process then does not
  start, and the message names seccomp. On Apple silicon, use the arm64 executable:
  it runs with no translation and has the restrictions. Give
  `--sandbox off` under Rosetta only for development, and never for a
  deployment.

Give each process an outside memory limit:

- a container memory limit, or
- `systemd-run --property=MemoryMax=...` or a similar supervisor.

A useful starting value is N times 150 MB plus the caller memory. The message size
and count limits of `SPECIFICATION.md`, section 11, bound the work before a library
allocates memory. The caller time limit bounds the CPU time.

The `feed` mode needs more, because `feed.verify` parses the whole feed to one document. The
peak resident memory of `test/test_feed_load.py` on arm64, with several signed feeds one after
the other in one process:

| Feed | Peak memory |
| --- | --- |
| 12 MB, 2000 entities | 300 MB |
| 62 MB, 10000 entities | 560 MB |
| 156 MB, 25000 entities, near the limit of 160 MiB | 1.2 GB |

The values depend on the content of the feed and on when the garbage collector runs. Start with
1 GB for a feed of 60 MB and with 2 GB for a feed near the limit, and measure your own feeds.

A program in front of the process must keep stdin, stdout and stderr unchanged.
It must return the process exit status and stop the process when the caller stops.

## Files, permissions and trust

- **Descriptor and settings**: configuration files, owned by the operator or the
  process user. Keep them out of writable directories of other users.
- **Key files**: give them to the process user only, mode `0400` or `0600`. The
  process continues with a `key_permissions` warning when group or other users have
  permission, because a Kubernetes Secret has mode `0644` by default. In Kubernetes,
  give the Secret `defaultMode: 0440` and an `fsGroup` for the process user, and
  ignore the warning. Verify that the log has no `key_permissions` event on hosts
  that can enforce `0400`.
- **Metadata directory**: must be writable only by the caller and the process user.
  The process refuses a directory that group or other users can write. The option
  `--metadata-dir` is necessary in the modes `sp`, `idp` and `peers`: there is no default
  directory, and no environment variable names one. Do not use a directory in `/tmp`.
- **Trust decision**: set `metadata.trust` to `signed` with one or more
  `metadata.trust_certificate` entries, or to `source` with no certificate. The
  process refuses an implicit decision at start. Check `process.describe` and the
  `start` log line: `metadata_trust` must be the intended mode.
- **Algorithms**: the base lists keep SHA-1, AES-CBC and RSA PKCS #1 v1.5 for old peers.
  To refuse them, set `restrictions.default` in the settings file and name each old peer
  in `restrictions.peers`. An entry of a peer replaces the default. For signed metadata,
  set `metadata.signature_algorithms` and `metadata.digest_algorithms`. Check the lists in
  `process.describe`. `SPECIFICATION.md`, section 10.5, has the rules. `restrictions` has
  only algorithms: the application applies each other rule for one peer (section 1.1).
- **Swap and process memory**: the process sets `PR_SET_DUMPABLE` to 0 before it
  reads a private key. This blocks core dumps and reads by other processes of the
  same user. The kernel can still swap process memory. Use no swap or encrypted
  swap. Do not give a nearby process `CAP_SYS_PTRACE`.

## Health checks

Use these offline subcommands at deployment and in health checks:

```sh
saml-glovebox sp check --descriptor sp.json --active-key sp.key --metadata-dir metadata --metadata-trust source
saml-glovebox sp self-test --descriptor sp.json --active-key sp.key --metadata-dir metadata --metadata-trust source
saml-glovebox peers check --metadata-dir metadata --metadata-trust source
saml-glovebox feed check --settings feed.json --feed-input-dir /var/lib/mdx/downloads \
    --store-dir /var/lib/mdx/cas --feed-certificates-dir /etc/mdx/feed-certificates
saml-glovebox publish check --publisher-key publisher.key --publisher-certificate publisher.crt \
    --store-dir /var/lib/mdx/cas --publish-max-validity-seconds 345600
```

`check` validates the context, keys, certificates and settings and stops.
`self-test` also signs and verifies a fixed document. Both exit with status 2 on a
refusal and read no stdin.

A long-lived process writes the `start` log event after its startup checks. Use
`process.describe` in the caller to confirm the effective limits, metadata trust,
metadata directory and method set. Its result has the shape of the mode: a `feed`
process gives its sources and folders, and a `publish` process its publisher
certificate, store and policy.

## Logging and monitoring

- Alert on process exits with status 133. A hostile message can cause it.
- Alert on a process that SIGSYS stopped (status 159 in a shell). The process made a
  system call that its filter refuses. It is an attack or a defect: report it.
  Repeated values indicate an attack or a defect.
- Track `code` in `request` events. Message faults (`-32001` to `-32007`) are
  callers or attacks. `-32603` is a library failure.
- Track `max_requests` if you use long-lived processes.
- Never log decrypted message content or private keys. The process does not put
  them in logs, and the caller must not add them.

## Replay database

Install the replay SQL from the executable:

```sh
saml-glovebox sql migrations
saml-glovebox sql schema-version
saml-glovebox schema settings
```

The process never runs SQL. The gate owns the PostgreSQL connection, the
transaction that accepts the login and reserves the entries, and the fail-closed
decision. See `docs/integration-guide.md` and `docs/assumptions-of-use.md`.

Nothing deletes the expired entries by itself, and the table gets one row for each accepted
assertion. Delete them at regular times, for example each hour with a scheduled job:

```sql
DELETE FROM saml_glovebox.replay WHERE expires_at < now() - interval '1 hour';
```

Keep the margin of one hour. The function examines the expiry of an entry before it inserts
the key, so a cleanup with no margin could remove the entry of a used assertion between the
two, and the assertion would be accepted again. `PostgresReplayGuard.purge_expired` of the
Python SDK does the same for one namespace, in parts.

## Upgrades and rotation

- The process reads the descriptor, keys and settings only at start. Start new
  processes and stop old ones to apply a change.
- **Signing key rotation**: add the new certificate as the second signing
  certificate and give its key with a second `--active-key`. Publish the new metadata.
  Wait until peers have the new metadata. Move the new certificate to the first
  position. Wait. Remove the old certificate and its `--active-key`.
- **Encrypted assertions of an identity provider**: the process decrypts AES-CBC and
  3DES-CBC data only under a verified signature, which is the signature of the
  response. An identity provider that signs only the assertion must encrypt with
  AES-GCM or sign the response too. Otherwise the login is refused with
  `signature`/`not_signed`. See `SPECIFICATION.md`, section 6.7. Two products that
  encrypt with AES-256 and can sign only the assertion:
  - AD FS: read the value with `Get-AdfsRelyingPartyTrust` (`SamlResponseSignature`).
    If it is `AssertionOnly`, set it with
    `Set-AdfsRelyingPartyTrust -TargetName <name> -SamlResponseSignature MessageAndAssertion`.
  - Microsoft Entra ID: on the page "SAML Signing Certificate" of the application, set
    "Signing Option" to "Sign SAML response and assertion". Most gallery applications
    have "Sign SAML assertion".
- **Encryption key rotation**: add the new encryption certificate and give its key with
  a second `--active-key`. Publish. When peers have the new metadata, remove the old
  certificate and give its key with `--retired-key SHA256:FILE` in the place of
  `--active-key`. The file does not change. Remove the option and the file when peers can
  no longer use old metadata. A key in both options refuses the start.
- **The hash of a retired key**: `SHA256` is the SHA-256 of the DER SubjectPublicKeyInfo
  (`openssl pkey -in KEY -pubout -outform DER | sha256sum`). Record it when you make the
  key. A start with a wrong hash is refused, and the error gives the hash of the file.
- **Kubernetes**: give the path of each key in the volume of the secret, and the volume of
  the certificates with `--certificates-dir`. The links of a volume are followed.
- Check `saml-glovebox version` and the log `start` fields after an upgrade.
- Before version 1.0, a minor release can change the command line, the settings, the
  descriptor and the JSON-RPC methods. Read `CHANGELOG.md` before an upgrade, and check
  the `interface` number of `process.describe` at start. See the section "Status" of
  `README.md`.
