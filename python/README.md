# saml-glovebox Python SDK

The client of the JSON-RPC interface of [saml-glovebox](https://github.com/alxarch/saml-glovebox). The package has type information
for mypy and pyright.

## Install

The SDK needs Python 3.13 or later, on Linux or macOS. The extra `bin` installs the executable
too, as the package [saml-glovebox-bin](https://pypi.org/project/saml-glovebox-bin/):

```sh
pip install "saml-glovebox[bin]"
```

The executable is for Linux on x86_64 (`amd64`) and arm64, so the calls of the SDK need Linux,
for example a container. On another system the extra installs nothing. `find_executable` gives the
path of the installed file, also if the environment is not in `PATH`:

```python
from saml_glovebox_bin import find_executable

command = [find_executable(), "sp", "jsonrpc", *options]
```

Who can write to the environment can replace the executable, so the user of the service must not
have write permission there.

The optional `postgres` extra (`pip install "saml-glovebox[postgres]"`) adds psycopg 3 and
`saml_glovebox.postgres.PostgresReplayGuard`, which reserves replay entries in PostgreSQL.

### The executable without the extra

`pip install saml-glovebox` installs only the SDK. Download the executable from the
[GitHub releases](https://github.com/alxarch/saml-glovebox/releases), for example to install it as
root, and verify its attestation with the GitHub CLI before you use it:

```sh
gh release download --repo alxarch/saml-glovebox --pattern 'saml_glovebox_*_linux_amd64'
gh attestation verify saml_glovebox_*_linux_amd64 --repo alxarch/saml-glovebox
sudo install -m 0755 saml_glovebox_*_linux_amd64 /usr/local/bin/saml-glovebox
saml-glovebox version
```

The SDK starts the command that you give it, so the executable can also be at an absolute path
that is not in `PATH`. The SDK version and the executable version do not need to match: see
[Versioning and compatibility](#versioning-and-compatibility).

### First check

[Getting started](https://github.com/alxarch/saml-glovebox/blob/main/docs/getting-started.md)
makes the descriptor, the keys and the metadata directory. Then examine them from Python with
the options that the host gives to `jsonrpc`, before the first call:

```python
from saml_glovebox import CommandLine

line = CommandLine(["/usr/local/bin/saml-glovebox"])
line.self_test("sp", ["--descriptor", "sp.json", "--active-key", "sp.key",
                      "--metadata-dir", "/run/saml-glovebox/metadata",
                      "--metadata-trust", "source"])
```

## Modules

| Module | Content |
| --- | --- |
| `saml_glovebox.client` | `SpClient`, `IdpClient`, `PeersClient`, `FeedClient` and `PublishClient`: one client for each role mode; `ReplayProtectedClient`: login verification that reserves replay entries; one exception class for each error code |
| `saml_glovebox.models` | The parameters and the results of the methods as pydantic models. A test compares them with `openrpc.json` |
| `saml_glovebox.files` | The descriptor, the settings file of each mode and the entity file of the store as pydantic models. A test compares them with the JSON schemas |
| `saml_glovebox.commands` | `CommandLine`: the commands that are not JSON-RPC, for example `check` and `sign-metadata` |
| `saml_glovebox.postgres` | `PostgresReplayGuard`: the `ReplayGuard` of the optional `postgres` extra, with `saml_glovebox.lock_replay_v1` in the transaction of the caller or in its own |
| `saml_glovebox.transport` | `ProcessTransport`: starts one saml-glovebox process for each call, with a time limit and a limit for the processes that run at the same time |
| `saml_glovebox.publication` | The artifact contract, content-addressed paths, atomic JSON/JSONL writes, channel config and `RpcClient`, one process for a series of calls |

## Versioning and compatibility

The Python SDK and the executable are released independently. The SDK version is in
`python/pyproject.toml`; it does not need to match the executable version. The shared
compatibility boundary is the JSON-RPC `interface` reported by `process.describe`: this SDK
supports interface `1`. Call `get_process_info()` when the host starts. It raises
`InterfaceMismatch` if the executable reports another interface, and `UnexpectedResult` if
the result has another mode or shape. If the host does not call it, the first other call of
a client reads `process.describe` first and raises the same `InterfaceMismatch`. Keep a
client for all calls: each new one makes this check again.

The SDK refuses a result with a member that it does not know, because that member can be a
condition that the caller must obey. A new member thus needs a new interface number.
See [CHANGELOG.md](https://github.com/alxarch/saml-glovebox/blob/main/python/CHANGELOG.md) for the SDK release notes.

## Methods

Each role mode of the executable has its client. A client has the methods of the allowlist
of its mode and no other, so a call that the process would refuse with `method_not_found` is
not in the Python interface. A test compares the clients with the mode tags of
`openrpc.json`.

| Command | Client | `get_process_info` gives |
| --- | --- | --- |
| `saml-glovebox sp jsonrpc` | `SpClient` | `SpProcessInfo` |
| `saml-glovebox idp jsonrpc` | `IdpClient` | `IdpProcessInfo` |
| `saml-glovebox peers jsonrpc` | `PeersClient` | `PeersProcessInfo` |
| `saml-glovebox feed jsonrpc` | `FeedClient` | `FeedProcessInfo` |
| `saml-glovebox publish jsonrpc` | `PublishClient` | `PublishProcessInfo` |

A client does not check the mode of its command by itself. Call
`get_process_info` when the host starts: it raises `UnexpectedResult` if the process has
another mode and `InterfaceMismatch` if the executable interface is not supported.

The Python names are verb-first. The RPC method names do not change.

| RPC method | Python method | Clients |
| --- | --- | --- |
| `rpc.discover` | `discover_rpc` | all |
| `process.describe` | `get_process_info` | all |
| `response.verify` | `verify_response`, `ReplayProtectedClient.verify_login_response` | `SpClient` |
| `authn_request.create` | `create_authn_request` | `SpClient` |
| `authn_request.decode` | `decode_authn_request` | `IdpClient` |
| `response.create` | `create_response` | `IdpClient` |
| `logout_request.verify` | `verify_logout_request` | `SpClient`, `IdpClient` |
| `logout_response.verify` | `verify_logout_response` | `SpClient`, `IdpClient` |
| `logout_request.create` | `create_logout_request` | `SpClient`, `IdpClient` |
| `logout_response.create` | `create_logout_response` | `SpClient`, `IdpClient` |
| `metadata.sign` | `get_self_metadata` | `SpClient`, `IdpClient` |
| `metadata.describe` | `describe_metadata` | `SpClient`, `IdpClient`, `PeersClient` (`role` is necessary) |
| `feed.verify` | `verify_feed` | `FeedClient` |
| `descriptor.sign` | `sign_descriptor` | `PublishClient` |

`SpClient.verify_response` does not reserve replay entries. Use
`ReplayProtectedClient.verify_login_response` before accepting a login.

## Use

```python
from saml_glovebox import (
    MetadataUnusable,
    PostMessage,
    ProcessTransport,
    ReplayProtectedClient,
    SolicitedRequirement,
    SpClient,
)
from saml_glovebox.postgres import PostgresReplayGuard

client = SpClient(
    ProcessTransport(
        ["saml-glovebox", "sp", "jsonrpc", "--descriptor", "sp.json",
         "--active-key", "sp.key",
         "--metadata-dir", "/run/saml-glovebox/metadata", "--metadata-trust", "source"],
        slots_dir="/run/saml-glovebox/slots",
        slots=4,
    ),
    timeout=5.0,
)

# The `postgres` extra provides the PostgreSQL guard. A caller with another store
# supplies its own ReplayGuard.
replay_guard = PostgresReplayGuard("my-gate")
replay_protected = ReplayProtectedClient(client, replay_guard)

try:
    verified = replay_protected.verify_login_response(
        message=PostMessage(binding="post", encoded=form["SAMLResponse"]),
        # The values that the caller kept from its create_authn_request.
        require=SolicitedRequirement(
            mode="solicited",
            request_id=request_id,
            issuer=idp,
            recipient="https://sp.example.org/acs",
        ),
    )
except MetadataUnusable as error:
    # For the causes `missing`, `stale` and `expired`: write the metadata of error.entity
    # to error.path, and call the method again.
    ...
```

The SDK does not get metadata. The caller does this work
([docs/assumptions-of-use.md](https://github.com/alxarch/saml-glovebox/blob/main/docs/assumptions-of-use.md)). Replay protection is opt-in:
`ReplayProtectedClient` takes an `SpClient` and a `ReplayGuard`. A guard has a
`lock(contract, entries, deadline)` method: it reserves every entry in one transaction, if
possible the one that accepts the login, raises `ReplayRefused` if an entry was already reserved, and raises
`ReplayUnavailable` if it cannot reserve them. It returns `None`: the client refuses the
login for each other value, for example `False` or the coroutine of an `async` method. The
`deadline` is the deadline of the login
verification; `deadline.remaining()` gives the time left for the persistence-layer timeout,
for example PostgreSQL `statement_timeout`. `verify_login_response` returns a
`ReplayProtectedResponse` only after the guard reserves the response's entries, if it has
any, and only if the deadline has not passed. The base SDK has no persistence layer of its
own.
Use the wrapped `SpClient` for the other methods.

`slots_dir` must belong to the user of the host process, and no other user can have write
permission: `ProcessTransport` makes the folder with the mode `0700` if it is missing, and
refuses a symbolic link or a folder that is not safe. A volume that each user can write is
refused: give a folder in it.

The models are strict and frozen: a value must have the JSON type of its member, and a model
does not change. Times are text, as saml-glovebox gives them. `datetime.fromisoformat` reads one.

### Asynchronous hosts

The SDK has no separate `async` clients: a call is one process with blocking pipes and locks.
Run a call in a thread. The threads can share a client and its transport:

```python
verified = await asyncio.to_thread(
    replay_protected.verify_login_response, message=message, require=require
)
```

If the task is cancelled, the thread continues to the end of the call, with its time limit: the
response can then be used, and its replay entries reserved. Do not send the same message again.

### Files and commands

`saml_glovebox.files` makes and reads the JSON files, and `CommandLine` examines them with the
code that uses them. The models have the members and the types of the files, and not the limits
of the schemas or the rules of the profiles:

```python
from pathlib import Path

from saml_glovebox import (
    CommandFailed,
    CommandLine,
    MetadataSettings,
    SpModeSettings,
    json_text,
)

settings = SpModeSettings(metadata=MetadataSettings(trust="source", max_age_seconds=3600))
Path("settings.json").write_text(json_text(settings))

line = CommandLine(["saml-glovebox"])
try:
    # The same options as those of `sp jsonrpc`.
    line.check("sp", ["--settings", "settings.json", *options])
except CommandFailed as error:
    print(error.status, error.text)
```

| Command | Method of `CommandLine` |
| --- | --- |
| `MODE check`, `MODE self-test` | `check`, `self_test` |
| `sp sign-metadata`, `idp sign-metadata` | `sign_metadata` |
| `version`, `schema NAME` | `get_versions`, `get_schema` |
| `sql migrations`, `sql schema-version` | `get_sql_migrations`, `get_sql_schema_version` |

### Replay protection with PostgreSQL

`PostgresReplayGuard` is the SDK's optional guard for PostgreSQL: it sets
`statement_timeout` from the deadline, calls `saml_glovebox.lock_replay_v1`, and refuses a
login on `P0001`, on a database error, and on a contract that is not PostgreSQL version 1.

Give it the connection on which the caller writes the login, with one guard for each login.
The entries and the login are then committed together:

```python
with psycopg.connect(conninfo) as connection:
    # A transaction that an exception ends is rolled back, with the entries.
    with connection.transaction():
        guard = PostgresReplayGuard("my-gate", connection=connection)
        verified = ReplayProtectedClient(client, guard).verify_login_response(
            message=message, require=require
        )
        create_session(connection, verified)
```

The guard never commits or rolls back this connection: the caller must roll back after each
exception. The connection is a `psycopg.Connection`, and one in autocommit mode needs an
open transaction.

Without `connection`, the guard opens its own connection for each call and commits before
`verify_login_response` returns. That also prevents a replay. If the caller then fails to
write the login, the assertion is used and the user must log in again. The settings are one
of these:

- `conninfo`: a libpq connection string or URI, with each setting of libpq. Over a network,
  use `sslmode=verify-full` and `sslrootcert`: the default of libpq does not examine the
  certificate of the server, and can use no TLS.
- `host`, `port`, `user`, `password` and `dbname`, or `PGHOST` (default `localhost`),
  `PGPORT` (default `5432`), `PGUSER`, `PGPASSWORD` and `PGDATABASE`. libpq also reads
  `PGSSLMODE` and `PGSSLROOTCERT`.

Make the schema with the migrations of the executable: `CommandLine.get_sql_migrations()`
gives each one with its `version` and its `sql`, and `saml-glovebox sql migrations` writes them.
The [operator guide](https://github.com/alxarch/saml-glovebox/blob/main/docs/operator-guide.md)
says how to install them.

Examine the database when the host starts, so that a missing migration or privilege is not
found at the first login. Delete the expired entries at regular times, for example each hour:

```python
guard = PostgresReplayGuard("my-gate", conninfo=conninfo)
guard.check(client.get_process_info().replay)

while guard.purge_expired(limit=10_000) == 10_000:
    pass
```

`purge_expired` deletes the entries of its namespace that expired more than one hour ago.

The `timeout` of a client is a best-effort deadline for the whole Python call. It covers
the wait for a slot, the process, validation, and for `ReplayProtectedClient` the replay
guard. The transport's wait for a slot is a cap inside that deadline. NoSlot means that no
slot was free and no process was started; GloveboxUnavailable means the request may have
been sent. The SDK does not start the next blocking phase after the deadline, but Python
cannot interrupt CPU work or a guard that ignores its deadline: the caller still needs its
own timeout.

`ProcessTransport` gives a process only the variable `PATH` of the
environment of the caller: the process parses hostile input, and must not have the secrets
of the caller, for example the `PGPASSWORD` that `PostgresReplayGuard` reads. The argument
`env` replaces this default with the whole environment of the process. `env=os.environ`
passes all the variables of the caller, with its secrets. The process of a
`publication.RpcClient` has the same default and the same argument.

`publication.RpcClient` keeps one process for a series of calls, for work that has a list of
requests from the start. `publish.py` uses it to sign the descriptors of a channel in chunks
of 100, with one process for each chunk: the start of a process takes about 9 ms and a
signature about 4 ms, so one process for each signature takes about three times as long.
`prepare.py` uses a new process for each feed body. A client is for one thread. Each call
has the checks of `ProcessTransport`: a time limit (`timeout`, 300 seconds by default), the byte limit of
the reply, and a reply that is JSON-RPC 2.0 with the `id` of the request. A process that
is late, that writes too much, or that writes a reply that is not for the request, is
killed with its process group and the call raises `HostError`. The call is not sent
again, and the client takes no more calls. `HostError` and `PublishError` are
`GloveboxError`.

`ProcessTransport` holds its slot until the reply has been parsed and, when the client
supplied it, the result model has been validated. A custom `RpcTransport` must call the
`validate` callback while it holds its own resources.

A call that gets no reply raises `GloveboxUnavailable`. The client does not send a request
again: a message that stops a process must not stop a second one.

Local caller errors raise `UsageError`, which is a `GloveboxError`: invalid parameters, a
value that cannot be serialized as JSON, or an invalid client timeout. A parameter error is
detected before the request is sent. The text of a `UsageError` for invalid parameters, and
of an `UnexpectedResult`, has the place and the cause of each problem, and not the value:
the value can be the decrypted content of a message. A `GloveboxRefusal` is different: it is
an error reply from saml-glovebox.

A failure of the operating system, for example no free file descriptor for a slot, raises
`TransportError`, with the `OSError` as its cause. The request may have been sent. `NoSlot` is
also a `GloveboxError`, so `except GloveboxError` gets each error of a client.

## Host publish scripts

The directory [python/scripts/](https://github.com/alxarch/saml-glovebox/tree/main/python/scripts) of the
repository has three separate `uv` scripts with three capability profiles. They share the
artifact contract in `saml_glovebox.publication`. They are not in the package: run them from a
clone of the repository.

| Script | Network | Publisher key | Writes |
| --- | --- | --- | --- |
| `prepare.py` | `httpx` with timeouts and conditional requests | No | downloads cache and CAS feed bundles |
| `publish.py` | No | Yes | immutable channel releases, `channels.json`, CAS pruning |
| `images.py` | `httpx` for sources and imgproxy | No | `logos/` and `logos.json` |

The scripts use Python 3.13 and declare their dependencies with inline `uv` script
metadata. Run:

```sh
uv run python/scripts/prepare.py prepare --config publish.toml
uv run python/scripts/publish.py publish --config publish.toml
uv run python/scripts/images.py images --config publish.toml
```

`prepare.py` and `images.py` resolve the host name of each URL and of each redirect one
time, refuse a name with an address that is not public, and connect to that address: the
HTTP client resolves no name, so a second answer of the DNS cannot send the request to an
internal service. The name is still the `Host` of the request and the name of the TLS
certificate.

`prepare.py` exits with status 0 only if each source was downloaded and verified. If one
source at least fails, the other sources are still prepared, the log has an error line for
the source and the line `prepare_incomplete`, and the status is 1. A wrong config is
status 2. Each feed body has its own process: one that stops or gives no reply is the
failure of its source only.

`prepare.py` runs `fetch` and `verify`, or either subcommand. It writes the sources of
its channels, with their pinned certificates, to the settings file of a keyless
`feed jsonrpc` process for each `feed.verify` and has no publisher key settings.
A source of a channel has the setting `on_skipped`: what the host does when
`feed.verify` skipped an entity of the body for a fault (`skipped.jsonl` of the bundle).
`fallback`, the default, copies its signed descriptor from the previous release of the
channel, as it is: the entity stays published for the signed validity at most. `drop`
does not publish the entity. The other entities are those of the new body.
Each skipped entity is a log line (`entity_skipped`).
`publish.py` starts only `publish jsonrpc` processes, one for each 100 descriptors that it
signs and not more than `workers` at the same time, with the publisher key, the CAS and the publisher policy as settings.
The key type and the computed profiles give the signature method; a `signature_method`
setting is refused. It reads verified bundles from the
CAS and does not fetch or verify feeds. `images.py` is a separate phase after publish. It
reads `channels.json` and the immutable manifest `logos.jsonl` files, not the mutable
`current` symlink.

The host writes all artifact files under `out`:

```text
<out>/
  channels/<channel>/manifests/<manifest_id>/...
  channels/<channel>/current -> manifests/<manifest_id>
  channels.json
  logos/                 normalized PNG files
  logos.json
```

The `images.py` script downloads or decodes each logo source to
`images.work/sources/<logo_path>`. It then normalizes that local file with one backend:

- `command`: runs `images.command.normalize` with `{input}` and `{output}`.
- `imgproxy`: sends an imgproxy request for a `local://` source under
  `images.imgproxy.local_root`. The directory `images.work/sources` is mounted read-only
  at that root in imgproxy. Imgproxy does not fetch remote URLs and needs no outbound
  network.

Image state is in `images.work/state.json`, outside the artifact. The script uses source
hashes and conditional HTTP requests to skip re-normalization when the source and PNG are
unchanged. It writes input and state for the packaging process, not the publisher key.

## Tests

The tests are in the repository, and not in the package. From `python/` of a clone:

```sh
uv run pytest
SAML_GLOVEBOX=/usr/bin/saml-glovebox uv run pytest
```

The second command also runs the tests that start the real executable.

The PostgreSQL guard tests run only when `PGUSER` and `PGPASSWORD` are set (with
`PGHOST` and `PGPORT` defaulting to `localhost` and `5432`) and the `postgres` extra is
installed:

```sh
uv run --extra postgres pytest
```

From the repository root, `devcontainer exec --workspace-folder . make test-sdk` runs this
suite in the dev container with the executable of `build/release/saml-glovebox`, including the
`ReplayProtectedClient` tests. `tools/test-postgres.sh` runs the `PostgresReplayGuard`
tests against PostgreSQL 16, 17 and 18 and the SQL replay tests.

## License

Copyright 2026 Alexandros Sigalas.

The package is licensed under the [Apache License, Version 2.0](https://github.com/alxarch/saml-glovebox/blob/main/python/LICENSE) and
[NOTICE](https://github.com/alxarch/saml-glovebox/blob/main/python/NOTICE).
