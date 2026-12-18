# saml-glovebox Python SDK

The client of the JSON-RPC interface of [saml-glovebox](../README.md). It needs the saml-glovebox
executable and pydantic, and Linux or macOS (`flock`).

The optional `postgres` extra (`pip install "saml-glovebox[postgres]"`) adds psycopg 3 and
`saml_glovebox.postgres.PostgresReplayGuard`, which reserves replay entries in PostgreSQL.

| Module | Content |
| --- | --- |
| `saml_glovebox.client` | `GloveboxClient`: one typed function for each method; `ReplayProtectedClient`: login verification that reserves replay entries; one exception class for each error code |
| `saml_glovebox.models` | The parameters and the results of the methods as pydantic models. A test compares them with `openrpc.json` |
| `saml_glovebox.postgres` | `PostgresReplayGuard`: the `ReplayGuard` of the optional `postgres` extra, with `saml_glovebox.lock_replay_v1` in a PostgreSQL transaction |
| `saml_glovebox.transport` | `ProcessTransport`: starts one saml-glovebox process for each call, with a time limit and a limit for the processes that run at the same time |
| `saml_glovebox.publication` | The artifact contract, content-addressed paths, atomic JSON/JSONL writes, channel config and publication process pool |
| `scripts/prepare.py`, `scripts/publish.py`, `scripts/images.py` | Three separate `uv` host scripts with separate capabilities |

## Methods

The Python names are verb-first. The RPC method names do not change.

| RPC method | Python method |
| --- | --- |
| `rpc.discover` | `GloveboxClient.discover_rpc` |
| `process.describe` | `GloveboxClient.get_process_info` |
| `response.verify` | `GloveboxClient.verify_response`, `ReplayProtectedClient.verify_login_response` |
| `authn_request.decode` | `GloveboxClient.decode_authn_request` |
| `logout_request.verify` | `GloveboxClient.verify_logout_request` |
| `logout_response.verify` | `GloveboxClient.verify_logout_response` |
| `authn_request.create` | `GloveboxClient.create_authn_request` |
| `response.create` | `GloveboxClient.create_response` |
| `logout_request.create` | `GloveboxClient.create_logout_request` |
| `logout_response.create` | `GloveboxClient.create_logout_response` |
| `metadata.sign` | `GloveboxClient.get_self_metadata` |
| `metadata.describe` | `GloveboxClient.describe_metadata` |
| `feed.verify` | `GloveboxClient.verify_feed` |
| `descriptor.sign` | `GloveboxClient.sign_descriptor` |

`GloveboxClient.verify_response` does not reserve replay entries. Use
`ReplayProtectedClient.verify_login_response` before accepting a login.

## Use

```python
from saml_glovebox import (
    GloveboxClient,
    MetadataUnusable,
    ProcessTransport,
    ReplayProtectedClient,
)
from saml_glovebox.models import PostMessage, SolicitedRequirement
from saml_glovebox.postgres import PostgresReplayGuard

client = GloveboxClient(
    ProcessTransport(
        ["saml-glovebox", "sp", "jsonrpc", "--descriptor", "sp.json",
         "--active-keys", "keys/active",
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
([docs/assumptions-of-use.md](../docs/assumptions-of-use.md)). Replay protection is opt-in:
`ReplayProtectedClient` takes a `ReplayGuard`. A guard has a
`lock(contract, entries, deadline)` method: it reserves every entry in the transaction that
accepts the login, raises `ReplayRefused` if an entry was already reserved, and raises
`ReplayUnavailable` if it cannot reserve them. The `deadline` is the deadline of the login
verification; `deadline.remaining()` gives the time left for the persistence-layer timeout,
for example PostgreSQL `statement_timeout`. `verify_login_response` returns a
`ReplayProtectedResponse` only after the guard reserves the response's entries, if it has
any, and only if the deadline has not passed. The base SDK has no persistence layer of its
own.
`PostgresReplayGuard` is the SDK's optional guard for PostgreSQL: it sets
`statement_timeout` from the deadline, calls `saml_glovebox.lock_replay_v1` in one
transaction, and refuses a login on `P0001`, on a database error, and on a contract that is
not PostgreSQL version 1. Its connection settings come from its arguments or from `PGHOST`
(default `localhost`), `PGPORT` (default `5432`), `PGUSER`, `PGPASSWORD` and `PGDATABASE`.
Use the wrapped `GloveboxClient` for the other methods.

`GloveboxClient(timeout=...)` is a best-effort deadline for the whole Python call. It covers
the wait for a slot, the process, validation, and for `ReplayProtectedClient` the replay
guard. The transport's wait for a slot is a cap inside that deadline. NoSlot means that no
slot was free and no process was started; GloveboxUnavailable means the request may have
been sent. The SDK does not start the next blocking phase after the deadline, but Python
cannot interrupt CPU work or a guard that ignores its deadline: the caller still needs its
own timeout.

`ProcessTransport` holds its slot until the reply has been parsed and, when the client
supplied it, the result model has been validated. A custom `RpcTransport` must call the
`validate` callback while it holds its own resources.

A call that gets no reply raises `GloveboxUnavailable`. The client does not send a request
again: a message that stops a process must not stop a second one.

Local caller errors raise `UsageError`, which is a `GloveboxError`: invalid parameters,
a value that cannot be serialized as JSON, an invalid client timeout, or a local
transport/operating-system failure. A parameter error is detected before the request is
sent. A `GloveboxRefusal` is different: it is an error reply from saml-glovebox.

## Host publish scripts

`python/scripts/` has three separate `uv` scripts with three capability profiles. They
share the artifact contract in `saml_glovebox.publication`.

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

`prepare.py` runs `fetch` and `verify`, or either subcommand. It writes the sources of
its channels, with their pinned certificates, to the settings file of a keyless
`feed jsonrpc` pool for `feed.verify` and has no publisher key settings.
`publish.py` starts only `publish jsonrpc` processes, one pool for each assets base URL
of its channels, with the publisher key, the CAS and the publisher policy as settings.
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
suite in the dev container with the executable of `build/saml-glovebox`, including the
`ReplayProtectedClient` tests. `tools/test-postgres.sh` runs the `PostgresReplayGuard`
tests against PostgreSQL 16, 17 and 18 and the SQL replay tests.
