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

## Methods

The Python names are verb-first. The RPC method names do not change.

| RPC method | Python method |
| --- | --- |
| `rpc.discover` | `GloveboxClient.discover_rpc` |
| `process.info` | `GloveboxClient.get_process_info` |
| `response.verify` | `GloveboxClient.verify_response`, `ReplayProtectedClient.verify_login_response` |
| `authn_request.decode` | `GloveboxClient.decode_authn_request` |
| `logout_request.verify` | `GloveboxClient.verify_logout_request` |
| `logout_response.verify` | `GloveboxClient.verify_logout_response` |
| `authn_request.create` | `GloveboxClient.create_authn_request` |
| `response.create` | `GloveboxClient.create_response` |
| `logout_request.create` | `GloveboxClient.create_logout_request` |
| `logout_response.create` | `GloveboxClient.create_logout_response` |
| `metadata.self` | `GloveboxClient.get_self_metadata` |
| `metadata.describe` | `GloveboxClient.describe_metadata` |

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
        ["saml-glovebox", "jsonrpc", "serve", "--descriptor", "sp.json", "--key", "sp.key",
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
