# saml-glovebox Python SDK

The client of the JSON-RPC interface of [saml-glovebox](../README.md). It needs the saml-glovebox
executable and pydantic, and Linux or macOS (`flock`).

| Module | Content |
| --- | --- |
| `saml_glovebox.client` | `GloveboxClient`: one typed function for each method, and one exception class for each error code |
| `saml_glovebox.models` | The parameters and the results of the methods as pydantic models. A test compares them with `openrpc.json` |
| `saml_glovebox.transport` | `ProcessTransport`: starts one saml-glovebox process for each call, with a time limit and a limit for the processes that run at the same time |

## Use

```python
from saml_glovebox import MetadataUnusable, ProcessTransport, GloveboxClient
from saml_glovebox.models import PostMessage, SolicitedRequirement

client = GloveboxClient(
    ProcessTransport(
        ["saml-glovebox", "jsonrpc", "serve", "--descriptor", "sp.json", "--key", "sp.key",
         "--metadata-dir", "/run/saml-glovebox/metadata", "--metadata-trust", "source"],
        slots_dir="/run/saml-glovebox/slots",
        slots=4,
    ),
    timeout=5.0,
)

try:
    verified = client.response_verify(
        message=PostMessage(binding="post", encoded=form["SAMLResponse"]),
        # The values that the caller kept from its authn_request_create.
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

The SDK does not get metadata and does not reserve replay entries. The caller does this
work ([docs/assumptions-of-use.md](../docs/assumptions-of-use.md)). `GloveboxClient` takes a
`replay_guard`: an object that reserves the entries of each verified response.

A call that gets no reply raises `GloveboxUnavailable`. The client does not send a request
again: a message that stops a process must not stop a second one.

## Tests

```sh
uv run pytest
SAML_GLOVEBOX=/usr/bin/saml-glovebox uv run pytest
```

The second command also runs the tests that start the real executable.
