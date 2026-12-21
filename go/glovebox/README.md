# Go SDK of saml-glovebox

[saml-glovebox](https://github.com/alxarch/saml-glovebox) is an executable for Linux that does the
XML, SAML and cryptography work of a service. This module starts its processes and sends JSON-RPC
requests to them. It needs Go 1.26, a Unix system and only the standard library.

**This module is experimental.** Its versions are 0.0.x, and each one can change the API with no
compatibility. The [changelog](CHANGELOG.md) says what changes.

```sh
go get github.com/alxarch/saml-glovebox/go/glovebox
```

```go
import "github.com/alxarch/saml-glovebox/go/glovebox"
```

The module does not have the executable. Get it from a
[release](https://github.com/alxarch/saml-glovebox/releases) and verify it as the README of the
repository says.

## Pool

```go
pool, err := glovebox.NewPool(glovebox.PoolConfig{
	Command: glovebox.Command{Args: []string{
		"saml-glovebox", "sp", "jsonrpc", "--descriptor", "sp.json", "--active-key", "keys/sp.pem",
		"--metadata-dir", "metadata", "--metadata-trust", "source",
	}},
	Processes: 8,
	Wait:      200 * time.Millisecond,
	Timeout:   500 * time.Millisecond,
	MaxCalls:  1000,
})
if err != nil {
	return err
}
defer pool.Shutdown(context.Background())

info, err := glovebox.Describe(ctx, pool)
```

Each worker of the pool owns one process and does one request at a time. `Describe` at the start of
the host shows a wrong command line, a missing key or an executable with another interface.

| Field | Meaning |
| --- | --- |
| `Processes` | The largest number of processes that run at the same time |
| `Wait` | The time limit of the wait for a free worker (`ErrNoWorker`) |
| `Timeout` | The time limit of a call, which starts when a worker takes the request (`ErrTimeout`) |
| `MaxCalls` | The number of requests of one process. The pool then replaces it |

All of them are necessary. A process starts for the first call that needs it.

`Call` sends each method of `openrpc.json` with your own types. In an HTTP handler, give it the
context of the request:

```go
var response VerifiedResponse
err := pool.Call(r.Context(), "response.verify", params, &response)
```

If the client disconnects, `Call` returns immediately. The worker does the request to its end or to
its time limit, and drops the reply.

To change the keys or the settings, make a new pool, give it the new calls, and shut down the old one.

### Memory

The processes run in the container of the host and use its memory limit. Give the container the
memory of the host plus 150 MB for each process, and 1 GB or more for each process that verifies a
large feed. The
[operator guide](https://github.com/alxarch/saml-glovebox/blob/main/docs/operator-guide.md) has the
measured values.

### Errors

```go
if refusal, ok := errors.AsType[*glovebox.RPCError](err); ok {
	// saml-glovebox refused the request: refusal.Data.Reason and refusal.Data.Detail.
} else if failure, ok := errors.AsType[*glovebox.ProcessError](err); ok {
	// The process did not start, stopped, was too slow, or gave no valid reply.
}
```

The pool never sends a request again, and the host must not do it after a `ProcessError`: the message
can be the cause. The next call gets a new process. `errors.Is` finds `ErrTimeout`, `ErrInvalidReply`
and the other causes. Show the same page to the user for each refusal of a SAML message.

### Environment and log

A process gets only the variables of `Command.Env`, and none by default. The lines that it writes to
stderr go to `Command.Logger`, in the group `saml_glovebox`.

## Publication

```go
source := glovebox.FeedSource{
	URL:   "https://feed.example.org/feed.xml",
	Trust: glovebox.Trust{
		Mode:              glovebox.TrustSignature,
		CertificateSHA256: []string{fingerprint},
		RequireValidUntil: true,
	},
}
verified, err := glovebox.FeedVerify(ctx, feeds, source, "bodies/abc.xml")
```

- Use a pool with `MaxCalls` 1 for `feed.verify`. Each feed body then has its own process, and its
  memory goes back to the system.
- `source.VerifyKey()` is the name of the bundle in the store, so a host can find a bundle that it
  has. `FeedVerify` returns a `*VerifyKeyError` if the process gives a different key.
- `DescriptorSign` signs one descriptor. Call it from as many goroutines as the pool has processes,
  and stop at the first error that is not an `*RPCError`. A pool with no calls starts no process.
- `Verified`, `DescriptorLine`, `SkippedLine` and `SignedResult` are the types of `verified.json`,
  `descriptors.jsonl`, `skipped.jsonl` and `result.json`. The host reads the files.

The [publication guide](https://github.com/alxarch/saml-glovebox/blob/main/docs/publication-guide.md)
has the store and the workflow. The [design note](https://github.com/alxarch/saml-glovebox/blob/main/docs/design/go-sdk.md)
has the reasons for the process model.
