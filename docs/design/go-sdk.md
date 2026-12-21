# Go SDK

Status: proposal. The module is not written.

The Go module `github.com/alxarch/saml-glovebox/go`, in `go/`, starts `saml-glovebox` processes
and sends JSON-RPC requests to them. It has one package, `glovebox`, and needs only the
standard library.

```go
import glovebox "github.com/alxarch/saml-glovebox/go"
```

## Scope

The first version has:

- `Pool`: a fixed number of goroutines, each with its own process;
- `RPCError` for a refusal, and `ProcessError` for a failure of a process;
- the types of `process.describe`, `feed.verify`, `descriptor.sign` and the files of their
  bundles, and the calculation of the verify key.

It does not have typed service provider and identity provider methods, downloads, the selection
of descriptors, release directories, registries or a framework integration.

## Process model

A `Pool` has `Processes` worker goroutines. Each worker owns one process, and takes calls from a
channel. No other goroutine uses that process, and it has one request at a time. All the modes use
the same type:

| Work | `MaxCalls` | Reason |
| --- | --- | --- |
| Logins | For example 1000 | A login does not pay for a start |
| `feed.verify` | 1 | A large feed can need more than 1 GB. The exit gives it back, and a hostile feed shares no process with the next one |
| `descriptor.sign` | For example 1000 | A start takes about 9 ms and a signature about 4 ms |

### Why a process stays

The hostile input is a SAML message that any person can send before authentication
([SPECIFICATION.md](../../SPECIFICATION.md), section 14).

| Threat | One process for each request | A pool |
| --- | --- | --- |
| Many messages, each one refused quickly | Each one costs a start and the load of the keys | Each one costs only its own work |
| A message that uses CPU or memory until the time limit | It holds one of N places, and then the process is killed | The same. The start of a new process is the only added cost |
| A message that stops the process | Only its request fails | The same |
| Memory that stays after a message | None | Bounded by the input limits, and by `MaxCalls` |
| State that stays after a message | None | The state of the libraries, and the index of the last decryption key |
| A defect of the Fil-C runtime that gives an attacker the process | The process has the keys, and can give a false result for its own message | Also for later messages, until the process is replaced |

In both models, N messages at the time limit hold all the places. The rate limit of the ingress
is the defence, and not the process model.

### A call

1. The call waits for a free worker. The wait ends with `ErrNoWorker` after `Wait`, or when the
   context ends. The request is then not sent.
2. The worker starts a process if it has none, sends the request line, and starts the timer.
3. The worker reads one reply line and examines it: complete, JSON-RPC 2.0, and with the ID of
   the request.
4. The goroutine of the caller decodes the result.

If the context ends after step 2, the call returns immediately. The worker does the request to its
end or to its time limit, and drops the reply. Thus a client that disconnects cannot make the pool
kill and start processes, and leaves no goroutine: the workers are of the pool.

A request is never sent again.

### The end of a process

| Event | What the worker does |
| --- | --- |
| The timer ends, the reply is not valid, or it is too large | Sends SIGKILL to the process group, reaps the process, and returns the error to the call |
| The process stops during a request | Reaps it, and returns the error to the call |
| The process stops, or writes a line, with no request | Kills it if necessary, reaps it, and logs it. No call gets that process |
| The process did `MaxCalls` requests | Closes stdin, waits for the exit, and reaps the process |

The worker then has no process, and starts one for its next call. So a pool with no calls
starts no process, and a channel with no change costs nothing. A process that cannot start gives its
error to the call that needed it, and at most N starts run at the same time.

The caller gets each failure as an error. A publisher that must stop at the first failure stops its
own loop.

`MaxCalls` replaces `process.max_requests` of the executable. Do not set both: the worker must know
that a process stops before it gives it a request.

### Sizes and changes

- A program that is a service provider and an identity provider has two pools. The number of
  processes of the machine is their sum.
- A process reads its keys and settings only at its start. To change them, make a new pool, give it
  the new calls, and call `Shutdown` of the old one.
- `Shutdown` takes no new call and waits for the calls that run. When its context ends, it kills
  their processes. It returns after each process is reaped and each goroutine is stopped.
- The host and the processes of its pools run in one container, and the memory limit of the
  container is for all of them. The SDK has no memory limit of its own. The input limits of the
  executable bound the memory of a message, so `Processes` is the setting that keeps the sum below
  the limit: use the memory of the host plus 150 MB for each process of a login or signing pool,
  and 1 GB or more for each process of a `feed` pool
  ([operator-guide.md](../operator-guide.md)).
- That limit is the last bound, and not a way to stop one bad process. When the container is over
  it, the kernel can kill the host and not the process, and Kubernetes on cgroup v2 by default
  kills the whole container.

### Limits

| Limit | Value |
| --- | --- |
| Processes, wait, time of a call, and calls of a process | Necessary, from the caller |
| Reply line | 16 MiB, fixed. The executable limits its responses to 8 MiB |
| stderr line | 64 KiB, fixed. The rest of the line is dropped |
| stderr lines in the log | 100 for each call, fixed. The rest is read and dropped, and one record gives the number |

The limits have no default, because a limit for a login is wrong for a feed: the operator guide
recommends 500 ms for a login, and a large feed needs minutes. `NewPool` refuses a zero value.

The timer of a call includes the start of the process, but not the wait for a worker.

### Environment and stderr

A process gets only the variables of `Command.Env`. The default is none: the executable reads no
variable, and the host finds the program with its own `PATH`. The secrets of the host do not go to
a process that parses hostile input.

The SDK reads stderr all the time, and each JSON line becomes a record of `Command.Logger`: `event`
is the message, `level` is the level, and the other members are attributes. The end of stderr is
also in `ProcessError`, because the cause of a failed start is there.

## Public API

```go
// Command is the command line of a saml-glovebox process with the subcommand jsonrpc.
type Command struct {
	// Args is the program and its arguments: "saml-glovebox", "sp", "jsonrpc", "--descriptor", ...
	Args []string
	// Env is the whole environment of the process. Nil is an empty environment.
	Env []string
	// Logger gets the lines of stderr. Nil is slog.Default().
	Logger *slog.Logger
}

// Caller sends one request and decodes the result of its reply into result. *Pool is a Caller.
type Caller interface {
	Call(ctx context.Context, method string, params, result any) error
}

type PoolConfig struct {
	Command Command
	// Processes is the largest number of processes that run at the same time.
	Processes int
	// Wait is the time limit of the wait for a free worker.
	Wait time.Duration
	// Timeout is the time limit of a call. It starts when the request is sent.
	Timeout time.Duration
	// MaxCalls is the number of calls that a process gets before a new one replaces it.
	MaxCalls int
}

// Pool is a fixed number of workers, each with its own process. Many goroutines can use it at the
// same time.
type Pool struct{ /* ... */ }

// NewPool starts the workers. It starts no process. The caller must call Shutdown.
func NewPool(config PoolConfig) (*Pool, error)

func (p *Pool) Call(ctx context.Context, method string, params, result any) error

// Shutdown waits for the calls that run, and kills their processes when ctx ends.
func (p *Pool) Shutdown(ctx context.Context) error
```

### Errors

```go
// RPCError is a refusal: the process is correct and gave an error reply.
type RPCError struct {
	Code    int
	Message string
	Data    ErrorData
}

type ErrorData struct {
	Reason string
	Detail string
}

// ProcessError is a failure of a process: no valid reply came. The request must not be sent again.
type ProcessError struct {
	Method string // empty if the process did not start
	Err    error  // the cause
	Stderr string // the end of stderr, at most 4 KiB
}

var (
	ErrNoWorker      = errors.New(/* ... */) // no worker was free: the request was not sent
	ErrShutdown      = errors.New(/* ... */) // the pool is shut down
	ErrTimeout       = errors.New(/* ... */)
	ErrReplyTooLarge = errors.New(/* ... */)
	ErrInvalidReply  = errors.New(/* ... */) // not JSON-RPC, a different ID, or no complete line
)
```

`errors.As` tells a refusal from a failure. `ProcessError` unwraps to its cause:

- `ErrTimeout`, `ErrReplyTooLarge` or `ErrInvalidReply`;
- `ErrShutdown` for a process that `Shutdown` killed during the request. An `ErrShutdown` with no
  `ProcessError` is for a request that was not sent;
- `*exec.ExitError` for a process that stopped, with its status or signal. The text of the error
  names the statuses that need an alarm: 133, SIGTRAP and SIGSYS.

If the context of the call ends, `Call` returns an error that wraps the cause of the context, for
example `context.Canceled`. It is not a `ProcessError`.

The members of `ErrorData` that only the other modes use, such as `cause` and `path`, are added
with the methods of those modes.

### Methods

The methods are functions with a `Caller`, so each one works with a `Pool` and with a test double.
The methods of the other modes are later functions of the same form, and change no type above.
A host can already send them with `Call` and its own types.

```go
// Describe calls process.describe. It returns an *InterfaceError if this SDK does not know the
// interface number of the executable.
func Describe(ctx context.Context, caller Caller) (ProcessInfo, error)

// FeedVerify calls feed.verify for the body input of the source. It returns a *VerifyKeyError if
// the verify key of the result is not that of the source.
func FeedVerify(ctx context.Context, caller Caller, source FeedSource,
	input string) (FeedVerifyResult, error)

// DescriptorSign calls descriptor.sign.
func DescriptorSign(ctx context.Context, caller Caller,
	params DescriptorSignParams) (DescriptorSignResult, error)
```

A host calls `Describe` at its start. This also shows a wrong command line or a missing key before
the first login. `Call` does not do it by itself.

`ProcessInfo` has the members that all modes have, `Feed` and `Publish` for those two modes, and
`Raw` with the whole result. The other modes get their own member with their methods.

### Files of the store

| Type | File |
| --- | --- |
| `Verified` | `verified.json` |
| `DescriptorLine` | A line of `descriptors.jsonl` |
| `SkippedLine` | A line of `skipped.jsonl` |
| `SignedResult` | `result.json`. Its member `Facts` is `json.RawMessage`: `entity.schema.json` has its form |

The SDK does not read the files. `encoding/json` decodes them into these types.

### Verify key

```go
// FeedSource is a source of the setting feed.sources.
type FeedSource struct {
	URL   string
	Trust Trust
}

// Trust is the trust record of a source, as verified.json has it.
type Trust struct {
	Mode              TrustMode // TrustSignature or TrustConfigured
	CertificateSHA256 []string  // the pinned certificates, in lowercase hexadecimal digits
	RequireValidUntil bool
}

// VerifyKey is the name of the bundle of each body of the source.
func (s FeedSource) VerifyKey() string
```

A host uses `VerifyKey` to find a bundle before it starts a process. `FeedVerify` compares it with
the key of the result. The two are different if the executable has another version of the rules of
`feed.verify`, or if the settings of the process give the source a different trust.
`VerifyKeyError` has the two keys and names these causes.

`require_valid_until` is a member of the contract of the executable, so the type keeps it.

## Checks

- Unit tests start the test program itself as a fake executable. They cover the process limit, the
  wait, cancel, the time limit, a process that stops during a request and between two, `MaxCalls`,
  a large reply, a wrong ID, a stderr flood, and that no process and no goroutine stays after
  `Shutdown`. They run with `go test -race`.
- A test compares the types of the methods with `openrpc.json`: the names, the necessary members and
  the null values. A type that is written by hand and compared is shorter to read than a
  generator and its output.
- No schema describes the files of the store. The integration test decodes the files of the
  released executable into the types, and refuses an unknown or an absent member.
- The integration test also compares `VerifyKey` with the executable, for a URL with characters
  that JSON encoders write in different ways.

## Systems and versions

The module is for Unix systems, because it uses process groups. The executable runs only on Linux.
The version of the module is independent of the version of the executable. Go needs the tag
`go/vX.Y.Z` for a module in a subdirectory.
