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

- `Client`: a new process for each call;
- `Process` and `Workers`: a process for a series of calls, owned by one goroutine;
- `RPCError` for a refusal, and `ProcessError` for a failure of a process;
- the types of `process.describe`, `feed.verify`, `descriptor.sign` and the files of their
  bundles, and the calculation of the verify key.

It does not have typed service provider and identity provider methods, downloads, the selection
of descriptors, release directories, registries or a framework integration.

## Process model

| Work | Type | Processes |
| --- | --- | --- |
| A login | `Client` | One for each call |
| `feed.verify` | `Client` | One for each feed body, so a hostile feed shares no process with the next one |
| `descriptor.sign` for a channel | `Workers` | One for each worker, for the calls of that worker |

There is no pool. No process goes from one goroutine to another, and no request is sent
again. A message can stop a process on purpose, so a second try gives it a second process.

### One process for each call

`Client.Call` has these steps:

1. Wait for a slot. The wait ends when a slot is free, when the time limit of the slots is over
   (`ErrNoSlot`), or when the context of the request ends. No process is started in the last two
   cases.
2. Start the process in its own process group, and start the timer of the call. The request
   line goes to stdin, and stdin is closed.
3. Read stdout and stderr until the process stops.
4. Reap the process, then release the slot.
5. Accept the reply only if the exit status is 0 and stdout is one complete line, with
   JSON-RPC 2.0 and the ID of the request.

If the context or the timer ends, the SDK sends SIGKILL to the process group. `Call` returns
only after the process is reaped and its goroutines are stopped. An HTTP server cancels the
context of a request when its client disconnects, so a disconnected client leaves nothing.

`Slots` is a value of its own. A program that is a service provider and an identity provider has
two clients, one for each mode, and they share one limit for the machine.

The slot limit is for one Go program. Two programs on one machine divide the number of
processes between them.

### A process for a series of calls

`Workers.Each` gives the items 0 to n-1 to at most `Count` goroutines. Each goroutine takes the
next item, and starts its process when it has its first item. Then it does its items one at a
time, and closes the process at the end.

- With no items, no process starts. A channel with no change costs nothing.
- `Each` starts at most as many processes as items.
- A slow item does not hold the items after it, because no item has a worker before a worker is
  free.
- The first error stops the work: no worker takes a new item, and the calls that run
  complete. `Each` returns the first error after each process is reaped. The outputs of
  `descriptor.sign` are content-addressed and written one time, so a new run uses them again.
- A process that fails takes no more calls. `Each` starts no process in its place, and returns
  the failure also if the function of the caller drops it.

The alternative is one process for each group of 100 items. For 2000 items and 4 workers it
starts 20 processes, and worker-owned processes are 4. The start is about 9 ms and a signature
is about 4 ms, so the difference in time is small. The worker-owned form has no group size to
select, and divides uneven work better. It gives more calls to one process: a failure
loses only the call that runs, because each complete item is in the store.

A host that needs the version of the executable before it knows if a channel changed calls
`Describe` one time with a `Client`, and not with a worker.

### Limits

| Limit | Value |
| --- | --- |
| Processes of all clients of one `Slots` | Necessary, from the caller |
| Wait for a slot | Necessary, from the caller |
| Time of one call | Necessary, from the caller. [operator-guide.md](../operator-guide.md) recommends 500 ms for a login. A large feed needs minutes |
| Reply line | 16 MiB, fixed. The executable limits its responses to 8 MiB |
| stderr line | 64 KiB, fixed. The rest of the line is dropped |
| stderr lines in the log | 100 for each call, fixed. The rest is read and dropped, and one record gives the number |

The time limits have no default, because a limit for a login is wrong for a feed. A zero value
is an error of the call.

The timer of a call includes the start of the process and its exit, but not the wait for a slot.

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

// Caller sends one request and decodes the result of its reply into result.
// *Client and *Process are Callers.
type Caller interface {
	Call(ctx context.Context, method string, params, result any) error
}

// Slots limits the processes that run at the same time.
type Slots struct{ /* ... */ }

// NewSlots permits count processes. A call waits at most wait for a slot.
func NewSlots(count int, wait time.Duration) (*Slots, error)

// Client starts a process for each call. Many goroutines can use it at the same time.
type Client struct {
	Command Command
	Slots   *Slots
	// Timeout is the time limit of a call. It starts when the request is sent.
	Timeout time.Duration
}

func (c *Client) Call(ctx context.Context, method string, params, result any) error

// Process is one process for a series of calls. One goroutine owns it.
type Process struct{ /* ... */ }

// Start starts a process. The end of ctx kills it. The caller must call Close.
func Start(ctx context.Context, command Command, timeout time.Duration) (*Process, error)

// Call sends one request. After a ProcessError, each later call gives the same error.
func (p *Process) Call(ctx context.Context, method string, params, result any) error

// Close closes stdin, waits for the exit and reaps the process. It returns a failure that no
// call returned: an exit status that is not 0, or output after the last reply.
func (p *Process) Close() error

// Workers does a list of work with worker-owned processes.
type Workers struct {
	Command Command
	// Count is the largest number of processes.
	Count int
	// Timeout is the time limit of a call.
	Timeout time.Duration
}

// Each calls work for each item from 0 to items-1.
func (w *Workers) Each(ctx context.Context, items int,
	work func(ctx context.Context, process *Process, item int) error) error
```

`Call` of `Process` returns an error, and does not wait, if a different call of the process runs. A
wait would hide that two goroutines share the process.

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
	ErrNoSlot        = errors.New(/* ... */) // no process was started
	ErrTimeout       = errors.New(/* ... */)
	ErrReplyTooLarge = errors.New(/* ... */)
	ErrInvalidReply  = errors.New(/* ... */) // not JSON-RPC, a different ID, or no complete line
)
```

`errors.As` tells a refusal from a failure. `ProcessError` unwraps to its cause:

- `ErrTimeout`, `ErrReplyTooLarge` or `ErrInvalidReply`;
- the cause of the context, for example `context.Canceled`;
- `*exec.ExitError` for a process that stopped, with its status or signal. The text of the error
  names the statuses that need an alarm: 133, SIGTRAP and SIGSYS.

The members of `ErrorData` that only the other modes use, such as `cause` and `path`, are added
with the methods of those modes.

### Methods

The methods are functions with a `Caller`, so each one works with a `Client`, with a `Process` and
with a test double. The methods of the other modes are later functions of the same form, and change
no type above. A host can already send them with `Call` and its own types.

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

A host calls `Describe` at its start. `Call` does not do it by itself, because that is one more
process for a call that nobody asked for.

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

- Unit tests start the test program itself as a fake executable. They cover the slot limit, the
  slot wait, cancel, the time limit, a dead process, a large reply, a wrong ID, a stderr
  flood, and that no process and no goroutine stays. They run with `go test -race`.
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
