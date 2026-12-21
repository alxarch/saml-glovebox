package glovebox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"
)

// Command is the command line of a saml-glovebox process with the subcommand jsonrpc.
type Command struct {
	// Args is the program and its arguments, for example "saml-glovebox", "sp", "jsonrpc",
	// "--descriptor", "sp.json". The PATH of the host finds the program.
	Args []string
	// Env is the whole environment of the process. Nil is an empty environment: saml-glovebox reads
	// no variable, and must not have the secrets of the host.
	Env []string
	// Logger gets the stderr lines of the process. Nil is slog.Default().
	Logger *slog.Logger
}

func (c Command) logger() *slog.Logger {
	if c.Logger != nil {
		return c.Logger
	}
	return slog.Default()
}

// Caller sends one request and decodes the result of its reply into result. *Pool is a Caller.
type Caller interface {
	Call(ctx context.Context, method string, params, result any) error
}

// PoolConfig is the configuration of a Pool. Each number and each time limit is necessary: a value
// for the logins is wrong for a feed.
type PoolConfig struct {
	Command Command
	// Processes is the largest number of processes that run at the same time. Give the container
	// the memory for all of them.
	Processes int
	// Wait is the time limit of the wait for a free worker.
	Wait time.Duration
	// Timeout is the time limit of a call. It starts when a worker takes the request, and includes
	// the start of a process. 500 ms is a good value for logins.
	Timeout time.Duration
	// MaxCalls is the number of calls that a process gets before a new one replaces it. With 1, each
	// request has its own process. Do not set process.max_requests of saml-glovebox.
	MaxCalls int
}

// Pool is a fixed number of workers, each with its own process. Many goroutines can use it at the
// same time.
//
// A worker starts its process for its first call, and starts a new one after a failure and after
// MaxCalls calls. The pool never sends a request again.
type Pool struct {
	config PoolConfig
	ids    atomic.Uint64
	jobs   chan job
	// closing stops the workers after their calls. killed stops the calls.
	closing, killed chan struct{}
	close, kill     func()
	workers         sync.WaitGroup
}

type job struct {
	request request
	// reply has room for one value, so a worker does not wait for a caller that is gone.
	reply chan reply
}

type reply struct {
	result json.RawMessage
	err    error
}

// NewPool starts the workers of a pool. It starts no process: call Describe to examine the command.
// The caller must call Shutdown.
func NewPool(config PoolConfig) (*Pool, error) {
	switch {
	case len(config.Command.Args) == 0:
		return nil, errors.New("glovebox: PoolConfig.Command has no arguments")
	case config.Processes < 1:
		return nil, errors.New("glovebox: PoolConfig.Processes must be 1 or more")
	case config.Wait <= 0:
		return nil, errors.New("glovebox: PoolConfig.Wait must be more than 0")
	case config.Timeout <= 0:
		return nil, errors.New("glovebox: PoolConfig.Timeout must be more than 0")
	case config.MaxCalls < 1:
		return nil, errors.New("glovebox: PoolConfig.MaxCalls must be 1 or more")
	}
	p := &Pool{config: config, jobs: make(chan job), closing: make(chan struct{}), killed: make(chan struct{})}
	p.close = sync.OnceFunc(func() { close(p.closing) })
	p.kill = sync.OnceFunc(func() { close(p.killed) })
	for range config.Processes {
		p.workers.Go(p.work)
	}
	return p, nil
}

// Call sends one request to a process of the pool and decodes the result of its reply into result.
// A nil params sends no parameters, and a nil result drops the result.
//
// The error is an *RPCError for a refusal and a *ProcessError for a failure of the process. If ctx
// ends, Call returns an error that wraps that of ctx. The process then does a request that was sent
// to its end, and the pool drops the reply.
func (p *Pool) Call(ctx context.Context, method string, params, result any) error {
	request, err := newRequest(p.ids.Add(1), method, params)
	if err != nil {
		return err
	}
	job := job{request, make(chan reply, 1)}
	if ctx.Err() != nil {
		return contextError(ctx, method, "was not sent")
	}
	select {
	case <-p.closing:
		return fmt.Errorf("%s: %w", method, ErrShutdown)
	default:
	}
	wait := time.NewTimer(p.config.Wait)
	defer wait.Stop()
	select {
	case p.jobs <- job:
	case <-ctx.Done():
		return contextError(ctx, method, "was not sent")
	case <-wait.C:
		return fmt.Errorf("%s: %w", method, ErrNoWorker)
	case <-p.closing:
		return fmt.Errorf("%s: %w", method, ErrShutdown)
	}
	select {
	case reply := <-job.reply:
		if reply.err != nil || result == nil {
			return reply.err
		}
		if err := json.Unmarshal(reply.result, result); err != nil {
			return fmt.Errorf("the result of %s: %w", method, err)
		}
		return nil
	case <-ctx.Done():
		return contextError(ctx, method, "was sent")
	}
}

// contextError wraps the error of ctx, and its cause if that is different.
func contextError(ctx context.Context, method, state string) error {
	err, cause := ctx.Err(), context.Cause(ctx)
	if errors.Is(cause, err) {
		return fmt.Errorf("%s: the request %s: %w", method, state, cause)
	}
	return fmt.Errorf("%s: the request %s: %w: %w", method, state, err, cause)
}

// Shutdown takes no more calls, waits for the calls that run, and stops the processes. When ctx
// ends, it kills the processes that still run, and returns the error of ctx. After it returns, the
// pool has no process and no goroutine.
func (p *Pool) Shutdown(ctx context.Context) error {
	p.close()
	stopped := make(chan struct{})
	go func() {
		p.workers.Wait()
		close(stopped)
	}()
	select {
	case <-stopped:
		return nil
	case <-ctx.Done():
		p.kill()
		<-stopped
		return context.Cause(ctx)
	}
}

// work is one worker. It owns the process.
func (p *Pool) work() {
	var process *process
	// end stops a process with no request, and logs a failure: no call can return it.
	end := func() {
		if err := process.stop(p.killed); err != nil && !errors.Is(err, ErrShutdown) {
			p.logEnd(process, err)
		}
		process = nil
	}
	for {
		var idle <-chan output
		if process != nil {
			idle = process.output
		}
		var next job
		select {
		case <-p.closing:
			if process != nil {
				end()
			}
			return
		case out := <-idle:
			p.lost(process, out)
			process = nil
			continue
		case next = <-p.jobs:
		}
		if process != nil {
			// The process can have stopped before the request came.
			select {
			case out := <-process.output:
				p.lost(process, out)
				process = nil
			default:
			}
		}
		timeout := time.NewTimer(p.config.Timeout)
		if process == nil {
			started, err := startProcess(p.config.Command)
			if err != nil {
				timeout.Stop()
				next.reply <- reply{err: &ProcessError{Method: next.request.method, Err: err}}
				continue
			}
			process = started
		}
		result, err := process.call(next.request, timeout.C, p.killed)
		timeout.Stop()
		if _, refused := errors.AsType[*RPCError](err); err != nil && !refused {
			next.reply <- reply{err: process.fail(next.request.method, err)}
			process = nil
			continue
		}
		next.reply <- reply{result, err}
		if process.calls >= p.config.MaxCalls {
			end()
		}
	}
}

// lost ends a process that stopped, or that wrote a line, with no request.
func (p *Pool) lost(process *process, out output) {
	if out.err == nil {
		out.err = errors.New("output with no request")
	}
	p.logEnd(process, process.fail("", out.err).Err)
}

func (p *Pool) logEnd(process *process, err error) {
	level := slog.LevelWarn
	if isAlarm(err) {
		level = slog.LevelError
	}
	p.config.Command.logger().LogAttrs(context.Background(), level, "the saml-glovebox process failed with no request",
		slog.GroupAttrs("saml_glovebox", slog.String("error", exitText(err)), slog.Int("pid", process.command.Process.Pid)))
}
