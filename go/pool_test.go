package glovebox

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

type lockedBuffer struct {
	mutex  sync.Mutex
	buffer bytes.Buffer
}

func (b *lockedBuffer) Write(data []byte) (int, error) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buffer.Write(data)
}

func (b *lockedBuffer) String() string {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	return b.buffer.String()
}

// do sends one request and returns the process that answered.
func do(t *testing.T, pool *Pool, what string, value any) (int, error) {
	t.Helper()
	var result struct {
		PID int `json:"pid"`
	}
	err := pool.Call(t.Context(), "fake.method", fakeParams{what, value}, &result)
	return result.PID, err
}

func mustDo(t *testing.T, pool *Pool, what string, value any) int {
	t.Helper()
	pid, err := do(t, pool, what, value)
	if err != nil {
		t.Fatalf("%s: %v", what, err)
	}
	return pid
}

func TestConfigThatIsNotComplete(t *testing.T) {
	w := newWorld(t)
	for name, change := range map[string]func(*PoolConfig){
		"no command":   func(c *PoolConfig) { c.Command.Args = nil },
		"no processes": func(c *PoolConfig) { c.Processes = 0 },
		"no wait":      func(c *PoolConfig) { c.Wait = 0 },
		"no timeout":   func(c *PoolConfig) { c.Timeout = 0 },
		"no max calls": func(c *PoolConfig) { c.MaxCalls = 0 },
	} {
		config := w.config
		change(&config)
		if _, err := NewPool(config); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestAProcessStaysForItsCalls(t *testing.T) {
	w := newWorld(t)
	w.config.MaxCalls = 3
	pool := w.pool()
	if w.started() != 0 {
		t.Error("a pool with no call started a process")
	}
	var pids []int
	for range 7 {
		pids = append(pids, mustDo(t, pool, "pid", nil))
	}
	if pids[0] != pids[2] || pids[2] == pids[3] || pids[3] != pids[5] || pids[5] == pids[6] {
		t.Errorf("the processes of the calls: %v", pids)
	}
	if w.started() != 3 {
		t.Errorf("%d processes", w.started())
	}
}

func TestOneProcessForEachRequest(t *testing.T) {
	w := newWorld(t)
	w.config.MaxCalls = 1
	pool := w.pool()
	if mustDo(t, pool, "pid", nil) == mustDo(t, pool, "pid", nil) {
		t.Error("two requests had one process")
	}
}

func TestCallsAtTheSameTime(t *testing.T) {
	w := newWorld(t)
	w.config.Processes = 4
	w.config.MaxCalls = 10
	pool := w.pool()
	var group sync.WaitGroup
	for i := range 200 {
		group.Go(func() {
			var result int
			if err := pool.Call(t.Context(), "fake.method", fakeParams{"echo", i}, &result); err != nil || result != i {
				t.Errorf("call %d: %d %v", i, result, err)
			}
			if alive := w.alive(); alive > 4 {
				t.Errorf("%d processes", alive)
			}
		})
	}
	group.Wait()
}

func TestNoFreeWorker(t *testing.T) {
	w := newWorld(t)
	w.config.Wait = 50 * time.Millisecond
	pool := w.pool()
	mustDo(t, pool, "pid", nil)
	var group sync.WaitGroup
	defer group.Wait()
	group.Go(func() { do(t, pool, "slow", 1000) })
	w.wait("the worker has the call", func() bool {
		_, err := do(t, pool, "pid", nil)
		return errors.Is(err, ErrNoWorker)
	})
	_, err := do(t, pool, "pid", nil)
	if _, failed := errors.AsType[*ProcessError](err); !errors.Is(err, ErrNoWorker) || failed {
		t.Errorf("error %v", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
	defer cancel()
	if err := pool.Call(ctx, "fake.method", nil, nil); !errors.Is(err, context.DeadlineExceeded) ||
		!strings.Contains(err.Error(), "was not sent") {
		t.Errorf("error %v", err)
	}
}

func TestTheProcessStaysAfterARefusal(t *testing.T) {
	pool := newWorld(t).pool()
	before := mustDo(t, pool, "pid", nil)
	_, err := do(t, pool, "refuse", nil)
	refusal, ok := errors.AsType[*RPCError](err)
	if !ok || refusal.Code != -32003 || refusal.Message != "no signature" ||
		refusal.Data != (ErrorData{Reason: "signature", Detail: "not_signed"}) {
		t.Errorf("error %#v", err)
	}
	if mustDo(t, pool, "pid", nil) != before {
		t.Error("a refusal replaced the process")
	}
}

func TestTimeout(t *testing.T) {
	w := newWorld(t)
	w.config.Timeout = 500 * time.Millisecond
	pool := w.pool()
	_, err := do(t, pool, "hang", nil)
	if _, ok := errors.AsType[*ProcessError](err); !ok || !errors.Is(err, ErrTimeout) {
		t.Errorf("error %v", err)
	}
	// The process and the process that it started. The pool reaps the first one, and the init of the
	// machine the second one, a short time later.
	if w.started() != 2 || w.alive() > 1 {
		t.Errorf("%d started, %d alive", w.started(), w.alive())
	}
	w.wait("the two processes are gone", func() bool { return w.alive() == 0 })
	mustDo(t, pool, "pid", nil)
}

func TestACallerThatIsGone(t *testing.T) {
	w := newWorld(t)
	pool := w.pool()
	before := mustDo(t, pool, "pid", nil)
	gone := errors.New("the client disconnected")
	ctx, cancel := context.WithCancelCause(t.Context())
	time.AfterFunc(50*time.Millisecond, func() { cancel(gone) })
	start := time.Now()
	err := pool.Call(ctx, "fake.method", fakeParams{"slow", 400}, nil)
	if !errors.Is(err, context.Canceled) || !errors.Is(err, gone) || !strings.Contains(err.Error(), "was sent") {
		t.Errorf("error %v", err)
	}
	if time.Since(start) > 300*time.Millisecond {
		t.Error("the call waited for the reply")
	}
	if mustDo(t, pool, "pid", nil) != before {
		t.Error("the end of the context replaced the process")
	}
}

func TestAProcessThatStopsDuringARequest(t *testing.T) {
	w := newWorld(t)
	pool := w.pool()
	for _, status := range []int{0, 1, 133} {
		_, err := do(t, pool, "exit", status)
		failure, ok := errors.AsType[*ProcessError](err)
		if !ok || failure.Method != "fake.method" || failure.Stderr != "the last words\n" {
			t.Fatalf("status %d: error %#v", status, err)
		}
		exit, stopped := errors.AsType[*exec.ExitError](err)
		if stopped != (status != 0) || stopped && exit.ExitCode() != status {
			t.Errorf("status %d: error %v", status, err)
		}
		if strings.Contains(err.Error(), "Fil-C") != (status == 133) {
			t.Errorf("status %d: error %v", status, err)
		}
	}
	if _, err := do(t, pool, "trap", nil); err == nil || !strings.Contains(err.Error(), "killed") {
		t.Errorf("error %v", err)
	}
	mustDo(t, pool, "pid", nil)
	// One process for each request: no request was sent again.
	if w.started() != 5 {
		t.Errorf("%d processes", w.started())
	}
}

func TestAProcessThatStopsBetweenRequests(t *testing.T) {
	for _, what := range []string{"exit after", "line after"} {
		w := newWorld(t)
		pool := w.pool()
		before := mustDo(t, pool, what, nil)
		w.wait("the process is reaped", func() bool { return w.alive() == 0 })
		if mustDo(t, pool, "pid", nil) == before {
			t.Errorf("%s: the same process", what)
		}
		if !strings.Contains(w.log.String(), "failed with no request") {
			t.Errorf("%s: the log %s", what, w.log)
		}
	}
}

func TestReplyThatIsNotValid(t *testing.T) {
	w := newWorld(t)
	pool := w.pool()
	for name, text := range map[string]string{
		"another ID":         `{"jsonrpc":"2.0","id":999,"result":{}}` + "\n",
		"an ID as text":      `{"jsonrpc":"2.0","id":"1","result":{}}` + "\n",
		"no ID":              `{"jsonrpc":"2.0","result":{}}` + "\n",
		"no JSON":            "none\n",
		"an empty line":      "\n",
		"no result":          `{"jsonrpc":"2.0","id":1}` + "\n",
		"not complete":       `{"jsonrpc":"2.0","id":1,"result":{}}`,
		"another JSON-RPC":   `{"jsonrpc":"1.0","id":1,"result":{}}` + "\n",
		"a result and error": `{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1}}` + "\n",
	} {
		started := w.started()
		_, err := do(t, pool, "raw", text)
		if _, ok := errors.AsType[*ProcessError](err); !ok || !errors.Is(err, ErrInvalidReply) {
			t.Errorf("%s: error %v", name, err)
		}
		if w.alive() != 0 || w.started() != started+1 {
			t.Errorf("%s: the process stays", name)
		}
	}
}

func TestLargeReply(t *testing.T) {
	w := newWorld(t)
	pool := w.pool()
	if _, err := do(t, pool, "large", nil); !errors.Is(err, ErrReplyTooLarge) {
		t.Errorf("error %v", err)
	}
	text := strings.Repeat("z", 8<<20)
	var result string
	if err := pool.Call(t.Context(), "fake.method", fakeParams{"echo", text}, &result); err != nil || result != text {
		t.Errorf("a reply of 8 MiB: %d bytes, %v", len(result), err)
	}
}

func TestStderrFlood(t *testing.T) {
	w := newWorld(t)
	pool := w.pool()
	mustDo(t, pool, "flood", nil)
	mustDo(t, pool, "pid", nil)
	pool.Shutdown(t.Context())
	log := w.log.String()
	if lines := strings.Count(log, "yyy\""); lines > 2*maxLogLines {
		t.Errorf("%d lines", lines)
	}
	if !strings.Contains(log, "stderr lines dropped") {
		t.Error("no record of the dropped lines")
	}
}

func TestAStartThatFails(t *testing.T) {
	w := newWorld(t)
	w.config.Command.Env = append(w.config.Command.Env, "FAKE_START=fail")
	pool := w.pool()
	_, err := do(t, pool, "pid", nil)
	failure, ok := errors.AsType[*ProcessError](err)
	if !ok || !strings.Contains(failure.Stderr, "no descriptor") {
		t.Errorf("error %#v", err)
	}
	if !strings.Contains(w.log.String(), "level=ERROR msg=start_failed saml_glovebox.message=\"no descriptor\"") {
		t.Errorf("the log %s", w.log)
	}

	w.config.Command.Args = []string{"/no/such/program"}
	if _, err := do(t, w.pool(), "pid", nil); err == nil || !strings.Contains(err.Error(), "no such file") {
		t.Errorf("error %v", err)
	}
}

func TestEnvironment(t *testing.T) {
	t.Setenv("SECRET", "1")
	w := newWorld(t)
	var result []string
	err := w.pool().Call(t.Context(), "fake.method", fakeParams{Do: "environment"}, &result)
	if err != nil || !slices.Equal(result, w.config.Command.Env) {
		t.Errorf("%v %v", result, err)
	}
}

func TestAResultOfAnotherType(t *testing.T) {
	pool := newWorld(t).pool()
	var result int
	err := pool.Call(t.Context(), "fake.method", fakeParams{"echo", "text"}, &result)
	if _, failed := errors.AsType[*ProcessError](err); err == nil || failed {
		t.Errorf("error %v", err)
	}
	if err := pool.Call(t.Context(), "fake.method", make(chan int), nil); err == nil {
		t.Error("parameters that are not JSON")
	}
}

func TestShutdown(t *testing.T) {
	w := newWorld(t)
	pool := w.pool()
	mustDo(t, pool, "pid", nil)
	var group sync.WaitGroup
	group.Go(func() {
		if _, err := do(t, pool, "slow", 300); err != nil {
			t.Errorf("a call that runs: %v", err)
		}
	})
	time.Sleep(100 * time.Millisecond)
	if err := pool.Shutdown(t.Context()); err != nil {
		t.Error(err)
	}
	group.Wait()
	if w.alive() != 0 {
		t.Error("a process is left")
	}
	_, err := do(t, pool, "pid", nil)
	if _, failed := errors.AsType[*ProcessError](err); !errors.Is(err, ErrShutdown) || failed {
		t.Errorf("error %v", err)
	}
}

func TestShutdownKillsAtTheEndOfItsContext(t *testing.T) {
	w := newWorld(t)
	w.config.Processes = 2
	w.config.Command.Env = append(w.config.Command.Env, "FAKE_STOP=never")
	pool := w.pool()
	mustDo(t, pool, "pid", nil)
	var group sync.WaitGroup
	group.Go(func() {
		_, err := do(t, pool, "hang", nil)
		if _, failed := errors.AsType[*ProcessError](err); !errors.Is(err, ErrShutdown) || !failed {
			t.Errorf("error %v", err)
		}
	})
	time.Sleep(200 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if err := pool.Shutdown(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %v", err)
	}
	// The init of the machine reaps the process that the fake executable started.
	if time.Since(start) > 3*time.Second || w.alive() > 1 {
		t.Errorf("%v, %d processes", time.Since(start), w.alive())
	}
	group.Wait()
}
