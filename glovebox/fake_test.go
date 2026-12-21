package glovebox

import (
	"bufio"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test program is also the fake executable. FAKE_DIR is a directory where each process makes a
// file with its process ID as its name.
func TestMain(m *testing.M) {
	if dir := os.Getenv("FAKE_DIR"); dir != "" {
		fake(dir)
		return
	}
	os.Exit(m.Run())
}

// fakeParams tells the fake executable what to do with a request.
type fakeParams struct {
	Do    string `json:"do"`
	Value any    `json:"value,omitempty"`
}

// fake answers the requests of stdin.
func fake(dir string) {
	os.WriteFile(filepath.Join(dir, strconv.Itoa(os.Getpid())), nil, 0o600)
	if os.Getenv("FAKE_START") == "fail" {
		fmt.Fprintln(os.Stderr, `{"level":"error","event":"start_failed","message":"no descriptor"}`)
		os.Exit(2)
	}
	stdin := bufio.NewReader(os.Stdin)
	for {
		line, err := stdin.ReadBytes('\n')
		if err != nil {
			if os.Getenv("FAKE_STOP") == "never" {
				time.Sleep(time.Hour)
			}
			return
		}
		var request struct {
			ID     int        `json:"id"`
			Params fakeParams `json:"params"`
		}
		if err := json.Unmarshal(line, &request); err != nil {
			panic(err)
		}
		reply := func(member string, value any) string {
			text, _ := json.Marshal(value)
			return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"%s":%s}`, request.ID, member, text)
		}
		pid := reply("result", map[string]int{"pid": os.Getpid()})
		switch request.Params.Do {
		case "pid":
			fmt.Println(pid)
		case "echo":
			fmt.Println(reply("result", request.Params.Value))
		case "refuse":
			fmt.Println(reply("error", map[string]any{"code": -32003, "message": "no signature",
				"data": map[string]any{"reason": "signature", "detail": "not_signed", "new": 1}}))
		case "slow":
			time.Sleep(time.Duration(request.Params.Value.(float64)) * time.Millisecond)
			fmt.Println(pid)
		case "hang":
			// A process of a wrapper has the pipes too.
			child := exec.Command("/bin/sleep", "3600")
			child.Stdout, child.Stderr = os.Stdout, os.Stderr
			child.Start()
			os.WriteFile(filepath.Join(dir, strconv.Itoa(child.Process.Pid)), nil, 0o600)
			time.Sleep(time.Hour)
		case "exit":
			fmt.Fprintln(os.Stderr, "the last words")
			os.Exit(int(request.Params.Value.(float64)))
		case "trap":
			syscall.Kill(os.Getpid(), syscall.SIGKILL)
			time.Sleep(time.Hour)
		case "exit after":
			fmt.Println(pid)
			os.Exit(133)
		case "line after":
			fmt.Println(pid)
			time.Sleep(50 * time.Millisecond)
			fmt.Println(pid)
		case "raw":
			fmt.Print(request.Params.Value)
			if !strings.HasSuffix(request.Params.Value.(string), "\n") {
				return
			}
		case "large":
			fmt.Println(strings.Repeat("x", maxReplyBytes))
			time.Sleep(time.Hour)
		case "flood":
			text := strings.Repeat("y", 100) + "\n"
			for range 100_000 {
				os.Stderr.WriteString(text)
			}
			fmt.Println(pid)
		case "environment":
			fmt.Println(reply("result", os.Environ()))
		}
	}
}

// world is the fake executable of one test and its configuration.
type world struct {
	t      *testing.T
	dir    string
	log    *lockedBuffer
	config PoolConfig
}

// newWorld examines at the end of the test that no process and no goroutine is left.
func newWorld(t *testing.T) *world {
	t.Helper()
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, dir: t.TempDir(), log: &lockedBuffer{}}
	w.config = PoolConfig{
		Command: Command{
			Args: []string{program},
			// The race detector sleeps 1 s at the exit of a program.
			Env:    []string{"FAKE_DIR=" + w.dir, "GORACE=atexit_sleep_ms=0"},
			Logger: slog.New(slog.NewTextHandler(w.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		},
		Processes: 1, Wait: 10 * time.Second, Timeout: 10 * time.Second, MaxCalls: 1000,
	}
	before := runtime.NumGoroutine()
	t.Cleanup(func() {
		w.wait("no goroutine is left", func() bool { return runtime.NumGoroutine() <= before })
		w.wait("no process is left", func() bool { return w.alive() == 0 })
	})
	return w
}

// pool starts a pool that stops at the end of the test.
func (w *world) pool() *Pool {
	w.t.Helper()
	pool, err := NewPool(w.config)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() {
		if err := pool.Shutdown(w.t.Context()); err != nil && w.t.Context().Err() == nil {
			w.t.Errorf("shutdown: %v", err)
		}
	})
	return pool
}

// started is the number of processes that the test started.
func (w *world) started() int {
	names, _ := os.ReadDir(w.dir)
	return len(names)
}

func (w *world) alive() int {
	names, _ := os.ReadDir(w.dir)
	count := 0
	for _, name := range names {
		pid, _ := strconv.Atoi(name.Name())
		if syscall.Kill(pid, 0) == nil {
			count++
		}
	}
	return count
}

func (w *world) wait(what string, done func() bool) {
	w.t.Helper()
	for end := time.Now().Add(10 * time.Second); !done(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			stacks := make([]byte, 1<<20)
			w.t.Fatalf("not in 10 s: %s\n%s", what, stacks[:runtime.Stack(stacks, true)])
		}
	}
}
