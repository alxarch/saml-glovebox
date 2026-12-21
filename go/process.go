package glovebox

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strconv"
	"syscall"
	"time"
)

const (
	// maxReplyBytes is the longest reply line. saml-glovebox limits its responses to 8 MiB.
	maxReplyBytes = 16 << 20
	// stopTimeout is the time that a process has to exit after the end of its stdin.
	stopTimeout = 5 * time.Second
	// exitTimeout is the time that a process has to exit after the end of its stdout.
	exitTimeout = time.Second
	// pipeTimeout is the time that the pipes can stay open after the exit: a program in front of
	// saml-glovebox can leave a process that has them.
	pipeTimeout = time.Second
)

// errStopped is the end of stdout.
var errStopped = fmt.Errorf("%w: the process stopped", ErrInvalidReply)

// process is one saml-glovebox process. One worker owns it, and must call kill or stop.
type process struct {
	command *exec.Cmd
	stdin   io.WriteCloser
	stderr  *stderrLog
	// output gives each line of stdout, and then the error that ended the lines.
	output chan output
	// done stops the reader of stdout.
	done  chan struct{}
	calls int
}

type output struct {
	line []byte
	err  error
}

// startProcess starts the command in its own process group.
func startProcess(command Command) (*process, error) {
	if len(command.Args) == 0 {
		return nil, errors.New("the command has no arguments")
	}
	cmd := exec.Command(command.Args[0], command.Args[1:]...)
	// A nil Env of exec.Cmd is the environment of the host.
	cmd.Env = append([]string{}, command.Env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = pipeTimeout
	log := &stderrLog{logger: command.logger()}
	cmd.Stderr = log
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		stdin.Close()
		return nil, err
	}
	log.mutex.Lock()
	defer log.mutex.Unlock()
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	log.pid = cmd.Process.Pid
	p := &process{command: cmd, stdin: stdin, stderr: log,
		output: make(chan output), done: make(chan struct{})}
	go p.read(stdout)
	return p, nil
}

// read sends the lines of stdout to output.
func (p *process) read(stdout io.Reader) {
	reader := bufio.NewReader(stdout)
	for {
		line, err := readLine(reader)
		select {
		case p.output <- output{line, err}:
		case <-p.done:
			return
		}
		if err != nil {
			return
		}
	}
}

// readLine reads one line of at most maxReplyBytes.
func readLine(reader *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		part, err := reader.ReadSlice('\n')
		if len(line)+len(part) > maxReplyBytes {
			return nil, ErrReplyTooLarge
		}
		line = append(line, part...)
		switch {
		case err == nil:
			return line, nil
		case !errors.Is(err, bufio.ErrBufferFull):
			return nil, errStopped
		}
	}
}

// request is one JSON-RPC request.
type request struct {
	id     uint64
	method string
	line   []byte
}

func newRequest(id uint64, method string, params any) (request, error) {
	line, err := json.Marshal(struct {
		Version string `json:"jsonrpc"`
		ID      uint64 `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{"2.0", id, method, params})
	if err != nil {
		return request{}, fmt.Errorf("the parameters of %s: %w", method, err)
	}
	return request{id: id, method: method, line: append(line, '\n')}, nil
}

// call sends one request and returns the result of its reply. An *RPCError is a refusal. After any
// other error the caller must end the process with fail.
func (p *process) call(r request, timeout <-chan time.Time, killed <-chan struct{}) (json.RawMessage, error) {
	if p.calls > 0 {
		p.stderr.next()
	}
	p.calls++
	written := make(chan struct{})
	go func() {
		defer close(written)
		// A process that stopped refuses the write. Its stdout then gives the failure.
		p.stdin.Write(r.line)
	}()
	var reply []byte
	for reply == nil || written != nil {
		select {
		case <-written:
			written = nil
		case out := <-p.output:
			if out.err != nil {
				return nil, out.err
			}
			if reply != nil {
				return nil, fmt.Errorf("%w: more than one line", ErrInvalidReply)
			}
			reply = out.line
		case <-timeout:
			return nil, ErrTimeout
		case <-killed:
			return nil, ErrShutdown
		}
	}
	return readReply(reply, r.id)
}

func readReply(line []byte, id uint64) (json.RawMessage, error) {
	var reply struct {
		Version string          `json:"jsonrpc"`
		ID      json.RawMessage `json:"id"`
		Result  json.RawMessage `json:"result"`
		Error   *RPCError       `json:"error"`
	}
	if err := json.Unmarshal(line, &reply); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidReply, err)
	}
	if reply.Version != "2.0" || (reply.Result == nil) == (reply.Error == nil) {
		return nil, fmt.Errorf("%w: not a JSON-RPC 2.0 reply", ErrInvalidReply)
	}
	if string(reply.ID) != strconv.FormatUint(id, 10) {
		return nil, fmt.Errorf("%w: the ID is not that of the request", ErrInvalidReply)
	}
	if reply.Error != nil {
		return nil, reply.Error
	}
	return reply.Result, nil
}

// fail ends the process after the failure cause of a request.
func (p *process) fail(method string, cause error) *ProcessError {
	if errors.Is(cause, errStopped) {
		// The exit status says more than the end of stdout.
		if err := p.wait(exitTimeout); err != nil {
			cause = err
		}
	} else {
		p.kill()
	}
	return &ProcessError{Method: method, Err: cause, Stderr: p.stderr.finish()}
}

// stop ends a process that has no request: it closes stdin and waits for the exit. The error is an
// exit status that is not 0, output with no request, or a process that did not stop.
func (p *process) stop(killed <-chan struct{}) error {
	p.stdin.Close()
	timer := time.NewTimer(stopTimeout)
	defer timer.Stop()
	defer p.stderr.finish()
	select {
	case out := <-p.output:
		if errors.Is(out.err, errStopped) {
			return p.wait(exitTimeout)
		}
		p.kill()
		return errors.New("output with no request")
	case <-timer.C:
		p.kill()
		return errors.New("the process did not stop at the end of its stdin")
	case <-killed:
		p.kill()
		return ErrShutdown
	}
}

// kill stops the process group and reaps the process. The process is not reaped before this call,
// so its ID is not that of a different group.
func (p *process) kill() {
	syscall.Kill(-p.command.Process.Pid, syscall.SIGKILL)
	p.wait(exitTimeout)
}

// wait reaps the process, and kills it if it does not exit in the time limit.
func (p *process) wait(limit time.Duration) error {
	timer := time.AfterFunc(limit, func() { p.command.Process.Kill() })
	defer timer.Stop()
	close(p.done)
	err := p.command.Wait()
	if errors.Is(err, exec.ErrWaitDelay) {
		// A process of the group has the pipes, so the group is still there.
		syscall.Kill(-p.command.Process.Pid, syscall.SIGKILL)
	}
	return err
}
