package glovebox

import (
	"errors"
	"fmt"
	"os/exec"
	"syscall"
)

var (
	// ErrNoWorker is the error of a call that found no free worker in PoolConfig.Wait. The request
	// was not sent.
	ErrNoWorker = errors.New("no free worker in the time limit of the wait")
	// ErrShutdown is the error of a call to a pool after the start of Shutdown. In a
	// ProcessError, Shutdown killed the process during the request. If not, the request was not
	// sent.
	ErrShutdown = errors.New("the pool is shut down")
	// ErrTimeout is the cause of a ProcessError: no reply came in PoolConfig.Timeout.
	ErrTimeout = errors.New("no reply in the time limit")
	// ErrReplyTooLarge is the cause of a ProcessError: the reply line is longer than 16 MiB.
	ErrReplyTooLarge = errors.New("the reply is too large")
	// ErrInvalidReply is the cause of a ProcessError: the output is not one complete line with a
	// JSON-RPC 2.0 reply to the request.
	ErrInvalidReply = errors.New("no valid reply")
)

// RPCError is an error reply: saml-glovebox refused the request. The process is correct, and gets
// the next request.
//
// Show the same page to a user for each refusal of a SAML message. The members of the error are for
// the log of the operator.
type RPCError struct {
	Code    int       `json:"code"`
	Message string    `json:"message"`
	Data    ErrorData `json:"data"`
}

// ErrorData is the data of an RPCError.
type ErrorData struct {
	// Reason is the name of the error code, for example "signature".
	Reason string `json:"reason"`
	// Detail is a stable word for the exact cause.
	Detail string `json:"detail"`
}

func (e *RPCError) Error() string {
	return fmt.Sprintf("saml-glovebox refused the request: %s (%d %s %s)",
		e.Message, e.Code, e.Data.Reason, e.Data.Detail)
}

// ProcessError is a failure of a process: it did not start, or it gave no valid reply. The pool
// killed the process if it did not stop by itself. Do not send the request again, because the
// message can be the cause.
type ProcessError struct {
	// Method is the method of the request.
	Method string
	// Err is the cause: ErrTimeout, ErrReplyTooLarge, ErrInvalidReply, ErrShutdown, an
	// *exec.ExitError for a process that stopped, or the error of the start.
	Err error
	// Stderr is the end of the stderr text of the process, at most 4 KiB. It can have the path of a
	// key file.
	Stderr string
}

func (e *ProcessError) Error() string {
	return fmt.Sprintf("the saml-glovebox process failed in %s: %s", e.Method, exitText(e.Err))
}

func (e *ProcessError) Unwrap() error { return e.Err }

// The exit statuses that need an alarm (docs/operator-guide.md). A program in front of
// saml-glovebox that does not exec it, such as a shell, gives 128 and the number of the signal.
const (
	statusException = 133
	statusSyscall   = 159
)

// isAlarm reports if a message can have caused the exit on purpose.
func isAlarm(err error) bool { return alarm(err) != "" }

func alarm(err error) string {
	exit, ok := errors.AsType[*exec.ExitError](err)
	if !ok {
		return ""
	}
	if status, ok := exit.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		switch status.Signal() {
		case syscall.SIGTRAP:
			return "a Fil-C safety stop"
		case syscall.SIGSYS:
			return "a system call that the filter refuses"
		}
	}
	switch exit.ExitCode() {
	case statusException:
		return "an exception that no code catches, or a Fil-C safety stop"
	case statusSyscall:
		return "a system call that the filter refuses"
	}
	return ""
}

// exitText is the text of err, with the meaning of an exit status that needs an alarm.
func exitText(err error) string {
	if meaning := alarm(err); meaning != "" {
		return err.Error() + ": " + meaning
	}
	return err.Error()
}
