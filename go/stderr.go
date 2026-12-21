package glovebox

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"sync"
)

const (
	// maxLogLineBytes is the longest part of a stderr line that goes to the log.
	maxLogLineBytes = 64 << 10
	// maxLogLines is the number of stderr lines of one call that go to the log.
	maxLogLines = 100
	// maxStderrBytes is the length of ProcessError.Stderr.
	maxStderrBytes = 4 << 10
)

// stderrLog writes the stderr lines of one process to a logger. It never refuses a write: a process
// blocks when no one reads its stderr.
type stderrLog struct {
	logger *slog.Logger
	mutex  sync.Mutex
	// pid is the process, for the records.
	pid int
	// line is the start of the current line, at most maxLogLineBytes.
	line []byte
	// tail is the end of all the text, at most maxStderrBytes.
	tail []byte
	// lines and dropped count the lines since the last call of next.
	lines, dropped int
}

func (l *stderrLog) Write(data []byte) (int, error) {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	l.tail = append(l.tail, data[max(0, len(data)-maxStderrBytes):]...)
	l.tail = l.tail[max(0, len(l.tail)-maxStderrBytes):]
	for part := range bytes.Lines(data) {
		text, complete := bytes.CutSuffix(part, []byte("\n"))
		l.line = append(l.line, text[:min(len(text), maxLogLineBytes-len(l.line))]...)
		if complete {
			l.end()
		}
	}
	return len(data), nil
}

// end logs the current line and starts a new one. The caller has the mutex.
func (l *stderrLog) end() {
	line := l.line
	l.line = l.line[:0]
	if l.lines == maxLogLines {
		l.dropped++
		return
	}
	l.lines++
	level, message, attributes := logRecord(line)
	l.logger.LogAttrs(context.Background(), level, message,
		slog.GroupAttrs("saml_glovebox", append(attributes, slog.Int("pid", l.pid))...))
}

// next starts the count of a new call.
func (l *stderrLog) next() {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.dropped > 0 {
		l.logger.LogAttrs(context.Background(), slog.LevelWarn, "stderr lines dropped",
			slog.GroupAttrs("saml_glovebox", slog.Int("lines", l.dropped), slog.Int("pid", l.pid)))
	}
	l.lines, l.dropped = 0, 0
}

// finish logs what is left after the end of the process, and returns the end of the text.
func (l *stderrLog) finish() string {
	l.mutex.Lock()
	if len(l.line) > 0 {
		l.end()
	}
	tail := string(bytes.ToValidUTF8(l.tail, []byte("\uFFFD")))
	l.mutex.Unlock()
	l.next()
	return tail
}

// logRecord reads one stderr line. A JSON object gives the level (its member level), the message
// (event) and the attributes (the other members). Other text is a warning.
func logRecord(line []byte) (slog.Level, string, []slog.Attr) {
	var fields map[string]any
	if json.Unmarshal(line, &fields) != nil || fields == nil {
		return slog.LevelWarn, string(bytes.ToValidUTF8(line, []byte("\uFFFD"))), nil
	}
	level := slog.LevelWarn
	switch fields["level"] {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	case "error":
		level = slog.LevelError
	}
	message, ok := fields["event"].(string)
	if !ok {
		message = string(line)
	}
	var attributes []slog.Attr
	for _, name := range slices.Sorted(maps.Keys(fields)) {
		if name != "level" && name != "event" {
			attributes = append(attributes, slog.Any(name, fields[name]))
		}
	}
	return level, message, attributes
}
