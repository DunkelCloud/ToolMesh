// Copyright 2026 Dunkel Cloud GmbH
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Package scriptproc runs a script in a process of its own. The server
// starts its own binary again as a worker, hands it one job, answers the
// calls the job makes, and takes what the job ends with. The worker runs the
// JavaScript engine; the server keeps everything else, the credentials and
// the tool calls among it.
//
// The process boundary is what bounds a script. A worker has a memory limit
// of its own and is ended when it passes it; its goroutines have a small
// stack, so that a deeply nested call inside a built-in function of the
// engine ends the worker quickly; and the server ends a worker that does not
// stop at the end of its time. Whatever the script does, it ends no more
// than its own worker, and the server reports that as the run's error.
//
// A worker serves one job and exits. The server treats what a worker sends
// as input it has to check: a script that found a flaw in the engine could
// make its worker send anything.
package scriptproc

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// envWorker marks a process the server started as a worker. A worker
	// never starts a worker of its own.
	envWorker = "TOOLMESH_SCRIPT_WORKER"
	// workerArg is the argument a worker is started with, so that a process
	// list shows what the process is.
	workerArg = "script-worker"
	// protocolVersion is the version of the messages between server and
	// worker. A worker that speaks another one, such as the binary of an
	// upgrade that replaced the file while the server runs, is refused.
	protocolVersion = 1
)

// DefaultMemoryLimit is the memory one worker may use unless SetMemoryLimit
// set another limit.
const DefaultMemoryLimit int64 = 512 << 20

// minMemoryLimit is the smallest limit SetMemoryLimit accepts: below it, the
// Go runtime and the engine alone come close to the limit.
const minMemoryLimit int64 = 32 << 20

// Limits of a worker that are no setting.
const (
	// workerMaxStack bounds the stack of each goroutine of a worker. The
	// engine runs script functions without growing the Go stack, but
	// built-in functions that convert or walk nested values recurse in Go;
	// with the bound, such a recursion ends the worker after a few
	// megabytes instead of after the gigabyte Go allows by default.
	workerMaxStack = 64 << 20
	// workerProcs is how many threads run Go code in a worker at once: the
	// script runs on one, the garbage collector and the memory watch share
	// the other.
	workerProcs = 2
	// stopGrace is how long a worker has to end after the end of its time
	// before it is ended. The engine stops a script at its next step; a
	// built-in function that runs on does not look, and is ended with its
	// worker.
	stopGrace = time.Second
	// startTimeout bounds how long a worker takes to start and greet.
	startTimeout = 30 * time.Second
	// memoryCheckEvery is how often a worker looks at the memory it uses.
	memoryCheckEvery = 10 * time.Millisecond
)

// Limits of one message.
const (
	// MaxValueBytes bounds a message from a worker, unless its kind of job
	// has a limit of its own (see RegisterLimited): a value a script hands
	// to the server, such as the arguments of a call or a return value. The
	// server holds such a message in full; a larger one ends the worker.
	MaxValueBytes = 64 << 20
	// maxFrameToWorker bounds a message to a worker; the worker's memory
	// limit bounds it further.
	maxFrameToWorker = 1 << 30
)

// Exit codes of a worker, besides 0 and the 2 of a fatal error of the Go
// runtime.
const (
	// exitMemory: the worker passed its memory limit.
	exitMemory = 3
	// exitProtocol: the server sent what the worker cannot read, or went
	// away.
	exitProtocol = 4
	// exitNesting: the worker passed its memory limit with most of the
	// memory in stacks, from a recursion of a built-in function.
	exitNesting = 5
)

// Kinds of messages.
const (
	kindHello = "hello" // worker to server: the worker runs; data is the protocol version
	kindStart = "start" // server to worker: the job; name is its kind
	kindCall  = "call"  // worker to server: a call of the job; name is the function
	kindReply = "reply" // server to worker: the answer to the call with the same id
	kindLog   = "log"   // worker to server: a line the script logged
	kindEnd   = "end"   // worker to server: what the job ended with
	kindStop  = "stop"  // server to worker: stop the script; data is the reason
)

// frame is one message between server and worker. On the wire it is the
// length of its JSON encoding as four bytes, big endian, and that encoding.
type frame struct {
	Kind string          `json:"k"`
	ID   uint64          `json:"id,omitempty"`
	Name string          `json:"n,omitempty"`
	Data json.RawMessage `json:"d,omitempty"`
}

// startData is the data of a start message.
type startData struct {
	Version int             `json:"version"`
	Memory  int64           `json:"memory"`
	Spec    json.RawMessage `json:"spec"`
}

// endData is the data of an end message: the result of the job, or the
// error it failed with outside the script.
type endData struct {
	Result json.RawMessage `json:"result,omitempty"`
	Error  string          `json:"error,omitempty"`
}

// errFrameTooLarge is read for a message longer than the reader allows.
var errFrameTooLarge = errors.New("message too large")

// frameWriter writes messages; one message at a time.
type frameWriter struct {
	mu sync.Mutex
	w  io.Writer
}

// send writes f.
func (fw *frameWriter) send(f frame) error {
	body, err := json.Marshal(f)
	if err != nil {
		return fmt.Errorf("encode %s message: %w", f.Kind, err)
	}
	buf := make([]byte, 4+len(body))
	binary.BigEndian.PutUint32(buf, uint32(len(body))) //nolint:gosec // bounded by the limits of the reader, which reject anything longer
	copy(buf[4:], body)
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if _, err := fw.w.Write(buf); err != nil {
		return fmt.Errorf("write %s message: %w", f.Kind, err)
	}
	return nil
}

// readFrame reads one message of at most limit bytes.
func readFrame(r *bufio.Reader, limit int) (frame, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return frame{}, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if int64(n) > int64(limit) {
		return frame{}, errFrameTooLarge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return frame{}, fmt.Errorf("read message: %w", err)
	}
	var f frame
	if err := json.Unmarshal(body, &f); err != nil {
		return frame{}, fmt.Errorf("decode message: %w", err)
	}
	return f, nil
}

// memoryLimit is the memory one worker may use, in bytes.
var memoryLimit atomic.Int64

func init() { memoryLimit.Store(DefaultMemoryLimit) }

// SetMemoryLimit sets the memory one worker may use, in bytes. Call it before
// the server runs scripts.
func SetMemoryLimit(n int64) error {
	if n < minMemoryLimit {
		return fmt.Errorf("memory limit of a script run must be at least %d MB, not %d bytes", minMemoryLimit>>20, n)
	}
	memoryLimit.Store(n)
	return nil
}

// MemoryLimit returns the memory one worker may use, in bytes.
func MemoryLimit() int64 { return memoryLimit.Load() }

// Handler runs a job of one kind in a worker. spec is what the server gave
// the job; the result goes back to the server as JSON. An error stands for a
// job that could not run at all, such as a spec the handler cannot read; how
// the script ended belongs in the result.
type Handler func(w *Worker, spec json.RawMessage) (any, error)

// job is what is registered for a kind of job.
type job struct {
	handler Handler
	// maxMessage bounds a message from its worker, in bytes.
	maxMessage int
}

var (
	jobsMu sync.RWMutex
	jobs   = map[string]job{}
)

// Register makes h run the jobs of kind in a worker. Packages register their
// handlers in init, so that a worker, which is the server's own binary, has
// them before it reads its job.
func Register(kind string, h Handler) {
	RegisterLimited(kind, MaxValueBytes, h)
}

// RegisterLimited is Register for a job whose worker sends no message of more
// than maxMessage bytes: the server ends a worker that sends a longer one
// before it reads it.
func RegisterLimited(kind string, maxMessage int, h Handler) {
	jobsMu.Lock()
	defer jobsMu.Unlock()
	jobs[kind] = job{h, maxMessage}
}

// handlerFor returns the handler of kind.
func handlerFor(kind string) (Handler, bool) {
	jobsMu.RLock()
	defer jobsMu.RUnlock()
	j, ok := jobs[kind]
	return j.handler, ok
}

// maxMessageOf returns the limit of a message from a worker of kind.
func maxMessageOf(kind string) int {
	jobsMu.RLock()
	defer jobsMu.RUnlock()
	if j, ok := jobs[kind]; ok {
		return j.maxMessage
	}
	return MaxValueBytes
}

// Reasons a worker ended before its job did, the causes of an ExitError.
var (
	// ErrMemoryLimit: the worker used more memory than one run may use.
	ErrMemoryLimit = errors.New("memory limit")
	// ErrNesting: the worker's stack ran out, in a built-in function that
	// recursed into a nested value or call.
	ErrNesting = errors.New("nested too deeply")
	// ErrValueTooLarge: the worker sent a value larger than its kind of job
	// may send.
	ErrValueTooLarge = errors.New("value too large")
	// ErrStopped: the worker did not stop at the end of its time and was
	// ended.
	ErrStopped = errors.New("stopped")
	// ErrKilled: something other than the server ended the worker, on
	// Linux most likely the kernel because memory ran short.
	ErrKilled = errors.New("killed")
	// ErrCrashed: the worker ended for another reason, or broke the
	// protocol.
	ErrCrashed = errors.New("crashed")
)

// ExitError reports a worker that ended before its job did. Its text is meant
// for the caller of the run; Detail holds what the worker wrote to its
// standard error, for the server's log.
type ExitError struct {
	// Reason is one of ErrMemoryLimit, ErrNesting, ErrValueTooLarge,
	// ErrStopped, ErrKilled and ErrCrashed.
	Reason error
	// Limit is the memory limit for ErrMemoryLimit and the limit of a value
	// for ErrValueTooLarge, in bytes.
	Limit int64
	// Status is the exit status of the worker, -1 when it was ended.
	Status int
	detail string
}

// Error says what happened to the run, in words for the caller.
func (e *ExitError) Error() string {
	switch {
	case errors.Is(e.Reason, ErrMemoryLimit):
		return fmt.Sprintf("the script used more than %d MB of memory, the limit of one run on this server, and was stopped", e.Limit>>20)
	case errors.Is(e.Reason, ErrNesting):
		return "the script nested too deeply inside a built-in function, such as one that converts a deeply nested value to text, and was stopped"
	case errors.Is(e.Reason, ErrValueTooLarge):
		return fmt.Sprintf("the script handed over a value larger than %d MB, and was stopped", e.Limit>>20)
	case errors.Is(e.Reason, ErrStopped):
		return "the script did not stop at the end of its time and was ended"
	case errors.Is(e.Reason, ErrKilled):
		return "the process of the script was ended by the system, most likely because the server ran short of memory"
	}
	return fmt.Sprintf("the process of the script ended unexpectedly (exit status %d)", e.Status)
}

// Unwrap returns the reason.
func (e *ExitError) Unwrap() error { return e.Reason }

// Detail returns the end of what the worker wrote to its standard error.
func (e *ExitError) Detail() string { return e.detail }

// Limits of a value DecodeValue reads, the same a worker applies to the
// values of a script: a worker that does not apply them is refused here.
const (
	// MaxValues bounds the values in one value, objects and arrays
	// included.
	MaxValues = 1_000_000
	// MaxDepth bounds how deeply objects and arrays nest in one value.
	MaxDepth = 1000
)

// Limits of a value of a composite or unit, whose code the operator chose:
// the size of a message bounds its values, and the depth is that of
// encoding/json, which bounds the JSON a backend answers with.
const (
	MaxTrustedValues = MaxValueBytes
	MaxTrustedDepth  = 10000
)

// DecodeValue decodes data, a JSON value a worker sent, with the number types
// the engine exports: an integer that fits in an int64 as an int64, any other
// number as a float64. A value of more than MaxValues values, nested deeper
// than MaxDepth, or with a number no float64 holds is refused: the server
// reads it token by token and stops at the limit, before it holds the value.
func DecodeValue(data json.RawMessage) (any, error) {
	return DecodeValueWithin(data, MaxValues, MaxDepth)
}

// DecodeValueWithin is DecodeValue with limits of its own: at most maxValues
// values, nested at most maxDepth levels deep.
func DecodeValueWithin(data json.RawMessage, maxValues, maxDepth int) (any, error) {
	d := &valueDecoder{dec: json.NewDecoder(bytes.NewReader(data)), maxValues: maxValues, maxDepth: maxDepth}
	d.dec.UseNumber()
	v, err := d.value(0)
	if err != nil {
		return nil, err
	}
	if _, err := d.dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("decode value: more than one value")
	}
	return v, nil
}

// valueDecoder decodes one value and counts what it read.
type valueDecoder struct {
	dec       *json.Decoder
	values    int
	maxValues int
	maxDepth  int
}

// value decodes the next value at depth.
func (d *valueDecoder) value(depth int) (any, error) {
	tok, err := d.dec.Token()
	if err != nil {
		return nil, fmt.Errorf("decode value: %w", err)
	}
	return d.from(tok, depth)
}

// from decodes the value that begins with tok, at depth.
func (d *valueDecoder) from(tok json.Token, depth int) (any, error) {
	d.values++
	if d.values > d.maxValues || depth > d.maxDepth {
		return nil, fmt.Errorf("decode value: more than %d values or nested more than %d levels deep", d.maxValues, d.maxDepth)
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			out := map[string]any{}
			for d.dec.More() {
				keyTok, err := d.dec.Token()
				if err != nil {
					return nil, fmt.Errorf("decode value: %w", err)
				}
				key, ok := keyTok.(string)
				if !ok {
					return nil, errors.New("decode value: object key is not a string")
				}
				v, err := d.value(depth + 1)
				if err != nil {
					return nil, err
				}
				out[key] = v
			}
			if _, err := d.dec.Token(); err != nil {
				return nil, fmt.Errorf("decode value: %w", err)
			}
			return out, nil
		case '[':
			out := []any{}
			for d.dec.More() {
				v, err := d.value(depth + 1)
				if err != nil {
					return nil, err
				}
				out = append(out, v)
			}
			if _, err := d.dec.Token(); err != nil {
				return nil, fmt.Errorf("decode value: %w", err)
			}
			return out, nil
		}
		return nil, fmt.Errorf("decode value: unexpected %v", t)
	case json.Number:
		if i, err := t.Int64(); err == nil {
			return i, nil
		}
		f, err := t.Float64()
		if err != nil {
			return nil, fmt.Errorf("decode value: number %s has no float64 form", t)
		}
		return f, nil
	}
	return tok, nil // string, bool or nil
}

// jobSelfTest is the kind of the job SelfTest runs.
const jobSelfTest = "selftest"

func init() {
	Register(jobSelfTest, func(_ *Worker, spec json.RawMessage) (any, error) { return spec, nil })
}

// SelfTest starts one worker with a job that only answers, so that a server
// that cannot start its script processes, such as one without /proc or with
// its binary on a filesystem it may not execute from, says so at startup
// rather than at every script.
func SelfTest(ctx context.Context) error {
	got, err := Run(ctx, jobSelfTest, "ok", Host{})
	if err != nil {
		return err
	}
	if string(got) != `"ok"` {
		return fmt.Errorf("the script process answered %s", got)
	}
	return nil
}
