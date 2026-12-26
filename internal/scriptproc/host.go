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

package scriptproc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Host is the server's side of a job: it answers the job's calls and takes
// the lines its script logs.
type Host struct {
	// Call answers the call of the function name with args, the JSON the
	// worker sent. What it returns goes back to the worker as JSON; a value
	// without a JSON encoding goes back as null. The worker sent args and
	// could have sent anything: Call checks them.
	Call func(name string, args json.RawMessage) any
	// Log takes a line the script logged; nil drops the lines.
	Log func(line string)
}

// Run runs the job of kind with spec in a worker process and returns the
// result the job ended with, as JSON: Start, Serve and Close, with ctx for
// the start and the run alike.
func Run(ctx context.Context, kind string, spec any, host Host) (json.RawMessage, error) {
	p, err := Start(ctx, kind, spec)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	return p.Serve(ctx, host)
}

// Process is a worker that has its job, seen from the server.
type Process struct {
	cmd    *exec.Cmd
	out    *frameWriter
	stdin  io.Closer
	stderr *stderrBuffer
	frames chan frameOrError
	quit   chan struct{} // closed by Close
	// maxMessage bounds a message from the worker, in bytes.
	maxMessage int

	mu          sync.Mutex
	endedInTime bool // the worker was ended because it outlived its time
	ended       bool // the server ended the worker
}

// kill ends the worker and notes that the server did.
func (p *Process) kill() {
	p.mu.Lock()
	p.ended = true
	p.mu.Unlock()
	_ = p.cmd.Process.Kill()
}

// Start starts a worker, waits until it runs and hands it the job of kind
// with spec. ctx bounds the start, which takes at most startTimeout. The
// time of the job begins with Serve, so that the start of the process does
// not count against the script. Close the process when done with it.
func Start(ctx context.Context, kind string, spec any) (*Process, error) {
	p, err := start(ctx, kind, spec)
	if err != nil {
		if ctx.Err() == nil {
			slog.ErrorContext(ctx, "the script process could not be started", "job", kind, "error", err)
		}
		return nil, &StartError{cause: err}
	}
	return p, nil
}

// StartError reports a worker that could not be started. Its text says no
// more than that, for the caller of the run; the cause, for the server's
// log, can name paths and what the worker wrote. A start that ctx ended
// has ctx's error in its chain.
type StartError struct {
	cause error
}

// Error says that the script process could not be started.
func (e *StartError) Error() string { return "the script process could not be started" }

// Unwrap returns the cause.
func (e *StartError) Unwrap() error { return e.cause }

// start is Start without the wrapping of its error.
func start(ctx context.Context, kind string, spec any) (*Process, error) {
	if os.Getenv(envWorker) != "" {
		return nil, errNoWorker
	}
	specData, err := json.Marshal(spec)
	if err != nil {
		return nil, fmt.Errorf("encode the job: %w", err)
	}
	data, err := json.Marshal(startData{Version: protocolVersion, Memory: MemoryLimit(), Spec: specData})
	if err != nil {
		return nil, fmt.Errorf("encode the job: %w", err)
	}
	exe, err := selfExecutable()
	if err != nil {
		return nil, fmt.Errorf("find the binary to start the script process from: %w", err)
	}

	// Not CommandContext, which would end the process at once: Start ends
	// it when ctx is done while it starts, and Serve stops the script first
	// and the process stopGrace later.
	cmd := exec.Command(exe, workerArg) //nolint:gosec,noctx // the server's own binary; see above
	cmd.Env = workerEnv()
	// The worker needs no directory of its own; it does not run in the
	// server's. The directory exists in every image, a scratch image
	// without /tmp included.
	cmd.Dir = workerDir()
	// Wait does not wait for the copy of the worker's standard error longer
	// than this after the worker ended, should anything else hold it open.
	cmd.WaitDelay = stopGrace
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("start the script process: %w", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("start the script process: %w", err)
	}
	stderr := &stderrBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start the script process: %w", err)
	}

	p := &Process{
		cmd:    cmd,
		out:    &frameWriter{w: stdin},
		stdin:  stdin,
		stderr: stderr,
		frames: make(chan frameOrError),
		quit:   make(chan struct{}),

		maxMessage: maxMessageOf(kind),
	}
	go p.readLoop(bufio.NewReaderSize(stdout, 64<<10))

	timer := time.NewTimer(startTimeout)
	defer timer.Stop()
	var hello frameOrError
	select {
	case hello = <-p.frames:
	case <-timer.C:
		p.Close()
		return nil, errors.New("the script process did not start in time")
	case <-ctx.Done():
		p.Close()
		return nil, fmt.Errorf("start the script process: %w", ctx.Err())
	}
	var version int
	if hello.err != nil || hello.f.Kind != kindHello || json.Unmarshal(hello.f.Data, &version) != nil {
		p.Close()
		return nil, fmt.Errorf("the script process did not start: %s", firstLine(stderr.String()))
	}
	if version != protocolVersion {
		p.Close()
		return nil, fmt.Errorf("the script process speaks protocol %d, not %d; was the binary replaced?", version, protocolVersion)
	}
	if err := p.out.send(frame{Kind: kindStart, Name: kind, Data: data}); err != nil {
		p.Close()
		return nil, fmt.Errorf("start the script process: %w", err)
	}
	return p, nil
}

// frameOrError is what the reader read: a message, or why it stopped.
type frameOrError struct {
	f   frame
	err error
}

// readLoop reads the worker's messages until the worker closes its output,
// breaks the protocol, or the process is closed.
func (p *Process) readLoop(r *bufio.Reader) {
	for {
		f, err := readFrame(r, p.maxMessage)
		select {
		case p.frames <- frameOrError{f, err}:
		case <-p.quit:
			return
		}
		if err != nil {
			return
		}
	}
}

// watch stops the script when ctx is done, and ends the worker stopGrace
// later.
func (p *Process) watch(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-p.quit:
		return
	}
	// The stop message goes out on its own: a worker that does not read
	// would hold the writer, and must be ended all the same. Ending it
	// closes the pipe, which frees the writer.
	reason, _ := json.Marshal(ctx.Err().Error())
	go func() { _ = p.out.send(frame{Kind: kindStop, Data: reason}) }()
	timer := time.NewTimer(stopGrace)
	defer timer.Stop()
	select {
	case <-timer.C:
		p.mu.Lock()
		p.endedInTime = true
		p.mu.Unlock()
		p.kill()
	case <-p.quit:
	}
}

// Serve answers the calls of the job until it ends, and returns the result it
// ended with, as JSON. When ctx is done, the worker is told to stop its
// script, and ended stopGrace later if it has not ended by then.
//
// A worker that ends before its job did is an *ExitError: it passed its
// memory limit, its stack ran out, it sent a value that is too large, it was
// ended at the end of its time, or it ended for another reason. Any other
// error means that the job could not run.
func (p *Process) Serve(ctx context.Context, host Host) (json.RawMessage, error) {
	go p.watch(ctx)
	for {
		next := <-p.frames
		if next.err != nil {
			return nil, p.failure(next.err)
		}
		f := next.f
		switch f.Kind {
		case kindCall:
			reply, err := json.Marshal(host.Call(f.Name, f.Data))
			if err != nil {
				reply = []byte("null")
			}
			if err := p.out.send(frame{Kind: kindReply, ID: f.ID, Data: reply}); err != nil {
				return nil, p.failure(err)
			}
		case kindLog:
			if host.Log != nil {
				var line string
				if json.Unmarshal(f.Data, &line) == nil {
					host.Log(line)
				}
			}
		case kindEnd:
			var end endData
			if err := json.Unmarshal(f.Data, &end); err != nil {
				return nil, p.failure(err)
			}
			if end.Error != "" {
				return nil, errors.New(end.Error)
			}
			return end.Result, nil
		default:
			return nil, p.failure(fmt.Errorf("unexpected %q message", f.Kind))
		}
	}
}

// firstLine returns the first line of text.
func firstLine(text string) string {
	line, _, _ := strings.Cut(text, "\n")
	return line
}

// failure is the error of a worker whose messages stopped with err: it waits
// for the worker to end, ending it if need be, and tells why it ended.
func (p *Process) failure(err error) error {
	if errors.Is(err, errFrameTooLarge) {
		p.kill()
		_ = p.wait()
		return &ExitError{Reason: ErrValueTooLarge, Limit: int64(p.maxMessage), Status: -1}
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		// The worker broke the protocol: it is not to be trusted further.
		p.kill()
	}
	status := p.wait()
	p.mu.Lock()
	endedInTime, ended := p.endedInTime, p.ended
	p.mu.Unlock()
	exit := &ExitError{Reason: ErrCrashed, Status: status, Limit: MemoryLimit(), detail: p.stderr.String()}
	switch text := p.stderr.String(); {
	case endedInTime:
		exit.Reason = ErrStopped
	case status == exitMemory, strings.Contains(text, "out of memory"):
		exit.Reason = ErrMemoryLimit
	case status == exitNesting, strings.Contains(text, "stack overflow"), strings.Contains(text, "stack exceeds"):
		exit.Reason = ErrNesting
	case !ended && killedBySystem(p.cmd.ProcessState):
		exit.Reason = ErrKilled
	}
	return exit
}

// wait waits for the worker to end, ending it when it does not end within
// stopGrace, and returns its exit status, -1 when it was ended.
func (p *Process) wait() int {
	_ = p.stdin.Close()
	// The exit status comes from ProcessState; Wait's error adds nothing.
	done := make(chan struct{})
	go func() {
		_ = p.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(stopGrace):
		p.kill()
		<-done
	}
	return p.cmd.ProcessState.ExitCode()
}

// Close ends the worker if it still runs and releases what the process
// holds. Call it once, from the goroutine that started the process.
func (p *Process) Close() {
	close(p.quit)
	if p.cmd.ProcessState == nil {
		p.wait()
	}
}

// workerEnv is the environment of a worker: the marker and what the engine
// needs to tell the time zone and, on Windows, to load system libraries.
// Nothing else of the server's environment, credentials among it, reaches
// the worker.
func workerEnv() []string {
	env := []string{envWorker + "=1"}
	keys := []string{"TZ"}
	if runtime.GOOS == "windows" {
		keys = append(keys, "SystemRoot")
	}
	for _, k := range keys {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// stderrHead is how much of the start of a worker's standard error is kept:
// the Go runtime names the reason of a fatal error in its first lines, and
// the goroutine dump after them can be long.
const stderrHead = 4 << 10

// stderrBuffer keeps the start of what a worker writes to its standard
// error.
type stderrBuffer struct {
	mu  sync.Mutex
	buf []byte
}

// Write keeps p as far as the buffer has room.
func (b *stderrBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if room := stderrHead - len(b.buf); room > 0 {
		b.buf = append(b.buf, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// String returns what the buffer holds.
func (b *stderrBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}
