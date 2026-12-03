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
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"sync"
	"sync/atomic"
	"time"
)

// RunWorkerIfAsked runs the job of a worker and exits, when the process was
// started as one; otherwise it returns at once. main calls it first, before
// it reads any configuration, and so does the TestMain of every package whose
// tests run scripts: the test binary is the worker of its own tests.
func RunWorkerIfAsked() {
	if os.Getenv(envWorker) == "" {
		return
	}
	os.Exit(serveWorker(os.Stdin, os.Stdout))
}

// Worker is the side of a job that runs in the worker process: the handler
// makes its calls to the server through it, and learns from it when the
// server stops the script.
type Worker struct {
	out     *frameWriter
	in      *bufio.Reader
	nextID  atomic.Uint64
	replies chan frame

	// ctx is done when the server stops the script.
	ctx *stopContext

	stopMu  sync.Mutex
	onStop  func(reason string)
	stopped bool
	reason  string
}

// Context returns a context that is done when the server stops the script.
// Its error is context.DeadlineExceeded when the server stopped the script
// at the end of its time, and context.Canceled when it stopped it for
// another reason.
func (w *Worker) Context() context.Context { return w.ctx }

// OnStop sets the function that stops the script, such as the interrupt of
// its runtime. It is called with the reason the server gave, from another
// goroutine; when the server stopped the script before OnStop was called,
// it is called at once.
func (w *Worker) OnStop(stop func(reason string)) {
	w.stopMu.Lock()
	w.onStop = stop
	stopped, reason := w.stopped, w.reason
	w.stopMu.Unlock()
	if stopped && stop != nil {
		stop(reason)
	}
}

// stop stops the script for reason.
func (w *Worker) stop(reason string) {
	w.stopMu.Lock()
	if w.stopped {
		w.stopMu.Unlock()
		return
	}
	w.stopped, w.reason = true, reason
	stop := w.onStop
	w.stopMu.Unlock()
	w.ctx.end(reason)
	if stop != nil {
		stop(reason)
	}
}

// Call calls the function name of the server with args and returns its
// answer as JSON. The job makes one call at a time. The worker exits when
// the server is gone: no answer would come.
func (w *Worker) Call(name string, args any) (json.RawMessage, error) {
	data, err := json.Marshal(args)
	if err != nil {
		return nil, fmt.Errorf("encode arguments of %s: %w", name, err)
	}
	id := w.nextID.Add(1)
	if err := w.out.send(frame{Kind: kindCall, ID: id, Name: name, Data: data}); err != nil {
		os.Exit(exitProtocol)
	}
	reply := <-w.replies
	if reply.ID != id {
		return nil, fmt.Errorf("answer %d to call %d", reply.ID, id)
	}
	return reply.Data, nil
}

// Log hands a line the script logged to the server.
func (w *Worker) Log(line string) {
	data, err := json.Marshal(line)
	if err != nil {
		return
	}
	if err := w.out.send(frame{Kind: kindLog, Data: data}); err != nil {
		os.Exit(exitProtocol)
	}
}

// readLoop takes the server's messages: answers to calls and the stop. The
// worker exits when the server goes away.
func (w *Worker) readLoop() {
	for {
		f, err := readFrame(w.in, maxFrameToWorker)
		if err != nil {
			os.Exit(exitProtocol)
		}
		switch f.Kind {
		case kindReply:
			w.replies <- f
		case kindStop:
			var reason string
			_ = json.Unmarshal(f.Data, &reason)
			w.stop(reason)
		}
	}
}

// serveWorker runs the worker's one job, reading from in and writing to out,
// and returns the exit code.
func serveWorker(in io.Reader, out io.Writer) int {
	runtime.GOMAXPROCS(workerProcs)
	debug.SetMaxStack(workerMaxStack)
	raiseOOMScore()

	w := &Worker{
		out:     &frameWriter{w: out},
		in:      bufio.NewReaderSize(in, 64<<10),
		replies: make(chan frame, 1),
		ctx:     &stopContext{done: make(chan struct{})},
	}

	hello, _ := json.Marshal(protocolVersion)
	if err := w.out.send(frame{Kind: kindHello, Data: hello}); err != nil {
		return exitProtocol
	}
	f, err := readFrame(w.in, maxFrameToWorker)
	if err != nil || f.Kind != kindStart {
		return exitProtocol
	}
	var start startData
	if err := json.Unmarshal(f.Data, &start); err != nil || start.Version != protocolVersion {
		return exitProtocol
	}
	limit := start.Memory
	if limit <= 0 {
		limit = DefaultMemoryLimit
	}
	// The collector works harder as the worker nears its limit, so that
	// garbage does not count against the script; what it still holds past
	// the limit ends the worker.
	debug.SetMemoryLimit(limit / 8 * 7)
	go watchMemory(limit)

	go w.readLoop()
	end := runJob(w, f.Name, start.Spec)
	data, err := json.Marshal(end)
	if err != nil {
		data, _ = json.Marshal(endData{Error: fmt.Sprintf("encode result: %v", err)})
	}
	if err := w.out.send(frame{Kind: kindEnd, Data: data}); err != nil {
		return exitProtocol
	}
	return 0
}

// runJob runs the handler of kind and returns what the worker ends with. A
// panic that is not the script's is a failure of the job, with its text and
// stack in the worker's standard error for the server's log.
func runJob(w *Worker, kind string, spec json.RawMessage) (end endData) {
	h, ok := handlerFor(kind)
	if !ok {
		return endData{Error: fmt.Sprintf("no handler for jobs of kind %q", kind)}
	}
	defer func() {
		if p := recover(); p != nil {
			fmt.Fprintf(os.Stderr, "scriptproc: job %s panicked: %v\n%s", kind, p, debug.Stack())
			end = endData{Error: "the job failed in the process of the script"}
		}
	}()
	result, err := h(w, spec)
	if err != nil {
		return endData{Error: err.Error()}
	}
	data, err := json.Marshal(result)
	if err != nil {
		return endData{Error: fmt.Sprintf("encode result: %v", err)}
	}
	return endData{Result: data}
}

// watchMemory ends the worker once it uses more than limit bytes: the memory
// the Go runtime holds from the system, stacks included, less what it has
// handed back. When stacks hold most of it, a built-in function recursed
// too deeply before the stack bound was reached, and the worker says so.
func watchMemory(limit int64) {
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/stacks:bytes"},
		{Name: "/memory/classes/os-stacks:bytes"},
	}
	for {
		metrics.Read(samples)
		used := int64(samples[0].Value.Uint64() - samples[1].Value.Uint64()) //nolint:gosec // bounded by the address space
		if used > limit {
			stacks := int64(samples[2].Value.Uint64() + samples[3].Value.Uint64()) //nolint:gosec // bounded by the address space
			if 2*stacks > used {
				fmt.Fprintf(os.Stderr, "scriptproc: memory limit of %d bytes passed, %d of %d bytes in stacks\n", limit, stacks, used)
				os.Exit(exitNesting)
			}
			fmt.Fprintf(os.Stderr, "scriptproc: memory limit of %d bytes passed (%d bytes in use)\n", limit, used)
			os.Exit(exitMemory)
		}
		time.Sleep(memoryCheckEvery)
	}
}

// stopContext is the context of a job: done when the server stops the
// script, with the error the server's context ended with.
type stopContext struct {
	done chan struct{}
	mu   sync.Mutex
	err  error
}

// end ends the context for the reason the server gave.
func (c *stopContext) end(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return
	}
	c.err = context.Canceled
	if reason == context.DeadlineExceeded.Error() {
		c.err = context.DeadlineExceeded
	}
	close(c.done)
}

// Deadline reports no deadline: the server holds the deadline of a job.
func (c *stopContext) Deadline() (time.Time, bool) { return time.Time{}, false }

// Done is closed when the server stops the script.
func (c *stopContext) Done() <-chan struct{} { return c.done }

// Err returns why the server stopped the script, nil before it did.
func (c *stopContext) Err() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// Value returns nil: a job's context carries no values.
func (c *stopContext) Value(any) any { return nil }

// errNoWorker is returned when a worker tries to start a worker.
var errNoWorker = errors.New("a script process cannot start another one")
