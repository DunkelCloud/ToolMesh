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

package composite

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/urlredact"
	"github.com/dop251/goja"
)

// MaxAPICalls is the maximum number of api.* calls allowed in a single composite execution.
const MaxAPICalls = 50

// Result holds the output of a composite execution.
type Result struct {
	Value         any          `json:"value"`
	ConsoleOutput []string     `json:"console_output,omitempty"`
	AuditEvents   []AuditEvent `json:"audit_events,omitempty"`
}

// timeNow and timeSince are variables to allow test overrides.
var (
	timeNow   = time.Now
	timeSince = time.Since
)

// Execute runs a composite tool in a sandboxed goja runtime, in a process of
// its own (see scriptproc): a script that passes the memory limit of a run,
// nests too deeply in a built-in function or does not stop at the end of its
// time ends that process, not the server. The executor function runs the
// api.* calls to primitive tools, here in the server; the process only gets
// their results.
func Execute(
	ctx context.Context,
	comp *dadl.CompositeDef,
	compositeName string,
	toolNames []string,
	executor ToolExecutor,
	params map[string]any,
) (*Result, error) {
	if comp == nil {
		return nil, fmt.Errorf("composite %s: definition is nil", compositeName)
	}

	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("composite %s: parameters have no JSON form: %w", compositeName, err)
	}

	job := compositeJob{Name: compositeName, Code: comp.Code, Tools: toolNames, Params: paramsJSON}
	proc, err := scriptproc.Start(ctx, jobComposite, job)
	if err != nil {
		if ctx.Err() != nil {
			return &Result{}, fmt.Errorf("composite %s: interrupted: %w", compositeName, fmt.Errorf("composite %s: %w", compositeName, ctx.Err()))
		}
		return &Result{}, fmt.Errorf("composite %s: %w", compositeName, err)
	}
	defer proc.Close()

	// The composite's time begins once its process runs.
	ctx, cancel := context.WithTimeout(ctx, comp.CompositeTimeout())
	defer cancel()

	host := &compositeHost{
		ctx:      ctx,
		name:     compositeName,
		tools:    make(map[string]bool, len(toolNames)),
		executor: executor,
	}
	for _, tn := range toolNames {
		host.tools[tn] = true
	}
	raw, err := proc.Serve(ctx, scriptproc.Host{
		Call: host.answer,
		Log:  host.log,
	})
	host.closeConsole()
	partial := &Result{ConsoleOutput: host.console, AuditEvents: host.events}
	if err != nil {
		if errors.Is(err, scriptproc.ErrStopped) && ctx.Err() != nil {
			// The script ran on in a built-in function past the end of its
			// time: it ends as a composite interrupted at its deadline.
			return partial, fmt.Errorf("composite %s: interrupted: %w", compositeName, fmt.Errorf("composite %s: %w", compositeName, ctx.Err()))
		}
		return partial, fmt.Errorf("composite %s: %w", compositeName, err)
	}

	var end compositeEnd
	if err := json.Unmarshal(raw, &end); err != nil {
		return partial, fmt.Errorf("composite %s: read how the script ended: %w", compositeName, err)
	}
	if end.Error != "" {
		failure := errors.New(end.Error)
		if end.Interrupted && ctx.Err() != nil {
			// The run was interrupted at its deadline: the error keeps the
			// deadline in its chain, so a caller tells the timeout from
			// any other failure.
			failure = &interruptError{text: end.Error, cause: ctx.Err()}
		}
		return partial, fmt.Errorf("composite %s: %w", compositeName, failure)
	}

	result := &Result{ConsoleOutput: host.console, AuditEvents: host.events}
	switch {
	case len(end.Value) > 0:
		if result.Value, err = scriptproc.DecodeValueWithin(end.Value, scriptproc.MaxTrustedValues, scriptproc.MaxTrustedDepth); err != nil {
			return partial, fmt.Errorf("composite %s: read the result: %w", compositeName, err)
		}
	case end.Text != "":
		result.Value = end.Text
	}
	return result, nil
}

// compositeHost is the server's side of one composite run: it runs the
// api.* calls of the script's process and keeps the audit events and the
// console lines. The process could send anything, should the script have
// found a flaw in the engine: every call is checked here.
type compositeHost struct {
	ctx      context.Context
	name     string
	tools    map[string]bool
	executor ToolExecutor

	calls   int
	events  []AuditEvent
	console []string
	// consoleBytes counts the bytes of the console lines kept, dropped the
	// lines past the limits.
	consoleBytes int
	dropped      int
}

// Limits of what a composite's console output keeps.
const (
	maxConsoleLines = 1000
	maxConsoleBytes = 1 << 20
)

// log keeps a line the script logged, as long as the console output stays
// within its limits; the lines after that are counted.
func (h *compositeHost) log(line string) {
	if h.dropped > 0 || len(h.console) >= maxConsoleLines || h.consoleBytes+len(line) > maxConsoleBytes {
		h.dropped++
		return
	}
	h.console = append(h.console, line)
	h.consoleBytes += len(line)
}

// closeConsole notes the lines that were not kept.
func (h *compositeHost) closeConsole() {
	if h.dropped > 0 {
		h.console = append(h.console, fmt.Sprintf("... %d more lines not kept: the console output of a composite is limited to %d lines and %d KB", h.dropped, maxConsoleLines, maxConsoleBytes>>10))
	}
}

// answer answers the call name of the script's process.
func (h *compositeHost) answer(name string, args json.RawMessage) any {
	if name != compositeCallAPI {
		return compositeReply{Message: fmt.Sprintf("composite %s: no such call: %s", h.name, name)}
	}
	var call compositeAPICall
	if err := json.Unmarshal(args, &call); err != nil || !h.tools[call.Tool] {
		return compositeReply{Message: fmt.Sprintf("composite %s: no such api call", h.name)}
	}

	h.calls++
	if h.calls > MaxAPICalls {
		return compositeReply{Message: fmt.Sprintf("composite %s: exceeded maximum %d api calls", h.name, MaxAPICalls)}
	}
	if err := h.ctx.Err(); err != nil {
		return compositeReply{Message: fmt.Sprintf("composite %s: %v", h.name, err)}
	}
	toolParams := map[string]any{}
	if len(call.Params) > 0 {
		v, err := scriptproc.DecodeValueWithin(call.Params, scriptproc.MaxTrustedValues, scriptproc.MaxTrustedDepth)
		m, ok := v.(map[string]any)
		if err != nil || !ok {
			return compositeReply{Message: fmt.Sprintf("composite %s: api.%s: the arguments could not be read", h.name, call.Tool)}
		}
		toolParams = m
	}

	start := timeNow()
	result, err := h.executor(h.ctx, call.Tool, toolParams)
	event := AuditEvent{
		ParentTool: h.name,
		ChildTool:  call.Tool,
		LatencyMs:  timeSince(start).Milliseconds(),
	}
	if err != nil {
		// The events travel in the metadata of the composite's result. A
		// URL in the error text loses its query there, as it does in the
		// result's text.
		event.Error = urlredact.Text(err.Error())
	}
	h.events = append(h.events, event)

	if err != nil {
		te := toolerr.From(err)
		te.Message = fmt.Sprintf("composite %s: api.%s failed: %s", h.name, call.Tool, err)
		if te.Tool == "" {
			te.Tool = call.Tool
		}
		return compositeReply{Failure: te.Fields()}
	}
	return compositeReply{Value: result}
}

// interruptError is the error of a composite interrupted at its deadline: the
// text the script's process reported, with the deadline as its cause.
type interruptError struct {
	text  string
	cause error
}

// Error returns the text.
func (e *interruptError) Error() string { return e.text }

// Unwrap returns the deadline.
func (e *interruptError) Unwrap() error { return e.cause }

// ResolvePromise extracts the resolved value from a goja Promise.
// goja processes its microtask queue before returning from RunString,
// so the Promise should already be fulfilled or rejected. The export runs
// the getters of the value, outside the script: what one throws, an error
// goja raises itself while one runs, such as a TypeError, and an interrupt
// or a call stack grown too deep, which goja hands over as a panic there,
// is an error. Any other panic is not the script's (see raisedByGoja).
func ResolvePromise(val goja.Value) (out any, err error) {
	result, err := SettledValue(val)
	if result == nil || err != nil {
		return nil, err
	}
	defer func() {
		switch stop := recover().(type) {
		case nil:
		case *goja.InterruptedError:
			out, err = nil, interrupted(stop)
		default:
			if !raisedByGoja(stop) {
				panic(stop)
			}
			out, err = nil, fmt.Errorf("return value: %w", ThrownError(stop))
		}
	}()
	return result.Export(), nil
}

// promiseType is the Go type goja exports a Promise as.
var promiseType = reflect.TypeFor[*goja.Promise]()

// SettledValue is ResolvePromise without the export: the script value the
// Promise val was fulfilled with, or val itself when it is no Promise; nil
// for undefined and null.
func SettledValue(val goja.Value) (goja.Value, error) {
	if val == nil || goja.IsUndefined(val) || goja.IsNull(val) {
		return nil, nil
	}

	promise, ok := PromiseOf(val)
	if !ok {
		return val, nil
	}

	switch promise.State() {
	case goja.PromiseStateFulfilled:
		result := promise.Result()
		if result == nil || goja.IsUndefined(result) || goja.IsNull(result) {
			return nil, nil
		}
		return result, nil
	case goja.PromiseStateRejected:
		result := promise.Result()
		if result == nil {
			return nil, fmt.Errorf("promise rejected with nil")
		}
		return nil, fmt.Errorf("promise rejected: %w", ThrownError(result))
	default:
		return nil, fmt.Errorf("promise still pending after execution")
	}
}

// PromiseOf returns val as the Promise it is, if it is one. It asks for the
// type first: exporting any other object would export everything it holds,
// and run its getters.
func PromiseOf(val goja.Value) (*goja.Promise, bool) {
	obj, ok := val.(*goja.Object)
	if !ok || obj.ExportType() != promiseType {
		return nil, false
	}
	promise, ok := obj.Export().(*goja.Promise)
	return promise, ok
}

// interrupted is the error for an interrupt. Its reason stays in the chain
// when it is an error, as the end of a run's time is: a caller tells a
// deadline that passed from any other failure by it.
func interrupted(stop *goja.InterruptedError) error {
	if cause, ok := stop.Value().(error); ok {
		return fmt.Errorf("interrupted: %w", cause)
	}
	return fmt.Errorf("interrupted: %s", stop.Value())
}

// noTextForm is the text of a thrown value whose text cannot be taken.
const noTextForm = "a thrown value without a text form"

// ThrownError is what a script threw, a goja Exception or the value itself,
// as an error with its text, taken here once. goja takes the text of an
// object with its toString or valueOf, which run outside the script when Go
// asks: what they throw, an error goja raises itself, as for an object that
// has neither, and a call stack grown too deep come as a panic there, and
// the error then says that the value has no text. An interrupt while they
// run is the error instead. Any other panic, such as a runtime error of Go
// code they called, is not the script's and goes on (see raisedByGoja). An
// error that is not goja's is returned as it is: it is tied to no script,
// and when it is the error RunString made of a panic, its text is taken
// already and its chain holds the reason of an interrupt.
func ThrownError(thrown any) (err error) {
	defer func() {
		switch stop := recover().(type) {
		case nil:
		case *goja.InterruptedError:
			err = interrupted(stop)
		default:
			if !raisedByGoja(stop) {
				panic(stop)
			}
			err = errors.New(noTextForm)
		}
	}()
	switch x := thrown.(type) {
	case *goja.StackOverflowError:
		// goja gives it the place of the call and no text.
		return errors.New("stack overflow" + x.Error())
	case goja.Value:
		return errors.New(x.String())
	case error:
		if !raisedByGoja(x) {
			return x
		}
		return errors.New(x.Error())
	default:
		return fmt.Errorf("%v", x)
	}
}

// gojaPackage is the import path of goja.
var gojaPackage = reflect.TypeFor[goja.Exception]().PkgPath()

// raisedByGoja reports whether stop, recovered from a panic while goja ran
// script code for Go, is what goja raises for a script: an exception, a
// value the script threw, a call stack grown too deep, or an error of goja's
// own such as a TypeError, which it may raise as a value of an unexported
// type when Go asks it for a conversion. Anything else, such as a runtime
// error of Go code the script called, is a bug and not the script's.
func raisedByGoja(stop any) bool {
	t := reflect.TypeOf(stop)
	if t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t != nil && t.PkgPath() == gojaPackage
}

// Interrupted returns the interrupt a run of goja ended with, if err, as
// RunString returned it, is one. goja returns an interrupt as it is.
// errors.As is no way to find it: it would also unwrap an exception, and
// goja runs script code for that, outside the run, as it looks for a
// GoError on the prototype chain of the thrown value, which a Proxy answers
// with its getPrototypeOf trap.
func Interrupted(err error) (*goja.InterruptedError, bool) {
	interrupt, ok := err.(*goja.InterruptedError) //nolint:errorlint // see above: the chain must not be walked
	return interrupt, ok
}
