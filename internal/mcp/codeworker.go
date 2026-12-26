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

package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/DunkelCloud/ToolMesh/internal/composite"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/dop251/goja"
)

// jobCode is the kind of the job that runs an execute_code script in a
// process of its own (see scriptproc).
const jobCode = "execute_code"

func init() { scriptproc.RegisterLimited(jobCode, maxCodeMessageBytes, runCodeJob) }

const (
	// maxCallArgBytes bounds the arguments of one call of a script, in
	// bytes of their JSON: as much as the body of a tools/call may have.
	maxCallArgBytes = 10 << 20
	// maxCodeMessageBytes bounds what the process of a script sends to the
	// server at once: the arguments of a call or the return value, and what
	// goes around them. The server holds such a message in full.
	maxCodeMessageBytes = maxCallArgBytes + 1<<20
	// maxShownViolations is how many forbidden patterns of a script the
	// caller is told about.
	maxShownViolations = 20
)

// codeJob is what the process of an execute_code script gets from the
// server: the script and the members of the toolmesh object.
type codeJob struct {
	Code string `json:"code"`
	// Tools are the members that call a tool, a backend tool or a built-in
	// one, through the server.
	Tools []string `json:"tools,omitempty"`
	// Discover and Describe install toolmesh.discover and
	// toolmesh.describe.
	Discover bool `json:"discover,omitempty"`
	Describe bool `json:"describe,omitempty"`
	// Guards are the members that only say that the name is a separate MCP
	// tool (see toolDiscoverTools, toolExecuteCode).
	Guards []string `json:"guards,omitempty"`
	// ToolErrorMember sets toolmesh.ToolError to the class of the errors.
	ToolErrorMember bool `json:"toolErrorMember,omitempty"`
}

// The functions of the server an execute_code script's process calls.
const (
	codeCallScan     = "scan"     // codeScan: what the static analysis found
	codeCallTool     = "tool"     // codeToolCall: a toolmesh.<name>(...) call
	codeCallDiscover = "discover" // codeDiscover: toolmesh.discover(...)
	codeCallDescribe = "describe" // codeDescribe: toolmesh.describe(...)
)

// codeScan is the outcome of the static analysis of a script.
type codeScan struct {
	// ParseError is the parser's error for a script that does not parse.
	ParseError string                `json:"parseError,omitempty"`
	Violations []composite.Violation `json:"violations,omitempty"`
}

// codeToolCall is a toolmesh.<name>(...) call of a script: the arguments as
// JSON, or, when they were refused, the error the script gets for that.
type codeToolCall struct {
	Name    string          `json:"name"`
	Args    json.RawMessage `json:"args,omitempty"`
	Refused string          `json:"refused,omitempty"`
}

// codeDiscover is a toolmesh.discover(query, limit) call; Limit is 0 when the
// script gave none.
type codeDiscover struct {
	Query lookupText `json:"query"`
	Limit int64      `json:"limit,omitempty"`
}

// codeDescribe is a toolmesh.describe(name) call.
type codeDescribe struct {
	Name lookupText `json:"name"`
}

// lookupText is the text a script passed to discover or describe. Only the
// beginning of one that is too long goes to the server, with its length.
type lookupText struct {
	Text  string `json:"text"`
	Bytes int    `json:"bytes"`
}

// newLookupText is text for the server.
func newLookupText(text string) lookupText {
	return lookupText{Text: cutText(text, maxDiscoverQueryBytes), Bytes: len(text)}
}

// tooLong says why the server does not look for t, "" when it does.
func (t lookupText) tooLong(what string) string {
	if t.Bytes <= maxDiscoverQueryBytes && len(t.Text) <= maxDiscoverQueryBytes {
		return ""
	}
	return fmt.Sprintf("the %s has %d bytes, at most %d are allowed", what, t.Bytes, maxDiscoverQueryBytes)
}

// cutText is text cut to n bytes, with a mark that it was.
func cutText(text string, n int) string {
	if len(text) <= n {
		return text
	}
	return strings.ToValidUTF8(text[:n], "") + "…"
}

// codeReply is the server's answer to a call of an execute_code script's
// process.
type codeReply struct {
	Kind string `json:"kind"`
	// Value is what the call gives the script, for replyValue.
	Value any `json:"value,omitempty"`
	// Fields and Result are the ToolError the call throws, for replyThrow.
	Fields map[string]any `json:"fields,omitempty"`
	Result any            `json:"result,omitempty"`
	// Message is the text of the error the call throws, for replyError.
	Message string `json:"message,omitempty"`
}

// Kinds of codeReply.
const (
	replyValue     = "value"     // the call gives Value
	replyUndefined = "undefined" // the call gives undefined
	replyThrow     = "throw"     // the call throws a ToolError
	replyError     = "error"     // the call throws an error with Message
	replyStop      = "stop"      // the run is stopped, as for a hint stop
	replyRun       = "run"       // the scan: run the script
	replyRefused   = "refused"   // the scan: do not run it
)

// codeEnd is how an execute_code script ended, as its process reports it.
type codeEnd struct {
	// Refused: the server refused the script after its scan; it did not run.
	Refused bool `json:"refused,omitempty"`
	// Error is the error of a run that did not end as it should.
	Error string `json:"error,omitempty"`
	// Uncaught is the failure of a ToolError the script let pass.
	Uncaught *string `json:"uncaught,omitempty"`
	// Unawaited is the failure of a ToolError in a promise the script left
	// unhandled.
	Unawaited *string `json:"unawaited,omitempty"`
	// Return is the script's return value as JSON, absent for none.
	Return json.RawMessage `json:"return,omitempty"`
	// Console is how many lines the script logged.
	Console int `json:"console,omitempty"`
}

// errRunStopped interrupts a script the server stopped, for a hint stop or
// for more calls than a run may make. The server reports the stop itself.
var errRunStopped = errors.New("execute_code: the run was stopped")

// runCodeJob runs an execute_code script in its process: it parses and scans
// the script, which the server must not do itself, since a script can be
// written to exhaust a parser's stack, then runs it, with every toolmesh.*
// call handed to the server.
func runCodeJob(w *scriptproc.Worker, spec json.RawMessage) (any, error) {
	var job codeJob
	if err := json.Unmarshal(spec, &job); err != nil {
		return nil, fmt.Errorf("read the job: %w", err)
	}

	var scan codeScan
	violations, err := composite.ScanCode(job.Code, toolExecuteCode)
	if err != nil {
		cause := errors.Unwrap(err) // the parser's error, without the composite prefix
		if cause == nil {
			cause = err
		}
		scan.ParseError = cause.Error()
	}
	if more := len(violations) - maxShownViolations; more > 0 {
		violations = violations[:maxShownViolations]
		last := &violations[maxShownViolations-1]
		last.Message += fmt.Sprintf(" (and %d more)", more)
	}
	scan.Violations = violations
	scan.ParseError = cutText(scan.ParseError, maxScriptErrorBytes)
	if reply, err := callServer(w, codeCallScan, scan); err != nil {
		return nil, err
	} else if reply.Kind != replyRun {
		return codeEnd{Refused: true}, nil
	}

	return runCodeScript(w, &job)
}

// runCodeScript runs the script of job.
func runCodeScript(w *scriptproc.Worker, job *codeJob) (end codeEnd, err error) {
	defer func() { end.Error = cutText(end.Error, maxScriptErrorBytes) }()
	ctx := w.Context()
	rt := goja.New()
	// Cap JS call-stack depth so unbounded recursion throws a catchable
	// RangeError instead of growing the runtime stack.
	rt.SetMaxCallStackSize(maxJSCallStackDepth)
	composite.LockdownRuntime(rt)
	composite.InstallTextCodecs(rt)
	// What argument and return values are read with, taken before the
	// script runs: the script can change the intrinsics.
	sandbox := newScriptSandbox(rt)

	// The server stops the script at the end of its time: the interrupt
	// carries the reason, which the run's error names.
	w.OnStop(func(reason string) { rt.Interrupt(errors.New("execute_code: " + reason)) })

	// console.log takes the text of its arguments, as it always did; the
	// response of a run reports only how many lines there were, so the
	// lines stay here.
	consoleLines := 0
	defer func() { end.Console = consoleLines }()
	consoleObj := rt.NewObject()
	_ = consoleObj.Set("log", func(call goja.FunctionCall) goja.Value {
		for _, arg := range call.Arguments {
			_ = arg.String()
		}
		consoleLines++
		return goja.Undefined()
	})
	if err := rt.Set("console", consoleObj); err != nil {
		return codeEnd{}, fmt.Errorf("set console: %w", err)
	}

	newToolError := composite.ToolErrorsFromFields(rt)
	// thrown are the ToolErrors this run threw, each with its text as the
	// gateway wrote it: once a script has caught the error object, what
	// that object says is in the script's hands.
	var thrown []thrownError
	// unhandled are the promises that are rejected while nothing handles
	// the rejection. A failed call inside a promise the script never awaits
	// (items.forEach(async ...)) ends up here and stays: the script runs to
	// its end without the failure and without the data.
	unhandled := map[*goja.Promise]struct{}{}
	rt.SetPromiseRejectionTracker(func(p *goja.Promise, op goja.PromiseRejectionOperation) {
		if op == goja.PromiseRejectionReject {
			unhandled[p] = struct{}{}
			return
		}
		delete(unhandled, p)
	})
	// stopped: the server stopped the run, for a hint stop or for more
	// calls than a run may make. The interrupt that carries the stop takes
	// effect at the next step of the script; when goja itself called the
	// function that stopped the run, as a promise reaction, as a getter of
	// the return value or of another call's arguments, there may be none:
	// the run looks here as well, and makes no further call.
	stopped := false

	// answer gives the script what the server answered to one of its calls.
	answer := func(reply codeReply) goja.Value {
		switch reply.Kind {
		case replyValue:
			return sandboxValue(rt, reply.Value)
		case replyThrow:
			var result goja.Value
			if reply.Result != nil {
				result = sandboxValue(rt, reply.Result)
			}
			obj := newToolError(reply.Fields, result)
			text, _ := reply.Fields[toolerr.FieldMessage].(string)
			thrown = append(thrown, thrownError{obj: obj, text: toolerr.Name + ": " + text})
			panic(obj)
		case replyError:
			panic(rt.NewGoError(errors.New(reply.Message)))
		case replyStop:
			// An interrupt, not an exception: a script cannot catch it.
			stopped = true
			rt.Interrupt(errRunStopped)
		}
		return goja.Undefined()
	}
	// ask calls the server and answers the script.
	ask := func(name string, args any) goja.Value {
		reply, err := callServer(w, name, args)
		if err != nil {
			panic(rt.NewGoError(err))
		}
		return answer(reply)
	}

	tmObj := rt.NewObject()
	// The class of the errors, also under the name the TypeScript
	// declarations give it, for a script that tests
	// e instanceof toolmesh.ToolError.
	if job.ToolErrorMember {
		if class := rt.Get(toolerr.Name); class != nil {
			_ = tmObj.Set(toolerr.Name, class)
		}
	}
	for _, name := range job.Tools {
		sn := name // capture for closure
		_ = tmObj.Set(sn, func(call goja.FunctionCall) goja.Value {
			if stopped {
				return goja.Undefined()
			}
			req := codeToolCall{Name: sn}
			// The arguments as JSON values: the gate, the backend and the
			// audit trail see the same arguments.
			args, err := scriptArgs(ctx, sandbox, call)
			if err != nil {
				req.Refused = argumentRefused(sn, err).Error()
			} else if req.Args, err = json.Marshal(args); err != nil {
				req.Refused = argumentRefused(sn, err).Error()
			} else if n := len(req.Args); n > maxCallArgBytes {
				req.Args = nil
				req.Refused = fmt.Sprintf("toolmesh.%s: the arguments have %d bytes as JSON, at most %d MB are allowed; the call was not made", sn, n, maxCallArgBytes>>20)
			}
			// A getter of the arguments may have been the refused call.
			if stopped {
				return goja.Undefined()
			}
			return ask(codeCallTool, req)
		})
	}

	// In-sandbox discovery helpers, answered by the server from the run's
	// tool set; they do not count toward the calls of a run.
	if job.Discover {
		_ = tmObj.Set(sandboxDiscoverFn, func(call goja.FunctionCall) goja.Value {
			req := codeDiscover{Query: newLookupText(call.Argument(0).String())}
			if len(call.Arguments) > 1 {
				req.Limit = call.Argument(1).ToInteger()
			}
			return ask(codeCallDiscover, req)
		})
	}
	if job.Describe {
		_ = tmObj.Set(sandboxDescribeFn, func(call goja.FunctionCall) goja.Value {
			return ask(codeCallDescribe, codeDescribe{Name: newLookupText(call.Argument(0).String())})
		})
	}

	// Guard against the common LLM mistake of invoking discover_tools or
	// execute_code from inside the JS sandbox. Both are top-level MCP tools,
	// not toolmesh.* members; the descriptions say "call discover_tools
	// first", which is sometimes misread as "call toolmesh.discover_tools()
	// in the code". Without this guard, the JS engine raises a generic
	// "Object has no member 'discover_tools'" TypeError that does not point
	// the caller at the right fix.
	for _, name := range job.Guards {
		guardName := name
		_ = tmObj.Set(guardName, func(_ goja.FunctionCall) goja.Value {
			panic(rt.NewGoError(fmt.Errorf(
				"toolmesh.%s is not a backend tool — %s is a separate MCP tool. "+
					"For in-sandbox discovery use toolmesh.discover(\"<free text>\") and "+
					"toolmesh.describe(\"<tool_name>\") instead",
				guardName, guardName,
			)))
		})
	}

	if err := rt.Set("toolmesh", tmObj); err != nil {
		return codeEnd{}, fmt.Errorf("set toolmesh: %w", err)
	}

	// Wrap code in a strict async IIFE so `await` works on toolmesh.* calls;
	// the static analysis parsed the same text.
	val, err := composite.RunString(rt, composite.WrapScript(job.Code))
	if err != nil {
		if interrupt, ok := composite.Interrupted(err); ok {
			return codeEnd{Error: interruptedRun(interrupt).Error()}, nil
		}
		return codeEnd{Error: fmt.Errorf("execute_code: %w", composite.ThrownError(err)).Error()}, nil
	}
	if stopped {
		return codeEnd{Error: errRunStopped.Error()}, nil
	}

	// The script let a failed call's ToolError pass. The error is known by
	// its identity and reported with the gateway's own text: the object is
	// in the script's hands and is not read again.
	if failure, ok := rejectionOf(val, thrown); ok {
		return codeEnd{Uncaught: &failure}, nil
	}

	settled, err := composite.SettledValue(val)
	if err != nil {
		return codeEnd{Error: fmt.Errorf("execute_code: %w", err).Error()}, nil
	}
	// The return value as JSON. One without a JSON form, such as NaN, ends
	// the run with an error that names the path to it.
	retVal, err := scriptReturn(ctx, sandbox, settled)
	if err == nil && stopped {
		err = errRunStopped
	}
	if err != nil {
		return codeEnd{Error: err.Error()}, nil
	}
	if retVal != nil {
		if end.Return, err = json.Marshal(retVal); err != nil {
			return codeEnd{Error: fmt.Sprintf("execute_code: return value: %v", err)}, nil
		}
		if len(end.Return) > maxRunResultBytes {
			return codeEnd{Error: fmt.Sprintf("execute_code: the return value has %d bytes as JSON, at most %d MB are allowed: return only what you need", len(end.Return), maxRunResultBytes>>20)}, nil
		}
	}

	// The script ran to its end, but a failed call ended in a promise whose
	// rejection nothing handles: the script neither saw the failure nor got
	// the data.
	if failure, ok := unawaitedOf(unhandled, thrown); ok {
		end.Unawaited = &failure
	}
	return end, nil
}

// callServer calls the server's function name with args and reads its
// answer.
func callServer(w *scriptproc.Worker, name string, args any) (codeReply, error) {
	data, err := w.Call(name, args)
	if err != nil {
		return codeReply{}, fmt.Errorf("execute_code: %w", err)
	}
	var reply codeReply
	if err := json.Unmarshal(data, &reply); err != nil {
		return codeReply{}, fmt.Errorf("execute_code: read the answer to %s: %w", name, err)
	}
	return reply, nil
}
