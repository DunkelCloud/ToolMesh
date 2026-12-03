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

// Tests of code of a script that runs where goja has no guard around it.
// After a script has ended, the gateway reads the value it ended with or
// the error it ended on, and reading runs code of the script once more:
// its getters, and the toString of a thrown value. goja also calls
// functions of the script while it works off the jobs of a run. That code
// can throw, call tools or never return. The run must fail with an error
// then; goja raises such a failure as a panic, which ended the process when
// the call was streamed.

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
)

// Parts of the errors of a run whose end value cannot be read.
const (
	evNotReadable = "execute_code: the script ended with a value that could not be read: "
	evNoText      = "execute_code: an exception whose text could not be read"
	evDeadline    = "execute_code: interrupted: execute_code: context deadline exceeded"
	// evLeaveWrapper ends the function a script is wrapped in, so that what
	// follows runs outside of it, and evEnterWrapper opens one for the rest
	// of the wrapper.
	evLeaveWrapper = `})(); `
	evEnterWrapper = ` (function(){`
	evCallLimit    = "execute_code: interrupted: exceeded maximum 50 tool calls"
)

func TestCodeRunner_EndValueThatCannotBeRead(t *testing.T) {
	cases := []struct {
		name string
		code string
		want string
	}{
		{
			name: "getter of the returned object throws",
			code: `return {get x() { throw new Error("boom") }};`,
			want: evNotReadable + "Error: boom",
		},
		{
			name: "getter in a nested value throws",
			code: `return {a: [{get x() { throw new Error("deep") }}]};`,
			want: evNotReadable + "Error: deep",
		},
		{
			name: "getter throws a ToolError of the script's own",
			code: `return {get x() { throw new ToolError("mine") }};`,
			want: evNotReadable + "Error: mine",
		},
		{
			name: "throw of an object without prototype",
			code: `throw Object.create(null);`,
			want: evNotReadable + "TypeError",
		},
		{
			name: "rejection with an object without prototype",
			code: `return Promise.reject(Object.create(null));`,
			want: evNotReadable + "TypeError",
		},
		{
			name: "throw of a value whose toString throws",
			code: `throw {toString() { throw new Error("nested") }};`,
			want: evNotReadable + "Error: nested",
		},
		{
			name: "getter that does not return",
			code: `return {get x() { for (;;) {} }};`,
			want: evDeadline,
		},
		{
			name: "toString that does not return",
			code: `throw {toString() { for (;;) {} }};`,
			want: evDeadline,
		},
		{
			name: "outside the wrapper: object with a getter that throws",
			code: evLeaveWrapper + `(function(){ return {get x() { throw new Error("top") }};`,
			want: evNotReadable + "Error: top",
		},
		{
			name: "outside the wrapper: throw of an object without prototype",
			code: evLeaveWrapper + `throw Object.create(null);` + evEnterWrapper,
			want: evNoText,
		},
		{
			name: "outside the wrapper: throw of a value whose toString throws",
			code: evLeaveWrapper + `throw {toString() { throw new Error("nested") }};` + evEnterWrapper,
			want: evNoText,
		},
		{
			name: "outside the wrapper: toString that does not return",
			code: evLeaveWrapper + `throw {toString() { for (;;) {} }};` + evEnterWrapper,
			want: evDeadline,
		},
		{
			// goja finds the next error in a chain by reading the property
			// value of a thrown error of its own kind.
			name: "outside the wrapper: error whose value is a getter that throws",
			code: evLeaveWrapper + `let e; try { toolmesh.describe("nope") } catch (x) { e = x }
				Object.defineProperty(e, "value", {get() { throw new Error("read by the gateway") }}); throw e;` + evEnterWrapper,
			want: "execute_code: GoError: toolmesh.describe: unknown tool",
		},
		{
			name: "outside the wrapper: error whose value is a getter that does not return",
			code: evLeaveWrapper + `let e; try { toolmesh.describe("nope") } catch (x) { e = x }
				Object.defineProperty(e, "value", {get() { for (;;) {} }}); throw e;` + evEnterWrapper,
			want: "execute_code: GoError: toolmesh.describe: unknown tool",
		},
		{
			// goja settles a promise through functions the script can
			// supply, and calls them outside of its guard.
			name: "promise settled by a function of the script that throws",
			code: `class P extends Promise { static get [Symbol.species]() {
					return function(executor) { executor(() => { throw new Error("settled") }, () => {}) } } }
				P.resolve(1).then(x => x); return 1;`,
			want: "execute_code: Error: settled",
		},
		{
			name: "getter that makes more calls than a run may make",
			code: `return {get x() { for (let i = 0; i < 60; i++) { toolmesh.test_foo({}); } return 1; }};`,
			want: evCallLimit,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := newTestCodeRunner(t, &codeRunnerTestBackend{})
			ctx, cancel := context.WithTimeout(testCtx(), 300*time.Millisecond)
			defer cancel()

			_, err := runner.ExecuteWithOptions(ctx, tc.code, ExecuteOptions{})
			if err == nil {
				t.Fatal("the run did not fail")
			}
			if !strings.HasPrefix(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to start with %q", err, tc.want)
			}
		})
	}
}

// TestCodeRunner_CallInAGetterIsListed: a tool call a getter makes while
// the gateway reads the returned value is a call of the run like any other.
func TestCodeRunner_CallInAGetterIsListed(t *testing.T) {
	mb := &codeRunnerTestBackend{}
	runner := newTestCodeRunner(t, mb)

	result, err := runner.ExecuteWithOptions(testCtx(), `return {get x() { toolmesh.test_bar({}); return 1; }};`, ExecuteOptions{})
	if err != nil {
		t.Fatalf("ExecuteWithOptions: %v", err)
	}
	if len(mb.calls) != 1 || mb.calls[0].ToolName != testToolBar {
		t.Fatalf("backend calls = %+v, want one call of %s", mb.calls, testToolBar)
	}
	if text := resultText(t, result); !strings.Contains(text, testToolBar) {
		t.Errorf("the response does not list the call: %s", text)
	}
}

// TestCodeRunner_EndValueIsReadOnce: a value that is no promise was
// exported twice, so its getters and their tool calls ran twice.
func TestCodeRunner_EndValueIsReadOnce(t *testing.T) {
	mb := &codeRunnerTestBackend{}
	runner := newTestCodeRunner(t, mb)

	code := evLeaveWrapper + `(function(){ return {get x() { toolmesh.test_bar({}); return 1; }};`
	if _, err := runner.ExecuteWithOptions(testCtx(), code, ExecuteOptions{}); err != nil {
		t.Fatalf("ExecuteWithOptions: %v", err)
	}
	if len(mb.calls) != 1 {
		t.Errorf("backend calls = %d, want 1", len(mb.calls))
	}
}

// TestCodeRunner_CallWhileTheErrorIsReadIsListed: the text of the error a
// run ended on is made by code of the script, which can call a tool. That
// call is listed like any other.
func TestCodeRunner_CallWhileTheErrorIsReadIsListed(t *testing.T) {
	mb := &codeRunnerTestBackend{}
	runner := newTestCodeRunner(t, mb)

	code := evLeaveWrapper + `throw {toString() { toolmesh.test_bar({}); return "thrown" }};` + evEnterWrapper
	result, err := runner.ExecuteWithOptions(testCtx(), code, ExecuteOptions{})
	if err == nil || !strings.HasPrefix(err.Error(), "execute_code: thrown") {
		t.Fatalf("error = %v, want the text of the thrown value", err)
	}
	if len(mb.calls) != 1 {
		t.Fatalf("backend calls = %d, want 1", len(mb.calls))
	}
	if result == nil || !strings.Contains(resultText(t, result), testToolBar) {
		t.Errorf("the response does not list the call: %+v", result)
	}
}

// TestCodeRunner_CallLimitWithoutScriptCode: goja delivers an interrupt
// when code of the script runs next. A tool function that goja calls
// itself, here as the getter of 60 properties, returns to no such code. The
// limit must end the run all the same.
func TestCodeRunner_CallLimitWithoutScriptCode(t *testing.T) {
	mb := &codeRunnerTestBackend{}
	runner := newTestCodeRunner(t, mb)

	_, err := runner.ExecuteWithOptions(testCtx(), `
		const o = {};
		for (let i = 0; i < 60; i++) {
			Object.defineProperty(o, "k" + i, {get: toolmesh.test_foo, enumerable: true});
		}
		return o;`, ExecuteOptions{})
	if err == nil || err.Error() != evCallLimit {
		t.Errorf("error = %v, want %q", err, evCallLimit)
	}
	if len(mb.calls) != maxCodeCalls {
		t.Errorf("backend calls = %d, want %d", len(mb.calls), maxCodeCalls)
	}
}

// TestCodeRunner_HintStopWithoutScriptCode: a call that is refused for a
// missing hint proof stops the run. When goja calls the tool functions
// itself, as the handlers of a promise or as a getter, the stop must still
// end the run, the caller must get the hint, and no call may follow.
func TestCodeRunner_HintStopWithoutScriptCode(t *testing.T) {
	cases := []struct {
		name string
		code string
	}{
		{
			name: "handlers of a promise",
			code: `return Promise.resolve({title: "New page"}).then(toolmesh["test_" + "foo"]).then(toolmesh.test_bar);`,
		},
		{
			name: "getters of the returned object",
			code: `
				const o = {};
				Object.defineProperty(o, "a", {get: toolmesh["test_" + "foo"], enumerable: true});
				Object.defineProperty(o, "b", {get: toolmesh.test_bar, enumerable: true});
				return o;`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			day := time.Date(2026, 3, 14, 10, 0, 0, 0, time.UTC)
			runner, b := newProofRunner(t, day)

			_, err := runner.Execute(ctxForUser("alice"), tc.code)
			if err == nil {
				t.Fatal("the run did not stop at the refused call")
			}
			for _, want := range []string{
				"[ToolMesh note: " + testHintBackend + "] " + proofTestHint,
				proofsArg(backend.HintProof(testHintBackend, proofTestHint, day)),
			} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error lacks %q:\n%v", want, err)
				}
			}
			if got := calledTools(b); len(got) != 0 {
				t.Errorf("backend calls = %v, want none", got)
			}
		})
	}
}
