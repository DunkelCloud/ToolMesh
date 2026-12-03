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

// Tests of what happens after a script has ended: the gateway reads the
// value the script ended with, and reading it runs code of the script once
// more, its getters and the toString of a thrown value. That code can
// throw, call tools or never return. The run must fail with an error then;
// goja raises such a failure as a panic, which ended the process when the
// call was streamed.

import (
	"context"
	"strings"
	"testing"
	"time"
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
			name: "getter that makes more calls than a run may make",
			code: `return {get x() { for (let i = 0; i < 60; i++) { toolmesh.test_foo({}); } return 1; }};`,
			want: "execute_code: interrupted: exceeded maximum 50 tool calls",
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
