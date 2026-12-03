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

// Tests of code of a script that goja calls itself, where no code of the
// script is around it: the functions a promise is settled with, and tool
// functions that are the getters of a value. What such code throws is
// raised as a panic of Go, and an interrupt is not delivered to it.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
)

// gcSpecies settles a promise through a function of the script, which goja
// calls while it works off the jobs of the run, outside of the guard that
// catches what a script throws. %s is the body of that function.
const gcSpecies = `class P extends Promise { static get [Symbol.species]() {
	return function(executor) { executor(() => { %s }, () => {}) } } }
	P.resolve(1).then(x => x); return 1;`

// Errors of a run.
const (
	// gcCallLimit: the run made more calls than it may make.
	gcCallLimit = "execute_code: interrupted: exceeded maximum 50 tool calls"
	// gcNoText: the run ended on a thrown value whose text cannot be taken.
	gcNoText = "execute_code: a thrown value without a text form"
)

// TestCodeRunner_PromiseSettledByTheScript: what a function of the script
// throws while goja settles a promise with it ends the run as an error,
// and the calls made before are listed. Before, it left the run as a panic,
// and the process ended when the text of the thrown value could not be
// taken either.
func TestCodeRunner_PromiseSettledByTheScript(t *testing.T) {
	for body, want := range map[string]string{
		`throw new Error("settled")`:                                                  "execute_code: Error: settled",
		`throw Object.create(null)`:                                                   gcNoText,
		`throw {toString() { throw {toString() { throw 1 }} }}`:                       gcNoText,
		`function T() { this.toString = function() { throw new T() } } throw new T()`: gcNoText,
		`throw {toString() { for (;;) {} }}`:                                          "execute_code: interrupted: execute_code: context deadline exceeded",
		`for (;;) {}`:                                                                 "execute_code: interrupted: execute_code: context deadline exceeded",
	} {
		mb := &codeRunnerTestBackend{}
		runner := newTestCodeRunner(t, mb)
		// The run's own time, which begins once its process runs.
		runner.SetTimeout(300 * time.Millisecond)
		ctx, cancel := context.WithCancel(testCtx())

		code := `await toolmesh.test_bar({}); ` + strings.Replace(gcSpecies, "%s", body, 1)
		result, err := runner.ExecuteWithOptions(ctx, code, ExecuteOptions{})
		cancel()
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", body, err, want)
		}
		if result == nil || !strings.Contains(resultText(t, result), testToolBar) {
			t.Errorf("%s: the response does not list the call made before: %+v", body, result)
		}
	}
}

// TestCodeRunner_CallLimitInGojasOwnCall: the limit of calls ends a run
// with an interrupt, which goja delivers when code of the script runs next.
// A tool function that goja calls itself, as a getter of the value the
// script returned, returns to no such code. The limit ends the run all the
// same, and no call follows it.
func TestCodeRunner_CallLimitInGojasOwnCall(t *testing.T) {
	for name, code := range map[string]string{
		"tool functions as getters": `
			const o = {};
			for (let i = 0; i < 60; i++) {
				Object.defineProperty(o, "k" + i, {get: toolmesh.test_foo, enumerable: true});
			}
			return o;`,
		"getter that calls in a loop": `return {get x() { for (let i = 0; i < 60; i++) { toolmesh.test_foo({}); } return 1; }};`,
		"getter that catches": `
			const o = {};
			for (let i = 0; i < 60; i++) {
				Object.defineProperty(o, "k" + i, {get() { try { return toolmesh.test_foo({}); } catch (e) { return 0; } }, enumerable: true});
			}
			return o;`,
	} {
		mb := &codeRunnerTestBackend{}
		runner := newTestCodeRunner(t, mb)

		result, err := runner.ExecuteWithOptions(testCtx(), code, ExecuteOptions{})
		if err == nil || err.Error() != gcCallLimit {
			t.Errorf("%s: error = %v, want %q", name, err, gcCallLimit)
		}
		if len(mb.calls) != maxCodeCalls {
			t.Errorf("%s: backend calls = %d, want %d", name, len(mb.calls), maxCodeCalls)
		}
		if result == nil || strings.Count(resultText(t, result), `"tool":"`+testToolFoo+`"`) != maxCodeCalls {
			t.Errorf("%s: the response does not list the %d calls that were made", name, maxCodeCalls)
		}
	}
}

// TestCodeRunner_ToolErrorResultIsAScriptValue: the result a ToolError
// carries is an object of the sandbox, like the value a call resolves to.
// A script can store any value of its own in it, also one that contains
// itself.
func TestCodeRunner_ToolErrorResultIsAScriptValue(t *testing.T) {
	mb := &codeRunnerTestBackend{
		handler: func(string, map[string]any) (*backend.ToolResult, error) {
			return &backend.ToolResult{
				IsError: true,
				Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: `{"exit_code": 3, "lines": ["a", "b"]}`}},
			}, nil
		},
	}
	runner := newTestCodeRunner(t, mb)
	ctx, cancel := context.WithTimeout(testCtx(), 5*time.Second)
	defer cancel()

	var got struct {
		Kept  bool     `json:"kept"`
		Keys  []string `json:"keys"`
		Lines bool     `json:"lines"`
	}
	oeReturn(t, runner, `
		try {
			await toolmesh.test_foo({});
		} catch (e) {
			const loop = new Map(); loop.set("me", loop);
			e.result.loop = loop;
			e.result.lines.push(loop);
			return {
				kept: e.result.loop === loop && e.result.lines[2] === loop,
				keys: Object.keys(e.result),
				lines: Array.isArray(e.result.lines),
			};
		}`, ExecuteOptions{}, &got)
	if ctx.Err() != nil {
		t.Fatal("the run did not end")
	}
	if !got.Kept || !got.Lines || strings.Join(got.Keys, ",") != "exit_code,lines,loop" {
		t.Errorf("e.result: %+v, want an object of the sandbox that keeps what the script stores", got)
	}
}

// TestCodeRunner_DescribedSchemaIsTheScriptsOwn: what toolmesh.describe
// returns is the script's own copy. A script that changes the schema it
// got changes neither the descriptor of the tool nor what a later run, or
// a later call in the same run, reads.
func TestCodeRunner_DescribedSchemaIsTheScriptsOwn(t *testing.T) {
	schema := map[string]any{
		contentKeyType: jsonTypeObject,
		schemaKeyProperties: map[string]any{
			"id": map[string]any{contentKeyType: jsonTypeString},
		},
		schemaKeyRequired: []any{"id"},
	}
	before, err := json.Marshal(schema)
	if err != nil {
		t.Fatal(err)
	}
	mb := &codeRunnerTestBackend{}
	logger := handlerTestLogger()
	exec := executor.New(nil, nil, mb, nil, nil, 10*time.Second, logger, nil, nil)
	runner := NewCodeRunner([]backend.ToolDescriptor{
		{Name: testToolFoo, Description: "A tool with a schema", InputSchema: schema},
	}, nil, exec, nil, logger)

	var first struct {
		Changed bool `json:"changed"`
		Again   bool `json:"again"`
	}
	raw, err := runner.Execute(testCtx(), `
		const d = toolmesh.describe("test_foo");
		d.inputSchema.properties.id.type = "number";
		d.inputSchema.properties.injected = {type: "string"};
		d.inputSchema.required.push("injected");
		delete d.inputSchema.type;
		const again = toolmesh.describe("test_foo").inputSchema;
		return {
			changed: d.inputSchema.properties.id.type === "number",
			again: again.properties.id.type === "string" && again.properties.injected === undefined
				&& again.required.length === 1 && again.type === "object",
		};`)
	if err != nil {
		t.Fatalf("first run: %v", err)
	}
	if err := json.Unmarshal([]byte(resultText(t, raw)), &first); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if !first.Changed || !first.Again {
		t.Errorf("first run: %+v, want the script's copy changed and a second describe unchanged", first)
	}

	raw, err = runner.Execute(testCtx(), `return toolmesh.describe("test_foo").inputSchema;`)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	var later any
	if err := json.Unmarshal([]byte(resultText(t, raw)), &later); err != nil {
		t.Fatalf("second run: %v", err)
	}
	laterJSON, _ := json.Marshal(later)
	if string(laterJSON) != string(before) {
		t.Errorf("a later run reads %s, want %s", laterJSON, before)
	}
	if after, _ := json.Marshal(schema); string(after) != string(before) {
		t.Errorf("the descriptor's schema is %s, want %s", after, before)
	}
}

// gcFooFails is a backend whose tool foo fails and whose other tools
// succeed.
func gcFooFails() *codeRunnerTestBackend {
	return &codeRunnerTestBackend{
		handler: func(tool string, _ map[string]any) (*backend.ToolResult, error) {
			content := []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: "no such item"}}
			return &backend.ToolResult{IsError: tool == testToolFoo, Content: content}, nil
		},
	}
}

// TestCodeRunner_FailedCallInGojasOwnCall: a tool function that goja calls
// itself, as a getter of the value the script returned, and that fails
// throws its ToolError without anything else of the script running: not
// the promise reactions the script left pending, and so not a call one of
// them makes. Before, they ran while the error was built.
func TestCodeRunner_FailedCallInGojasOwnCall(t *testing.T) {
	mb := gcFooFails()
	runner := newTestCodeRunner(t, mb)

	_, err := runner.ExecuteWithOptions(testCtx(), `
		const ret = {};
		Object.defineProperty(ret, "a", {enumerable: true, get() { Promise.resolve().then(() => { toolmesh.test_bar({}); }); return 1; }});
		Object.defineProperty(ret, "b", {enumerable: true, get: toolmesh.test_foo});
		return ret;`, ExecuteOptions{})
	if err == nil || !strings.HasPrefix(err.Error(), "execute_code: return value: ToolError: toolmesh.test_foo failed") {
		t.Errorf("error = %v, want the failed call of the getter", err)
	}
	if len(mb.calls) != 1 || mb.calls[0].ToolName != testToolFoo {
		t.Errorf("backend calls = %+v, want the call of the getter only", mb.calls)
	}
}

// TestCodeRunner_FailedCallKeepsTheDeadline: the same run with a reaction
// and an error text that do not return ends at its deadline. Before, the
// interrupt of the deadline was raised in the reaction while the ToolError
// was built and taken for an error of its constructor; it comes once, so
// nothing ended the text of the error, which is the script's to make.
func TestCodeRunner_FailedCallKeepsTheDeadline(t *testing.T) {
	runner := newTestCodeRunner(t, gcFooFails())
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(testCtx(), 300*time.Millisecond)
		defer cancel()
		_, err := runner.ExecuteWithOptions(ctx, `
			Error.prototype.toString = function() { for (;;) {} };
			const ret = {};
			Object.defineProperty(ret, "a", {enumerable: true, get() { Promise.resolve().then(() => { for (;;) {} }); return 1; }});
			Object.defineProperty(ret, "b", {enumerable: true, get: toolmesh.test_foo});
			return ret;`, ExecuteOptions{})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "interrupted: execute_code: context deadline exceeded") {
			t.Errorf("error = %v, want the deadline", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run still goes on 10 s after a deadline of 300 ms")
	}
}
