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
	"context"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
)

// Texts of a run that passed a limit of its process.
const (
	limitNesting = "nested too deeply inside a built-in function"
	limitMemory  = "MB of memory, the limit of one run"
	limitTime    = "interrupted: execute_code: context deadline exceeded"
)

// limitsMemory is the memory limit of a script run in these tests: small,
// so that a script reaches it fast.
const limitsMemory = 96 << 20

// setScriptMemoryLimit sets the memory limit of a script run for the test.
func setScriptMemoryLimit(t *testing.T, n int64) {
	t.Helper()
	old := scriptproc.MemoryLimit()
	if err := scriptproc.SetMemoryLimit(n); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scriptproc.SetMemoryLimit(old) })
}

// deepArray is script text that builds an array nested a million levels
// deep in a.
const deepArray = `let a = []; for (let i = 0; i < 1000000; i++) a = [a];`

// TestCodeRunner_ScriptLimits: a script that drives a built-in function of
// the engine into a deep recursion, past the memory of a run, or past the
// end of its time ends with an error of its run, quickly, and the server
// goes on. Each of these ended the server's process, or ran on for many
// times its time limit, while scripts ran inside it.
func TestCodeRunner_ScriptLimits(t *testing.T) {
	setScriptMemoryLimit(t, limitsMemory)
	cases := []struct {
		name    string
		code    string
		timeout time.Duration
		want    []string // the error names one of these
	}{
		{"toLocaleString calls itself", `const o = {toString: Object.prototype.toLocaleString}; return String(o);`, 5 * time.Second, []string{limitNesting}},
		{"String of a deep array", deepArray + ` return String(a).length;`, 20 * time.Second, []string{limitNesting, limitMemory}},
		{"join of a deep array", deepArray + ` return a.join().length;`, 20 * time.Second, []string{limitNesting, limitMemory}},
		{"flat of a deep array", deepArray + ` return a.flat(Infinity).length;`, 20 * time.Second, []string{limitNesting, limitMemory}},
		{"console.log of a deep array", deepArray + ` console.log(a); return 1;`, 20 * time.Second, []string{limitNesting, limitMemory}},
		{"call of a long bind chain", `let f = function () { return 1; }; for (let i = 0; i < 200000; i++) f = f.bind(null); return f();`, 20 * time.Second, []string{limitNesting, limitMemory}},
		{"long bind chain", `let f = function () { return 1; }; for (let i = 0; i < 4000000; i++) f = f.bind(null); return 1;`, 20 * time.Second, []string{limitMemory}},
		{"array growing in a loop", `const a = []; for (;;) a.push({i: a.length});`, 20 * time.Second, []string{limitMemory}},
		{"JSON.stringify of a deep object", `let o = {}; for (let i = 0; i < 60000; i++) o = {a: o}; return JSON.stringify(o).length;`, time.Second, []string{limitTime, limitNesting}},
		{"join of a long sparse array", `return Array(300000000).join("").length;`, 500 * time.Millisecond, []string{limitTime, limitMemory}},
		{"regular expression that backtracks", `return /^(a+)+$(?!x)/.test("a".repeat(27) + "!");`, 300 * time.Millisecond, []string{limitTime}},
		{"long repeat", `return "x".repeat(2 ** 30).length;`, 300 * time.Millisecond, []string{limitTime, limitMemory}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := NewCodeRunner(nil, nil, nil, nil, newQuietMCPLogger())
			runner.SetTimeout(tc.timeout)
			start := time.Now()
			_, err := runner.Execute(context.Background(), tc.code)
			elapsed := time.Since(start)
			if err == nil {
				t.Fatal("the run succeeded, want it to end at a limit")
			}
			named := false
			for _, want := range tc.want {
				named = named || strings.Contains(err.Error(), want)
			}
			if !named {
				t.Errorf("error = %q, want one of %q", err, tc.want)
			}
			// The end of its time plus the grace of its process, and room
			// for a slow machine.
			if limit := tc.timeout + time.Second + 15*time.Second; elapsed > limit {
				t.Errorf("the run ended after %s, want it within %s", elapsed, limit)
			}
		})
	}
}

// TestCodeRunner_DeepScriptDoesNotParse: a script nested so deeply that
// parsing it exhausts the parser's stack is refused as a script that does
// not parse. The parse happens in the script's process.
func TestCodeRunner_DeepScriptDoesNotParse(t *testing.T) {
	const depth = 1_000_000
	for name, code := range map[string]string{
		"brackets":    "return " + strings.Repeat("[", depth) + strings.Repeat("]", depth) + ";",
		"parentheses": "return " + strings.Repeat("(", depth) + "1" + strings.Repeat(")", depth) + ";",
	} {
		t.Run(name, func(t *testing.T) {
			runner := NewCodeRunner(nil, nil, nil, nil, newQuietMCPLogger())
			result, err := runner.Execute(context.Background(), code)
			if err != nil {
				t.Fatalf("err = %v, want the refusal as a result", err)
			}
			if text := extractText(t, result); !result.IsError || !strings.Contains(text, "does not parse") {
				t.Errorf("result = %q (error: %t), want a script that does not parse", text, result.IsError)
			}
		})
	}
}

// TestCodeRunner_LimitKeepsCallsAndFreesSlot: a run that passes its memory
// limit after a tool call still lists the call, and gives its slot back, so
// that the next run starts at once.
func TestCodeRunner_LimitKeepsCallsAndFreesSlot(t *testing.T) {
	setScriptMemoryLimit(t, limitsMemory)
	mb := &oeReadBackend{}
	mb.handler = func(string, map[string]any) (*backend.ToolResult, error) {
		return &backend.ToolResult{
			Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: `{"page": 1}`}},
		}, nil
	}
	logger := handlerTestLogger()
	tools, err := mb.ListTools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	exec := executor.New(nil, nil, mb, nil, nil, 120*time.Second, logger, nil, nil)
	runner := NewCodeRunner(tools, nil, exec, nil, logger)
	runner.SetMaxConcurrent(1)

	result, err := runner.Execute(testCtx(), `
		await toolmesh.test_foo({});
		const a = []; for (;;) a.push({i: a.length});`)
	if err == nil || !strings.Contains(err.Error(), limitMemory) {
		t.Fatalf("err = %v, want the memory limit", err)
	}
	if text := extractText(t, result); !strings.Contains(text, `"tool":"`+testToolFoo+`"`) {
		t.Errorf("the call before the limit is not listed: %s", text)
	}

	start := time.Now()
	result, err = runner.Execute(testCtx(), `return 1;`)
	if err != nil {
		t.Fatalf("the next run: %v", err)
	}
	if text := extractText(t, result); text != "1" {
		t.Errorf("the next run returned %q, want 1", text)
	}
	if elapsed := time.Since(start); elapsed > codeSlotWait/2 {
		t.Errorf("the next run waited %s for its slot", elapsed)
	}
}

// TestCodeRunner_ArgumentsAreBounded: the arguments of a run's calls are
// bounded in total, and the listing of a failed call shows a long text
// argument cut short.
func TestCodeRunner_ArgumentsAreBounded(t *testing.T) {
	mb := &oeReadBackend{}
	mb.handler = func(string, map[string]any) (*backend.ToolResult, error) {
		return nil, &testError{msg: "refused"}
	}
	logger := handlerTestLogger()
	tools, err := mb.ListTools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	exec := executor.New(nil, nil, mb, nil, nil, 120*time.Second, logger, nil, nil)
	runner := NewCodeRunner(tools, nil, exec, nil, logger)

	result, err := runner.ExecuteWithOptions(testCtx(), `
		const text = "x".repeat(40000000);
		for (let i = 0; i < 3; i++) {
			try { await toolmesh.test_foo({text}); } catch (e) { if (!e.code) throw e; }
		}
		return "done";`, ExecuteOptions{OnError: OnErrorThrow})
	if err == nil || !strings.Contains(err.Error(), "take more than 64 MB together") {
		t.Fatalf("err = %v, want the bound of the arguments", err)
	}
	text := extractText(t, result)
	if !strings.Contains(text, "… (40000000 bytes, sha256 ") {
		t.Errorf("the listing does not cut the long argument short: %.300s", text)
	}
	if len(text) > 1<<20 {
		t.Errorf("the listing holds %d bytes", len(text))
	}
}

// TestListedParams_Bounded: the listing of a failed call keeps a bounded
// number of the values of its arguments, cuts long texts short and notes
// what it left out.
func TestListedParams_Bounded(t *testing.T) {
	many := make([]any, 1_000_000)
	for i := range many {
		many[i] = []any{}
	}
	listed := audit.ShownParams(map[string]any{"z": many, "b": strings.Repeat("y", 10000), "password": "not-a-real-password"}, listedParams)
	if listed["password"] != "[REDACTED]" {
		t.Errorf("password = %v", listed["password"])
	}
	if b, _ := listed["b"].(string); !strings.Contains(b, "… (10000 bytes, sha256 ") {
		t.Errorf("b is not cut short: %.40s", b)
	}
	a, _ := listed["z"].([]any)
	if len(a) > listedParams.Values+1 {
		t.Fatalf("the listing keeps %d values of z", len(a))
	}
	if note, _ := a[len(a)-1].(string); !strings.Contains(note, "more not listed") {
		t.Errorf("last listed value = %v, want a note", a[len(a)-1])
	}
}
