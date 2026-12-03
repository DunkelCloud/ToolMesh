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

// Tests of how a failed tool call reaches an execute_code script: thrown as
// a ToolError by default, handed over as a value with on_error "return".
// The shapes per kind of failure are pinned in the sandbox error contract
// test; these tests cover the run around them.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/metrics"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// Texts of the failures the tests below provoke.
const (
	oeUnreachable = "backend unreachable"
	oeQuota       = "Error: quota exceeded for project 42"
)

// oeFailingBar fails every call of the bar tool without a result and answers
// every other call.
func oeFailingBar() *codeRunnerTestBackend {
	return &codeRunnerTestBackend{
		handler: func(toolName string, _ map[string]any) (*backend.ToolResult, error) {
			if toolName == testToolBar {
				return nil, &testError{msg: oeUnreachable}
			}
			return &backend.ToolResult{
				Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: `{"ok": true}`}},
			}, nil
		},
	}
}

// oeErrorResult answers every call with an error result.
func oeErrorResult() *codeRunnerTestBackend {
	return &codeRunnerTestBackend{
		handler: func(_ string, _ map[string]any) (*backend.ToolResult, error) {
			return &backend.ToolResult{
				IsError: true,
				Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: oeQuota}},
			}, nil
		},
	}
}

// oeEntries decodes the listing of a response.
func oeEntries(t *testing.T, result *backend.ToolResult) []map[string]any {
	t.Helper()
	var entries []map[string]any
	if err := json.Unmarshal([]byte(extractText(t, result)), &entries); err != nil {
		t.Fatalf("decode results: %v", err)
	}
	return entries
}

// oeReturn runs code that is expected to run to its end and decodes its
// return value into out.
func oeReturn(t *testing.T, runner *CodeRunner, code string, opts ExecuteOptions, out any) []map[string]any {
	t.Helper()
	result, err := runner.ExecuteWithOptions(testCtx(), code, opts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %v", result.Content)
	}
	entries := oeEntries(t, result)
	raw, err := json.Marshal(entries[len(entries)-1][resultKeyReturn])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		t.Fatalf("decode return value %s: %v", raw, err)
	}
	return entries
}

// TestCodeRunner_UncaughtToolErrorEndsTheRun is the default: the script does
// not catch the failure, so it stops at that call. The caller learns which
// call failed and why, keeps the results of the calls before it, and is told
// how to go on after a failure.
func TestCodeRunner_UncaughtToolErrorEndsTheRun(t *testing.T) {
	mb := oeFailingBar()
	runner := newTestCodeRunner(t, mb)

	result, err := runner.Execute(testCtx(), `
		await toolmesh.test_foo({id: 1});
		await toolmesh.test_bar({id: 42});
		await toolmesh.test_foo({id: 3});
		return "done";
	`)
	if err == nil {
		t.Fatal("the run must end with the uncaught failure")
	}
	for _, part := range []string{"uncaught " + toolerr.Name + ".", oeTheFailure, oeUnreachable, "try { ... } catch (e)"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not contain %q", err, part)
		}
	}
	if len(mb.calls) != 2 {
		t.Errorf("backend saw %d calls, want 2: the script stops at the failed one", len(mb.calls))
	}

	if result == nil {
		t.Fatal("the calls made before the failure must be listed")
	}
	entries := oeEntries(t, result)
	if len(entries) != 2 {
		t.Fatalf("listing has %d entries, want 2: %v", len(entries), entries)
	}
	failed := entries[1]
	te, ok := failed[resultKeyToolError].(map[string]any)
	if !ok {
		t.Fatalf("failed entry carries no %s: %v", resultKeyToolError, failed)
	}
	if te[toolerr.FieldCode] != toolerr.CodeToolError || te[toolerr.FieldTool] != testToolBar {
		t.Errorf("%s = %v", resultKeyToolError, te)
	}
	if params, _ := failed[resultKeyParams].(map[string]any); params["id"] != float64(42) {
		t.Errorf("failed entry lost its arguments: %v", failed)
	}
}

// TestCodeRunner_CaughtToolErrorLetsTheLoopGoOn is the pattern scripts move
// to: try/catch per item. Every item is tried, the failure is in the hands
// of the script, and the run ends normally.
func TestCodeRunner_CaughtToolErrorLetsTheLoopGoOn(t *testing.T) {
	mb := oeFailingBar()
	runner := newTestCodeRunner(t, mb)

	var got struct {
		Done   []string `json:"done"`
		Failed []string `json:"failed"`
	}
	oeReturn(t, runner, `
		const done = [], failed = [];
		for (const name of ["test_foo", "test_bar", "test_foo"]) {
			try {
				await toolmesh[name]({});
				done.push(name);
			} catch (e) {
				failed.push(e.tool + ":" + e.code);
			}
		}
		return {done, failed};
	`, ExecuteOptions{}, &got)

	if len(mb.calls) != 3 {
		t.Errorf("backend saw %d calls, want all 3", len(mb.calls))
	}
	if len(got.Done) != 2 || len(got.Failed) != 1 || got.Failed[0] != testToolBar+":"+toolerr.CodeToolError {
		t.Errorf("script saw %+v", got)
	}
}

// TestCodeRunner_ToolErrorIsAPlainError pins what the script holds once it
// has caught a failure: a JavaScript Error named ToolError whose fields,
// message included, are its own enumerable properties — and nothing of the
// Go error behind it.
func TestCodeRunner_ToolErrorIsAPlainError(t *testing.T) {
	runner := newTestCodeRunner(t, oeErrorResult())

	var got struct {
		IsError bool           `json:"isError"`
		Text    string         `json:"text"`
		Keys    string         `json:"keys"`
		Value   bool           `json:"hasValue"`
		JSON    map[string]any `json:"json"`
		Itself  map[string]any `json:"itself"`
	}
	oeReturn(t, runner, `
		try {
			await toolmesh.test_foo({});
		} catch (e) {
			return {
				isError: e instanceof Error,
				text: String(e),
				keys: Object.keys(e).join(","),
				hasValue: e.value !== undefined,
				json: JSON.parse(JSON.stringify(e)),
				itself: e,
			};
		}
	`, ExecuteOptions{}, &got)

	message := "toolmesh.test_foo failed: quota exceeded for project 42"
	if !got.IsError || got.Text != toolerr.Name+": "+message {
		t.Errorf("caught %q (instanceof Error: %t)", got.Text, got.IsError)
	}
	if got.Keys != "message,name,code,tool,backend,trace_id,retryable" {
		t.Errorf("own properties = %q, want them in this order on every run", got.Keys)
	}
	if got.Value {
		t.Error("the error exposes the Go error behind it as e.value")
	}
	for name, seen := range map[string]map[string]any{"JSON.stringify(e)": got.JSON, "the returned error": got.Itself} {
		if seen[toolerr.FieldMessage] != message || seen[toolerr.FieldCode] != toolerr.CodeToolError || seen[toolerr.FieldName] != toolerr.Name {
			t.Errorf("%s = %v", name, seen)
		}
	}
}

// TestCodeRunner_ToolErrorDoesNotUseTheScriptsError makes sure a script that
// replaces the global Error does not get to build what a failed call throws.
func TestCodeRunner_ToolErrorDoesNotUseTheScriptsError(t *testing.T) {
	runner := newTestCodeRunner(t, oeErrorResult())

	var got struct {
		Name string `json:"name"`
		Fake bool   `json:"fake"`
	}
	oeReturn(t, runner, `
		Error = function () { this.fake = true; };
		try {
			await toolmesh.test_foo({});
		} catch (e) {
			return {name: e.name, fake: e.fake === true};
		}
	`, ExecuteOptions{}, &got)
	if got.Name != toolerr.Name || got.Fake {
		t.Errorf("caught %+v, want a %s built by the runtime's own Error", got, toolerr.Name)
	}
}

// TestCodeRunner_OnErrorPerRun covers the on_error argument: one run chooses
// the other mode than the runner's default, in both directions, and the
// listing carries the structured failure either way.
func TestCodeRunner_OnErrorPerRun(t *testing.T) {
	const code = `
		let r;
		try { r = await toolmesh.test_foo({}); } catch (e) { return {threw: true, code: e.code}; }
		return {threw: false, value: String(r)};
	`
	cases := []struct {
		name      string
		runner    string
		run       string
		wantThrew bool
	}{
		{"default throw", OnErrorThrow, "", true},
		{"default return", OnErrorReturn, "", false},
		{"default throw, run returns", OnErrorThrow, OnErrorReturn, false},
		{"default return, run throws", OnErrorReturn, OnErrorThrow, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := newTestCodeRunner(t, oeErrorResult())
			if err := runner.SetOnError(tc.runner); err != nil {
				t.Fatalf("SetOnError: %v", err)
			}
			if got := runner.OnError(); got != tc.runner {
				t.Errorf("OnError() = %q, want %q", got, tc.runner)
			}

			var got struct {
				Threw bool   `json:"threw"`
				Code  string `json:"code"`
				Value string `json:"value"`
			}
			entries := oeReturn(t, runner, code, ExecuteOptions{OnError: tc.run}, &got)
			if got.Threw != tc.wantThrew {
				t.Fatalf("script saw %+v, want threw=%t", got, tc.wantThrew)
			}
			if tc.wantThrew && got.Code != toolerr.CodeToolError {
				t.Errorf("caught code %q", got.Code)
			}
			if !tc.wantThrew && got.Value != oeQuota {
				t.Errorf("call resolved to %q, want the error text as before", got.Value)
			}
			te, ok := entries[0][resultKeyToolError].(map[string]any)
			if !ok || te[toolerr.FieldCode] != toolerr.CodeToolError {
				t.Errorf("failed entry carries no %s in this mode: %v", resultKeyToolError, entries[0])
			}
			if _, has := entries[0][resultKeyResult]; !has {
				t.Errorf("failed entry lost its result: %v", entries[0])
			}
		})
	}
}

// TestCodeRunner_OnErrorRefusesUnknownModes: a mode that is neither of the
// two is refused where it is set, not read as the default.
func TestCodeRunner_OnErrorRefusesUnknownModes(t *testing.T) {
	mb := &codeRunnerTestBackend{}
	runner := newTestCodeRunner(t, mb)

	if err := runner.SetOnError("ignore"); err == nil {
		t.Error("SetOnError accepted an unknown mode")
	}
	if got := runner.OnError(); got != OnErrorThrow {
		t.Errorf("OnError() = %q after a refused mode, want the default %q", got, OnErrorThrow)
	}

	result, err := runner.ExecuteWithOptions(testCtx(), `await toolmesh.test_foo({});`, ExecuteOptions{OnError: "ignore"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.IsError || !strings.Contains(extractText(t, result), "on_error must be") {
		t.Errorf("run with an unknown mode: %v", result.Content)
	}
	if len(mb.calls) != 0 {
		t.Error("the script ran although its on_error was refused")
	}
}

// TestExecuteCode_OnErrorArgument drives on_error through the tool call: the
// two modes, a spelling a client may send, and values that are refused.
func TestExecuteCode_OnErrorArgument(t *testing.T) {
	const code = `
		try { await toolmesh.web_search_query({q: "x"}); } catch (e) { return "threw " + e.code; }
		return "returned";
	`
	cases := []struct {
		name     string
		onError  any
		given    bool
		want     string
		refusing bool
	}{
		{name: "left out", want: "threw " + toolerr.CodeToolError},
		{name: jsonTypeNull, given: true, want: "threw " + toolerr.CodeToolError},
		{name: "throw", onError: OnErrorThrow, given: true, want: "threw " + toolerr.CodeToolError},
		{name: "return", onError: OnErrorReturn, given: true, want: "returned"},
		{name: "upper case with spaces", onError: " Return ", given: true, want: "returned"},
		{name: "unknown mode", onError: "ignore", given: true, refusing: true},
		{name: "not a string", onError: true, given: true, refusing: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, _ := newMetricsTestHandler(&metricsTestBackend{failToolError: true})
			args := map[string]any{argNameCode: code}
			if tc.given {
				args[argNameOnError] = tc.onError
			}
			result, err := h.HandleToolCall(testCtx(), toolExecuteCode, args)
			if err != nil {
				t.Fatalf("HandleToolCall: %v", err)
			}
			text := extractText(t, result)
			if tc.refusing {
				if !result.IsError || !strings.Contains(text, "'on_error' must be") {
					t.Errorf("result = %s", text)
				}
				return
			}
			if result.IsError || !strings.Contains(text, `"`+tc.want+`"`) {
				t.Errorf("result = %s, want the script to return %q", text, tc.want)
			}
		})
	}
}

// TestExecuteCode_ThrownErrorsAreNotSwallowed: with on_error "throw" the
// swallowed-error counter stays at zero, whether the script catches the
// failure and runs to its end or lets it pass. A built-in tool that fails
// throws like any other tool.
func TestExecuteCode_ThrownErrorsAreNotSwallowed(t *testing.T) {
	cases := []struct {
		name        string
		code        string
		wantOutcome string
		wantText    string
	}{
		{
			name:        "caught",
			code:        `try { await toolmesh.web_search_query({q: "x"}); } catch (e) { return e.backend + ":" + e.code; }`,
			wantOutcome: metrics.ScriptOutcomeOK,
			wantText:    cmWebSearch + ":" + toolerr.CodeToolError,
		},
		{
			name:        "uncaught",
			code:        `await toolmesh.web_search_query({q: "x"}); return "done";`,
			wantOutcome: metrics.ScriptOutcomeError,
			wantText:    "The failure: " + toolerr.Name + ": toolmesh.web_search_query failed:",
		},
		{
			name:        "built-in tool",
			code:        `try { await toolmesh.request_grant({kit: "ops"}); } catch (e) { return e.tool + ":" + e.code + ":" + e.backend; }`,
			wantOutcome: metrics.ScriptOutcomeOK,
			wantText:    toolRequestGrant + ":" + toolerr.CodeToolError + ":",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, m := newMetricsTestHandler(&metricsTestBackend{failToolError: true})
			result, err := h.HandleToolCall(testCtx(), toolExecuteCode, map[string]any{argNameCode: tc.code})
			if err != nil {
				t.Fatalf("HandleToolCall: %v", err)
			}
			var all strings.Builder
			for _, block := range result.Content {
				if m, ok := block.(map[string]any); ok {
					text, _ := m[contentKeyText].(string)
					all.WriteString(text)
				}
			}
			if !strings.Contains(all.String(), tc.wantText) {
				t.Errorf("response %s does not contain %q", all.String(), tc.wantText)
			}
			if got := counterValue(t, m, cmScriptsMetric, map[string]string{"outcome": tc.wantOutcome}); got != 1 {
				t.Errorf("%s{outcome=%q} = %v, want 1", cmScriptsMetric, tc.wantOutcome, got)
			}
			for _, b := range []string{cmShop, cmWebSearch, metricsBackendBuiltin} {
				for _, reason := range []string{metrics.SwallowedDispatch, metrics.SwallowedCoercion, metrics.SwallowedToolError} {
					labels := map[string]string{"backend": b, "reason": reason}
					if got := counterValue(t, m, cmSwallowedMetric, labels); got != 0 {
						t.Errorf("%s %v = %v, want 0: a thrown failure is not swallowed", cmSwallowedMetric, labels, got)
					}
				}
			}
		})
	}
}

// TestDiscoverTools_NamesTheErrorContract: every discover_tools listing
// starts by saying how a failed call reaches a script on this server, and
// the full declarations declare the ToolError. The execute_code tool says
// the same in its description and names the server's default in on_error.
func TestDiscoverTools_NamesTheErrorContract(t *testing.T) {
	cases := []struct {
		mode        string
		note        string
		declaration string
		description string
	}{
		{
			mode:        OnErrorThrow,
			note:        `// Errors: a failed call throws a ToolError (on_error: "throw")`,
			declaration: "// Every function below rejects with a ToolError when its call fails.",
			description: "A failed tool call throws a ToolError:",
		},
		{
			mode:        OnErrorReturn,
			note:        `// Errors: on this server a failed call does not throw (on_error: "return").`,
			declaration: `// On this server the functions below do not reject when a call fails (on_error: "return")`,
			description: `On this server a failed tool call does not throw (on_error "return")`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			h, _ := newMetricsTestHandler(&metricsTestBackend{})
			if err := h.SetCodeOnError(tc.mode); err != nil {
				t.Fatalf("SetCodeOnError: %v", err)
			}

			for _, detail := range []string{detailFull, detailSummary, detailNames, detailOverview} {
				result, err := h.HandleToolCall(testCtx(), toolDiscoverTools, map[string]any{argNameDetail: detail})
				if err != nil {
					t.Fatalf("discover_tools: %v", err)
				}
				text := extractText(t, result)
				if !strings.HasPrefix(text, tc.note) {
					t.Errorf("detail %s: listing does not start with the error note:\n%s", detail, text)
				}
				declares := strings.Contains(text, "interface ToolError extends Error") && strings.Contains(text, tc.declaration)
				if declares != (detail == detailFull) {
					t.Errorf("detail %s: ToolError declared: %t", detail, declares)
				}
			}

			tools, err := h.BuildToolList(context.Background())
			if err != nil {
				t.Fatalf("BuildToolList: %v", err)
			}
			for _, tool := range tools {
				if tool.Name != toolExecuteCode {
					continue
				}
				if !strings.Contains(tool.Description, tc.description) {
					t.Errorf("execute_code description does not name the mode:\n%s", tool.Description)
				}
				props, _ := tool.InputSchema[schemaKeyProperties].(map[string]any)
				onError, _ := props[argNameOnError].(map[string]any)
				desc, _ := onError[schemaKeyDescription].(string)
				if !strings.HasSuffix(desc, `this server's default, "`+tc.mode+`".`) {
					t.Errorf("on_error does not name the server's default: %q", desc)
				}
			}
		})
	}
}
