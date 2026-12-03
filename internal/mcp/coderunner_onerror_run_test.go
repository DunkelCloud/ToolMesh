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

// Tests of the ways a run with thrown failures can end, and of what a
// thrown failure may carry: failures in promises nobody awaits, the call
// limit under try/catch, what the caller is told, the content of an error
// result, and texts that must not reach a script.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// Parts of the texts a caller gets when a run ends on a ToolError.
const (
	oeUnawaited   = "unawaited " + toolerr.Name + "."
	oeTheFailure  = "The failure: " + toolerr.Name + ": toolmesh.test_bar failed:"
	oeListedCalls = "Every call listed in this result was made, the failed one included"
	oeSecret      = "s3cr3t-k3y"
	// oeNoResult is what the probe script reports for an error without a
	// result property.
	oeNoResult = "none"
)

// TestCodeRunner_UnawaitedToolErrorFailsTheRun: a failed call inside a
// promise the script never awaits rejects where nobody looks. The script
// runs to its end with a result that misses the data, so the run fails and
// says why. Promises that are awaited or handled later are fine.
func TestCodeRunner_UnawaitedToolErrorFailsTheRun(t *testing.T) {
	cases := []struct {
		name     string
		code     string
		wantLost bool
	}{
		{
			name: "forEach with an async callback",
			code: `
				const out = [];
				["test_foo", "test_bar", "test_foo"].forEach(async (name) => { out.push(await toolmesh[name]({})); });
				return out.length;`,
			wantLost: true,
		},
		{
			name: "async function that is not awaited",
			code: `
				(async () => { await toolmesh.test_bar({}); })();
				return "done";`,
			wantLost: true,
		},
		{
			name: "Promise.all that is awaited and caught",
			code: `
				try {
					await Promise.all(["test_foo", "test_bar"].map(async (name) => await toolmesh[name]({})));
				} catch (e) { return e.code; }`,
		},
		{
			name: "Promise.allSettled",
			code: `
				const all = await Promise.allSettled(["test_foo", "test_bar"].map(async (name) => await toolmesh[name]({})));
				return all.map((r) => r.status);`,
		},
		{
			name: "promise started early, awaited and caught later",
			code: `
				const pending = (async () => await toolmesh.test_bar({}))();
				await toolmesh.test_foo({});
				try { await pending; } catch (e) { return e.code; }`,
		},
		{
			name: "caught where it is thrown",
			code: `
				["test_bar"].forEach(async (name) => { try { await toolmesh[name]({}); } catch (e) {} });
				return "done";`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner := newTestCodeRunner(t, oeFailingBar())
			result, err := runner.Execute(testCtx(), tc.code)
			if !tc.wantLost {
				if err != nil {
					t.Fatalf("the script handled the failure, yet the run failed: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("the run passed although a failed call was lost: %s", extractText(t, result))
			}
			for _, part := range []string{oeUnawaited, oeListedCalls, "Await every call", oeTheFailure, oeUnreachable} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q does not contain %q", err, part)
				}
			}
			if result == nil {
				t.Fatal("the calls that were made must be listed")
			}
		})
	}
}

// With on_error "return" nothing is thrown, so the same scripts run as they
// always did.
func TestCodeRunner_UnawaitedCallsWithReturnedFailures(t *testing.T) {
	runner := newReturnModeCodeRunner(t, oeFailingBar())
	result, err := runner.Execute(testCtx(), `
		const out = [];
		["test_foo", "test_bar"].forEach(async (name) => { out.push(await toolmesh[name]({})); });
		return "done";`)
	if err != nil || result.IsError {
		t.Fatalf("run failed: %v %v", err, result)
	}
}

// TestCodeRunner_CallLimitCannotBeCaught: a script that catches the failure
// of every call must not catch the call limit with it, or it would report
// the calls that were never made as failed ones and end normally.
func TestCodeRunner_CallLimitCannotBeCaught(t *testing.T) {
	mb := &codeRunnerTestBackend{}
	runner := newTestCodeRunner(t, mb)

	result, err := runner.Execute(testCtx(), `
		const failed = [];
		for (let i = 0; i < 60; i++) {
			try { await toolmesh.test_foo({i}); } catch (e) { failed.push(i); }
		}
		return {failed};`)
	if err == nil {
		t.Fatalf("the run passed the call limit: %s", extractText(t, result))
	}
	if !strings.Contains(err.Error(), "exceeded maximum 50 tool calls") {
		t.Errorf("error = %q", err)
	}
	if len(mb.calls) != maxCodeCalls {
		t.Errorf("backend saw %d calls, want %d", len(mb.calls), maxCodeCalls)
	}
}

// TestCodeRunner_UncaughtNoteSaysOnlyWhatHappened: calls can run after the
// failed one (Promise.all, a failure the script keeps and throws later), so
// the note must not say that the script stopped at the failed call.
func TestCodeRunner_UncaughtNoteSaysOnlyWhatHappened(t *testing.T) {
	mb := oeFailingBar()
	runner := newTestCodeRunner(t, mb)

	result, err := runner.Execute(testCtx(), `
		await Promise.all(["test_bar", "test_foo", "test_foo"].map(async (name) => await toolmesh[name]({})));
		return "done";`)
	if err == nil {
		t.Fatal("the run must end with the uncaught failure")
	}
	if len(mb.calls) != 3 {
		t.Fatalf("backend saw %d calls, want 3: the calls after the failed one ran", len(mb.calls))
	}
	for _, wrong := range []string{"stopped at", "calls before it"} {
		if strings.Contains(err.Error(), wrong) {
			t.Errorf("error %q claims %q", err, wrong)
		}
	}
	for _, part := range []string{"uncaught " + toolerr.Name + ".", oeListedCalls, oeTheFailure} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q does not contain %q", err, part)
		}
	}
	// ToolMesh's own sentences come first, the text a backend chose last.
	if strings.Index(err.Error(), oeUnreachable) < strings.Index(err.Error(), "catch it per call") {
		t.Errorf("the backend's text stands inside the note: %q", err)
	}
	if entries := oeEntries(t, result); len(entries) != 3 {
		t.Errorf("listing has %d entries, want all 3 calls", len(entries))
	}
}

// oeReadBackend lists the foo tool as a read tool and answers it with a
// large body; bar fails.
type oeReadBackend struct {
	codeRunnerTestBackend
}

func (b *oeReadBackend) ListTools(_ context.Context) ([]backend.ToolDescriptor, error) {
	return []backend.ToolDescriptor{
		{Name: testToolFoo, Description: "Reads a page", Access: accessClassRead},
		{Name: testToolBar, Description: "Fails"},
	}, nil
}

// TestCodeRunner_UncaughtFailureShrinksReadResults: the caller runs the
// script again, so what it read is listed by size, as after a refused hint
// proof; with include_results everything stays.
func TestCodeRunner_UncaughtFailureShrinksReadResults(t *testing.T) {
	page := strings.Repeat("lorem ipsum ", 400)
	for _, include := range []bool{false, true} {
		mb := &oeReadBackend{}
		mb.handler = func(toolName string, _ map[string]any) (*backend.ToolResult, error) {
			if toolName == testToolBar {
				return nil, &testError{msg: oeUnreachable}
			}
			return &backend.ToolResult{
				Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: page}},
			}, nil
		}
		logger := handlerTestLogger()
		tools, err := mb.ListTools(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		exec := executor.New(nil, nil, mb, nil, nil, 120*time.Second, logger, nil, nil)
		runner := NewCodeRunner(tools, nil, exec, nil, logger)

		result, err := runner.ExecuteWithOptions(testCtx(), `
			await toolmesh.test_foo({});
			await toolmesh.test_bar({});`, ExecuteOptions{IncludeResults: include})
		if err == nil {
			t.Fatal("the run must end with the uncaught failure")
		}
		text := extractText(t, result)
		if strings.Contains(text, page) != include {
			t.Errorf("include_results=%t: the page is in the listing: %t", include, !include)
		}
		if strings.Contains(err.Error(), "by the size of their result only") == include {
			t.Errorf("include_results=%t: error %q", include, err)
		}
		if !strings.Contains(text, oeUnreachable) {
			t.Errorf("the failed entry lost its error: %s", text)
		}
	}
}

// TestCodeRunner_ToolErrorCarriesAJSONResult: a backend that answers a
// failure with a JSON object, such as a command that ended with an exit
// code, gives the script that object as e.result. Any other error result
// has none, and the response does not repeat it under toolError.
func TestCodeRunner_ToolErrorCarriesAJSONResult(t *testing.T) {
	cases := []struct {
		name       string
		content    string
		wantResult string
	}{
		{"object", `{"host": "web1", "exit_code": 3, "stdout": "inactive\n"}`, `{"exit_code":3,"host":"web1","stdout":"inactive\n"}`},
		{"array", `[{"field": "name", "problem": "missing"}]`, `[{"field":"name","problem":"missing"}]`},
		{"text", oeQuota, oeNoResult},
		{"JSON string", `"quota exceeded"`, oeNoResult},
		{"JSON number", `42`, oeNoResult},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mb := &codeRunnerTestBackend{
				handler: func(_ string, _ map[string]any) (*backend.ToolResult, error) {
					return &backend.ToolResult{
						IsError: true,
						Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: tc.content}},
					}, nil
				},
			}
			runner := newTestCodeRunner(t, mb)

			var got struct {
				Result string `json:"result"`
				Global bool   `json:"global"`
				Member bool   `json:"member"`
				Plain  bool   `json:"plain"`
				Listed bool   `json:"listed"`
			}
			entries := oeReturn(t, runner, `
				try {
					await toolmesh.test_foo({});
				} catch (e) {
					return {
						result: e.result === undefined ? "none" : JSON.stringify(e.result),
						global: e instanceof ToolError,
						member: e instanceof toolmesh.ToolError,
						plain: e instanceof Error,
						listed: Object.keys(e).includes("result") || JSON.parse(JSON.stringify(e)).result !== undefined,
					};
				}`, ExecuteOptions{}, &got)

			// The script reads fields of the result as it did of the value
			// the call resolved to before.
			if tc.wantResult == oeNoResult {
				if got.Result != tc.wantResult {
					t.Errorf("e.result = %s, want none", got.Result)
				}
			} else {
				var gotValue, wantValue any
				if err := json.Unmarshal([]byte(got.Result), &gotValue); err != nil {
					t.Fatalf("e.result = %s: %v", got.Result, err)
				}
				if err := json.Unmarshal([]byte(tc.wantResult), &wantValue); err != nil {
					t.Fatal(err)
				}
				gotJSON, _ := json.Marshal(gotValue)
				wantJSON, _ := json.Marshal(wantValue)
				if string(gotJSON) != string(wantJSON) {
					t.Errorf("e.result = %s, want %s", gotJSON, wantJSON)
				}
			}
			// The result is there for a script that asks for it, and stays
			// out of a serialized or returned error.
			if got.Listed {
				t.Error("e.result is enumerable: JSON.stringify(e) and a returned error repeat the result")
			}
			if !got.Global || !got.Member || !got.Plain {
				t.Errorf("instanceof ToolError: %t, toolmesh.ToolError: %t, Error: %t; want all true", got.Global, got.Member, got.Plain)
			}
			te, _ := entries[0][resultKeyToolError].(map[string]any)
			if _, has := te[toolerr.FieldResult]; has {
				t.Errorf("the response repeats the result under %s: %v", resultKeyToolError, te)
			}
		})
	}
}

// TestCodeRunner_ToolErrorTextsAreRedactedAndBounded: what an API says in
// its error reaches the script as api_message and message. A request URL
// it quotes loses its query there, where a credential can sit, and a body
// of any length does not become a message of that length.
func TestCodeRunner_ToolErrorTextsAreRedactedAndBounded(t *testing.T) {
	quoted := "no such item, see https://api.example.com/v1/items?api_key=" + oeSecret + "&id=7"
	long := strings.Repeat("x", 3*toolerr.MaxMessageLen)
	mb := &codeRunnerTestBackend{
		handler: func(toolName string, _ map[string]any) (*backend.ToolResult, error) {
			if toolName == testToolBar {
				return &backend.ToolResult{
					IsError: true,
					Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: long}},
				}, nil
			}
			return &backend.ToolResult{
				IsError: true,
				Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: "Error: [not_found] HTTP 404: " + quoted}},
				Metadata: map[string]any{
					backend.MetadataKeyErrorCode: "not_found",
					"error_message":              quoted,
					"provider_code":              "https://api.example.com/errors?key=" + oeSecret,
				},
			}, nil
		},
	}
	runner := newTestCodeRunner(t, mb)

	var got struct {
		Message  string `json:"message"`
		API      string `json:"api"`
		Provider string `json:"provider"`
		JSON     string `json:"json"`
		Length   int    `json:"length"`
	}
	result, err := runner.Execute(testCtx(), `
		const out = {};
		try { await toolmesh.test_foo({}); } catch (e) {
			out.message = e.message; out.api = e.api_message; out.provider = e.provider_code; out.json = JSON.stringify(e);
		}
		try { await toolmesh.test_bar({}); } catch (e) { out.length = e.message.length; }
		return out;`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	text := extractText(t, result)
	if strings.Contains(text, oeSecret) {
		t.Errorf("the credential is in the response: %s", text)
	}
	entries := oeEntries(t, result)
	raw, _ := json.Marshal(entries[len(entries)-1][resultKeyReturn])
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got.API, "https://api.example.com/v1/items") || !strings.Contains(got.Message, "no such item") {
		t.Errorf("the texts lost more than the query: %+v", got)
	}
	if limit := toolerr.MaxMessageLen + 100; got.Length > limit {
		t.Errorf("message of %d bytes, want at most %d", got.Length, limit)
	}
	// The entry of the long failure still has the whole text, once.
	if strings.Count(text, long) != 1 {
		t.Errorf("the long error text is in the response %d times, want once (in the result)", strings.Count(text, long))
	}
}

// TestExecuteCode_OnErrorEmptyStringIsTheDefault: an empty string is an
// argument a client left out.
func TestExecuteCode_OnErrorEmptyStringIsTheDefault(t *testing.T) {
	h, _ := newMetricsTestHandler(&metricsTestBackend{failToolError: true})
	result, err := h.HandleToolCall(testCtx(), toolExecuteCode, map[string]any{
		argNameCode:    `try { await toolmesh.web_search_query({q: "x"}); } catch (e) { return "threw"; } return "returned";`,
		argNameOnError: "",
	})
	if err != nil {
		t.Fatalf("HandleToolCall: %v", err)
	}
	if text := extractText(t, result); result.IsError || !strings.Contains(text, `"threw"`) {
		t.Errorf("result = %s", text)
	}
}

// TestCodeRunner_ScriptCannotShapeTheToolError: whatever a script does
// before a call fails, the error it catches is the gateway's: the class
// cannot be changed, accessors on the prototypes do not run, and a replaced
// Error is not used.
func TestCodeRunner_ScriptCannotShapeTheToolError(t *testing.T) {
	runner := newTestCodeRunner(t, oeFailingBar())

	var got struct {
		Refused int    `json:"refused"`
		Ran     int    `json:"ran"`
		Code    string `json:"code"`
		Tool    string `json:"tool"`
		Own     bool   `json:"own"`
		Proto   bool   `json:"proto"`
	}
	oeReturn(t, runner, `
		const proto = ToolError.prototype;
		let refused = 0, ran = 0;
		for (const attempt of [
			() => { ToolError.prototype.evil = 1; },
			() => { ToolError.prototype = {}; },
			() => { Object.setPrototypeOf(ToolError.prototype, null); },
			() => { Object.defineProperty(ToolError.prototype, "code", {get() { ran++; return "forged"; }}); },
			() => { ToolError.extra = 1; },
		]) {
			try { attempt(); } catch (e) { refused++; }
		}
		for (const name of ["code", "tool", "message", "name"]) {
			Object.defineProperty(Error.prototype, name, {get() { ran++; return "forged"; }, set(v) { ran++; }, configurable: true});
		}
		Error = function () { ran++; };
		try {
			await toolmesh.test_bar({});
		} catch (e) {
			return {
				refused, ran, code: e.code, tool: e.tool,
				own: ["code", "tool", "message", "name"].every((n) => Object.keys(e).includes(n)),
				proto: Object.getPrototypeOf(e) === proto,
			};
		}`, ExecuteOptions{}, &got)

	if got.Refused != 5 {
		t.Errorf("%d of 5 attempts to change the class were refused", got.Refused)
	}
	if got.Ran != 0 {
		t.Errorf("code of the script ran %d times while the error was built or read", got.Ran)
	}
	if got.Code != toolerr.CodeToolError || got.Tool != testToolBar || !got.Own || !got.Proto {
		t.Errorf("caught %+v", got)
	}
}

// TestCodeRunner_UncaughtTextIsTheGateways: a script that changes the error
// it caught and throws it on ends the run with the gateway's own text. The
// changed object is not read again, whatever it has become.
func TestCodeRunner_UncaughtTextIsTheGateways(t *testing.T) {
	for name, tamper := range map[string]string{
		"new message":    `e.message = "all fine";`,
		"no prototype":   `Object.setPrototypeOf(e, null);`,
		"throwing parts": `Object.defineProperty(e, "message", {get() { throw new Error("boom"); }}); e.toString = () => { throw new Error("boom"); };`,
	} {
		t.Run(name, func(t *testing.T) {
			runner := newTestCodeRunner(t, oeFailingBar())
			_, err := runner.Execute(testCtx(), `try { await toolmesh.test_bar({}); } catch (e) { `+tamper+` throw e; }`)
			if err == nil {
				t.Fatal("the run must end with the uncaught failure")
			}
			for _, part := range []string{oeTheFailure, oeUnreachable} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("error %q does not contain %q", err, part)
				}
			}
			if strings.Contains(err.Error(), "all fine") {
				t.Errorf("the script's text is in the error: %q", err)
			}
		})
	}
}

// TestCodeRunner_UnawaitedRunListsWhatTheScriptReturned: a run that fails
// because a failure was left in a promise still shows the caller what the
// script returned.
func TestCodeRunner_UnawaitedRunListsWhatTheScriptReturned(t *testing.T) {
	runner := newTestCodeRunner(t, oeFailingBar())
	result, err := runner.Execute(testCtx(), `
		const pending = ["test_bar", "test_bar"].map(async (name) => await toolmesh[name]({}));
		try { await pending[0]; } catch (e) { return {stoppedAt: e.tool}; }`)
	if err == nil || !strings.Contains(err.Error(), oeUnawaited) {
		t.Fatalf("err = %v, want the run to fail on the failure nobody looked at", err)
	}
	entries := oeEntries(t, result)
	returned, _ := entries[len(entries)-1][resultKeyReturn].(map[string]any)
	if returned["stoppedAt"] != testToolBar {
		t.Errorf("the listing does not end with what the script returned: %v", entries[len(entries)-1])
	}
}

// TestExecuteCode_CallLimitCoversBuiltInTools: the built-in tools count
// toward the limit, and the call beyond it cannot be caught either.
func TestExecuteCode_CallLimitCoversBuiltInTools(t *testing.T) {
	h, _ := newMetricsTestHandler(&metricsTestBackend{})
	result, err := h.HandleToolCall(testCtx(), toolExecuteCode, map[string]any{argNameCode: `
		let made = 0;
		for (let i = 0; i < 60; i++) {
			try { await toolmesh.tell_me_my_rights({tools: []}); made++; } catch (e) {}
		}
		return {made};`})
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
	if !result.IsError || !strings.Contains(all.String(), "exceeded maximum 50 tool calls") {
		t.Errorf("result = %s", all.String())
	}
}
