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
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
)

// Fixture of the Code Mode query array test.
const (
	cqBackend = "svc"
	cqTool    = "svc_list"
	cqIDs789  = "ids=7&ids=8&ids=9"
	// cqPolicy refuses a call whose ids reach the gate as anything but a
	// list. Its presence also makes the gate pass the arguments through
	// JSON and write them back, as every gate with a policy does.
	cqPolicy = `if (ctx.phase === "pre" && ctx.tool === "svc_list" && !Array.isArray(ctx.params.ids)) {
    throw "policy saw ids as " + typeof ctx.params.ids;
}`
)

// queryArrayFixture is execute_code and the executor over a REST backend
// with one GET tool that takes an `in: query` array.
type queryArrayFixture struct {
	runner *CodeRunner
	exec   *executor.Executor
	seen   func() []string // the raw query of every request the API got
}

// newQueryArrayFixture builds the fixture, with or without a gate policy.
func newQueryArrayFixture(t *testing.T, withPolicy bool) *queryArrayFixture {
	t.Helper()
	var (
		mu      sync.Mutex
		queries []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok": true}`))
	}))
	t.Cleanup(srv.Close)

	logger := handlerTestLogger()
	spec := &dadl.Spec{
		Spec: "https://dadl.ai/spec/dadl-spec-v0.2.md",
		Backend: dadl.BackendDef{
			Name: cqBackend, Type: "rest", BaseURL: srv.URL,
			Tools: map[string]dadl.ToolDef{
				"list": {
					Method: http.MethodGet, Path: "/items", Access: testAccessRead,
					Params: map[string]dadl.ParamDef{"ids": {Type: jsonTypeArray, In: paramInQuery}},
				},
			},
		},
	}
	svc, err := backend.NewRESTAdapter(spec, credentials.NewEmbeddedStore(), logger, backend.RESTAdapterOptions{AllowPrivateURL: true, Unbound: true})
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}
	cb := backend.NewCompositeBackend(map[string]backend.ToolBackend{cqBackend: svc})

	var pipeline *gate.Pipeline
	if withPolicy {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "ids.js"), []byte(cqPolicy), 0o600); err != nil {
			t.Fatal(err)
		}
		g, err := gate.New(dir, logger)
		if err != nil {
			t.Fatalf("gate.New: %v", err)
		}
		pipeline = gate.NewPipeline([]gate.Evaluator{g})
	}
	exec := executor.New(nil, nil, cb, pipeline, nil, 10*time.Second, logger, nil, nil)
	tools, err := cb.ListTools(context.Background())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	return &queryArrayFixture{
		runner: NewCodeRunner(tools, nil, exec, nil, logger),
		exec:   exec,
		seen: func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(queries)
		},
	}
}

// queryArrayScript is the execute_code script that passes the JavaScript expression
// ids to the tool and returns its result as text.
func queryArrayScript(ids string) string {
	return fmt.Sprintf("const r = await toolmesh.%s({ids: %s}); return typeof r === \"string\" ? r : JSON.stringify(r);", cqTool, ids)
}

// run passes the JavaScript expression ids to the tool in execute_code and
// returns the text of the response.
func (f *queryArrayFixture) run(t *testing.T, ids string) string {
	t.Helper()
	res, err := f.runner.Execute(testCtx(), queryArrayScript(ids))
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	return ecResultText(t, res)
}

// TestCodeRunner_QueryArrayTypedArrays pins that a typed array of a Code
// Mode script for an `in: query` parameter reaches the gate, the audit log
// and the API in the same shape, with or without a gate policy. A
// Uint8Array or Uint8ClampedArray arrives as a Go byte slice, which JSON
// writes as base64 text, so it is refused with invalid_input before the
// gate. Before, it went out as one pair per element without a policy, and
// with one the policy saw base64 text and the call failed after the gate
// with a misleading type error. Other typed arrays are lists in JSON and go
// out like a plain array. Where Code Mode itself turns a byte array into the
// list of its numbers before the call, the byte array goes out like that
// list; the test holds for either path, as long as gate and API agree.
func TestCodeRunner_QueryArrayTypedArrays(t *testing.T) {
	const byteArray = "a byte array (such as a Uint8Array) is base64 text in JSON, not a list"
	cases := []struct {
		name string
		ids  string // the JavaScript expression passed as ids
		want string // a part of the refusal; empty when the call goes out
	}{
		{name: "plain array", ids: "[7, 8, 9]"},
		{name: "Int16Array", ids: "new Int16Array([7, 8, 9])"},
		{name: "Uint8Array", ids: "new Uint8Array([7, 8, 9])", want: byteArray},
		{name: "Uint8ClampedArray", ids: "new Uint8ClampedArray([7, 8, 9])", want: byteArray},
	}
	for _, withPolicy := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%s/policy=%t", tc.name, withPolicy), func(t *testing.T) {
				f := newQueryArrayFixture(t, withPolicy)
				text := f.run(t, tc.ids)
				if tc.want == "" {
					if got := f.seen(); !slices.Equal(got, []string{cqIDs789}) {
						t.Errorf("queries = %q, want [%q]; result: %s", got, cqIDs789, text)
					}
					return
				}
				got := f.seen()
				if slices.Equal(got, []string{cqIDs789}) && !strings.Contains(text, dadl.ErrCodeInvalidInput) {
					return // Code Mode passed the byte array as the list of its numbers
				}
				if len(got) != 0 {
					t.Errorf("the API got %q, want no request", got)
				}
				if !strings.Contains(text, tc.want) || !strings.Contains(text, dadl.ErrCodeInvalidInput) {
					t.Errorf("result = %s, want an invalid_input refusal with %q", text, tc.want)
				}
			})
		}
	}
}

// TestQueryArrayNonFiniteNumbers pins that a NaN or an infinity in an
// `in: query` array is refused with invalid_input before the gate, with or
// without a policy. A Code Mode script passes them as NaN and Infinity, and
// JSON has no form for them, so neither a policy nor the audit log could
// see the value. Before, the call went out as ids=NaN without a policy.
// The execute_code response cannot quote the refused call, since it lists
// a failed call's arguments and JSON cannot hold them, so the refusal is
// read at the executor; the script only shows that no request goes out.
// Where Code Mode itself refuses the value before the call, the run ends
// with that refusal naming the element; no request goes out either way.
func TestQueryArrayNonFiniteNumbers(t *testing.T) {
	cases := []struct {
		name string
		js   string
		val  []any
		want string
	}{
		{"NaN", "[NaN, 5]", []any{math.NaN(), 5.0}, `parameter "ids": element 0 is NaN, but a query carries only finite numbers`},
		{"Infinity", "[5, Infinity]", []any{5.0, math.Inf(1)}, `parameter "ids": element 1 is +Inf, but a query carries only finite numbers`},
		{"negative Infinity", "new Float64Array([-Infinity])", []any{math.Inf(-1)}, `parameter "ids": element 0 is -Inf`},
	}
	for _, withPolicy := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%s/policy=%t", tc.name, withPolicy), func(t *testing.T) {
				f := newQueryArrayFixture(t, withPolicy)
				res, err := f.exec.ExecuteTool(testCtx(), executor.ExecuteToolRequest{
					ToolName: cqTool,
					Params:   map[string]any{"ids": tc.val},
				})
				if err != nil {
					t.Fatalf("ExecuteTool: %v", err)
				}
				if text := ecResultText(t, res); !res.IsError || res.Metadata["error_code"] != dadl.ErrCodeInvalidInput || !strings.Contains(text, tc.want) {
					t.Errorf("result = %s (metadata %v), want an invalid_input refusal with %q", text, res.Metadata, tc.want)
				}
				if _, err := f.runner.Execute(testCtx(), queryArrayScript(tc.js)); err != nil && !strings.Contains(err.Error(), `"ids[`) {
					t.Fatalf("Execute: %v", err)
				}
				if got := f.seen(); len(got) != 0 {
					t.Errorf("the API got %q, want no request", got)
				}
			})
		}
	}
}
