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
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// teTool is the tool the probe composite calls; teKeyText is the key under
// which it reports String(e).
const (
	teTool    = "lookup"
	teKeyText = "text"
)

// teCatch is a composite that calls one tool and returns what it caught.
const teCatch = `
try {
  await api.lookup({});
} catch (e) {
  return {
    isError: e instanceof Error, text: String(e), hasValue: e.value !== undefined,
    name: e.name, code: e.code, tool: e.tool, backend: e.backend, trace_id: e.trace_id,
    http_status: e.http_status, provider_code: e.provider_code, api_message: e.api_message,
    retryable: e.retryable,
  };
}
return "no error";
`

// A failed api.* call throws a ToolError, whatever kind of error the tool
// executor returned: a structured one keeps its fields, an API error brings
// those of the API's answer, and any other error is a tool_error named
// after the call.
func TestExecute_FailedCallThrowsToolError(t *testing.T) {
	structured := toolerr.New(toolerr.CodeDenied, "user u1 is not authorized to execute child tool shop_lookup")
	structured.Tool, structured.Backend, structured.TraceID = "shop_lookup", "shop", "t-1"

	cases := []struct {
		name string
		err  error
		want map[string]any
	}{
		{
			name: "structured error",
			err:  structured,
			want: map[string]any{
				teKeyText:         "ToolError: composite probe: api.lookup failed: user u1 is not authorized to execute child tool shop_lookup",
				toolerr.FieldCode: toolerr.CodeDenied, toolerr.FieldTool: "shop_lookup", toolerr.FieldBackend: "shop", toolerr.FieldTraceID: "t-1",
				toolerr.FieldRetryable: false,
			},
		},
		{
			name: "API error",
			err: fmt.Errorf("max retries (3) exceeded: %w", &dadl.APIError{
				Code: dadl.ErrCodeUnavailable, HTTPStatus: http.StatusServiceUnavailable,
				Message: "busy", ProviderCode: "overloaded", Retryable: true,
			}),
			want: map[string]any{
				teKeyText:         "ToolError: composite probe: api.lookup failed: max retries (3) exceeded: [unavailable] HTTP 503: busy (provider_code=overloaded)",
				toolerr.FieldCode: dadl.ErrCodeUnavailable, toolerr.FieldTool: teTool, toolerr.FieldBackend: "", toolerr.FieldTraceID: "",
				toolerr.FieldHTTPStatus: int64(http.StatusServiceUnavailable), toolerr.FieldProviderCode: "overloaded", toolerr.FieldAPIMessage: "busy",
				toolerr.FieldRetryable: true,
			},
		},
		{
			name: "any other error",
			err:  errors.New("connection refused"),
			want: map[string]any{
				teKeyText:         "ToolError: composite probe: api.lookup failed: connection refused",
				toolerr.FieldCode: toolerr.CodeToolError, toolerr.FieldTool: teTool, toolerr.FieldBackend: "", toolerr.FieldTraceID: "",
				toolerr.FieldRetryable: false,
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			failing := func(context.Context, string, map[string]any) (any, error) { return nil, tc.err }
			res, err := Execute(context.Background(), &dadl.CompositeDef{Code: teCatch}, "probe", []string{teTool}, failing, nil)
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			got, ok := res.Value.(map[string]any)
			if !ok {
				t.Fatalf("composite returned %v", res.Value)
			}
			if got["isError"] != true || got[toolerr.FieldName] != toolerr.Name {
				t.Errorf("caught %v, want an Error named %s", got, toolerr.Name)
			}
			if got["hasValue"] != false {
				t.Error("the error exposes the Go error behind it as e.value")
			}
			for key, want := range tc.want {
				if got[key] != want {
					t.Errorf("%s = %#v, want %#v", key, got[key], want)
				}
			}
			for _, key := range []string{toolerr.FieldHTTPStatus, toolerr.FieldProviderCode, toolerr.FieldAPIMessage} {
				if _, wanted := tc.want[key]; !wanted && got[key] != nil {
					t.Errorf("%s = %#v on a failure that has none", key, got[key])
				}
			}
		})
	}
}

// A composite that does not catch the failure of a child call fails with a
// text that names the ToolError. Callers of the composite read that text.
func TestExecute_UncaughtChildFailureText(t *testing.T) {
	failing := func(context.Context, string, map[string]any) (any, error) {
		return nil, errors.New("connection refused")
	}
	_, err := Execute(context.Background(), &dadl.CompositeDef{Code: `return await api.lookup({});`}, "probe", []string{teTool}, failing, nil)
	want := "composite probe: promise rejected: ToolError: composite probe: api.lookup failed: connection refused"
	if err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}
}

// A composite that runs out of its time fails with an error that still is
// the deadline, so that its caller can tell a timeout from other failures.
func TestExecute_TimeoutKeepsTheDeadlineInTheChain(t *testing.T) {
	slow := func(ctx context.Context, _ string, _ map[string]any) (any, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	comp := &dadl.CompositeDef{Code: `try { await api.lookup({}); } catch (e) {} while (true) {}`, Timeout: "100ms"}
	_, err := Execute(context.Background(), comp, "probe", []string{teTool}, slow, nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want the deadline in its chain", err)
	}
	if got := toolerr.From(err).Code; got != dadl.ErrCodeTimeout {
		t.Errorf("code = %q, want %q", got, dadl.ErrCodeTimeout)
	}
	if want := "composite probe: interrupted: composite probe: context deadline exceeded"; err.Error() != want {
		t.Errorf("text = %q, want %q", err, want)
	}
}
