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
	"time"

	"github.com/dop251/goja"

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

// TestToolErrors_BuildsWithoutRunningTheScript: goja calls a tool function
// itself, with no frame of the script open, when the function is a getter
// of the value a script returned. A ToolError built then must not run the
// promise reactions the script left pending, and must leave an interrupt
// that is under way to the script it is meant for. Before, the reactions
// ran while the error was built, and an interrupt raised in one was taken
// for an error of the constructor: the deadline of the run was gone, and a
// script that went on after it never ended.
func TestToolErrors_BuildsWithoutRunningTheScript(t *testing.T) {
	failure := toolerr.New(dadl.ErrCodeNotFound, "no such item")

	// pending leaves a reaction pending in rt: a getter schedules it, and
	// goja runs the getter for the export without working off the jobs.
	pending := func(t *testing.T, rt *goja.Runtime) {
		t.Helper()
		val, err := rt.RunString(`({get a() { Promise.resolve().then(() => { ran() }); return 1 }})`)
		if err != nil {
			t.Fatalf("RunString: %v", err)
		}
		val.Export()
	}

	t.Run("no pending reaction runs", func(t *testing.T) {
		rt := goja.New()
		newToolError := ToolErrors(rt)
		ran := 0
		_ = rt.Set("ran", func() { ran++ })
		pending(t, rt)

		if obj := newToolError(failure); obj == nil || obj.Get(toolerr.FieldCode).String() != dadl.ErrCodeNotFound {
			t.Fatalf("ToolError = %v, want the fields of the failure", obj)
		}
		if ran != 0 {
			t.Errorf("the pending reaction ran %d times while the error was built", ran)
		}
	})

	t.Run("an interrupt stays for the script", func(t *testing.T) {
		rt := goja.New()
		newToolError := ToolErrors(rt)
		_ = rt.Set("ran", func() {})
		pending(t, rt)
		rt.Interrupt(context.DeadlineExceeded)

		obj := newToolError(failure)
		if proto := rt.Get(toolerr.Name).ToObject(rt).Get("prototype"); obj == nil || !obj.Prototype().SameAs(proto) {
			t.Errorf("ToolError = %v, want an error of the class", obj)
		}
		_, err := rt.RunString(`1`)
		if _, ok := Interrupted(err); !ok || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("the script ran on after the error was built: %v, want the interrupt", err)
		}
	})

	t.Run("only a value of the sandbox becomes the result", func(t *testing.T) {
		rt := goja.New()
		newToolError := ToolErrors(rt)

		withMap := *failure
		withMap.Result = map[string]any{"exit_code": 3}
		if got := newToolError(&withMap).Get(toolerr.FieldResult); got != nil {
			t.Errorf("a Go map became the result: %v", got)
		}

		own := rt.NewObject()
		_ = own.Set("exit_code", 3)
		withValue := *failure
		withValue.Result = own
		obj := newToolError(&withValue)
		if got := obj.Get(toolerr.FieldResult); got == nil || !got.SameAs(own) {
			t.Errorf("result = %v, want the object of the sandbox", got)
		}
		for _, key := range obj.Keys() {
			if key == toolerr.FieldResult {
				t.Error("the result is enumerable")
			}
		}
	})
}

// TestExecute_FailedCallKeepsTheDeadline: a composite whose return value
// has a failing tool function as a getter, next to a getter that left a
// reaction pending, ends at its deadline. The text of the error it ends on
// is the script's to make, and here it does not return.
func TestExecute_FailedCallKeepsTheDeadline(t *testing.T) {
	failing := func(context.Context, string, map[string]any) (any, error) {
		return nil, toolerr.New(dadl.ErrCodeNotFound, "no such item")
	}
	comp := dadl.CompositeDef{
		Code: `
			Error.prototype.toString = function() { for (;;) {} };
			const ret = {};
			Object.defineProperty(ret, "a", {enumerable: true, get() { Promise.resolve().then(() => { for (;;) {} }); return 1; }});
			Object.defineProperty(ret, "b", {enumerable: true, get: api.lookup});
			return ret;`,
		Timeout: shortTimeout,
	}
	done := make(chan error, 1)
	go func() {
		_, err := Execute(context.Background(), &comp, "late", []string{teTool}, failing, map[string]any{})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("error = %v, want the deadline", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the composite still runs 10 s after a deadline of " + shortTimeout)
	}
}
