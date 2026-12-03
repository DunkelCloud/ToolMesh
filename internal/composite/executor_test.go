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
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/dop251/goja"
)

// mockExecutor returns a ToolExecutor that responds with predefined results.
func mockExecutor(results map[string]any) ToolExecutor {
	return func(ctx context.Context, toolName string, params map[string]any) (any, error) {
		r, ok := results[toolName]
		if !ok {
			return nil, fmt.Errorf("tool %q not found", toolName)
		}
		return r, nil
	}
}

// shortTimeout is the time of a composite whose script is meant to end in
// an error or to run into its end.
const shortTimeout = "300ms"

func TestExecute(t *testing.T) {
	tests := []struct {
		name      string
		comp      dadl.CompositeDef
		tools     []string
		executor  ToolExecutor
		params    map[string]any
		wantErr   string
		checkFunc func(t *testing.T, r *Result)
	}{
		{
			name: "happy path — calls two tools and joins results",
			comp: dadl.CompositeDef{
				Description: "join test",
				Code: `
					const items = await api.list_items();
					const status = await api.get_status();
					return { items: items, status: status };
				`,
				Timeout: "10s",
			},
			tools: []string{"list_items", "get_status"},
			executor: mockExecutor(map[string]any{
				"list_items": []any{map[string]any{"id": "a", "name": "Item A"}},
				"get_status": map[string]any{"ok": true},
			}),
			checkFunc: func(t *testing.T, r *Result) {
				if r.Value == nil {
					t.Fatal("result value is nil")
				}
				m, ok := r.Value.(map[string]any)
				if !ok {
					t.Fatalf("expected map, got %T", r.Value)
				}
				if m["status"] == nil {
					t.Error("status is nil")
				}
				if len(r.AuditEvents) != 2 {
					t.Errorf("expected 2 audit events, got %d", len(r.AuditEvents))
				}
			},
		},
		{
			name: "params passed through",
			comp: dadl.CompositeDef{
				Description: "params test",
				Code:        `return params.filter_on;`,
				Timeout:     "5s",
			},
			tools:    []string{},
			executor: mockExecutor(nil),
			params:   map[string]any{"filter_on": true},
			checkFunc: func(t *testing.T, r *Result) {
				if r.Value != true {
					t.Errorf("expected true, got %v", r.Value)
				}
			},
		},
		{
			name: "timeout kills infinite loop",
			comp: dadl.CompositeDef{
				Description: "timeout test",
				Code:        `while(true) {}`,
				Timeout:     "100ms",
			},
			tools:    []string{},
			executor: mockExecutor(nil),
			wantErr:  "interrupted",
		},
		{
			name: "call depth exceeded",
			comp: dadl.CompositeDef{
				Description: "depth test",
				Code: `
					for (let i = 0; i < 51; i++) {
						await api.ping();
					}
				`,
				Timeout: "10s",
			},
			tools: []string{"ping"},
			executor: mockExecutor(map[string]any{
				"ping": "pong",
			}),
			wantErr: "exceeded maximum",
		},
		{
			name: "empty result returns null",
			comp: dadl.CompositeDef{
				Description: "empty test",
				Code:        `// no return`,
				Timeout:     "5s",
			},
			tools:    []string{},
			executor: mockExecutor(nil),
			checkFunc: func(t *testing.T, r *Result) {
				if r.Value != nil {
					t.Errorf("expected nil, got %v", r.Value)
				}
			},
		},
		{
			name: "console.log captured",
			comp: dadl.CompositeDef{
				Description: "console test",
				Code:        `console.log("hello", "world"); return 42;`,
				Timeout:     "5s",
			},
			tools:    []string{},
			executor: mockExecutor(nil),
			checkFunc: func(t *testing.T, r *Result) {
				if len(r.ConsoleOutput) != 1 {
					t.Fatalf("expected 1 console line, got %d", len(r.ConsoleOutput))
				}
				if !strings.Contains(r.ConsoleOutput[0], "hello") {
					t.Errorf("console output = %q, want to contain 'hello'", r.ConsoleOutput[0])
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			result, err := Execute(ctx, &tt.comp, "test_composite", tt.tools, tt.executor, tt.params)

			if tt.wantErr != "" {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tt.wantErr)
				}
				if !strings.Contains(err.Error(), tt.wantErr) {
					t.Errorf("error %q does not contain %q", err.Error(), tt.wantErr)
				}
				return
			}

			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.checkFunc != nil {
				tt.checkFunc(t, result)
			}
		})
	}
}

// TestExecute_ReturnValueGetters pins that a getter of the return value
// that throws, also an error goja raises itself or a value without a text
// form, or that still runs at the end of the composite's time, is the error
// of the run. Before, goja's export handed it over as a panic, which left
// Execute.
func TestExecute_ReturnValueGetters(t *testing.T) {
	for code, want := range map[string]string{
		`return {get broken() { throw new Error("getter broke"); }};`:                          "return value: Error: getter broke",
		`return {get endless() { for (;;) {} }};`:                                              "deadline exceeded",
		`return Object.defineProperty({}, "a", {get: Map.prototype.clear, enumerable: true});`: "return value: TypeError: ",
		`return {get a() { throw Object.create(null); }};`:                                     "return value: " + noTextForm,
	} {
		comp := dadl.CompositeDef{Code: code, Timeout: shortTimeout}
		_, err := Execute(context.Background(), &comp, "getters", nil, mockExecutor(nil), map[string]any{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", code, err, want)
		}
	}
}

// TestExecute_RejectionWithoutText pins that a composite whose promise is
// rejected with a value without a text form, such as an object without a
// prototype or one whose toString throws, ends with an error that says so,
// also when goja raises its own error for the text as a value of a type it
// does not export, and one whose toString still runs at the end of its time
// like any timeout. Before, goja handed what the toString threw over as a
// panic, which left Execute.
func TestExecute_RejectionWithoutText(t *testing.T) {
	for code, want := range map[string]string{
		`throw Object.create(null);`:                                 "promise rejected: " + noTextForm,
		`throw {toString() { throw new Error("rejection text"); }};`: "promise rejected: " + noTextForm,
		`throw {[Symbol.toPrimitive]: BigInt};`:                      "promise rejected: " + noTextForm,
		`throw {toString() { for (;;) {} }};`:                        "promise rejected: interrupted: composite rejections: ",
		`throw new Error("plain rejection");`:                        "promise rejected: Error: plain rejection",
	} {
		comp := dadl.CompositeDef{Code: code, Timeout: shortTimeout}
		_, err := Execute(context.Background(), &comp, "rejections", nil, mockExecutor(nil), map[string]any{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", code, err, want)
		}
	}
}

// TestExecute_ProxyThrownOutsideTheWrapper pins that a composite that
// throws a Proxy outside the function its code is wrapped in ends with an
// error; goja runs none of the Proxy's traps for that. Before, errors.As
// looked for an interrupt in the exception, and goja walked the prototype
// chain of the thrown value for it outside the run: what a getPrototypeOf
// trap threw, or a revoked Proxy, left Execute as a panic.
func TestExecute_ProxyThrownOutsideTheWrapper(t *testing.T) {
	for thrown, want := range map[string]string{
		`throw new Proxy({}, {getPrototypeOf() { throw new Error("trap"); }});`: "composite outside: [object Object]",
		`const r = Proxy.revocable({}, {}); r.revoke(); throw r.proxy;`:         "composite outside: " + noTextForm,
	} {
		comp := dadl.CompositeDef{Code: "})();\n" + thrown + "\n(async function() {", Timeout: shortTimeout}
		_, err := Execute(context.Background(), &comp, "outside", nil, mockExecutor(nil), map[string]any{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", thrown, err, want)
		}
	}
}

// TestThrownError_PanicOfGoCode pins that ThrownError lets a panic of Go
// code the toString of a thrown value called go on, as it goes on when the
// script makes the call itself: it is a bug, not a value without a text
// form. Before, ThrownError took every panic for one.
func TestThrownError_PanicOfGoCode(t *testing.T) {
	errGoBug := errors.New("a bug in Go code")
	rt := goja.New()
	_ = rt.Set("goBug", func(goja.FunctionCall) goja.Value { panic(errGoBug) })
	thrown, err := rt.RunString(`({toString() { goBug(); return "never"; }})`)
	if err != nil {
		t.Fatalf("make the value: %v", err)
	}
	defer func() {
		if stop, _ := recover().(error); !errors.Is(stop, errGoBug) {
			t.Errorf("panic = %v, want the panic of the Go code", stop)
		}
	}()
	err = ThrownError(thrown)
	t.Errorf("error = %v, want the panic of the Go code", err)
}

func TestExecute_SandboxViolations(t *testing.T) {
	tests := []struct {
		name    string
		code    string
		wantErr string
	}{
		{
			name:    "fetch blocked",
			code:    `fetch("http://evil.com")`,
			wantErr: testErrNotDefined,
		},
		{
			name:    "require blocked",
			code:    `require("fs")`,
			wantErr: testErrNotDefined,
		},
		{
			name:    "eval blocked",
			code:    `eval("1+1")`,
			wantErr: "not allowed",
		},
		{
			name:    "Function constructor blocked",
			code:    `Function("return 1")()`,
			wantErr: "not allowed",
		},
		{
			name:    "process.env blocked",
			code:    `process.env.SECRET`,
			wantErr: testErrNotDefined,
		},
		{
			name:    "setTimeout blocked",
			code:    `setTimeout(() => {}, 100)`,
			wantErr: testErrNotDefined,
		},
		{
			name:    "globalThis blocked",
			code:    `globalThis.fetch`,
			wantErr: testErrNotDefined,
		},
		{
			name:    "XMLHttpRequest blocked",
			code:    `new XMLHttpRequest()`,
			wantErr: testErrNotDefined,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			comp := dadl.CompositeDef{
				Description: "sandbox test",
				Code:        tt.code,
				Timeout:     "5s",
			}
			ctx := context.Background()
			_, err := Execute(ctx, &comp, "test_sandbox", nil, mockExecutor(nil), nil)
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not contain %q", err.Error(), tt.wantErr)
			}
		})
	}
}
