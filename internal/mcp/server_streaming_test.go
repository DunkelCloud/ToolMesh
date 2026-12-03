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
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
)

// decodeJSONMap unmarshals a JSON object string into a map, failing the test on
// error.
func decodeJSONMap(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("decode JSON %q: %v", s, err)
	}
	return m
}

// extractSSEData returns the JSON payload of the single SSE "data:" line in an
// event-stream body.
func extractSSEData(t *testing.T, body string) string {
	t.Helper()
	for _, line := range strings.Split(body, "\n") {
		if rest, ok := strings.CutPrefix(line, "data: "); ok {
			return rest
		}
	}
	t.Fatalf("no SSE data line in body: %q", body)
	return ""
}

// When the client advertises SSE, a tools/call is delivered as a text/event-stream
// whose final "message" event carries the JSON-RPC result.
func TestServer_MCP_ToolsCall_SSE(t *testing.T) {
	_, mux := newTestServer(t, &config.Config{APIKey: testAPIKey})

	body := `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"test:tool","arguments":{}}}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(body))
	authorize(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/event-stream") {
		t.Fatalf("Content-Type = %q, want text/event-stream", ct)
	}
	out := w.Body.String()
	if !strings.Contains(out, "event: message") {
		t.Errorf("body missing SSE message event: %q", out)
	}

	resp := decodeJSONMap(t, extractSSEData(t, out))
	if resp["error"] != nil {
		t.Fatalf("unexpected error: %v", resp["error"])
	}
	if resp["id"].(float64) != 7 {
		t.Errorf("id = %v, want 7", resp["id"])
	}
	if _, ok := resp["result"].(map[string]any); !ok {
		t.Errorf("missing result object: %v", resp["result"])
	}
}

// panickingBackend panics in every call.
type panickingBackend struct{ mockTestBackend }

func (*panickingBackend) Execute(context.Context, string, map[string]any) (*backend.ToolResult, error) {
	panic("backend fell over")
}

// A streamed tools/call runs in a goroutine of its own, which the
// PanicRecovery middleware does not guard. A panic there must not end the
// process: the client gets the answer of a failed call, and the log gets
// the panic with its stack.
func TestServer_MCP_ToolsCall_SSE_PanicIsRecovered(t *testing.T) {
	var logged bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelError}))
	cfg := &config.Config{APIKey: testAPIKey}
	mb := &panickingBackend{}
	exec := executor.New(nil, nil, mb, nil, nil, 120*time.Second, logger, nil, nil)
	srv := NewServer(NewHandler(exec, mb, nil, "", nil, logger, false), cfg, logger, nil, nil, nil, nil, nil, nil)
	mux := http.NewServeMux()
	srv.SetupRoutes(mux)

	body := `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"test:tool","arguments":{}}}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(body))
	authorize(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	resp := decodeJSONMap(t, extractSSEData(t, w.Body.String()))
	rpcErr, ok := resp["error"].(map[string]any)
	if !ok {
		t.Fatalf("no JSON-RPC error in the response: %v", resp)
	}
	if rpcErr["message"] != msgInternalError {
		t.Errorf("error message = %v, want the text of an internal error", rpcErr["message"])
	}
	if strings.Contains(w.Body.String(), "fell over") {
		t.Errorf("the response carries the panic: %q", w.Body.String())
	}
	for _, part := range []string{"panic recovered in streaming tool call", "backend fell over", "stack="} {
		if !strings.Contains(logged.String(), part) {
			t.Errorf("the log misses %q: %s", part, logged.String())
		}
	}
}

// A streamed execute_code whose script leaves a value the gateway cannot
// read, or makes the JavaScript engine fail outside of a running script,
// ends as a failed run with its reason. Before, such a script ended the
// process.
func TestServer_MCP_ExecuteCode_SSE_HostileScript(t *testing.T) {
	cases := []struct {
		name string
		code string
		want string
	}{
		{
			name: "getter of the returned object throws",
			code: `return {get x() { throw new Error("boom") }};`,
			want: "the script ended with a value that could not be read: Error: boom",
		},
		{
			name: "throw of an object without prototype",
			code: `throw Object.create(null);`,
			want: "the script ended with a value that could not be read: TypeError",
		},
		{
			name: "promise settled by a function of the script that throws",
			code: `class P extends Promise { static get [Symbol.species]() {
				return function(executor) { executor(() => { throw new Error("settled") }, () => {}) } } }
				P.resolve(1).then(x => x); return 1;`,
			want: "execute_code: Error: settled",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, mux := newTestServer(t, &config.Config{APIKey: testAPIKey})

			code, err := json.Marshal(tc.code)
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			body := `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"execute_code","arguments":{"code":` + string(code) + `}}}`
			req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(body))
			authorize(req)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, req)

			resp := decodeJSONMap(t, extractSSEData(t, w.Body.String()))
			result, ok := resp["result"].(map[string]any)
			if !ok {
				t.Fatalf("no result in the response: %v", resp)
			}
			if result["isError"] != true {
				t.Errorf("isError = %v, want true", result["isError"])
			}
			if text := w.Body.String(); !strings.Contains(text, tc.want) {
				t.Errorf("the response lacks %q: %s", tc.want, text)
			}
		})
	}
}

// A client that does not advertise SSE gets a buffered JSON response.
func TestServer_MCP_ToolsCall_JSONFallback(t *testing.T) {
	_, mux := newTestServer(t, &config.Config{APIKey: testAPIKey})

	body := `{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"test:tool","arguments":{}}}`
	req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(body))
	authorize(req)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, req)

	if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json", ct)
	}
	if strings.Contains(w.Body.String(), "event: message") {
		t.Errorf("non-SSE client should not receive an event-stream body: %q", w.Body.String())
	}
	resp := decodeJSONMap(t, w.Body.String())
	if resp["error"] != nil {
		t.Fatalf("unexpected error: %v", resp["error"])
	}
	if _, ok := resp["result"].(map[string]any); !ok {
		t.Errorf("missing result object: %v", resp["result"])
	}
}

func TestAcceptsSSE(t *testing.T) {
	tests := []struct {
		accept string
		want   bool
	}{
		{"application/json, text/event-stream", true},
		{"text/event-stream", true},
		{"application/json", false},
		{"*/*", false},
		{"", false},
	}
	for _, tt := range tests {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", nil)
		if tt.accept != "" {
			r.Header.Set("Accept", tt.accept)
		}
		if got := acceptsSSE(r); got != tt.want {
			t.Errorf("acceptsSSE(%q) = %v, want %v", tt.accept, got, tt.want)
		}
	}
}

func TestToolCallErrorMessage(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{context.DeadlineExceeded, "Tool call timed out before the backend responded"},
		{context.Canceled, "Tool call was canceled"},
		{errStub("boom"), msgInternalError},
	}
	for _, tt := range tests {
		if got := toolCallErrorMessage(tt.err); got != tt.want {
			t.Errorf("toolCallErrorMessage(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}

type errStub string

func (e errStub) Error() string { return string(e) }
