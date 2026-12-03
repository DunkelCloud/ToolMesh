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
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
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

// An execute_code whose script makes the JavaScript engine fail outside of
// a running script, with a function of its own that the engine settles a
// promise with, ends as a failed run with its reason, streamed or not.
// Before, the failure left the run as a panic; when the text of what the
// function threw could not be taken either, taking it for the log or for
// the error of the call ended the process, on both paths.
func TestServer_MCP_ExecuteCode_PromiseSettledByTheScript(t *testing.T) {
	const species = `class P extends Promise { static get [Symbol.species]() {
		return function(executor) { executor(() => { %s }, () => {}) } } }
		P.resolve(1).then(x => x); return 1;`
	cases := []struct {
		name   string
		thrown string
		want   string
	}{
		{"an Error", `throw new Error("settled")`, "execute_code: Error: settled"},
		{"a value whose text throws in turn", `throw {toString() { throw {toString() { throw 1 }} }}`, gcNoText},
		{"a value whose text throws a value of its kind", `function T() { this.toString = function() { throw new T() } } throw new T()`, gcNoText},
	}
	for _, tc := range cases {
		for _, accept := range []string{mimeJSON + ", " + mimeEventStream, mimeJSON} {
			t.Run(tc.name+", Accept: "+accept, func(t *testing.T) {
				_, mux := newTestServer(t, &config.Config{APIKey: testAPIKey})

				code, err := json.Marshal(strings.Replace(species, "%s", tc.thrown, 1))
				if err != nil {
					t.Fatalf("marshal: %v", err)
				}
				body := `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"execute_code","arguments":{"code":` + string(code) + `}}}`
				req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(body))
				authorize(req)
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", accept)
				w := httptest.NewRecorder()
				mux.ServeHTTP(w, req)

				answer := w.Body.String()
				if strings.Contains(accept, mimeEventStream) {
					answer = extractSSEData(t, answer)
				}
				resp := decodeJSONMap(t, answer)
				result, ok := resp["result"].(map[string]any)
				if !ok {
					t.Fatalf("no result in the response: %v", resp)
				}
				if result["isError"] != true {
					t.Errorf("isError = %v, want true", result["isError"])
				}
				if !strings.Contains(answer, tc.want) {
					t.Errorf("the response lacks %q: %s", tc.want, answer)
				}
			})
		}
	}
}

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

// panickingTestBackend is a backend whose every call panics.
type panickingTestBackend struct{ mockTestBackend }

func (*panickingTestBackend) Execute(context.Context, string, map[string]any) (*backend.ToolResult, error) {
	panic("backend fault")
}

// A panic in a call on the SSE path is the call's error. Before, the call
// ran on a goroutine of its own without recovery, out of the reach of
// PanicRecovery, and the panic ended the process.
func TestServer_MCP_ToolsCall_SSEPanic(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	mb := &panickingTestBackend{}
	exec := executor.New(nil, nil, mb, nil, nil, 120*time.Second, logger, nil, nil)
	srv := NewServer(NewHandler(exec, mb, nil, "", nil, logger, false), &config.Config{APIKey: testAPIKey}, logger, nil, nil, nil, nil, nil, nil)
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
	if !ok || rpcErr["code"] != float64(-32603) {
		t.Errorf("response = %v, want an internal error", resp)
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
