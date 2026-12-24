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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
)

// TestCodeRunner_AnswerIsBounded pins that a run answers at most
// maxRunResultBytes, and that every call it made stays in the listing.
func TestCodeRunner_AnswerIsBounded(t *testing.T) {
	const part = 4 << 20
	mb := &codeRunnerTestBackend{handler: func(name string, _ map[string]any) (*backend.ToolResult, error) {
		return &backend.ToolResult{
			IsError: name == testToolBar,
			Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: strings.Repeat("x", part)}},
		}, nil
	}}
	runner := newReturnModeCodeRunner(t, mb)
	const threeCalls = `await toolmesh.test_foo({}); await toolmesh.test_foo({}); await toolmesh.test_bar({}); `
	for _, tc := range []struct {
		name, code string
		opts       ExecuteOptions
		wantErr    bool
		whole      int // calls listed with their result
		listed     int
	}{
		{"calls", threeCalls, ExecuteOptions{}, false, 2, 3},
		{"calls next to a return value", threeCalls + fmt.Sprintf(`return "y".repeat(%d);`, part), ExecuteOptions{IncludeResults: true}, false, 1, 4},
		{"calls by size, the failed one whole", threeCalls + `return 1;`, ExecuteOptions{}, false, 1, 4},
		{"the largest return value", fmt.Sprintf(`return "y".repeat(%d);`, maxRunResultBytes-2), ExecuteOptions{}, false, 0, 0},
		{"a larger return value", fmt.Sprintf(`return "y".repeat(%d);`, maxRunResultBytes-1), ExecuteOptions{}, true, 0, 0},
		{"a larger return value after a call", fmt.Sprintf(`await toolmesh.test_foo({}); return "y".repeat(%d);`, maxRunResultBytes), ExecuteOptions{}, true, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res, err := runner.ExecuteWithOptions(testCtx(), tc.code, tc.opts)
			if (err != nil) != tc.wantErr || err != nil && !strings.Contains(err.Error(), "at most 10 MB") {
				t.Fatalf("err = %v, want one = %v", err, tc.wantErr)
			}
			if tc.listed == 0 {
				return
			}
			text := extractText(t, res)
			if len(text) > maxRunResultBytes+4096 {
				t.Errorf("an answer of %d bytes", len(text))
			}
			var entries []map[string]any
			if err := json.Unmarshal([]byte(text), &entries); err != nil {
				t.Fatal(err)
			}
			whole := 0
			for _, e := range entries {
				if _, ok := e[resultKeyResult]; ok {
					whole++
				} else if e[resultKeyBytes] == nil && e[resultKeyReturn] == nil {
					t.Errorf("an entry without a result or its size: %.300v", e)
				}
			}
			if whole != tc.whole || len(entries) != tc.listed {
				t.Errorf("%d entries, %d with their result, want %d and %d", len(entries), whole, tc.listed, tc.whole)
			}
			if tc.name == "calls" {
				last := entries[2]
				if last[resultKeyStatus] != nil || last["toolError"] == nil || !strings.Contains(fmt.Sprint(last[resultKeyNotice]), "more than 10 MB") {
					t.Errorf("the failed call without its result: %.500v", last)
				}
			}
		})
	}
}

// deadlineWriter records the write deadlines and the writes of a response.
type deadlineWriter struct {
	*httptest.ResponseRecorder
	deadline time.Time
	writes   []timedWrite
}

type timedWrite struct {
	left time.Duration // until the deadline, 0 for none
	size int
}

// SetWriteDeadline is what http.ResponseController calls.
func (w *deadlineWriter) SetWriteDeadline(d time.Time) error {
	w.deadline = d
	return nil
}

func (w *deadlineWriter) Write(p []byte) (int, error) {
	var left time.Duration
	if !w.deadline.IsZero() {
		left = time.Until(w.deadline)
	}
	w.writes = append(w.writes, timedWrite{left, len(p)})
	return w.ResponseRecorder.Write(p)
}

func (w *deadlineWriter) WriteString(s string) (int, error) { return w.Write([]byte(s)) }

// slowBackend answers after a while, longer than the HTTP server's timeout
// for a request.
type slowBackend struct{ countingBackend }

func (*slowBackend) Execute(context.Context, string, map[string]any) (*backend.ToolResult, error) {
	time.Sleep(95 * time.Second)
	return &backend.ToolResult{Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: strings.Repeat("x", 1<<20)}}}, nil
}

// TestToolsCall_AnswerHasADeadline pins that a call may take its time, and
// that every write of its answer has a deadline all the same, longer for a
// longer answer.
func TestToolsCall_AnswerHasADeadline(t *testing.T) {
	sb := &slowBackend{}
	logger := newQuietMCPLogger()
	handler := NewHandler(executor.New(nil, nil, sb, nil, nil, 5*time.Minute, logger, nil, nil), sb, nil, "", nil, logger, false)
	mux := http.NewServeMux()
	NewServer(handler, &config.Config{APIKey: testAPIKey}, logger, nil, nil, nil, nil, nil, nil).SetupRoutes(mux)
	for accept, want := range map[string]struct{ keepalives, answer int }{
		mimeJSON:                          {0, 1},
		mimeJSON + ", " + mimeEventStream: {9, 3}, // what comes before the JSON, the JSON, and the blank line
	} {
		synctest.Test(t, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/mcp",
				strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"`+testCountedTool+`","arguments":{}}}`))
			authorize(req)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", accept)
			w := &deadlineWriter{ResponseRecorder: httptest.NewRecorder()}
			mux.ServeHTTP(w, req)
			if body, err := io.ReadAll(w.Result().Body); err != nil || len(body) < 1<<20 {
				t.Fatalf("%s: an answer of %d bytes, %v", accept, len(body), err)
			}
			if len(w.writes) != want.keepalives+want.answer {
				t.Errorf("%s: %d writes, want %d", accept, len(w.writes), want.keepalives+want.answer)
			}
			for i, wr := range w.writes {
				left := time.Minute
				if i >= want.keepalives {
					left += 16 * time.Second
				}
				if wr.left != left {
					t.Errorf("%s: write %d of %d bytes has %s, want %s", accept, i, wr.size, wr.left, left)
				}
			}
		})
	}
}
