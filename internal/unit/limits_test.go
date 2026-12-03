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

package unit

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
	"github.com/DunkelCloud/ToolMesh/internal/urlredact"
)

// limitsSource is a unit with one tool per limit a run can pass.
const limitsSource = `
function describe() { return { tools: [{ name: "nest" }, { name: "grow" }, { name: "spin" }, { name: "pass" }, { name: "rethrow" }] }; }
function nest() { const o = {toString: Object.prototype.toLocaleString}; return String(o); }
function grow() { const a = []; for (;;) a.push({i: a.length}); }
function spin() { return /^(a+)+$(?!x)/.test("a".repeat(27) + "!"); }
async function pass() { return await api.svc.step({}); }
async function rethrow() { try { await api.svc.step({}); } catch (e) { throw new Error(e.message); } }
`

// TestExecute_ScriptLimits: a unit tool that drives a built-in function into
// a deep recursion, past the memory of a run, or past the end of its time
// fails with an error, quickly, and the server goes on.
func TestExecute_ScriptLimits(t *testing.T) {
	old := scriptproc.MemoryLimit()
	if err := scriptproc.SetMemoryLimit(96 << 20); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scriptproc.SetMemoryLimit(old) })

	for tool, want := range map[string]string{
		"nest": "nested too deeply inside a built-in function",
		"grow": "MB of memory, the limit of one run",
		"spin": "unit u: interrupted: unit u: context deadline exceeded",
	} {
		t.Run(tool, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			if tool != "spin" {
				ctx = context.Background()
			}
			start := time.Now()
			_, err := callExportedFunction(ctx, "u", limitsSource, "u.js", tool, nil, nil, DefaultMaxCallDepth, DefaultMaxAPICalls)
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %v, want it to say %q", err, want)
			}
			if elapsed := time.Since(start); elapsed > 20*time.Second {
				t.Errorf("the tool ended after %s", elapsed)
			}
		})
	}
}

// TestExecute_FailedCallStaysTheCause: the error of a sub-backend call that
// the unit's function lets pass is the cause of the invocation's error, as
// it was while the function ran in the server's process, so that the URL
// redaction of the executor reaches a URL with a credential in it. When the
// function throws an error of its own with the same text, the URL is cut
// from the text.
func TestExecute_FailedCallStaysTheCause(t *testing.T) {
	const secretURL = "https://api.example.com/v1/items?api_key=s3cr3t" //nolint:gosec // G101: a made-up key the test looks for
	stub := makeStub("step")
	stub.respond = func(string, map[string]any) (*backend.ToolResult, error) {
		return nil, fmt.Errorf("request failed: %w", &url.Error{Op: "Get", URL: secretURL, Err: errors.New("connection refused")})
	}
	subs := map[string]backend.ToolBackend{testSubName: stub}

	_, err := callExportedFunction(context.Background(), "u", limitsSource, "u.js", "pass", nil, subs, DefaultMaxCallDepth, DefaultMaxAPICalls)
	var urlErr *url.Error
	if !errors.As(err, &urlErr) {
		t.Fatalf("error = %v, want the sub-backend's error in its chain", err)
	}
	if text := urlredact.URLErrors(err).Error(); strings.Contains(text, "s3cr3t") {
		t.Errorf("the redacted error still holds the credential: %s", text)
	}

	_, err = callExportedFunction(context.Background(), "u", limitsSource, "u.js", "rethrow", nil, subs, DefaultMaxCallDepth, DefaultMaxAPICalls)
	if err == nil || strings.Contains(err.Error(), "s3cr3t") || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("error = %v, want the failure without the credential", err)
	}
}
