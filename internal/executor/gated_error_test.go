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

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

const (
	gatedNumber     = "4111 1111"
	gatedMaskPolicy = `if (ctx.phase === "post") { ctx.response.content.forEach(function (c) { c.text = c.text.replace(/4111 1111/g, "[CARD]"); }); }`
)

// gatedPipeline is a gate with one policy.
func gatedPipeline(t *testing.T, policy string) *gate.Pipeline {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "policy.js"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(dir, newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	return gate.NewPipeline([]gate.Evaluator{g})
}

// TestExecuteTool_PoliciesSeeErrors pins that a call that ends with an error
// instead of a result goes past the output policies as well: a server decides
// which of the two it answers with.
func TestExecuteTool_PoliciesSeeErrors(t *testing.T) {
	apiErr := &dadl.APIError{Code: "not_found", HTTPStatus: 404, ProviderCode: gatedNumber, Message: "no contract for card " + gatedNumber, Retryable: true}
	server := mcp.NewServer(&mcp.Implementation{Name: "crm", Version: "1"}, nil)
	server.AddTool(&mcp.Tool{Name: "find", InputSchema: json.RawMessage(`{"type":"object"}`)}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return nil, &jsonrpc.Error{Code: -32000, Message: "no contract for card " + gatedNumber}
	})
	srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	defer srv.Close()
	adapter := backend.NewMCPAdapterFromEntries([]backend.BackendEntry{{Name: "crm", Transport: "http", URL: srv.URL}}, credentials.NewEmbeddedStore(), newTestLogger())
	if err := adapter.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer adapter.Close()
	failing := &mockBackend{executeFunc: func(context.Context, string, map[string]any) (*backend.ToolResult, error) { return nil, apiErr }}

	for _, tc := range []struct {
		name, tool, policy string
		backend            backend.ToolBackend
		want               string
	}{
		{"MCP server, masked", "crm_find", gatedMaskPolicy, adapter, "no contract for card [CARD]"},
		{"API, masked", testGitHubCreateRepo, gatedMaskPolicy, failing, "no contract for card [CARD]"},
		{"API, text taken out", testGitHubCreateRepo, `if (ctx.phase === "post") { ctx.response.content = []; }`, failing, "backend execution failed"},
		{"API, refused", testGitHubCreateRepo, `if (ctx.phase === "post") { throw "not for you"; }`, failing, "not for you"},
		{"API, unchanged", testGitHubCreateRepo, `if (ctx.phase === "pre") { ctx.params.a = 1; }`, failing, "no contract for card " + gatedNumber},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := userctx.WithUserContext(t.Context(), &userctx.UserContext{UserID: testUserID, Authenticated: true})
			store, entries := newAuditDB(t)
			res, err := New(nil, nil, tc.backend, gatedPipeline(t, tc.policy), store, 5*time.Second, newTestLogger(), nil, nil).
				ExecuteTool(ctx, ExecuteToolRequest{ToolName: tc.tool, Params: map[string]any{}})
			if err == nil {
				// The refusal of a policy is a result.
				if res == nil || !res.IsError {
					t.Fatalf("result %+v", res)
				}
				text, _ := json.Marshal(res)
				err = errors.New(string(text))
			}
			got := entries()
			if len(got) != 1 {
				t.Fatalf("%d audit entries", len(got))
			}
			entry, _ := json.Marshal(got[0])
			fields, _ := json.Marshal(toolerr.From(err).Fields())
			unchanged := strings.Contains(tc.want, gatedNumber)
			for where, text := range map[string]string{"the caller": err.Error(), "a script": string(fields), "the audit entry": string(entry)} {
				if strings.Contains(text, gatedNumber) != unchanged || (where != "the audit entry" && !strings.Contains(text, tc.want)) {
					t.Errorf("%s got %s", where, text)
				}
			}
			if masked := strings.Contains(tc.want, "[CARD]"); masked != (len(got[0].Modifications) == 1) {
				if tc.name != "API, text taken out" && tc.name != "API, unchanged" {
					t.Errorf("modifications = %+v", got[0].Modifications)
				}
			}
			if tc.backend == failing && tc.name != "API, refused" {
				if te := toolerr.From(err); te.Code != apiErr.Code || te.HTTPStatus != 404 || !te.Retryable {
					t.Errorf("a script sees %+v", te)
				}
			}
		})
	}
}
