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
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// TestExecuteTool_GateSeesBlobValue pins that a policy decides on what a
// tm-blob handle stands for: it refuses the same call whether the value comes
// as itself or in a file. The shipped example policy
// github-branch-protection.js decides on a path parameter, a second one on a
// body parameter.
func TestExecuteTool_GateSeesBlobValue(t *testing.T) {
	const (
		argRef      = "ref"
		argBranch   = "branch"
		updateFile  = "github_create_or_update_file"
		gateRefusal = "Gate rejected"
	)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	str := func(in string) dadl.ParamDef { return dadl.ParamDef{Type: paramGateString, In: in, Required: true} }
	a, err := backend.NewRESTAdapter(&dadl.Spec{Spec: paramGateSpec, Backend: dadl.BackendDef{
		Name: "github", Type: paramGateType, BaseURL: srv.URL,
		Tools: map[string]dadl.ToolDef{
			"delete_ref":            {Method: http.MethodDelete, Path: "/refs/{ref}", Access: "dangerous", Params: map[string]dadl.ParamDef{argRef: str("path")}},
			"create_or_update_file": {Method: http.MethodPut, Path: "/file", Access: testAccessWrite, Params: map[string]dadl.ParamDef{argBranch: str(paramGateIn)}},
		},
	}}, nil, newTestLogger(), backend.RESTAdapterOptions{AllowPrivateURL: true, Unbound: true})
	if err != nil {
		t.Fatal(err)
	}
	store, err := blob.NewStore(t.TempDir(), "http://broker.local", newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	a.SetBlobStore(store)

	policy, err := os.ReadFile(filepath.Join("..", "..", "config", "policies", "examples", "github-branch-protection.js"))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "github-branch-protection.js"), policy, 0o600); err != nil { //nolint:gosec // path from t.TempDir()
		t.Fatal(err)
	}
	const bodyPolicy = `if (ctx.phase === "pre" && ctx.params && ctx.params.branch === "main") { throw "main is protected"; }`
	if err := os.WriteFile(filepath.Join(dir, "branch.js"), []byte(bodyPolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(dir, newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	rec := &recordingAudit{}
	exec := New(nil, nil, backend.NewCompositeBackend(map[string]backend.ToolBackend{"github": a}),
		gate.NewPipeline([]gate.Evaluator{g}), rec, 10*time.Second, newTestLogger(), nil, nil)
	ctx := userctx.WithUserContext(t.Context(), &userctx.UserContext{UserID: testUserID, Authenticated: true})

	handle := func(value string) string {
		t.Helper()
		raw, err := base64.StdEncoding.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		id, _, err := store.PutOwned(bytes.NewReader(raw), "application/octet-stream", "x", testUserID, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return blob.Handle(id) + "#base64"
	}
	for _, tc := range []struct {
		name, tool, param, value string
		refusal                  string // part of the answer
		allowed                  bool
	}{
		{"path value", "github_delete_ref", argRef, "heads/master", gateRefusal, false},
		{"path value in a file", "github_delete_ref", argRef, handle("heads/master"), "only for parameters in the request body", false},
		{"body value", updateFile, argBranch, "main", gateRefusal, false},
		{"body value in a file", updateFile, argBranch, handle("main"), gateRefusal, false},
		{"other body value in a file", updateFile, argBranch, handle("work"), "", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hits.Store(0)
			res, err := exec.ExecuteTool(ctx, ExecuteToolRequest{ToolName: tc.tool, Params: map[string]any{tc.param: tc.value}})
			if err != nil {
				t.Fatal(err)
			}
			if tc.allowed {
				if res.IsError || hits.Load() != 1 {
					t.Fatalf("result = %v, API requests = %d, want the call to pass", res.Content, hits.Load())
				}
				if got := rec.last.Params[tc.param]; got != "work" {
					t.Errorf("audit entry has %v, want the value the API got", got)
				}
				return
			}
			if !res.IsError || !strings.Contains(resultText(res), tc.refusal) {
				t.Errorf("result = %v, want a refusal with %q", res.Content, tc.refusal)
			}
			if n := hits.Load(); n != 0 {
				t.Errorf("the API got %d requests, want none", n)
			}
		})
	}
}
