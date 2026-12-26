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
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/authz"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// newAuditDB opens an audit database and returns it with a function that
// reads its entries.
func newAuditDB(t *testing.T) (*audit.SQLiteStore, func() []audit.AuditEntry) {
	t.Helper()
	store, err := audit.NewSQLiteStore(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, func() []audit.AuditEntry {
		entries, err := store.Query(context.Background(), audit.AuditFilter{})
		if err != nil {
			t.Fatal(err)
		}
		return entries
	}
}

// TestExecuteTool_AuditsACallTheCallerLeft pins that a call that reached the
// API is in the audit database although the caller closed the connection
// while it ran, whether or not the API's answer still arrived.
func TestExecuteTool_AuditsACallTheCallerLeft(t *testing.T) {
	for name, answered := range map[string]bool{"the answer arrives": true, "the request ends with the caller": false} {
		t.Run(name, func(t *testing.T) {
			ctx, leave := context.WithCancel(userctx.WithUserContext(t.Context(), &userctx.UserContext{UserID: testUserID, Authenticated: true}))
			defer leave()
			be := &mockBackend{executeFunc: func(ctx context.Context, _ string, _ map[string]any) (*backend.ToolResult, error) {
				leave()
				if !answered {
					return nil, ctx.Err()
				}
				return &backend.ToolResult{Content: []any{}}, nil
			}}
			store, entries := newAuditDB(t)
			_, _ = New(nil, nil, be, nil, store, time.Second, newTestLogger(), nil, nil).ExecuteTool(ctx, ExecuteToolRequest{ToolName: testGitHubCreateRepo})
			if got := entries(); len(got) != 1 || got[0].Tool != testGitHubCreateRepo {
				t.Errorf("entries = %+v, want the one of the call", got)
			}
		})
	}
}

// TestExecuteTool_BoundsTheArgumentsItAudits pins that the size of an audit
// entry does not follow the size of the arguments, least of all for a caller
// without a right to the tool, and that the start of a text is kept.
func TestExecuteTool_BoundsTheArgumentsItAudits(t *testing.T) {
	long := strings.Repeat("x", 5<<20)
	for name, tc := range map[string]struct {
		authorizer authz.Authorizer
		most       int
	}{"allowed": {nil, 10 << 10}, "denied": {denyAll{}, 2 << 10}} {
		t.Run(name, func(t *testing.T) {
			rec := &recordingAudit{}
			exec := New(tc.authorizer, nil, &mockBackend{}, nil, rec, time.Second, newTestLogger(), nil, nil)
			ctx := userctx.WithUserContext(t.Context(), &userctx.UserContext{UserID: testUserID, Authenticated: true})
			_, _ = exec.ExecuteTool(ctx, ExecuteToolRequest{ToolName: testGitHubCreateRepo, Params: map[string]any{"a": long, "b": map[string]any{"password": auditSecret, "c": long}}})
			got, err := json.Marshal(rec.last.Params)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) > tc.most || !strings.Contains(string(got), `"a":"xxxx`) || strings.Contains(string(got), auditSecret) {
				t.Errorf("%d bytes of arguments, want at most %d and no secret: %.200s", len(got), tc.most, got)
			}
		})
	}
}

// auditSecret stands for a secret among the arguments.
const auditSecret = "hunter2"

// TestExecuteTool_PolicyChangeKeepsSecretsOut pins that a policy that changes
// one argument does not bring the others into the audit entry.
func TestExecuteTool_PolicyChangeKeepsSecretsOut(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "limit.js"), []byte(`if (ctx.phase === "pre") { ctx.params.limit = 10; }`), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(dir, newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	for _, snapshots := range []bool{false, true} {
		store, entries := newAuditDB(t)
		exec := New(nil, nil, &mockBackend{}, gate.NewPipeline([]gate.Evaluator{g}), store, time.Second, newTestLogger(), nil, nil)
		if snapshots {
			exec.RecordPolicySnapshots()
		}
		ctx := userctx.WithUserContext(t.Context(), &userctx.UserContext{UserID: testUserID, Authenticated: true})
		if _, err := exec.ExecuteTool(ctx, ExecuteToolRequest{ToolName: testGitHubCreateRepo, Params: map[string]any{"limit": 500, "password": auditSecret, "auth": map[string]any{"client_secret": auditSecret}}}); err != nil {
			t.Fatal(err)
		}
		got, err := json.Marshal(entries())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(got), auditSecret) || !strings.Contains(string(got), `"after":{"auth":{"client_secret":"[REDACTED]"},"limit":10,"password":"[REDACTED]"}`) {
			t.Errorf("snapshots %v: entry = %s", snapshots, got)
		}
	}
}
