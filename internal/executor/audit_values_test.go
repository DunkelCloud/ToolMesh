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
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// Fixture names of the audit value tests.
const (
	auditValBackend = "valuestore"
	auditValLookup  = "valuestore_lookup"
	auditValStore   = "valuestore_store"
	auditValPing    = "valuestore_ping"
	auditValTerm    = "term"
	auditValCodes   = "codes"
	auditValInQuery = "query"
)

// auditValPolicy refuses a number where the gate should see the text a
// string parameter is sent as.
const auditValPolicy = `if (ctx.phase === "pre" && ctx.tool === "valuestore_lookup" && typeof ctx.params.term !== "string") {
	throw "term must reach the gate as text";
}`

// auditValRewritePolicy changes the arguments of two calls before they are
// sent.
const auditValRewritePolicy = `if (ctx.phase === "pre" && ctx.tool === "valuestore_lookup" && ctx.params.term === "rewrite-me") {
	ctx.params.term = "rewritten";
}
if (ctx.phase === "pre" && ctx.tool === "valuestore_ping") {
	ctx.params.note = "added";
}`

// auditValFixture is an executor over a REST backend with the SQLite audit
// store and the requests the API received.
type auditValFixture struct {
	ctx   context.Context
	exec  *Executor
	store *audit.SQLiteStore

	mu   sync.Mutex
	sent []string
}

// newAuditValFixture builds the fixture with the given policy, none when
// empty.
func newAuditValFixture(t *testing.T, policy string) *auditValFixture {
	t.Helper()
	f := &auditValFixture{
		ctx: userctx.WithUserContext(context.Background(), &userctx.UserContext{UserID: testUserID, Authenticated: true}),
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.sent = append(f.sent, r.URL.RequestURI())
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"found":true}`))
	}))
	t.Cleanup(srv.Close)

	spec := &dadl.Spec{
		Spec: paramGateSpec,
		Backend: dadl.BackendDef{
			Name: auditValBackend, Type: paramGateType, BaseURL: srv.URL,
			Tools: map[string]dadl.ToolDef{
				"lookup": {Method: http.MethodGet, Path: "/lookup", Params: map[string]dadl.ParamDef{
					auditValTerm: {Type: paramGateString, In: auditValInQuery, Required: true},
				}},
				"store": {Method: paramGatePost, Path: "/store", Params: map[string]dadl.ParamDef{
					auditValCodes: {Type: "array", In: paramGateIn, Required: true},
				}},
				"ping": {Method: http.MethodGet, Path: "/ping", Params: map[string]dadl.ParamDef{
					paramGateNote: {Type: paramGateString, In: auditValInQuery},
				}},
			},
		},
	}
	adapter, err := backend.NewRESTAdapter(spec, nil, newTestLogger(), backend.RESTAdapterOptions{AllowPrivateURL: true, Unbound: true})
	if err != nil {
		t.Fatal(err)
	}
	comp := backend.NewCompositeBackend(map[string]backend.ToolBackend{auditValBackend: adapter})

	dir := t.TempDir()
	if policy != "" {
		if err := os.WriteFile(filepath.Join(dir, "values.js"), []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g, err := gate.New(dir, newTestLogger())
	if err != nil {
		t.Fatal(err)
	}
	f.store, err = audit.NewSQLiteStore(t.TempDir(), 90)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.store.Close() })
	f.exec = New(nil, nil, comp, gate.NewPipeline([]gate.Evaluator{g}), f.store, 30*time.Second, newTestLogger(), nil, nil)
	return f
}

// call runs one call and returns the requests it sent and its audit entry.
func (f *auditValFixture) call(t *testing.T, tool string, params map[string]any) ([]string, audit.AuditEntry) {
	t.Helper()
	f.mu.Lock()
	f.sent = nil
	f.mu.Unlock()
	_, _ = f.exec.ExecuteTool(f.ctx, ExecuteToolRequest{ToolName: tool, Params: params})

	entries, err := f.store.Query(f.ctx, audit.AuditFilter{Tool: tool})
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("audit has %d entries for the call, want 1", len(entries))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sent, entries[0]
}

// TestExecuteTool_AuditKeepsCallsWithoutJSONValues pins that a call whose
// arguments hold a number JSON has no form for is recorded in the SQLite
// audit store, with the arguments as the gate and the backend saw them. A
// script in execute_code cannot pass such a value any more; other callers of
// the executor can. Until now the entry was lost: the store could not encode
// the arguments as the caller sent them, while the call itself ran.
func TestExecuteTool_AuditKeepsCallsWithoutJSONValues(t *testing.T) {
	cases := []struct {
		name   string
		tool   string
		params map[string]any
		// stored is the parameter column as the audit store returns it.
		stored string
		// status per run without and with the policy.
		status, statusPolicy string
		// sent is the request the API receives, none when empty.
		sent string
	}{
		{
			// The string parameter becomes the text "NaN" before the gate.
			name:   "NaN in a string parameter",
			tool:   auditValLookup,
			params: map[string]any{auditValTerm: math.NaN()},
			stored: `{"term":"NaN"}`,
			status: statusSuccess, statusPolicy: statusSuccess,
			sent: "/lookup?term=NaN",
		},
		{
			// The request body cannot be built; with a policy, the gate
			// cannot read the arguments and refuses the call.
			name:   "NaN in an array parameter",
			tool:   auditValStore,
			params: map[string]any{auditValCodes: []any{float64(1), math.NaN()}},
			stored: `{"codes":[1,"NaN"]}`,
			status: statusError, statusPolicy: statusDenied,
		},
	}

	for _, withPolicy := range []bool{false, true} {
		for _, tc := range cases {
			name, policy, want := tc.name, "", tc.status
			if withPolicy {
				name, policy, want = name+" with a policy", auditValPolicy, tc.statusPolicy
			}
			t.Run(name, func(t *testing.T) {
				f := newAuditValFixture(t, policy)
				sent, entry := f.call(t, tc.tool, tc.params)
				if got := strings.Join(sent, " "); got != tc.sent {
					t.Errorf("API received %q, want %q", got, tc.sent)
				}
				got, _ := json.Marshal(entry.Params)
				if entry.Status != want || string(got) != tc.stored {
					t.Errorf("audit entry: status %s, params %s; want status %s, params %s (error %q)",
						entry.Status, got, want, tc.stored, entry.Error)
				}
			})
		}
	}
}

// TestExecuteTool_AuditRecordsTheArgumentsTheGateSaw pins which arguments an
// audit entry holds: those the gate checked, in the form the API receives
// them, and a policy's change to them as a modification whose after is what
// the API received.
func TestExecuteTool_AuditRecordsTheArgumentsTheGateSaw(t *testing.T) {
	cases := []struct {
		name     string
		tool     string
		params   map[string]any
		sent     string
		stored   string
		modified string // the after of the modification, none when empty
	}{
		{
			name:   "number for a string parameter",
			tool:   auditValLookup,
			params: map[string]any{auditValTerm: float64(42)},
			sent:   "/lookup?term=42",
			stored: `{"term":"42"}`,
		},
		{
			name:     "argument a policy changes",
			tool:     auditValLookup,
			params:   map[string]any{auditValTerm: "rewrite-me"},
			sent:     "/lookup?term=rewritten",
			stored:   `{"term":"rewrite-me"}`,
			modified: `{"term":"rewritten"}`,
		},
		{
			name:     "argument a policy adds to a call without arguments",
			tool:     auditValPing,
			params:   map[string]any{},
			sent:     "/ping?note=added",
			stored:   "null",
			modified: `{"note":"added"}`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newAuditValFixture(t, auditValRewritePolicy)
			sent, entry := f.call(t, tc.tool, tc.params)
			if got := strings.Join(sent, " "); got != tc.sent {
				t.Errorf("API received %q, want %q", got, tc.sent)
			}
			if got, _ := json.Marshal(entry.Params); string(got) != tc.stored {
				t.Errorf("audit params = %s, want %s", got, tc.stored)
			}
			var after string
			if len(entry.Modifications) == 1 {
				after = string(entry.Modifications[0].After)
			}
			if after != tc.modified || len(entry.Modifications) > 1 {
				t.Errorf("audit modifications = %+v, want one with after %s", entry.Modifications, tc.modified)
			}
		})
	}
}
