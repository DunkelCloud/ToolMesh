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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/authz"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
	"github.com/DunkelCloud/ToolMesh/internal/metrics"
)

// fileSource is a web server that counts its requests.
type fileSource struct {
	*httptest.Server
	hits   atomic.Int32
	status atomic.Int32
}

func newFileSource(t *testing.T) *fileSource {
	t.Helper()
	s := &fileSource{}
	s.status.Store(http.StatusOK)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		s.hits.Add(1)
		w.WriteHeader(int(s.status.Load()))
		_, _ = w.Write([]byte("content"))
	}))
	t.Cleanup(s.Close)
	return s
}

// newFileToolSetup is newKitSetupWithGate with a file broker whose fetches
// may reach a test server.
func newFileToolSetup(t *testing.T, g *gate.Pipeline) kitSetup {
	t.Helper()
	s := newKitSetupWithGate(t, nil, g)
	setBlobStore(t, s.handler)
	s.handler.uploadFetchClient = &http.Client{Timeout: 5 * time.Second}
	return s
}

// of returns the audit entries of a tool.
func (a *rightsAudit) of(tool string) []audit.AuditEntry {
	var out []audit.AuditEntry
	for _, e := range a.entries {
		if e.Tool == tool {
			out = append(out, e)
		}
	}
	return out
}

// TestUploadFile_ThroughThePipeline pins that upload_file requests no URL
// for a caller that has no grant for it, and that every call is in the audit
// trail with the host of the URL, and without the query that may hold a
// credential.
func TestUploadFile_ThroughThePipeline(t *testing.T) {
	src := newFileSource(t)
	s := newFileToolSetup(t, nil)
	host := strings.TrimPrefix(src.URL, "http://")
	params := map[string]any{argNameURL: "http://user:pw@" + host + "/export?signature=geheim#part"}

	for _, tc := range []struct {
		name, user string
		status     int
		wantFailed bool
		wantAudit  string
		wantHits   int32
	}{
		{"no grant", testKitUserBob, http.StatusOK, true, "denied", 0},
		{"granted", testKitUserOwner, http.StatusOK, false, "success", 1},
		{"granted, fetch fails", testKitUserOwner, http.StatusNotFound, true, replyError, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s.audit.entries = nil
			src.hits.Store(0)
			src.status.Store(int32(tc.status)) //nolint:gosec // an HTTP status
			failed, text := callTool(t, s.handler, kitCaller(tc.user), toolUploadFile, params)
			if failed != tc.wantFailed {
				t.Errorf("failed = %v, want %v: %s", failed, tc.wantFailed, text)
			}
			if n := src.hits.Load(); n != tc.wantHits {
				t.Errorf("the host got %d requests, want %d", n, tc.wantHits)
			}
			entries := s.audit.of(toolUploadFile)
			if len(entries) != 1 {
				t.Fatalf("%d audit entries, want 1", len(entries))
			}
			e := entries[0]
			if e.Status != tc.wantAudit || e.UserID != tc.user || e.ToolAccess != accessFileTools || e.Backend != "toolmesh" || e.Metadata[metaURLHost] != host {
				t.Errorf("audit entry = %+v, want status %s, the caller and the host", e, tc.wantAudit)
			}
			if got, want := e.Params[argNameURL], "http://"+host+"/export?"+redactedMark; got != want {
				t.Errorf("audited url = %v, want %q", got, want)
			}
		})
	}
	if !strings.Contains(params[argNameURL].(string), "signature") {
		t.Error("the arguments of the call were changed")
	}
}

// TestCreateUploadURL_ThroughThePipeline pins the same for
// create_upload_url, called directly and from a script.
func TestCreateUploadURL_ThroughThePipeline(t *testing.T) {
	s := newFileToolSetup(t, nil)
	for _, user := range []string{testKitUserBob, testKitUserOwner} {
		allowed := user == testKitUserOwner
		s.audit.entries = nil
		if failed, text := callTool(t, s.handler, kitCaller(user), toolCreateUploadURL, map[string]any{}); failed == allowed {
			t.Errorf("%s, direct call: failed = %v: %s", user, failed, text)
		}
		failed, text := callTool(t, s.handler, kitCaller(user), toolExecuteCode, map[string]any{
			argNameCode: `const r = await toolmesh.create_upload_url({}); return r.handle;`,
		})
		if failed == allowed || strings.Contains(text, "tm-blob://") != allowed {
			t.Errorf("%s, from a script: failed = %v: %s", user, failed, text)
		}
		entries := s.audit.of(toolCreateUploadURL)
		if len(entries) != 2 {
			t.Fatalf("%s: %d audit entries, want 2", user, len(entries))
		}
		for _, e := range entries {
			if (e.Status == "success") != allowed {
				t.Errorf("%s: audit status %q", user, e.Status)
			}
		}
	}
}

// TestUploadFile_GatePolicy pins that the gate policies decide on
// upload_file with its URL and its access classification, that a refused
// call requests nothing, and that the entry names the host a policy changed
// the URL to.
func TestUploadFile_GatePolicy(t *testing.T) {
	src := newFileSource(t)
	host := strings.TrimPrefix(src.URL, "http://")
	dir := t.TempDir()
	policy := `if (ctx.phase === "pre" && ctx.tool === "upload_file" && ctx.params.url) {
		if (ctx.toolAccess !== "write") { throw "unexpected class " + ctx.toolAccess; }
		if (ctx.params.url.indexOf("blocked") >= 0) { throw "this host is blocked"; }
		if (ctx.params.url.indexOf("moved") >= 0) { ctx.params.url = "` + src.URL + `/new"; }
	}`
	if err := os.WriteFile(filepath.Join(dir, "hosts.js"), []byte(policy), 0o600); err != nil {
		t.Fatal(err)
	}
	g, err := gate.New(dir, newQuietMCPLogger())
	if err != nil {
		t.Fatal(err)
	}
	s := newFileToolSetup(t, gate.NewPipeline([]gate.Evaluator{g}))
	ctx := kitCaller(testKitUserOwner)

	if failed, text := callTool(t, s.handler, ctx, toolUploadFile, map[string]any{argNameURL: src.URL + "/blocked"}); !failed || !strings.Contains(text, "this host is blocked") {
		t.Errorf("refused URL: failed = %v: %s", failed, text)
	}
	if n := src.hits.Load(); n != 0 {
		t.Errorf("a refused call made %d requests", n)
	}
	if failed, text := callTool(t, s.handler, ctx, toolUploadFile, map[string]any{argNameURL: "http://moved.example/x"}); failed {
		t.Errorf("changed URL: %s", text)
	}
	entries := s.audit.of(toolUploadFile)
	if len(entries) != 2 || entries[0].Status != "denied" || entries[1].Metadata[metaURLHost] != host {
		t.Errorf("audit entries = %+v, want the refusal and the host the URL was changed to", entries)
	}
}

// TestFileTools_Rights pins that the listings tell each caller the truth
// about the file broker's tools: tools/list carries them for a caller who
// may call them, and tell_me_my_rights names the kit that would add them.
func TestFileTools_Rights(t *testing.T) {
	const kit = "files"
	s := newFileToolSetup(t, nil)
	if _, err := s.engine.ApplyPolicy(t.Context(), authz.Policy{
		Grants: []authz.Grant{{User: testKitUserOwner, AllTools: true}, {User: "carol", Access: []string{accessFileTools}}},
		Kits:   []authz.Kit{{Name: kit, Description: "files", Tools: []string{toolUploadFile}}},
	}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		user                 string
		listed               bool
		uploadFile, uploadTo string // verdicts
	}{
		{testKitUserOwner, true, executor.VerdictAllowed, executor.VerdictAllowed},
		{"carol", true, executor.VerdictAllowed, executor.VerdictAllowed},
		{testKitUserBob, false, executor.VerdictEscalatable, executor.VerdictDenied},
	} {
		tools, err := s.handler.BuildToolList(kitCaller(tc.user))
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range FileToolNames() {
			found := false
			for _, d := range tools {
				found = found || d.Name == name
			}
			if found != tc.listed {
				t.Errorf("%s: %s listed = %v, want %v", tc.user, name, found, tc.listed)
			}
		}
		a := askRights(t, s.handler, tc.user, map[string]any{argNameTools: []any{toolUploadFile, toolCreateUploadURL}})
		if a.Tools[0].Verdict != tc.uploadFile || a.Tools[1].Verdict != tc.uploadTo {
			t.Errorf("%s: verdicts = %+v, want %s and %s", tc.user, a.Tools, tc.uploadFile, tc.uploadTo)
		}
	}
	bob := askRights(t, s.handler, testKitUserBob, map[string]any{argNameTools: []any{toolUploadFile}})
	if bob.Bundle == nil || len(bob.Bundle.Kits) != 1 || bob.Bundle.Kits[0] != kit {
		t.Errorf("bundle = %+v, want the kit %s", bob.Bundle, kit)
	}
}

// TestFileTools_CountedOnce pins that a call of a file broker tool is
// counted once, under the backend label of ToolMesh's own tools.
func TestFileTools_CountedOnce(t *testing.T) {
	s := newFileToolSetup(t, nil)
	reg := metrics.New(metrics.Options{LabelTool: true})
	exec := executor.New(s.engine, nil, s.handler.backend, nil, s.audit, 5*time.Second, newQuietMCPLogger(), nil, reg)
	h := NewHandler(exec, s.handler.backend, nil, "", reg, newQuietMCPLogger(), false)
	setBlobStore(t, h)
	callTool(t, h, kitCaller(testKitUserOwner), toolCreateUploadURL, map[string]any{})
	rec := httptest.NewRecorder()
	reg.Handler().ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/metrics", http.NoBody))
	want := `toolmesh_tool_calls_total{backend="builtin",result="success",tool="create_upload_url"} 1`
	if !strings.Contains(rec.Body.String(), want) {
		t.Errorf("metrics lack %s:\n%s", want, rec.Body.String())
	}
}
