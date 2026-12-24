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
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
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
		{"granted", testKitUserOwner, http.StatusOK, false, outcomeSuccess, 1},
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
			if (e.Status == outcomeSuccess) != allowed {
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

// writeGate returns a gate pipeline with one policy of the given source, or
// with none for "".
func writeGate(t *testing.T, policy string) *gate.Pipeline {
	t.Helper()
	dir := t.TempDir()
	if policy == "" {
		dir = filepath.Join(dir, "missing")
	} else if err := os.WriteFile(filepath.Join(dir, "policy.js"), []byte(policy), 0o600); err != nil { //nolint:gosec // G703: a file in the test's temporary directory
		t.Fatal(err)
	}
	g, err := gate.New(dir, newQuietMCPLogger())
	if err != nil {
		t.Fatal(err)
	}
	return gate.NewPipeline([]gate.Evaluator{g})
}

// auditText returns the audit entries of a tool as they are stored.
func (a *rightsAudit) auditText(t *testing.T, tool string) string {
	t.Helper()
	raw, err := json.Marshal(a.of(tool))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// holdsKit is a kit holder with one kit for everyone.
type holdsKit string

// HeldKits implements executor.KitHolder.
func (k holdsKit) HeldKits(context.Context, string, string) ([]string, []authz.KitPart) {
	return []string{string(k)}, nil
}

// TestUploadFile_Redirects pins that the policies decide about each URL a
// redirect leads to, also for a caller whose kit covers the tool, that a
// refused one is not requested, and that the entry names its host.
func TestUploadFile_Redirects(t *testing.T) {
	const kit, keep = "files", "// toolmesh: enforce-with-kit\n"
	target := newFileSource(t)
	targetHost := strings.TrimPrefix(target.URL, "http://")
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path+"?signature=sensitive", http.StatusFound) //nolint:gosec // G710: the test server redirects to another test server
	}))
	t.Cleanup(src.Close)
	refuse := `if (ctx.phase === "pre" && ctx.tool === "upload_file" && ctx.params.url && ctx.params.url.indexOf("` + targetHost + `") >= 0) { `
	for _, tc := range []struct {
		name, policy string
		holds        bool
		want         string // part of the refusal, "" when the file is stored
	}{
		{"allowed", ``, false, ""},
		{"refused", refuse + `throw "host not allowed"; }`, false, "host not allowed"},
		{"changed", refuse + `ctx.params.url = "https://example.com/"; }`, false, "changes the arguments"},
		{"a kit replaces the policy", refuse + `throw "host not allowed"; }`, true, ""},
		{"a kit does not replace this policy", keep + refuse + `throw "host not allowed"; }`, true, "host not allowed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target.hits.Store(0)
			s := newFileToolSetup(t, writeGate(t, tc.policy))
			user := testKitUserOwner
			if tc.holds {
				user = testKitUserBob
				if _, err := s.engine.ApplyPolicy(t.Context(), authz.Policy{Kits: []authz.Kit{{Name: kit, Description: kit, Tools: []string{toolUploadFile}}}}); err != nil {
					t.Fatal(err)
				}
				s.exec.SetKitHolder(holdsKit(kit))
			}
			res, err := s.handler.HandleToolCall(kitCaller(user), toolUploadFile, map[string]any{argNameURL: src.URL + "/x"})
			if err != nil {
				t.Fatal(err)
			}
			if _, shown := res.Metadata[executor.MetadataKeyAudit]; shown {
				t.Error("the result has what the audit entry records")
			}
			failed, text := res.IsError, extractText(t, res)
			if failed != (tc.want != "") || !strings.Contains(text, tc.want) {
				t.Errorf("failed = %v, want %q: %s", failed, tc.want, text)
			}
			if n := target.hits.Load(); (n == 0) != failed {
				t.Errorf("the target of the redirect got %d requests", n)
			}
			entries := s.audit.of(toolUploadFile)
			if len(entries) != 1 || entries[0].Metadata[metaRedirectHosts] != targetHost || (entries[0].Status == outcomeSuccess) == failed {
				t.Errorf("audit entries = %+v, want the host of the redirect", entries)
			}
			if strings.Contains(s.audit.auditText(t, toolUploadFile), "sensitive") {
				t.Errorf("the query of the redirect is in the audit trail: %s", s.audit.auditText(t, toolUploadFile))
			}
		})
	}
}

// TestUploadFile_RedirectLoop pins that a fetch does not follow redirects
// without end.
func TestUploadFile_RedirectLoop(t *testing.T) {
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Path, http.StatusFound) //nolint:gosec // G710: the test server redirects to itself
	}))
	t.Cleanup(src.Close)
	s := newFileToolSetup(t, nil)
	if failed, text := callTool(t, s.handler, kitCaller(testKitUserOwner), toolUploadFile, map[string]any{argNameURL: src.URL + "/x"}); !failed || !strings.Contains(text, "stopped after 10 redirects") {
		t.Errorf("failed = %v: %s", failed, text)
	}
}

// TestFileTools_ChangesInTheAudit pins that what a policy changed is recorded
// without a credential, also when snapshots are on: neither the query of a
// URL nor the upload URL that create_upload_url returns.
func TestFileTools_ChangesInTheAudit(t *testing.T) {
	src := newFileSource(t)
	s := newFileToolSetup(t, writeGate(t, `
		if (ctx.phase === "pre" && ctx.params.url) { ctx.params.url = ctx.params.url + "&more=sensitive"; }
		if (ctx.phase === "post" && ctx.response && ctx.response.content) { ctx.response.content[0].text = ctx.response.content[0].text + " "; }`))
	s.exec.RecordPolicySnapshots()
	ctx := kitCaller(testKitUserOwner)
	if failed, text := callTool(t, s.handler, ctx, toolUploadFile, map[string]any{argNameURL: src.URL + "/x?signature=sensitive"}); failed {
		t.Fatal(text)
	}
	if text := s.audit.auditText(t, toolUploadFile); strings.Contains(text, "sensitive") || !strings.Contains(text, `"after":{"url"`) {
		t.Errorf("audit entry = %s, want the change without the query", text)
	}
	failed, text := callTool(t, s.handler, ctx, toolCreateUploadURL, map[string]any{})
	if failed {
		t.Fatal(text)
	}
	var answer struct {
		UploadURL string `json:"upload_url"`
	}
	if err := json.Unmarshal([]byte(text), &answer); err != nil || answer.UploadURL == "" {
		t.Fatalf("%v: %s", err, text)
	}
	token := answer.UploadURL[strings.LastIndex(answer.UploadURL, "/")+1:]
	if recorded := s.audit.auditText(t, toolCreateUploadURL); strings.Contains(recorded, token) || !strings.Contains(recorded, "after_sha256") {
		t.Errorf("audit entry = %s, want the change without the upload URL", recorded)
	}
}

// TestUploadFile_MalformedURL pins that what stands in the place of a URL is
// not recorded: it may be a credential all the same.
func TestUploadFile_MalformedURL(t *testing.T) {
	s := newFileToolSetup(t, nil)
	for _, given := range []any{"token=sensitive", "http://a b/?sensitive", "https:sensitive", []any{"sensitive"}, map[string]any{"a": "sensitive"}} {
		s.audit.entries = nil
		if failed, text := callTool(t, s.handler, kitCaller(testKitUserOwner), toolUploadFile, map[string]any{argNameURL: given}); !failed {
			t.Errorf("%v: %s", given, text)
		}
		entries := s.audit.of(toolUploadFile)
		if len(entries) != 1 || entries[0].Params[argNameURL] != notAURL {
			t.Errorf("%v: audit entries = %+v", given, entries)
		}
	}
}

// TestFileTools_NoArguments pins that a policy sees an object as ctx.params
// when a call comes without arguments, as for every other call.
func TestFileTools_NoArguments(t *testing.T) {
	s := newFileToolSetup(t, writeGate(t, `if (ctx.phase === "pre" && ctx.params.url) { throw "no"; }`))
	if failed, text := callTool(t, s.handler, kitCaller(testKitUserOwner), toolCreateUploadURL, nil); failed {
		t.Error(text)
	}
}

// failingAuthorizer reaches no decision: it waits for the end of the request
// first, as a server does that does not answer.
type failingAuthorizer struct{ waits bool }

func (a failingAuthorizer) Check(ctx context.Context, _ authz.Request) (bool, error) {
	if a.waits {
		<-ctx.Done()
	}
	return false, errors.New("no decision")
}
func (failingAuthorizer) Healthy(context.Context) error { return nil }
func (failingAuthorizer) Close() error                  { return nil }

// newFailingSetup returns a handler with the file broker and an authorizer
// that decides nothing.
func newFailingSetup(t *testing.T, a failingAuthorizer) (*Handler, *rightsAudit) {
	t.Helper()
	rec, cb := &rightsAudit{}, &countingBackend{}
	h := NewHandler(executor.New(a, nil, cb, nil, rec, 5*time.Second, newQuietMCPLogger(), nil, nil), cb, nil, "", nil, newQuietMCPLogger(), false)
	setBlobStore(t, h)
	return h, rec
}

// TestFileTools_FromAScript pins that a script reaches both tools through the
// same steps, and that a failed authorization check names the trace ID of
// the audit entry.
func TestFileTools_FromAScript(t *testing.T) {
	src := newFileSource(t)
	s := newFileToolSetup(t, nil)
	code := `const r = await toolmesh.upload_file({url: "` + src.URL + `/x"}); return r.handle;`
	for _, user := range []string{testKitUserBob, testKitUserOwner} {
		allowed := user == testKitUserOwner
		if failed, text := callTool(t, s.handler, kitCaller(user), toolExecuteCode, map[string]any{argNameCode: code}); failed == allowed || strings.Contains(text, "tm-blob://") != allowed {
			t.Errorf("%s: failed = %v: %s", user, failed, text)
		}
	}
	if n, entries := src.hits.Load(), s.audit.of(toolUploadFile); n != 1 || len(entries) != 2 {
		t.Errorf("%d requests and %d audit entries, want 1 and 2", n, len(entries))
	}

	h, rec := newFailingSetup(t, failingAuthorizer{})
	_, text := callTool(t, h, kitCaller(testKitUserOwner), toolExecuteCode, map[string]any{
		argNameCode: `try { await toolmesh.create_upload_url({}); } catch (e) { return "trace " + e.trace_id; }`,
	})
	if entries := rec.of(toolCreateUploadURL); len(entries) != 1 || !strings.Contains(text, "trace "+entries[0].TraceID) {
		t.Errorf("answer = %s, want the trace ID of %+v", text, entries)
	}
}

// TestFileTools_ListWithoutADecision pins that an authorization server that
// does not answer holds up tools/list for seconds, and the list then lacks
// the tools.
func TestFileTools_ListWithoutADecision(t *testing.T) {
	h, _ := newFailingSetup(t, failingAuthorizer{waits: true})
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		tools, err := h.BuildToolList(kitCaller(testKitUserOwner))
		if err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took > 10*time.Second {
			t.Errorf("the list took %s", took)
		}
		for _, d := range tools {
			if d.Name == toolUploadFile {
				t.Error("the list has a tool that nobody allowed")
			}
		}
	})
}

// TestFileTools_Overview pins that the overview of tell_me_my_rights has the
// verdict for the file tools, and a kit that would add one.
func TestFileTools_Overview(t *testing.T) {
	const kit = "files"
	s := newFileToolSetup(t, nil)
	if _, err := s.engine.ApplyPolicy(t.Context(), authz.Policy{
		Grants: []authz.Grant{{User: testKitUserOwner, AllTools: true}},
		Kits:   []authz.Kit{{Name: kit, Description: kit, Tools: []string{toolUploadFile}}},
	}); err != nil {
		t.Fatal(err)
	}
	if a := askRights(t, s.handler, testKitUserOwner, nil); len(a.Tools) != 2 || a.Tools[0].Verdict != executor.VerdictAllowed || a.Tools[1].Verdict != executor.VerdictAllowed {
		t.Errorf("owner: tools = %+v, want both allowed", a.Tools)
	}
	a := askRights(t, s.handler, testKitUserBob, nil)
	if len(a.Tools) != 1 || a.Tools[0].Tool != toolUploadFile || a.Tools[0].Verdict != executor.VerdictEscalatable || len(a.Kits) != 1 {
		t.Errorf("bob: tools = %+v, kits = %+v, want upload_file through the kit", a.Tools, a.Kits)
	}
}
