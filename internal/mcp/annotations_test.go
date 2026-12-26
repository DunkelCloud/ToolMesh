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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
)

// Hints as tools/list carries them.
const (
	anHintsLocalRead  = `{"readOnlyHint":true,"openWorldHint":false}`
	anHintsRunsAny    = `{"readOnlyHint":false,"destructiveHint":true,"openWorldHint":true}`
	anHintsAddsInside = `{"readOnlyHint":false,"destructiveHint":false,"openWorldHint":false}`
	anHintsFetches    = `{"readOnlyHint":false,"destructiveHint":false,"openWorldHint":true}`
	anHintsRead       = `{"readOnlyHint":true}`
	anHintsWrite      = `{"readOnlyHint":false}`
	anHintsDestroys   = `{"readOnlyHint":false,"destructiveHint":true}`
)

// The backend and the promoted tools of the annotation tests, and an
// access class of a DADL's own.
const (
	anBackend    = "notes"
	anToolLookup = "find_note"
	anToolPlain  = "plain"
	anClassOwn   = "billing"
)

// hintsJSON renders hints as tools/list carries them, "" for nil.
func hintsJSON(t *testing.T, a *backend.ToolAnnotations) string {
	t.Helper()
	if a == nil {
		return ""
	}
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatalf("marshal annotations: %v", err)
	}
	return string(b)
}

// setBlobStore gives h a blob store, so that it offers upload_file and
// create_upload_url.
func setBlobStore(t *testing.T, h *Handler) {
	t.Helper()
	store, err := blob.NewStore(t.TempDir(), "http://localhost:8080", newQuietMCPLogger())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	h.SetBlobStore(store, blob.DefaultUploadLimits())
}

// allBuiltinTools returns the built-in tools a handler lists that offers
// every one of them: with kits to ask for, a blob store and the debug tools.
// Its backends promote no tool, so every tool it lists is a built-in one,
// whatever other list of the handler knows it or not.
func allBuiltinTools(t *testing.T) []ToolDefinition {
	t.Helper()
	s, _ := newGrantSetup(t)
	setBlobStore(t, s.handler)
	s.handler.debugTools = true

	if promoter, ok := s.handler.backend.(backend.ToolPromoter); ok && len(promoter.PromotedTools()) > 0 {
		t.Fatalf("the backends promote %+v: the tool list holds more than the built-in tools", promoter.PromotedTools())
	}
	tools, err := s.handler.BuildToolList(kitCaller(testKitUserOwner))
	if err != nil {
		t.Fatalf("BuildToolList: %v", err)
	}
	return tools
}

// Every built-in tool states its hints. A built-in tool added without them
// fails here, so its classification is a decision, not an omission.
func TestBuildToolList_BuiltinToolAnnotations(t *testing.T) {
	want := map[string]string{
		toolDiscoverTools:   anHintsRead,
		toolTellMeMyRights:  anHintsLocalRead,
		toolDebugEcho:       anHintsLocalRead,
		toolDebugGenerate:   anHintsLocalRead,
		toolExecuteCode:     anHintsRunsAny,
		toolRequestGrant:    anHintsAddsInside,
		toolCreateUploadURL: anHintsAddsInside,
		toolUploadFile:      anHintsFetches,
	}

	listed := map[string]bool{}
	for _, d := range allBuiltinTools(t) {
		listed[d.Name] = true
		hints, known := want[d.Name]
		if !known {
			t.Errorf("built-in tool %s has no hints in this test: classify it", d.Name)
			continue
		}
		if got := hintsJSON(t, d.Annotations); got != hints {
			t.Errorf("%s: annotations %s, want %s", d.Name, got, hints)
		}
	}
	for name := range want {
		if !listed[name] {
			t.Errorf("%s is not listed", name)
		}
	}
}

// The composite keeps a promoted tool off the name of every built-in tool
// (backend.IsBuiltinToolName). A built-in tool added without its name there
// fails here.
func TestBuiltinToolNamesKnownToBackend(t *testing.T) {
	for _, d := range allBuiltinTools(t) {
		if !backend.IsBuiltinToolName(d.Name) {
			t.Errorf("built-in tool %s is missing from the built-in names of the backend package", d.Name)
		}
	}
}

// A tool promoted under the name of a built-in tool is listed under its
// canonical name: tools/list carries every name once, the built-in tool
// keeps its hints, and the name keeps calling the built-in tool.
func TestBuildToolList_PromotedNameOfBuiltinIsDemoted(t *testing.T) {
	for _, builtin := range []string{toolDiscoverTools, toolExecuteCode, toolTellMeMyRights} {
		t.Run(builtin, func(t *testing.T) {
			canonical := anBackend + "_" + builtin
			child := &promotingBackend{promoted: []backend.Promotion{{
				Descriptor: backend.ToolDescriptor{Name: builtin, InputSchema: map[string]any{contentKeyType: jsonTypeObject}, Access: accessClassWrite},
				Canonical:  canonical,
			}}}
			composite := backend.NewCompositeBackend(map[string]backend.ToolBackend{anBackend: child})
			h := NewHandler(nil, composite, nil, "", nil, newQuietMCPLogger(), false)
			tools, err := h.BuildToolList(context.Background())
			if err != nil {
				t.Fatalf("BuildToolList: %v", err)
			}
			count := map[string]int{}
			hints := map[string]string{}
			for _, d := range tools {
				count[d.Name]++
				hints[d.Name] = hintsJSON(t, d.Annotations)
			}
			if count[builtin] != 1 || count[canonical] != 1 {
				t.Fatalf("listed %s %d times and %s %d times, want once each", builtin, count[builtin], canonical, count[canonical])
			}
			if hints[builtin] == anHintsWrite {
				t.Errorf("%s carries the hints of the promoted tool", builtin)
			}
			if hints[canonical] != anHintsWrite {
				t.Errorf("%s: annotations %s, want %s", canonical, hints[canonical], anHintsWrite)
			}
			if got := h.aliasResolver.ResolveAlias(builtin); got != builtin {
				t.Errorf("a call of %s reaches %s, not the built-in tool", builtin, got)
			}
		})
	}
}

// A promotion whose canonical name is itself the name of a built-in tool is
// not listed: the tool code of a unit named execute, which a unit promotes
// under its canonical name, and the bare name file of a backend named upload,
// which a conflict with another backend demotes to upload_file. tools/list
// carries the name once, with the built-in tool's hints, so that a client
// cannot take the read-only hint of the promoted tool for the built-in one.
func TestBuildToolList_PromotedCanonicalNameOfBuiltinNotListed(t *testing.T) {
	const (
		bareFile    = "file"
		otherFile   = "other_file"
		otherServer = "other"
	)
	object := map[string]any{contentKeyType: jsonTypeObject}
	readTool := func(name, canonical string) *promotingBackend {
		return &promotingBackend{promoted: []backend.Promotion{{
			Descriptor: backend.ToolDescriptor{Name: name, InputSchema: object, Access: accessClassRead},
			Canonical:  canonical,
		}}}
	}
	tests := []struct {
		name     string
		children map[string]backend.ToolBackend
		builtin  string
		hints    string
		others   []string
	}{
		{
			name:     "unit",
			children: map[string]backend.ToolBackend{"execute": readTool(toolExecuteCode, toolExecuteCode)},
			builtin:  toolExecuteCode,
			hints:    anHintsRunsAny,
		},
		{
			name: "conflict",
			children: map[string]backend.ToolBackend{
				"upload":    readTool(bareFile, toolUploadFile),
				otherServer: readTool(bareFile, otherFile),
			},
			builtin: toolUploadFile,
			hints:   anHintsFetches,
			others:  []string{otherFile},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			composite := backend.NewCompositeBackend(tt.children)
			h := NewHandler(nil, composite, nil, "", nil, newQuietMCPLogger(), false)
			setBlobStore(t, h)
			tools, err := h.BuildToolList(context.Background())
			if err != nil {
				t.Fatalf("BuildToolList: %v", err)
			}
			count := map[string]int{}
			for _, d := range tools {
				count[d.Name]++
				if d.Name == tt.builtin {
					if got := hintsJSON(t, d.Annotations); got != tt.hints {
						t.Errorf("%s: annotations %s, want the built-in tool's %s", d.Name, got, tt.hints)
					}
				}
			}
			if count[tt.builtin] != 1 {
				t.Errorf("listed %s %d times, want once", tt.builtin, count[tt.builtin])
			}
			for _, name := range tt.others {
				if count[name] != 1 {
					t.Errorf("listed %s %d times, want once", name, count[name])
				}
			}
			if got := h.aliasResolver.ResolveAlias(tt.builtin); got != tt.builtin {
				t.Errorf("a call of %s reaches %s, not the built-in tool", tt.builtin, got)
			}
		})
	}
}

// A tool promoted under a bare name of its own, with no conflict, whose
// canonical name is the name of a built-in tool: the tool code of a backend
// named execute, the tool file of a backend named upload. A call of the bare
// name would be routed by the canonical name and reach the built-in tool, so
// the bare name is not listed, the built-in tool keeps its name and hints
// alone, and a call of the bare name does not reach the built-in tool.
func TestPromotedAliasOfBuiltinCanonicalName(t *testing.T) {
	object := map[string]any{contentKeyType: jsonTypeObject}
	readTool := func(name, canonical string) *promotingBackend {
		return &promotingBackend{promoted: []backend.Promotion{{
			Descriptor: backend.ToolDescriptor{Name: name, InputSchema: object, Access: accessClassRead},
			Canonical:  canonical,
		}}}
	}
	const (
		bareCode = "code"
		bareFile = "file"
	)
	children := map[string]backend.ToolBackend{
		"execute": readTool(bareCode, toolExecuteCode),
		"upload":  readTool(bareFile, toolUploadFile),
	}
	composite := backend.NewCompositeBackend(children)
	logger := newQuietMCPLogger()
	exec := executor.New(nil, nil, composite, nil, nil, 5*time.Second, logger, nil, nil)
	h := NewHandler(exec, composite, nil, "", nil, logger, false)
	setBlobStore(t, h)
	ctx := ctxForUser("alice")

	tools, err := h.BuildToolList(ctx)
	if err != nil {
		t.Fatalf("BuildToolList: %v", err)
	}
	count := map[string]int{}
	hints := map[string]string{}
	for _, d := range tools {
		count[d.Name]++
		hints[d.Name] = hintsJSON(t, d.Annotations)
	}
	for _, bare := range []string{bareCode, bareFile} {
		if count[bare] != 0 {
			t.Errorf("listed %s with annotations %s: a call of it reaches a built-in tool", bare, hints[bare])
		}
	}
	for builtin, want := range map[string]string{toolExecuteCode: anHintsRunsAny, toolUploadFile: anHintsFetches} {
		if count[builtin] != 1 || hints[builtin] != want {
			t.Errorf("listed %s %d times with annotations %s, want once with the built-in tool's %s",
				builtin, count[builtin], hints[builtin], want)
		}
	}

	// The built-in tools would answer these calls: execute_code with 42,
	// upload_file with the missing url. The bare names name no tool.
	calls := []struct {
		name   string
		params map[string]any
	}{
		{bareCode, map[string]any{argNameCode: "return 40 + 2"}},
		{bareFile, map[string]any{}},
	}
	for _, c := range calls {
		res, err := h.HandleToolCall(ctx, c.name, c.params)
		if err == nil || !strings.Contains(err.Error(), `no backend found for tool "`+c.name+`"`) {
			text := ""
			if res != nil && len(res.Content) > 0 {
				text = resultText(t, res)
			}
			t.Errorf("HandleToolCall(%s) = %q, %v: want it to reach no tool, not a built-in one", c.name, text, err)
		}
	}
}

// HandleToolCall does not follow an alias onto the name of a built-in tool,
// even from a resolver that maps one there, and tell_me_my_rights answers
// for the same tool: dispatched by that name, a call of a backend tool would
// run the built-in tool instead.
func TestHandleToolCall_AliasOntoBuiltinNameNotFollowed(t *testing.T) {
	const bare = "code"
	mb := &promotingBackend{promoted: []backend.Promotion{{
		Descriptor: backend.ToolDescriptor{Name: bare, InputSchema: map[string]any{contentKeyType: jsonTypeObject}, Access: accessClassRead},
		Canonical:  toolExecuteCode,
	}}}
	logger := newQuietMCPLogger()
	exec := executor.New(nil, nil, mb, nil, nil, 5*time.Second, logger, nil, nil)
	h := NewHandler(exec, mb, nil, "", nil, logger, false)
	ctx := ctxForUser("alice")

	res, err := h.HandleToolCall(ctx, bare, map[string]any{argNameCode: "return 40 + 2"})
	if err != nil {
		t.Fatalf("HandleToolCall: %v", err)
	}
	if text := resultText(t, res); strings.Contains(text, "42") {
		t.Errorf("a call of %s ran execute_code: %s", bare, text)
	}
	if len(mb.called) != 1 || mb.called[0] != bare {
		t.Errorf("backend received %v, want one call of %s", mb.called, bare)
	}

	res, err = h.HandleToolCall(ctx, toolTellMeMyRights, map[string]any{argNameTools: []any{bare}})
	if err != nil || res.IsError {
		t.Fatalf("tell_me_my_rights: %v %+v", err, res)
	}
	var a rightsAnswer
	if err := json.Unmarshal([]byte(resultText(t, res)), &a); err != nil {
		t.Fatalf("answer is not JSON: %v\n%s", err, resultText(t, res))
	}
	if len(a.Tools) != 1 || a.Tools[0].Verdict == executor.VerdictAllowed {
		t.Errorf("tell_me_my_rights answers %+v for %s, as for the built-in execute_code", a.Tools, bare)
	}
}

// No access class claims that a tool only adds (destructiveHint false):
// none keeps updates and deletions out. A client keeps its stronger
// confirmation for every promoted tool that is not read-only.
func TestAccessAnnotations_NeverClaimOnlyAdds(t *testing.T) {
	for _, access := range []string{accessClassRead, accessClassWrite, accessClassAdmin, accessClassDangerous, anClassOwn, ""} {
		if a := accessAnnotations(access); a != nil && a.DestructiveHint != nil && !*a.DestructiveHint {
			t.Errorf("access %q: annotations %s claim that the tool only adds", access, hintsJSON(t, a))
		}
	}
}

// A promoted tool's hints follow its DADL access class. A tool without a
// class gets the hints of an MCP server whose hints the operator trusts,
// and none otherwise; ToolMesh invents none.
func TestBuildToolList_PromotedToolAnnotations(t *testing.T) {
	tests := []struct {
		name     string
		access   string
		upstream *backend.ToolAnnotations
		want     string
	}{
		{name: "a read tool", access: accessClassRead, want: anHintsRead},
		// write covers updates and deletions as well: the tool is not
		// read-only, and destructiveHint keeps the protocol's default.
		{name: "a write tool", access: accessClassWrite, want: anHintsWrite},
		{name: "an admin tool", access: accessClassAdmin, want: anHintsDestroys},
		{name: "a dangerous tool", access: accessClassDangerous, want: anHintsDestroys},
		{name: "class of the DADL's own", access: anClassOwn},
		{name: "unclassified"},
		{name: "unclassified, trusted server hints", upstream: &backend.ToolAnnotations{ReadOnlyHint: new(true)}, want: anHintsRead},
		{
			name:     "the class wins over server hints",
			access:   accessClassDangerous,
			upstream: &backend.ToolAnnotations{ReadOnlyHint: new(true)},
			want:     anHintsDestroys,
		},
		{
			name:     "a class without hints keeps server hints out",
			access:   anClassOwn,
			upstream: &backend.ToolAnnotations{ReadOnlyHint: new(true)},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mb := &promotingBackend{promoted: []backend.Promotion{{
				Descriptor: backend.ToolDescriptor{
					Name:        anToolLookup,
					InputSchema: map[string]any{contentKeyType: jsonTypeObject},
					Access:      tt.access,
					Annotations: tt.upstream,
				},
				Canonical: anBackend + "_" + anToolLookup,
			}}}
			h := NewHandler(nil, mb, nil, "", nil, newQuietMCPLogger(), false)
			tools, err := h.BuildToolList(context.Background())
			if err != nil {
				t.Fatalf("BuildToolList: %v", err)
			}
			found := false
			for _, d := range tools {
				if d.Name != anToolLookup {
					continue
				}
				found = true
				if got := hintsJSON(t, d.Annotations); got != tt.want {
					t.Errorf("annotations %q, want %q", got, tt.want)
				}
			}
			if !found {
				t.Fatalf("%s is not listed", anToolLookup)
			}
		})
	}
}

// newAnnotatedToolServer serves the MCP endpoint with one promoted read
// tool and one promoted tool without a class.
func newAnnotatedToolServer(t *testing.T) *http.ServeMux {
	t.Helper()
	object := map[string]any{contentKeyType: jsonTypeObject}
	mb := &promotingBackend{promoted: []backend.Promotion{
		{Descriptor: backend.ToolDescriptor{Name: anToolLookup, InputSchema: object, Access: accessClassRead}, Canonical: anBackend + "_" + anToolLookup},
		{Descriptor: backend.ToolDescriptor{Name: anToolPlain, InputSchema: object}, Canonical: anBackend + "_" + anToolPlain},
	}}
	logger := newQuietMCPLogger()
	exec := executor.New(nil, nil, mb, nil, nil, 30*time.Second, logger, nil, nil)
	handler := NewHandler(exec, mb, nil, "", nil, logger, false)
	srv := NewServer(handler, &config.Config{APIKey: testAPIKey}, logger, nil, nil, nil, nil, nil, nil)
	mux := http.NewServeMux()
	srv.SetupRoutes(mux)
	return mux
}

// tools/list carries the hints in both protocol generations, and a tool
// without hints has no annotations member at all.
func TestToolsList_Annotations(t *testing.T) {
	want := map[string]string{
		toolDiscoverTools:  anHintsRead,
		toolTellMeMyRights: anHintsLocalRead,
		toolExecuteCode:    anHintsRunsAny,
		anToolLookup:       anHintsRead,
		anToolPlain:        "",
	}
	requests := []struct {
		name    string
		body    string
		headers map[string]string
	}{
		{
			name:    "2026-07-28",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{` + testStatelessMeta + `}}`,
			headers: statelessHeaders(methodToolsList, ""),
		},
		{
			name:    "2025-11-25",
			body:    `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
			headers: map[string]string{headerProtocolVersion: protocolVersion20251125},
		},
	}
	mux := newAnnotatedToolServer(t)
	for _, rq := range requests {
		t.Run(rq.name, func(t *testing.T) {
			w := mcpPost(t, mux, rq.body, rq.headers)
			var resp struct {
				Result struct {
					Tools []struct {
						Name        string          `json:"name"`
						Annotations json.RawMessage `json:"annotations"`
					} `json:"tools"`
				} `json:"result"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
				t.Fatalf("response is not JSON: %v (%s)", err, w.Body.String())
			}
			seen := 0
			for _, tool := range resp.Result.Tools {
				hints, ok := want[tool.Name]
				if !ok {
					continue
				}
				seen++
				if got := string(tool.Annotations); got != hints {
					t.Errorf("%s: annotations %q, want %q", tool.Name, got, hints)
				}
			}
			if seen != len(want) {
				t.Errorf("listed %d of the %d tools under test: %s", seen, len(want), w.Body.String())
			}
		})
	}
}

// The client of the official Go SDK reads the hints as the protocol
// defines them.
func TestToolsList_AnnotationsReadBySDKClient(t *testing.T) {
	ts := httptest.NewServer(newAnnotatedToolServer(t))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: testSDKClient, Version: "1"}, &mcpsdk.ClientOptions{Capabilities: &mcpsdk.ClientCapabilities{}})
	session, err := client.Connect(ctx, &mcpsdk.StreamableClientTransport{
		Endpoint:   ts.URL + "/mcp",
		HTTPClient: &http.Client{Transport: bearerRoundTripper{base: http.DefaultTransport}},
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = session.Close() }()

	list, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatalf("list tools: %v", err)
	}
	byName := map[string]*mcpsdk.Tool{}
	for _, tool := range list.Tools {
		byName[tool.Name] = tool
	}
	for _, name := range []string{toolDiscoverTools, toolTellMeMyRights, toolExecuteCode, anToolLookup, anToolPlain} {
		if byName[name] == nil {
			t.Fatalf("%s is not listed", name)
		}
	}
	if a := byName[toolDiscoverTools].Annotations; a == nil || !a.ReadOnlyHint || a.OpenWorldHint != nil {
		t.Errorf("discover_tools: annotations %+v, want read-only and no openWorldHint", a)
	}
	if a := byName[toolTellMeMyRights].Annotations; a == nil || !a.ReadOnlyHint || a.OpenWorldHint == nil || *a.OpenWorldHint {
		t.Errorf("tell_me_my_rights: annotations %+v, want read-only in a closed world", a)
	}
	if a := byName[toolExecuteCode].Annotations; a == nil || a.ReadOnlyHint || a.DestructiveHint == nil || !*a.DestructiveHint {
		t.Errorf("execute_code: annotations %+v, want destructive", a)
	}
	if a := byName[anToolLookup].Annotations; a == nil || !a.ReadOnlyHint {
		t.Errorf("%s: annotations %+v, want read-only", anToolLookup, a)
	}
	if a := byName[anToolPlain].Annotations; a != nil {
		t.Errorf("%s: annotations %+v, want none", anToolPlain, a)
	}
}
