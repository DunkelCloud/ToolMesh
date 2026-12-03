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
	anHintsRead       = `{"readOnlyHint":true}`
	anHintsWrite      = `{"readOnlyHint":false,"destructiveHint":false}`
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

// Every built-in tool states its hints. A built-in tool added without them
// fails here, so its classification is a decision, not an omission.
func TestBuildToolList_BuiltinToolAnnotations(t *testing.T) {
	want := map[string]string{
		toolDiscoverTools:   anHintsLocalRead,
		toolTellMeMyRights:  anHintsLocalRead,
		toolDebugEcho:       anHintsLocalRead,
		toolDebugGenerate:   anHintsLocalRead,
		toolExecuteCode:     anHintsRunsAny,
		toolRequestGrant:    anHintsAddsInside,
		toolCreateUploadURL: anHintsAddsInside,
		toolUploadFile:      `{"readOnlyHint":false,"destructiveHint":false,"openWorldHint":true}`,
	}

	s, _ := newGrantSetup(t)
	store, err := blob.NewStore(t.TempDir(), "http://localhost:8080", newQuietMCPLogger())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	s.handler.SetBlobStore(store, blob.DefaultUploadLimits())
	s.handler.debugTools = true

	tools, err := s.handler.BuildToolList(grantCaller(testGrantCaller))
	if err != nil {
		t.Fatalf("BuildToolList: %v", err)
	}
	listed := map[string]bool{}
	for _, d := range tools {
		if !s.handler.isBuiltinTool(d.Name) {
			continue
		}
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
		toolDiscoverTools:  anHintsLocalRead,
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
	client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: "sdk-test", Version: "1"}, &mcpsdk.ClientOptions{Capabilities: &mcpsdk.ClientCapabilities{}})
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
	for _, name := range []string{toolDiscoverTools, toolExecuteCode, anToolLookup, anToolPlain} {
		if byName[name] == nil {
			t.Fatalf("%s is not listed", name)
		}
	}
	if a := byName[toolDiscoverTools].Annotations; a == nil || !a.ReadOnlyHint || a.OpenWorldHint == nil || *a.OpenWorldHint {
		t.Errorf("discover_tools: annotations %+v, want read-only in a closed world", a)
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
