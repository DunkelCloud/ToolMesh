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

package backend

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Tools of the upstream server in the annotation tests.
const (
	anToolLookup = "lookup"
	anToolErase  = "erase"
	anToolPlain  = "plain"
)

// Hints in the form tools/list carries them, "" for none.
const (
	anHintsReadOnlyClosed = `{"readOnlyHint":true,"openWorldHint":false}`
	anHintsDestructive    = `{"destructiveHint":true}`
)

// annotationsJSON renders hints as tools/list carries them, "" for nil.
func annotationsJSON(t *testing.T, a *ToolAnnotations) string {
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

func TestUpstreamAnnotations(t *testing.T) {
	tests := []struct {
		name string
		in   *mcp.ToolAnnotations
		want string
	}{
		{name: "none declared"},
		{name: "empty object", in: &mcp.ToolAnnotations{}},
		{name: "title only", in: &mcp.ToolAnnotations{Title: "Look something up"}},
		// The title is free text of the server, not a hint: it is never
		// passed on, also next to hints that are.
		{name: "title and a hint", in: &mcp.ToolAnnotations{Title: "Look something up", ReadOnlyHint: true}, want: `{"readOnlyHint":true}`},
		{name: "read-only, closed world", in: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: new(false)}, want: anHintsReadOnlyClosed},
		{name: "destructive", in: &mcp.ToolAnnotations{DestructiveHint: new(true)}, want: anHintsDestructive},
		{
			name: "additive and idempotent",
			in:   &mcp.ToolAnnotations{DestructiveHint: new(false), IdempotentHint: true, OpenWorldHint: new(true)},
			want: `{"destructiveHint":false,"idempotentHint":true,"openWorldHint":true}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := annotationsJSON(t, upstreamAnnotations(tt.in)); got != tt.want {
				t.Errorf("upstreamAnnotations = %q, want %q", got, tt.want)
			}
		})
	}
}

// The hints are copied, not shared: the SDK's value can change without
// changing what ToolMesh lists.
func TestUpstreamAnnotations_Copies(t *testing.T) {
	in := &mcp.ToolAnnotations{DestructiveHint: new(true), OpenWorldHint: new(true)}
	out := upstreamAnnotations(in)
	*in.DestructiveHint, *in.OpenWorldHint = false, false
	if !*out.DestructiveHint || !*out.OpenWorldHint {
		t.Errorf("hints follow the SDK's value: %s", annotationsJSON(t, out))
	}
}

// annotatedTools are the tools of the upstream server: one that says it
// reads, one that says it destroys, one that says nothing.
func annotatedTools() []*mcp.Tool {
	object := map[string]any{schemaKeyType: schemaTypeObject}
	return []*mcp.Tool{
		{Name: anToolLookup, InputSchema: object, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true, OpenWorldHint: new(false)}},
		{Name: anToolErase, InputSchema: object, Annotations: &mcp.ToolAnnotations{DestructiveHint: new(true)}},
		{Name: anToolPlain, InputSchema: object},
	}
}

// An MCP server's hints reach the promoted tools only where the operator
// trusts them; otherwise they are dropped and the tool says nothing.
func TestMCPAdapter_TrustAnnotations(t *testing.T) {
	tests := []struct {
		name  string
		trust bool
		want  map[string]string
	}{
		{name: "not trusted", want: map[string]string{anToolLookup: "", anToolErase: "", anToolPlain: ""}},
		{
			name:  "trusted",
			trust: true,
			want:  map[string]string{anToolLookup: anHintsReadOnlyClosed, anToolErase: anHintsDestructive, anToolPlain: ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			entry := includeTestEntry(nil, []string{anToolLookup, anToolErase, anToolPlain})
			entry.TrustAnnotations = tt.trust
			adapter := newToolsTestAdapter(t, entry, annotatedTools()...)

			proms := adapter.PromotedTools()
			if len(proms) != len(tt.want) {
				t.Fatalf("promoted %d tools, want %d: %+v", len(proms), len(tt.want), proms)
			}
			for _, p := range proms {
				if got := annotationsJSON(t, p.Descriptor.Annotations); got != tt.want[p.Descriptor.Name] {
					t.Errorf("%s: annotations %q, want %q", p.Descriptor.Name, got, tt.want[p.Descriptor.Name])
				}
			}

			// The hints go to tools/list only, through the promotions: the
			// descriptors behind discover_tools, execute_code and
			// toolmesh.describe carry none.
			listed, err := adapter.ListTools(context.Background())
			if err != nil {
				t.Fatalf("ListTools: %v", err)
			}
			for _, d := range listed {
				if d.Annotations != nil {
					t.Errorf("ListTools: %s carries hints %s", d.Name, annotationsJSON(t, d.Annotations))
				}
				if found, ok := adapter.LookupTool(d.Name); !ok || found.Annotations != nil {
					t.Errorf("LookupTool(%s) = %+v, %v: want the tool without hints", d.Name, found, ok)
				}
			}
		})
	}
}

// A server that changes the hints of a tool while ToolMesh runs changes them
// in what the adapter promotes, and so in tools/list, which reads the
// promotions on every request: a hint the server sets is listed, and one it
// takes back is no longer listed. The change is reported as one.
func TestMCPAdapter_TrustedHintsFollowTheServer(t *testing.T) {
	server := rfServer(nil, rfFirst)
	host := newRFHost(t, false, server)
	entry := host.entry(rfLive)
	entry.ExposeTools = []string{rfFirst}
	entry.TrustAnnotations = true
	tr := rfConnected(t, rfPace(), entry)

	hints := func() string {
		for _, p := range tr.PromotedTools() {
			if p.Canonical == rfLiveFirst {
				return annotationsJSON(t, p.Descriptor.Annotations)
			}
		}
		return "not promoted"
	}
	setHints := func(a *mcp.ToolAnnotations) {
		server.AddTool(
			&mcp.Tool{Name: rfFirst, Description: "runs " + rfFirst, InputSchema: map[string]any{schemaKeyType: schemaTypeObject}, Annotations: a},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: rfFirst + " ran"}}}, nil
			},
		)
	}
	if got := hints(); got != "" {
		t.Fatalf("hints after connect = %q, want none", got)
	}

	before := tr.changes.Load()
	setHints(&mcp.ToolAnnotations{ReadOnlyHint: true})
	rfEventually(t, "the promoted tool carries the hint the server set", func() bool {
		return hints() == `{"readOnlyHint":true}`
	})
	rfEventually(t, "the change is reported", func() bool { return tr.changes.Load() > before })
	if logs := tr.logs.String(); !strings.Contains(logs, "changed=["+rfFirst+"]") {
		t.Errorf("log does not name the tool with other hints:\n%s", logs)
	}

	setHints(nil)
	rfEventually(t, "the hint the server took back is no longer promoted", func() bool {
		return hints() == ""
	})
}

func TestBackendConfig_TrustAnnotationsParses(t *testing.T) {
	var cfg BackendConfig
	err := UnmarshalBackendConfig([]byte(`
backends:
  - name: search
    transport: http
    url: "https://example.com/mcp"
    expose_tools: [lookup]
    trust_annotations: true
`), &cfg)
	if err != nil {
		t.Fatalf("UnmarshalBackendConfig: %v", err)
	}
	if len(cfg.Backends) != 1 || !cfg.Backends[0].TrustAnnotations {
		t.Errorf("trust_annotations not read: %+v", cfg.Backends)
	}
}

// trust_annotations on a REST or SSH entry has nothing to pass on: the hints
// of its tools come from their access classes. The operator is told.
func TestNewMCPAdapterFromEntries_TrustAnnotationsOutsideMCPWarns(t *testing.T) {
	for _, transport := range []string{transportTypeREST, transportTypeSSH} {
		t.Run(transport, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			NewMCPAdapterFromEntries([]BackendEntry{{Name: "notes", Transport: transport, TrustAnnotations: true}}, keyStore{}, logger)
			if !strings.Contains(logs.String(), "trust_annotations is honored for MCP server backends only") {
				t.Errorf("no warning for trust_annotations on transport %s:\n%s", transport, logs.String())
			}
		})
	}
}
