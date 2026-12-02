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
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/authz"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
)

const (
	snLongBackend  = "notes-app" // named backend, the longer name
	snShortBackend = "notes"     // MCP server backend, the shorter name
	snSandboxName  = "notes_app_read"
	snReadTool     = "read"                           // the tool of notes-app
	snLongTool     = snLongBackend + "_" + snReadTool // canonical name of read of notes-app
	snShortTool    = snShortBackend + "_app_read"     // canonical name of app_read of notes
	snLongDesc     = "Reads a note."
	snLongRan      = "read ran on " + snLongBackend
	snShortRan     = "app_read ran" // what the MCP server's tool answers
	snCall         = `return await toolmesh.` + snSandboxName + `({})`
)

// snNamedBackend is a named backend with fixed tools that records its calls.
type snNamedBackend struct {
	tools []backend.ToolDescriptor
	mu    sync.Mutex
	calls []string
}

func (b *snNamedBackend) Execute(_ context.Context, toolName string, _ map[string]any) (*backend.ToolResult, error) {
	b.mu.Lock()
	b.calls = append(b.calls, toolName)
	b.mu.Unlock()
	return &backend.ToolResult{Content: []any{map[string]any{
		contentKeyType: contentKeyText,
		contentKeyText: toolName + " ran on " + snLongBackend,
	}}}, nil
}

func (b *snNamedBackend) ListTools(_ context.Context) ([]backend.ToolDescriptor, error) {
	return b.tools, nil
}

func (b *snNamedBackend) Healthy(_ context.Context) error { return nil }

// snLogger returns a logger that writes warnings as JSON into a buffer.
func snLogger() (*slog.Logger, *loginLogBuffer) {
	logs := &loginLogBuffer{}
	return slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})), logs
}

// Two tools of different backends have one sandbox name: the named backend
// notes-app offers read, and the MCP server backend notes adds app_read
// while ToolMesh runs. toolmesh.notes_app_read keeps reaching the tool of
// the backend with the longer name, discover_tools, toolmesh.discover,
// toolmesh.describe and tell_me_my_rights show that tool and no other under
// the name, and the log warns once about the pair.
func TestSandboxName_SharedNameReachesLongerBackend(t *testing.T) {
	logger, logs := snLogger()
	server := mbServer("other")
	host := newMBHost(t, server)
	adapter := backend.NewMCPAdapterFromEntries(
		[]backend.BackendEntry{{Name: snShortBackend, Transport: testHTTPScheme, URL: host.ts.URL}},
		credentials.NewEmbeddedStore(), logger)
	t.Cleanup(adapter.Close)
	if err := adapter.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	named := &snNamedBackend{tools: []backend.ToolDescriptor{{Name: snReadTool, Description: snLongDesc, Backend: "rest:" + snLongBackend}}}
	cb := backend.NewCompositeBackend(map[string]backend.ToolBackend{snLongBackend: named})
	cb.AddPassthrough(adapter)
	exec := executor.New(nil, nil, cb, nil, nil, 5*time.Second, logger, nil, nil)
	h := NewHandler(exec, cb, nil, "", nil, logger, false)

	if text, isErr := runScript(t, h, snCall); isErr || !strings.Contains(text, snLongRan) {
		t.Fatalf("baseline call = %q (error %v)", text, isErr)
	}

	// The MCP server adds the tool whose sandbox name is taken. The next
	// script that runs after ToolMesh has read the new list warns.
	mbAddTool(server, "app_read")
	waitFor(t, "the warning about the shared sandbox name", func() bool {
		_, _, _ = execScript(h, snCall)
		return len(logs.lines(t, msgShadowedTool)) > 0
	})

	text, isErr := runScript(t, h, snCall)
	if isErr || !strings.Contains(text, snLongRan) || strings.Contains(text, snShortRan) {
		t.Errorf("call after the MCP server added its tool = %q (error %v), want the tool of %s", text, isErr, snLongBackend)
	}

	listing := discoverText(t, h, map[string]any{argNamePattern: "app_read", argNameDetail: detailSummary})
	if got := strings.Count(listing, snSandboxName+" — "); got != 1 {
		t.Errorf("discover_tools lists %s %d times, want once:\n%s", snSandboxName, got, listing)
	}
	if !strings.Contains(listing, snLongDesc) || strings.Contains(listing, "Runs app_read") {
		t.Errorf("discover_tools describes another tool than the sandbox name reaches:\n%s", listing)
	}

	text, isErr = runScript(t, h, `return toolmesh.describe("`+snSandboxName+`").description`)
	if isErr || !strings.Contains(text, snLongDesc) {
		t.Errorf("toolmesh.describe = %q (error %v), want the description of %s", text, isErr, snLongTool)
	}
	text, isErr = runScript(t, h, `return toolmesh.discover("read note").filter(d => d.name === "`+snSandboxName+`").map(d => d.backend)`)
	if isErr || !strings.Contains(text, `"rest:`+snLongBackend+`"`) || strings.Contains(text, "mcp:") {
		t.Errorf("toolmesh.discover = %q (error %v), want %s once, of %s", text, isErr, snSandboxName, snLongBackend)
	}

	rights := snRights(t, h, map[string]any{argNameBackend: snShortBackend})
	listed := make([]string, 0, len(rights.Tools))
	for _, rt := range rights.Tools {
		listed = append(listed, rt.Tool)
	}
	if !slices.Contains(listed, snShortBackend+"_other") || slices.Contains(listed, snSandboxName) {
		t.Errorf("tell_me_my_rights lists %v for backend %s, want its other tool and not %s, which reaches %s", listed, snShortBackend, snSandboxName, snLongBackend)
	}

	// Another change of the tool set while the pair lasts logs nothing new.
	// A backend is added rather than a second tool of the MCP server, whose
	// next change ToolMesh would read only 5 seconds after the first.
	cb.AddNamed("extra", &snNamedBackend{tools: []backend.ToolDescriptor{{Name: "ping"}}})
	if text, isErr := runScript(t, h, `return await toolmesh.extra_ping({})`); isErr || !strings.Contains(text, "ping ran") {
		t.Fatalf("call of the added backend = %q (error %v)", text, isErr)
	}
	warnings := logs.lines(t, msgShadowedTool)
	if len(warnings) != 1 {
		t.Fatalf("got %d warnings about the shared sandbox name, want 1: %v", len(warnings), warnings)
	}
	want := map[string]any{
		"sandboxName":   snSandboxName,
		logKeyTool:      snShortTool,
		argNameBackend:  snShortBackend,
		"keptBy":        snLongTool,
		"keptByBackend": snLongBackend,
	}
	for k, v := range want {
		if warnings[0][k] != v {
			t.Errorf("warning field %s = %v, want %v", k, warnings[0][k], v)
		}
	}
	if fix, _ := warnings[0]["fix"].(string); !strings.Contains(fix, "rename one of the two backends") {
		t.Errorf("warning fix = %q, want the advice to rename a backend", fix)
	}

	named.mu.Lock()
	defer named.mu.Unlock()
	for _, c := range named.calls {
		if c != snReadTool {
			t.Errorf("named backend got a call for %q", c)
		}
	}
}

// snRights runs tell_me_my_rights and decodes its answer.
func snRights(t *testing.T, h *Handler, params map[string]any) rightsAnswer {
	t.Helper()
	res, err := h.HandleToolCall(ctxForUser("alice"), toolTellMeMyRights, params)
	if err != nil || res.IsError {
		t.Fatalf("tell_me_my_rights: %v %v", err, res)
	}
	var answer rightsAnswer
	text := res.Content[0].(map[string]any)[contentKeyText].(string)
	if err := json.Unmarshal([]byte(text), &answer); err != nil {
		t.Fatalf("tell_me_my_rights answer %q: %v", text, err)
	}
	return answer
}

// snResolver names the backend of a tool from a fixed table.
type snResolver map[string]string

func (r snResolver) ResolveBackendName(toolName string) (string, bool) {
	b, ok := r[toolName]
	return b, ok
}

// Who keeps a shared sandbox name follows the rule, whatever the order of
// the listing: the backend with the longer name, a backend over none, then
// the tool whose canonical name is the sandbox name, then the canonical
// name that sorts first.
func TestSandboxNames_RuleIndependentOfListingOrder(t *testing.T) {
	const (
		foo       = "foo"
		fooExact  = "foo_a_b" // also the sandbox name of the foo tools
		fooDash   = "foo_a-b"
		fooDot    = "foo_a.b"
		xDash     = "x_y-z"
		xDot      = "x_y.z"
		xName     = "x_y_z"
		abDash    = "a-b_c"
		abExact   = "a_b_c" // also the sandbox name of both a…b tools
		zzExact   = "zz_top_x"
		zzUnknown = "zz-top_x" // claimed by no backend
		plain     = "plain_one"
	)
	resolver := snResolver{
		snLongTool:  snLongBackend,
		snShortTool: snShortBackend,
		fooDash:     foo,
		fooExact:    foo,
		fooDot:      foo,
		xDash:       "x",
		xDot:        "x",
		abDash:      "a-b",
		abExact:     "a_b",
		zzExact:     "zz",
		plain:       "plain",
	}
	wantMap := map[string]string{
		snSandboxName: snLongTool, // longer backend
		fooExact:      fooExact,   // one backend: the exact name
		xName:         xDash,      // one backend, no exact name: sorts first
		abExact:       abExact,    // backends of equal length: the exact name
		zzExact:       zzExact,    // a backend over none
		plain:         plain,
	}
	wantShadowed := []nameCollision{
		{name: abExact, kept: abExact, keptBackend: "a_b", shadowed: abDash, shadowedBackend: "a-b"},
		{name: fooExact, kept: fooExact, keptBackend: foo, shadowed: fooDash, shadowedBackend: foo},
		{name: fooExact, kept: fooExact, keptBackend: foo, shadowed: fooDot, shadowedBackend: foo},
		{name: snSandboxName, kept: snLongTool, keptBackend: snLongBackend, shadowed: snShortTool, shadowedBackend: snShortBackend},
		{name: xName, kept: xDash, keptBackend: "x", shadowed: xDot, shadowedBackend: "x"},
		{name: zzExact, kept: zzExact, keptBackend: "zz", shadowed: zzUnknown},
	}

	tools := make([]backend.ToolDescriptor, 0, len(resolver)+1)
	for _, n := range slices.Sorted(maps.Keys(resolver)) {
		tools = append(tools, backend.ToolDescriptor{Name: n, Description: "about " + n})
	}
	tools = append(tools, backend.ToolDescriptor{Name: zzUnknown})

	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: shuffles test input, no security use
	for i := 0; i < 200; i++ {
		listing := slices.Clone(tools)
		rng.Shuffle(len(listing), func(a, b int) { listing[a], listing[b] = listing[b], listing[a] })
		names := newSandboxNames(listing, resolver)
		if !maps.Equal(names.nameMap, wantMap) {
			t.Fatalf("listing %v: nameMap = %v, want %v", toolNames(listing), names.nameMap, wantMap)
		}
		if !slices.Equal(names.shadowed, wantShadowed) {
			t.Fatalf("listing %v: shadowed = %+v, want %+v", toolNames(listing), names.shadowed, wantShadowed)
		}
		for name, canonical := range wantMap {
			if d := names.descs[name]; d.Name != canonical {
				t.Fatalf("descs[%s] = %s, want %s", name, d.Name, canonical)
			}
		}
		// The reachable tools keep the order of the listing.
		var want []string
		for _, d := range listing {
			if wantMap[sanitizeName(d.Name)] == d.Name {
				want = append(want, d.Name)
			}
		}
		if got := toolNames(names.tools); !slices.Equal(got, want) {
			t.Fatalf("tools = %v, want %v", got, want)
		}
	}
}

// Two entries with one canonical name are one tool to the sandbox: no
// warning, and the later entry's descriptor.
func TestSandboxNames_SameCanonicalNameIsNoCollision(t *testing.T) {
	names := newSandboxNames([]backend.ToolDescriptor{
		{Name: "dup_tool", Description: "first"},
		{Name: "dup_tool", Description: "second"},
	}, nil)
	if len(names.shadowed) != 0 {
		t.Errorf("shadowed = %+v, want none", names.shadowed)
	}
	if d := names.descs["dup_tool"]; d.Description != "second" {
		t.Errorf("descriptor = %q, want the later entry", d.Description)
	}
	if len(names.tools) != 1 {
		t.Errorf("tools = %v, want one", toolNames(names.tools))
	}
}

// The runner warns about a pair once while it lasts, and again when it
// comes back after it was gone.
func TestCodeRunner_WarnsOncePerSharedName(t *testing.T) {
	logger, logs := snLogger()
	src := &fakeToolSource{}
	src.set(nil, snLongTool, snShortTool, "other_tool")
	resolver := snResolver{snLongTool: snLongBackend, snShortTool: snShortBackend, "other_tool": "other"}

	version := src.ToolSetVersion()
	tools, _ := src.ListTools(context.Background())
	r := NewCodeRunner(tools, resolver, nil, nil, logger)
	r.followToolSet(src, version)
	view := func() *toolView { return r.currentView(context.Background()) }
	count := func() int { return len(logs.lines(t, msgShadowedTool)) }

	if count() != 1 {
		t.Fatalf("warnings at start = %d, want 1", count())
	}
	src.set(nil, snShortTool, "other_tool", snLongTool) // same pair, another order
	if got := view().nameMap[snSandboxName]; got != snLongTool {
		t.Errorf("sandbox name reaches %s, want %s", got, snLongTool)
	}
	if count() != 1 {
		t.Errorf("warnings after a change that kept the pair = %d, want 1", count())
	}
	src.set(nil, snShortTool, "other_tool") // the pair is gone
	if got := view().nameMap[snSandboxName]; got != snShortTool {
		t.Errorf("sandbox name reaches %s alone, want %s", got, snShortTool)
	}
	src.set(nil, snLongTool, snShortTool) // and back
	view()
	if count() != 2 {
		t.Errorf("warnings after the pair came back = %d, want 2", count())
	}
}

// Names of the test of a tool two backends list under one canonical name.
const (
	scNamed      = "git_hub"    // named backend
	scMCP        = "git"        // MCP server backend
	scNamedTool  = "search"     // the tool of git_hub
	scMCPTool    = "hub_search" // the tool the MCP server adds
	scCanonical  = scNamed + "_" + scNamedTool
	scNamedDesc  = "Searches the hub."
	scRoutedWarn = "tool is not reachable: its name is routed to another backend, rename one of the two backends to expose it"
)

// A named backend git_hub offers search, and the MCP server backend git
// adds hub_search while ToolMesh runs: one canonical name, git_hub_search,
// which calls reach the named backend by. Discovery keeps describing the
// tool the calls reach, not the one the MCP server added, and the log says
// once that the MCP server's tool is not reachable. Nor is the tool
// promoted under expose_tools.
func TestSandboxName_SameCanonicalNameKeepsRoutedTool(t *testing.T) {
	logger, logs := snLogger()
	server := mbServer("other")
	host := newMBHost(t, server)
	adapter := backend.NewMCPAdapterFromEntries(
		[]backend.BackendEntry{{Name: scMCP, Transport: testHTTPScheme, URL: host.ts.URL, ExposeTools: []string{scMCPTool}}},
		credentials.NewEmbeddedStore(), logger)
	t.Cleanup(adapter.Close)
	if err := adapter.Connect(context.Background()); err != nil {
		t.Fatal(err)
	}
	named := &snNamedBackend{tools: []backend.ToolDescriptor{{Name: scNamedTool, Description: scNamedDesc, Backend: "rest:" + scNamed}}}
	cb := backend.NewCompositeBackend(map[string]backend.ToolBackend{scNamed: named})
	cb.SetLogger(logger)
	cb.AddPassthrough(adapter)
	exec := executor.New(nil, nil, cb, nil, nil, 5*time.Second, logger, nil, nil)
	h := NewHandler(exec, cb, nil, "", nil, logger, false)

	mbAddTool(server, scMCPTool)
	waitFor(t, "the MCP server's tool list with the added tool", func() bool {
		tools, _ := adapter.ListTools(context.Background())
		return slices.ContainsFunc(tools, func(d backend.ToolDescriptor) bool { return d.Name == scCanonical })
	})

	text, isErr := runScript(t, h, `return toolmesh.describe("`+scCanonical+`").description`)
	if isErr || !strings.Contains(text, scNamedDesc) {
		t.Errorf("toolmesh.describe = %q (error %v), want the description of the named backend's tool", text, isErr)
	}
	listing := discoverText(t, h, map[string]any{argNamePattern: scCanonical, argNameDetail: detailSummary})
	if strings.Count(listing, scCanonical+" — ") != 1 || !strings.Contains(listing, scNamedDesc) || strings.Contains(listing, "Runs "+scMCPTool) {
		t.Errorf("discover_tools describes another tool than calls reach:\n%s", listing)
	}
	if text, isErr := runScript(t, h, `return await toolmesh.`+scCanonical+`({})`); isErr || strings.Contains(text, scMCPTool+" ran") {
		t.Errorf("call = %q (error %v), want the named backend's tool", text, isErr)
	}
	for _, p := range cb.PromotedTools() {
		if p.Canonical == scCanonical {
			t.Errorf("the MCP server's tool is promoted as %s, a name whose calls reach %s", p.Descriptor.Name, scNamed)
		}
	}
	named.mu.Lock()
	calls := slices.Clone(named.calls)
	named.mu.Unlock()
	if !slices.Equal(calls, []string{scNamedTool}) {
		t.Errorf("named backend calls = %v, want one call of %s", calls, scNamedTool)
	}

	warnings := logs.lines(t, scRoutedWarn)
	if len(warnings) != 1 {
		t.Fatalf("got %d warnings about the unreachable tool, want 1: %v", len(warnings), warnings)
	}
	for k, v := range map[string]any{argNameBackend: scMCP, logKeyTool: scCanonical, "routed_to": scNamed} {
		if warnings[0][k] != v {
			t.Errorf("warning field %s = %v, want %v", k, warnings[0][k], v)
		}
	}
}

// A backend chooses its tool names and their number: one tool set logs at
// most backend.MaxLoggedToolNames pairs and a line that counts the rest, and
// a long name goes into the log cut short.
func TestCodeRunner_ShadowWarningsAreBounded(t *testing.T) {
	const pairs = 30
	logger, logs := snLogger()
	long := strings.Repeat("y", 300)
	tools := make([]backend.ToolDescriptor, 0, 2*pairs)
	tools = append(tools, backend.ToolDescriptor{Name: "p_" + long + "-z"}, backend.ToolDescriptor{Name: "p_" + long + "_z"})
	for i := range pairs - 1 {
		tools = append(tools,
			backend.ToolDescriptor{Name: fmt.Sprintf("p_n%02d-a", i)},
			backend.ToolDescriptor{Name: fmt.Sprintf("p_n%02d_a", i)})
	}
	NewCodeRunner(tools, nil, nil, nil, logger)

	warnings := logs.lines(t, msgShadowedTool)
	if len(warnings) != backend.MaxLoggedToolNames {
		t.Errorf("got %d warnings, want %d", len(warnings), backend.MaxLoggedToolNames)
	}
	more := logs.lines(t, "more tools are not reachable from execute_code: other tools have their sandbox names")
	if len(more) != 1 || more[0]["more"] != float64(pairs-backend.MaxLoggedToolNames) {
		t.Errorf("summary lines = %v, want one with more=%d", more, pairs-backend.MaxLoggedToolNames)
	}
	for _, w := range warnings {
		for _, k := range []string{"sandboxName", logKeyTool, "keptBy"} {
			if v, _ := w[k].(string); len(v) > 131 {
				t.Errorf("warning field %s is %d bytes long, want it cut to 128 and an ellipsis", k, len(v))
			}
		}
	}
}

// snAliasComposite is a composite backend with promoted aliases of its own.
type snAliasComposite struct {
	*backend.CompositeBackend
	aliases map[string]string
}

func (c snAliasComposite) ResolveAlias(name string) string {
	if canonical, ok := c.aliases[name]; ok {
		return canonical
	}
	return name
}

// tell_me_my_rights resolves a name the way the sandbox does, and a
// promoted alias or a name with a character no sandbox name has to the tool
// a direct call of it reaches, also when that tool has lost its sandbox
// name.
func TestTellMeMyRights_NamesOfShadowedTools(t *testing.T) {
	const (
		alias   = "app_read"
		abDash  = "a-b"
		abUnder = "a_b"
	)
	engine, err := authz.OpenEmbedded(context.Background(), authz.EmbeddedOptions{Path: filepath.Join(t.TempDir(), authz.DBFileName)})
	if err != nil {
		t.Fatalf("OpenEmbedded: %v", err)
	}
	t.Cleanup(func() { _ = engine.Close() })
	if _, err := engine.ApplyPolicy(context.Background(), authz.Policy{
		Grants: []authz.Grant{{User: testKitUserBob, Backends: []string{snShortBackend, abDash}}},
	}); err != nil {
		t.Fatalf("ApplyPolicy: %v", err)
	}
	cb := backend.NewCompositeBackend(map[string]backend.ToolBackend{
		snLongBackend:  &kitTestBackend{access: map[string]string{snReadTool: testAccessRead}},
		snShortBackend: &kitTestBackend{access: map[string]string{alias: testAccessRead}},
		// a-b_c and a_b_c share the sandbox name a_b_c, which a_b keeps.
		abDash:  &kitTestBackend{access: map[string]string{"c": testAccessRead}},
		abUnder: &kitTestBackend{access: map[string]string{"c": testAccessRead}},
	})
	back := snAliasComposite{CompositeBackend: cb, aliases: map[string]string{alias: snShortTool}}
	exec := executor.New(engine, nil, cb, nil, &rightsAudit{}, 5*time.Second, newQuietMCPLogger(), nil, nil)
	h := NewHandler(exec, back, nil, "", nil, newQuietMCPLogger(), false)

	a := askRights(t, h, testKitUserBob, map[string]any{argNameTools: []any{snSandboxName, alias, abDash + "_c", abUnder + "_c"}})
	got := map[string]string{}
	for _, rt := range a.Tools {
		got[rt.Tool] = rt.Verdict
	}
	want := map[string]string{
		snSandboxName:  executor.VerdictDenied,  // reaches notes-app_read in the sandbox
		alias:          executor.VerdictAllowed, // reaches notes_app_read as a direct call
		abDash + "_c":  executor.VerdictAllowed, // no sandbox name: the tool of a-b
		abUnder + "_c": executor.VerdictDenied,  // the sandbox name a_b keeps
	}
	if !maps.Equal(got, want) {
		t.Errorf("verdicts = %v, want %v", got, want)
	}
}

func toolNames(tools []backend.ToolDescriptor) []string {
	out := make([]string, len(tools))
	for i, t := range tools {
		out[i] = t.Name
	}
	return out
}
