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
	"fmt"
	"regexp"
	"regexp/syntax"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/toolindex"
)

// discover_tools detail tiers. "auto" picks a tier from the number of
// matched tools so a broad search degrades to a cheaper representation
// instead of flooding the caller's context with full signatures.
const (
	detailAuto     = "auto"
	detailFull     = "full"
	detailSummary  = "summary"
	detailNames    = "names"
	detailOverview = "overview"
)

// Auto-tier thresholds and output limits. Calibrated against a production
// instance with ~4,800 tools where full TypeScript declarations average
// ~530 bytes each: 608 matches ("netbox") render to ~320 KB — far beyond
// any sane context budget. The cap is a fail-safe applied to every tier.
const (
	discoverFullMax    = 25
	discoverSummaryMax = 250
	discoverNamesMax   = 2000
	discoverMaxBytes   = 50_000
	discoverQueryLimit = 25

	// The search compares every word of the query, and the pattern, with
	// every tool. What a pattern costs goes by its compiled size, which a
	// few characters can make large, as .{0,1000} does.
	maxDiscoverQueryBytes   = 500
	maxDiscoverPatternBytes = 500
	maxDiscoverPatternInsts = 1000
	maxDiscoverMatchTime    = 5 * time.Second

	summaryDescMax = 140
)

// compilePattern compiles the pattern of discover_tools, which ignores case,
// or says why it is refused.
func compilePattern(pattern string) (re *regexp.Regexp, refused string) {
	if len(pattern) > maxDiscoverPatternBytes {
		return nil, fmt.Sprintf("The pattern has %d bytes, at most %d are allowed", len(pattern), maxDiscoverPatternBytes)
	}
	parsed, err := syntax.Parse("(?i)"+pattern, syntax.Perl)
	if err == nil {
		var prog *syntax.Prog
		if prog, err = syntax.Compile(parsed.Simplify()); err == nil && len(prog.Inst) > maxDiscoverPatternInsts {
			return nil, "The pattern takes too much work to match: use fewer or smaller repeat counts, such as .* in place of .{0,500}"
		}
	}
	if err == nil {
		re, err = regexp.Compile("(?i)" + pattern)
	}
	if err != nil {
		return nil, fmt.Sprintf("Invalid regex pattern %q: %s", pattern, err)
	}
	return re, ""
}

// matchTools returns the tools that re matches, by the description and by
// both spellings of the name: the canonical one and the sanitized form every
// result tier actually prints (see sanitizeName — "tabula-wiki_read" renders
// as "tabula_wiki_read"). Matching only the canonical name made discovery
// contradict itself: copying a name straight out of a result into the next
// pattern returned nothing, for every backend whose name carries a character
// that is not a JavaScript identifier. It ends with ctx.
func matchTools(ctx context.Context, re *regexp.Regexp, tools []backend.ToolDescriptor) ([]backend.ToolDescriptor, error) {
	matched := make([]backend.ToolDescriptor, 0, len(tools))
	for _, t := range tools {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if re.MatchString(t.Name) || re.MatchString(sanitizeName(t.Name)) || re.MatchString(t.Description) {
			matched = append(matched, t)
		}
	}
	return matched, nil
}

// autoDetail maps a result count to the output tier used when the caller
// did not request an explicit detail level.
func autoDetail(count int) string {
	switch {
	case count <= discoverFullMax:
		return detailFull
	case count <= discoverSummaryMax:
		return detailSummary
	case count <= discoverNamesMax:
		return detailNames
	default:
		return detailOverview
	}
}

// JSON Schema "type" keyword values, also reused as labels in debug_echo
// output. Centralized so they are referenced by constant rather than as
// repeated string literals across the package.
const (
	jsonTypeString  = "string"
	jsonTypeNumber  = "number"
	jsonTypeInteger = "integer"
	jsonTypeBoolean = "boolean"
	jsonTypeArray   = "array"
	jsonTypeObject  = "object"
	jsonTypeNull    = "null"
)

// sandboxNames is the name table of the execute_code sandbox: the tool a
// script reaches as toolmesh.<name>. A tool's sandbox name is its canonical
// name with every character outside [A-Za-z0-9_] replaced by "_" (see
// sanitizeName), so two tools can share one: "notes-app_read" (tool read of
// backend notes-app) and "notes_app_read" (tool app_read of backend notes)
// are both toolmesh.notes_app_read. A shared name goes to one of
// them by a fixed rule (see takesSandboxName), whatever order the tools are
// listed in; the other cannot be called from the sandbox. discover_tools,
// toolmesh.discover, toolmesh.describe and tell_me_my_rights show the tools
// of the table only, so that every name they print reaches the tool they
// describe.
type sandboxNames struct {
	// nameMap maps a sandbox name (e.g. "memorizer_knowledge_status") to
	// the canonical name of the tool it reaches (e.g.
	// "memorizer:knowledge_status").
	nameMap map[string]string
	// descs maps a sandbox name to the descriptor of the tool it reaches.
	descs map[string]backend.ToolDescriptor
	// tools are the tools a sandbox name reaches, in listing order.
	tools []backend.ToolDescriptor
	// shadowed lists each tool that lost its sandbox name to another tool.
	shadowed []nameCollision
}

// nameCollision is a tool that lost its sandbox name to another tool.
type nameCollision struct {
	name            string // the sandbox name both tools share
	kept            string // canonical name of the tool the sandbox name reaches
	keptBackend     string // its backend; "" when no backend claims it
	shadowed        string // canonical name of the tool that lost the name
	shadowedBackend string // its backend; "" when no backend claims it
}

// nameCandidate is one of the tools that share a sandbox name.
type nameCandidate struct {
	at      int    // position of the tool in the listing
	tool    string // canonical name of the tool
	owner   string // backend that owns the tool
	ownerOK bool   // whether a backend claims the tool
}

// newSandboxNames builds the name table of a tool listing. resolver names
// the backend that owns a tool, which decides who keeps a shared name; with
// a nil resolver the tie-break of takesSandboxName decides alone. Two
// entries with the same canonical name are one tool to the sandbox, which
// calls it by that name; the later entry's descriptor is kept. The work is
// linear in the length of the listing, also when a backend lists many tools
// with one sandbox name.
func newSandboxNames(tools []backend.ToolDescriptor, resolver backend.BackendNameResolver) *sandboxNames {
	// last is the position of the last entry of each canonical name, the
	// entry that stands for the tool.
	last := make(map[string]int, len(tools))
	for i, t := range tools {
		last[t.Name] = i
	}

	// holder is the position of the tool that holds a sandbox name;
	// contested collects the positions of all tools of a name that more
	// than one tool maps to.
	holder := make(map[string]int, len(last))
	var contested map[string][]int
	for i, t := range tools {
		if last[t.Name] != i {
			continue
		}
		name := sanitizeName(t.Name)
		first, taken := holder[name]
		if !taken {
			holder[name] = i
			continue
		}
		if contested == nil {
			contested = make(map[string][]int)
		}
		if _, ok := contested[name]; !ok {
			contested[name] = []int{first}
		}
		contested[name] = append(contested[name], i)
	}

	var shadowed []nameCollision
	for name, group := range contested {
		cands := make([]nameCandidate, len(group))
		for j, at := range group {
			cands[j] = nameCandidate{at: at, tool: tools[at].Name}
			if resolver != nil {
				cands[j].owner, cands[j].ownerOK = resolver.ResolveBackendName(cands[j].tool)
			}
		}
		win := cands[0]
		for _, c := range cands[1:] {
			if takesSandboxName(name, c, win) {
				win = c
			}
		}
		holder[name] = win.at
		for _, c := range cands {
			if c.at == win.at {
				continue
			}
			shadowed = append(shadowed, nameCollision{
				name:            name,
				kept:            win.tool,
				keptBackend:     win.owner,
				shadowed:        c.tool,
				shadowedBackend: c.owner,
			})
		}
	}
	sort.Slice(shadowed, func(i, j int) bool {
		a, b := shadowed[i], shadowed[j]
		if a.name != b.name {
			return a.name < b.name
		}
		return a.shadowed < b.shadowed
	})

	names := &sandboxNames{
		nameMap:  make(map[string]string, len(holder)),
		descs:    make(map[string]backend.ToolDescriptor, len(holder)),
		tools:    make([]backend.ToolDescriptor, 0, len(holder)),
		shadowed: shadowed,
	}
	for i, t := range tools {
		if last[t.Name] != i {
			continue
		}
		name := sanitizeName(t.Name)
		if holder[name] != i {
			continue
		}
		names.nameMap[name] = t.Name
		names.descs[name] = t
		names.tools = append(names.tools, t)
	}
	return names
}

// takesSandboxName reports whether tool a takes the sandbox name it shares
// with tool b. The tool of the backend with the
// longer name wins, as the composite routes a canonical name to the backend
// with the longest name that starts it: toolmesh.notes_app_read reaches the
// tool read of notes-app, not the tool app_read of notes. A tool no
// backend claims loses to one a backend claims. Between tools of backends
// whose names are equally long, among them two tools of one backend, the
// tool whose canonical name is the sandbox name itself wins, then the
// canonical name that sorts first. The order is total, so the winner does
// not depend on the order of the listing.
func takesSandboxName(name string, a, b nameCandidate) bool {
	aLen, bLen := -1, -1
	if a.ownerOK {
		aLen = len(a.owner)
	}
	if b.ownerOK {
		bLen = len(b.owner)
	}
	if aLen != bLen {
		return aLen > bLen
	}
	if aExact, bExact := a.tool == name, b.tool == name; aExact != bExact {
		return aExact
	}
	return a.tool < b.tool
}

// grantNotes maps a canonical tool name to the kits that cover a tool the
// caller cannot execute yet. Discovery marks such tools grant_required.
type grantNotes map[string][]string

// note returns the grant_required marker for a tool, or "" when the caller
// may execute it.
func (n grantNotes) note(tool string) string {
	kits := n[tool]
	switch len(kits) {
	case 0:
		return ""
	case 1:
		return "grant_required: kit " + kits[0]
	default:
		return "grant_required: kits " + strings.Join(kits, ", ")
	}
}

// errorContractNote is the line discover_tools puts before every listing:
// how a failed call reaches a script on this server (onError is the
// server's default, OnErrorThrow or OnErrorReturn), and what the other way
// is. A model reads it right before it writes the script.
func errorContractNote(onError string) string {
	if onError == OnErrorReturn {
		return "// Errors: on this server a failed call does not throw (on_error: \"return\"). It resolves to undefined, " +
			"to an {error, tool} object or to the error text, so check every result before you use it. " +
			"With on_error:\"throw\" passed to execute_code a failed call rejects with a ToolError instead.\n"
	}
	return "// Errors: a failed call throws a ToolError (on_error: \"throw\") with code, message, tool, backend, trace_id, retryable " +
		"and, for an API's answer, http_status, provider_code and api_message. " +
		"Catch it per call to go on after a failure; uncaught, it ends the script.\n"
}

// toolErrorDeclaration declares, inside the toolmesh namespace, the error a
// failed call rejects with.
const toolErrorDeclaration = `  /** What a failed call rejects with (e instanceof ToolError). code is the API's failure in DADL terms (not_found, conflict, rate_limited, ...) or one of invalid_input, denied, gate_rejected, timeout, tool_error. */
  interface ToolError extends Error {
    name: "ToolError"; message: string; tool: string; backend: string; trace_id: string;
    code: string; http_status?: number; provider_code?: string; api_message?: string; retryable: boolean;
    result?: any; // not enumerable: the error result's content when the backend answered with a JSON object or array, e.g. exit_code and stdout of a failed command
  }

`

// GenerateToolDefinitions creates TypeScript-like interface definitions for
// discover_tools. Tools in notes are marked grant_required. onError is how
// a failed call reaches a script by default (OnErrorThrow or OnErrorReturn):
// the declarations say whether the functions reject, and with what.
func GenerateToolDefinitions(tools []backend.ToolDescriptor, notes grantNotes, onError string) string {
	var sb strings.Builder
	sb.WriteString("// Available ToolMesh tools\n")
	sb.WriteString("declare namespace toolmesh {\n")
	sb.WriteString(toolErrorDeclaration)
	if onError == OnErrorReturn {
		sb.WriteString("  // On this server the functions below do not reject when a call fails (on_error: \"return\"); with on_error:\"throw\" they reject with a ToolError.\n\n")
	} else {
		sb.WriteString("  // Every function below rejects with a ToolError when its call fails.\n\n")
	}

	for _, tool := range tools {
		fmt.Fprintf(&sb, "  /** %s */\n", tool.Description)
		if tool.Access != "" {
			fmt.Fprintf(&sb, "  // access: %s\n", tool.Access)
		}
		if note := notes.note(tool.Name); note != "" {
			fmt.Fprintf(&sb, "  // %s\n", note)
		}

		// Generate parameter signature from input schema
		params := schemaToTypeScript(tool.InputSchema)
		fmt.Fprintf(&sb, "  function %s(%s): Promise<any>;\n\n", sanitizeName(tool.Name), params)
	}

	sb.WriteString("}\n")
	return sb.String()
}

// GenerateToolSummaries renders one line per tool: the JS-callable name and
// the first sentence of its description. Roughly 70 bytes per tool versus
// ~530 for a full declaration. Tools in notes are marked grant_required.
func GenerateToolSummaries(tools []backend.ToolDescriptor, notes grantNotes) string {
	var sb strings.Builder
	sb.WriteString("// ToolMesh tools — one-line summaries\n")
	for _, tool := range tools {
		fmt.Fprintf(&sb, "%s — %s", sanitizeName(tool.Name), firstSentence(tool.Description))
		if note := notes.note(tool.Name); note != "" {
			fmt.Fprintf(&sb, " [%s]", note)
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// GenerateToolNames renders only the JS-callable tool names, one per line.
// Tools in notes are marked grant_required.
func GenerateToolNames(tools []backend.ToolDescriptor, notes grantNotes) string {
	var sb strings.Builder
	sb.WriteString("// ToolMesh tools — names only\n")
	for _, tool := range tools {
		sb.WriteString(sanitizeName(tool.Name))
		if note := notes.note(tool.Name); note != "" {
			fmt.Fprintf(&sb, " [%s]", note)
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// GenerateBackendOverview renders per-backend tool counts, largest first.
// Used when even a names-only list would flood the caller's context. The
// tools in notes are counted separately as grant_required.
func GenerateBackendOverview(tools []backend.ToolDescriptor, notes grantNotes) string {
	counts := make(map[string]int)
	needKit := make(map[string]int)
	for _, tool := range tools {
		counts[tool.Backend]++
		if len(notes[tool.Name]) > 0 {
			needKit[tool.Backend]++
		}
	}

	type entry struct {
		backend string
		count   int
	}
	entries := make([]entry, 0, len(counts))
	for b, c := range counts {
		entries = append(entries, entry{backend: b, count: c})
	}
	sort.Slice(entries, func(a, b int) bool {
		if entries[a].count != entries[b].count {
			return entries[a].count > entries[b].count
		}
		return entries[a].backend < entries[b].backend
	})

	var sb strings.Builder
	sb.WriteString("// ToolMesh tools — per-backend overview\n")
	for _, e := range entries {
		fmt.Fprintf(&sb, "%s — %d tools", e.backend, e.count)
		if n := needKit[e.backend]; n > 0 {
			fmt.Fprintf(&sb, " (%d grant_required)", n)
		}
		sb.WriteByte('\n')
	}
	return sb.String()
}

// firstSentence returns the text up to the first sentence boundary,
// truncated to summaryDescMax bytes on a rune boundary. A period only
// counts as a boundary when followed by an uppercase letter so that
// abbreviations like "e.g. " or "i.e. " do not truncate the summary
// mid-thought.
func firstSentence(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = strings.TrimSpace(s[:i])
	}
	for i := 0; i+1 < len(s); i++ {
		if (s[i] != '.' && s[i] != '!' && s[i] != '?') || s[i+1] != ' ' {
			continue
		}
		rest := strings.TrimLeft(s[i+1:], " ")
		r, _ := utf8.DecodeRuneInString(rest)
		if unicode.IsUpper(r) {
			s = s[:i+1]
			break
		}
	}
	if len(s) > summaryDescMax {
		cut := summaryDescMax
		for cut > 0 && !isRuneStart(s[cut]) {
			cut--
		}
		s = s[:cut] + "…"
	}
	return strings.TrimSpace(s)
}

// isRuneStart reports whether b can begin a UTF-8 encoded rune.
func isRuneStart(b byte) bool {
	return b&0xC0 != 0x80
}

// descriptorDoc converts a tool descriptor into a searchable toolindex doc
// under the given display name. Parameter names from the input schema are
// indexed as extra terms so queries like "rack_id" find the right tool.
func descriptorDoc(t backend.ToolDescriptor, name string) toolindex.Doc {
	doc := toolindex.Doc{Name: name, Description: t.Description}
	if props, ok := t.InputSchema[schemaKeyProperties].(map[string]any); ok {
		for param := range props {
			doc.Extra = append(doc.Extra, param)
		}
	}
	return doc
}

func schemaToTypeScript(schema map[string]any) string {
	if schema == nil {
		return ""
	}

	props, ok := schema["properties"].(map[string]any)
	if !ok {
		return "params?: Record<string, any>"
	}

	required := make(map[string]bool)
	switch req := schema["required"].(type) {
	case []any:
		for _, r := range req {
			if s, ok := r.(string); ok {
				required[s] = true
			}
		}
	case []string:
		for _, s := range req {
			required[s] = true
		}
	}

	parts := make([]string, 0, len(props))
	for name, prop := range props {
		tsType := "any"
		if propMap, ok := prop.(map[string]any); ok {
			if t, ok := propMap["type"].(string); ok {
				switch t {
				case jsonTypeString:
					tsType = jsonTypeString
				case jsonTypeNumber, jsonTypeInteger:
					tsType = jsonTypeNumber
				case jsonTypeBoolean:
					tsType = jsonTypeBoolean
				case jsonTypeArray:
					tsType = "any[]"
				case jsonTypeObject:
					tsType = "Record<string, any>"
				}
			}
		}

		opt := "?"
		if required[name] {
			opt = ""
		}
		parts = append(parts, fmt.Sprintf("%s%s: %s", name, opt, tsType))
	}

	if len(parts) == 0 {
		return ""
	}

	if len(parts) == 1 {
		return "params: { " + parts[0] + " }"
	}

	return "params: {\n    " + strings.Join(parts, ",\n    ") + "\n  }"
}

func sanitizeName(name string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			return r
		}
		return '_'
	}, name)
}
