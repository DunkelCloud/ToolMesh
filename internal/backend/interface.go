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

// Package backend defines the core abstractions for tool execution backends.
package backend

import (
	"context"

	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// ToolDescriptor describes a single tool exposed by a backend.
type ToolDescriptor struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Backend     string         `json:"backend"` // e.g. "mcp:memorizer", "mcp:brave"
	// Access is the DADL-declared access classification for this tool.
	// Well-known values: "read", "write", "admin", "dangerous"; custom
	// strings are allowed. Empty means unclassified (e.g. tools sourced
	// from upstream MCP servers that do not provide an access tag).
	Access string `json:"access,omitempty"`
	// Unranked keeps the tool out of relevance-ranked discovery
	// (discover_tools query mode, toolmesh.discover). It stays callable,
	// describable and listed by pattern. Set on the synthetic health tool
	// that every backend with a declared check carries (DADL spec §4.6):
	// ranked, one per backend, those would crowd out the real tools.
	Unranked bool `json:"-"`
	// Annotations are behavior hints that ToolMesh passes on for the tool
	// as they are: those an MCP server declared, kept only for a backend
	// whose hints the operator trusts (backends.yaml trust_annotations).
	// nil for every other tool; the hints of a DADL tool follow from Access.
	Annotations *ToolAnnotations `json:"-"`
	// Builtin marks a tool of ToolMesh itself that goes through the checks
	// of a backend's tool. It is routed to no backend, also when a backend's
	// tool has the same full name.
	Builtin bool `json:"-"`
}

// ToolResult holds the result of a tool execution.
type ToolResult struct {
	Content  []any          `json:"content"` // MCP content blocks
	IsError  bool           `json:"isError"`
	Metadata map[string]any `json:"metadata"` // latency, backend name, etc.

	// FailureClass is the class of the failure, set by a backend that knows
	// more than the metadata tells (see ResultClass). It counts failures and
	// is no part of what the caller gets.
	FailureClass toolerr.Class `json:"-"`
	// notSent says that the call was refused before anything was sent. Its
	// status is then none of the API's.
	notSent bool
	// SetupHelp tells the operator of the installation where to get help
	// with a failure that looks like an unfinished setup; "" for none. It
	// stays out of Content, which a script and a response transform read as
	// one unit; the place that answers the caller adds it.
	SetupHelp string `json:"-"`
}

// ToolBackend is the interface that all tool execution backends must implement.
type ToolBackend interface {
	// Execute runs a tool by name with the given parameters.
	Execute(ctx context.Context, toolName string, params map[string]any) (*ToolResult, error)

	// ListTools returns all tools available from this backend.
	ListTools(ctx context.Context) ([]ToolDescriptor, error)

	// Healthy checks if the backend is reachable and functional.
	Healthy(ctx context.Context) error
}

// BackendSummarizer provides backend metadata for MCP tool description enrichment.
// Backends that implement this interface contribute their name and hint to the
// dynamic tool descriptions shown to LLMs.
type BackendSummarizer interface {
	BackendSummaries() []BackendInfo
}

// ToolMetadataLookup is an optional interface for backends that can resolve
// a single tool's descriptor by name without iterating ListTools. Used by
// the executor to enrich the gate context and audit trail with the tool's
// access classification on every call. Backends that do not implement this
// interface simply yield an empty Access on the gate context — policies
// that depend on the value should treat empty as "unclassified".
type ToolMetadataLookup interface {
	// LookupTool returns the descriptor for the given tool name. The bool
	// is false if the backend does not own this tool. Implementations must
	// be safe for concurrent use.
	LookupTool(toolName string) (ToolDescriptor, bool)
}

// ParamValidator is implemented by backends that can check a call's
// arguments against the tool's declaration without executing it. The
// executor runs it before the pre-execution gate and continues with the
// arguments it returns: checked, with declared defaults filled in, numeric
// strings as numbers, and numbers or booleans of string parameters as their
// text. Gate policies thus see what the backend uses:
// a policy that tests a declared boolean is never handed the string "false",
// and sees a default the caller left out. The value a tm-blob:// handle
// stands for is put in as well, or for a long one its size and digest (see
// blobParams). A backend that does not own the tool returns params unchanged
// and leaves the verdict to Execute.
type ParamValidator interface {
	ValidateToolParams(ctx context.Context, toolName string, params map[string]any) (map[string]any, error)
}

// ParamErrorResult renders an argument check failure from ParamValidator as
// the error ToolResult the backend itself would return for it, with the
// semantic error fields in the metadata.
func ParamErrorResult(err error) *ToolResult {
	return errorToolResult(err)
}

// Promotion is the structured form of a single tool surfaced as a direct
// top-level MCP tool. Descriptor.Name is the bare tool name as it should
// appear on the MCP wire by default; Canonical is the "<backend>_<tool>"
// form used by the composite to dispatch the call to the owning backend.
//
// Keeping both names explicit (instead of deriving Canonical from
// Descriptor.Name) is necessary because backend names can themselves
// contain underscores — a heuristic split would be ambiguous for backends
// like "web_search" that also expose a tool named "web_search".
type Promotion struct {
	Descriptor ToolDescriptor
	Canonical  string
}

// ToolPromoter is implemented by backends that opt to expose specific tools
// as direct top-level MCP tools (in addition to discover_tools / execute_code).
//
// The exposed surface is intended for high-frequency tools (web_search,
// fetch_url, ...) where forcing an LLM through discover_tools + execute_code
// burns context and round-trips for no benefit. Tools not listed here remain
// reachable only via discover_tools, keeping the default surface minimal.
//
// Implementations resolve the listed names lazily against current backend
// state on every call so hot-reload / late MCP discovery work transparently.
// A name that does not (yet) match any known tool is silently skipped here —
// backends are expected to log a startup warning when applicable.
type ToolPromoter interface {
	// PromotedTools returns one Promotion per advertised tool. May be nil.
	PromotedTools() []Promotion
}

// BackendNameResolver maps a canonical "<backend>_<tool>" tool name to the
// name of the backend that owns it — the same name [BackendInfo.Name] reports,
// which is what per-backend configuration is keyed by.
//
// Callers must not derive the name by splitting on the first underscore:
// backend names may themselves contain underscores (e.g. "web_search"), and
// [ToolDescriptor.Backend] is no substitute either, since several backend
// entries can share one DADL spec and therefore report the same value.
type BackendNameResolver interface {
	// ResolveBackendName returns the owning backend's name, or false when no
	// backend claims the tool. Implementations must be safe for concurrent use.
	ResolveBackendName(toolName string) (string, bool)
}

// ToolAliasResolver maps a public promoted tool name to its routing
// canonical "<backend>_<tool>" form. Returns the input unchanged when no
// alias is registered for it. Used by the MCP handler to canonicalize tool
// names before passing them through the executor / authz / audit pipeline,
// so internal observability always references the same key regardless of
// whether the caller used the bare or prefixed form.
type ToolAliasResolver interface {
	ResolveAlias(name string) string
}

// ToolSetVersioner is implemented by backends whose tool set can change while
// the process runs, such as the composite backend that a hot reload of
// backends.yaml swaps. ToolSetVersion changes whenever the tools ListTools
// reports may have changed, so a caller can keep what it derives from a
// listing and list again only once the version moved.
//
// An implementation publishes a new tool set before it bumps the version, so
// a caller that reads the version before it lists never gets a listing older
// than that version.
type ToolSetVersioner interface {
	ToolSetVersion() uint64
}

// ToolSetChangeNotifier is implemented by a backend whose own tool list can
// change while it runs, such as the adapter for MCP servers: a server adds
// and removes tools, and comes back from a restart with another list. Such
// a backend calls the function given to OnToolSetChange each time its
// ListTools reports other tools than before, and only after the new list is
// in place.
//
// The composite backend sets the function on its children and counts their
// changes in its ToolSetVersion, so that what is derived from a listing
// follows a child's change as it follows a hot reload. The function must
// return at once; it is called from a goroutine of the backend. A second
// call of OnToolSetChange replaces the function, nil removes it.
type ToolSetChangeNotifier interface {
	OnToolSetChange(fn func())
}
