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
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
)

// compositeState holds an immutable snapshot of the composite backend's state.
// All reads use a single atomic load with zero lock contention.
type compositeState struct {
	backends     map[string]ToolBackend
	passthroughs []ToolBackend
	// calls counts the Execute calls running on these children. AddNamed
	// and AddPassthrough hand it on to the state they publish, since they
	// keep the children; Swap starts a new one and retires this one.
	calls *callTracker
}

// callTracker counts the Execute calls the composite has routed to one set
// of children and that have not returned yet. Swap retires the tracker of
// the children it replaces; drained is closed once the tracker is retired
// and no call on it is running any more.
//
// The count and the retired mark share one word, so that done and retire
// each decide from a single atomic step. Read one after the other, a call
// returning as the last one could see a count of zero, then another call
// could enter and a swap retire the tracker, and the returning call would
// see the mark and close drained while the call that entered still runs on
// the replaced children.
type callTracker struct {
	// state is the number of running calls, plus trackerRetired once the
	// tracker is retired.
	state   atomic.Int64
	once    sync.Once
	drained chan struct{}
}

// trackerRetired is the bit retire sets in callTracker.state. The bits below
// it count the running calls.
const trackerRetired int64 = 1 << 62

func newCallTracker() *callTracker {
	return &callTracker{drained: make(chan struct{})}
}

// begin counts a call on t; done ends it.
func (t *callTracker) begin() {
	t.state.Add(1)
}

// done ends a call counted on t.
func (t *callTracker) done() {
	if t.state.Add(-1) == trackerRetired {
		t.markDrained()
	}
}

// retire marks the children of t as replaced and returns the channel that is
// closed once their last running call has returned, at once when none runs.
func (t *callTracker) retire() <-chan struct{} {
	if t.state.Or(trackerRetired)&^trackerRetired == 0 {
		t.markDrained()
	}
	return t.drained
}

// markDrained closes drained; only the first call does.
func (t *callTracker) markDrained() {
	t.once.Do(func() { close(t.drained) })
}

// CompositeBackend aggregates multiple ToolBackend instances.
// Named backends get tool names prefixed: "backendName_toolName".
// Passthrough backends already manage their own prefixes (e.g. MCPAdapter).
//
// State is stored behind an atomic.Pointer for lock-free reads on the hot path
// (Execute, ListTools). Mutations create a shallow copy and atomically swap.
type CompositeBackend struct {
	state atomic.Pointer[compositeState]

	// mu serializes every mutation (AddNamed, AddPassthrough, Swap,
	// SetChildGuard) so a backend installed concurrently with SetChildGuard
	// can never end up published without the guard. Reads stay lock-free.
	mu sync.Mutex
	// guard is the ChildGuard installed by SetChildGuard, remembered so that
	// every backend added later (including hot-reloaded ones) receives it
	// before it becomes reachable. Guarded by mu.
	guard ChildGuard

	// version counts the changes of the children, bumped after each new
	// state is published. See ToolSetVersion.
	version atomic.Uint64

	// logger receives WARN events when bare expose_tools aliases collide
	// with names reserved by upstream LLM clients (see reserved.go). nil
	// disables logging entirely. Set via SetLogger after construction.
	logger atomic.Pointer[slog.Logger]
	// warnedReservedAlias deduplicates the reserved-name and built-in-name
	// WARNs of PromotedTools so each message appears at most once per
	// canonical name even though PromotedTools is called on every
	// tools/list request.
	warnedReservedAlias sync.Map // key: promotedNameWarning, value: struct{}

	// unreachableMu guards unreachableLogged, the tools left out of the
	// last ListTools because their names are routed to another backend and
	// that have been logged, so that a tool is logged once while it stays
	// unreachable, not at every listing.
	unreachableMu     sync.Mutex
	unreachableLogged map[unreachableTool]struct{}
}

// sortedNames returns the names of the named backends in ascending order.
// Everything a client is shown is built by walking the backends in this
// order: a map has none, and a tool list that came out differently on every
// request could not be cached, neither by the client nor in the prompt of
// the model that reads it.
func (s *compositeState) sortedNames() []string {
	names := make([]string, 0, len(s.backends))
	for name := range s.backends {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// NewCompositeBackend creates a CompositeBackend from named backends.
func NewCompositeBackend(backends map[string]ToolBackend) *CompositeBackend {
	c := &CompositeBackend{}
	for _, b := range backends {
		c.followChild(b)
	}
	c.state.Store(&compositeState{
		backends:     backends,
		passthroughs: nil,
		calls:        newCallTracker(),
	})
	return c
}

// followChild makes the composite's version move when the tool list of a
// child changes on its own (see ToolSetChangeNotifier). Every child is
// followed before it is published. A child that a Swap has replaced may
// still report a change until it is closed; that moves the version once
// more than needed and has whoever follows it list the tools again, which
// costs a listing and is never wrong.
func (c *CompositeBackend) followChild(b ToolBackend) {
	if n, ok := b.(ToolSetChangeNotifier); ok {
		n.OnToolSetChange(c.childToolSetChanged)
	}
}

// childToolSetChanged counts a change of a child's tool list. The child has
// its new list in place by the time it calls, as ToolSetVersioner asks.
func (c *CompositeBackend) childToolSetChanged() {
	c.version.Add(1)
}

// SetLogger configures the slog logger used to surface promotion-aliasing
// warnings. Pass nil to disable. Safe to call any time; the next
// PromotedTools call picks the new logger up.
func (c *CompositeBackend) SetLogger(logger *slog.Logger) {
	c.logger.Store(logger)
}

// SetChildGuard propagates a ChildGuard to every child backend that supports
// one (currently the REST adapters, which run composites). Call it after the
// executor is built so composite child api.* calls are authorized and gated.
//
// The composite remembers the guard and installs it on every backend added
// afterwards through AddNamed, AddPassthrough or Swap, before that backend
// becomes reachable. A hot reload therefore never publishes a REST adapter
// whose composites run without authorization. Passing nil removes the guard
// from every backend, as RESTAdapter.SetChildGuard(nil) does for one; their
// composite child calls are then refused.
func (c *CompositeBackend) SetChildGuard(g ChildGuard) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.guard = g
	s := c.state.Load()
	set := func(b ToolBackend) {
		if setter, ok := b.(childGuardSetter); ok {
			setter.SetChildGuard(g)
		}
	}
	for _, b := range s.backends {
		set(b)
	}
	for _, b := range s.passthroughs {
		set(b)
	}
}

// applyGuardLocked installs the remembered guard on b when b supports one.
// A composite that never had a guard set leaves b untouched, so adapters keep
// their own fail-closed default. Callers must hold c.mu.
func (c *CompositeBackend) applyGuardLocked(b ToolBackend) {
	if c.guard == nil {
		return
	}
	if setter, ok := b.(childGuardSetter); ok {
		setter.SetChildGuard(c.guard)
	}
}

// AddPassthrough adds a backend that manages its own tool name prefixes.
// Tool calls are delegated to passthrough backends when no named backend matches.
// A guard installed with SetChildGuard is applied to b before b becomes reachable.
func (c *CompositeBackend) AddPassthrough(b ToolBackend) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.applyGuardLocked(b)
	c.followChild(b)
	old := c.state.Load()
	c.state.Store(&compositeState{
		backends:     old.backends,
		passthroughs: append(append([]ToolBackend(nil), old.passthroughs...), b),
		calls:        old.calls,
	})
	c.version.Add(1)
}

// Execute routes the tool call to the correct backend based on the name prefix.
// Tool names use underscore as separator: "backend_toolname".
//
// Routing rule: **longest matching prefix wins, across both layers**.
// Both directly-named backends and passthrough sub-backends (advertised via
// BackendSummarizer) contribute candidate prefixes; the longest match
// determines the target. This matters when one backend's name is itself a
// prefix of another's — e.g. unit "netdata" alongside an MCP sub-backend
// "netdata-raw": without longest-match the call "netdata_raw_query" would
// hit the unit, since Go map iteration is randomized. With longest-match
// it always lands on netdata-raw via the passthrough that owns it.
//
// Bare-name promoted tools (configured via backends.yaml expose_tools) are
// resolved to their canonical "<backend>_<tool>" form by the MCP handler
// before this method is called, so Execute itself only needs the standard
// prefix dispatch.
func (c *CompositeBackend) Execute(ctx context.Context, toolName string, params map[string]any) (*ToolResult, error) {
	s := c.enter()
	defer s.calls.done()

	if match, ok := c.longestPrefix(toolName, s); ok && match.isNamed {
		realTool := strings.TrimPrefix(toolName, match.name+"_")
		return match.backend.Execute(ctx, realTool, params)
	}

	// Either no prefix matched at all, or a passthrough sub-backend
	// owns the longest prefix. Passthroughs handle their own routing,
	// so hand them the full tool name in their registered order.
	for _, b := range s.passthroughs {
		result, err := b.Execute(ctx, toolName, params)
		if err == nil {
			return result, nil
		}
		// If the passthrough recognized the tool but execution failed,
		// return the actual error instead of "no backend found".
		if !strings.Contains(err.Error(), "no backend found") {
			return nil, err
		}
	}

	return nil, fmt.Errorf("no backend found for tool %q", toolName)
}

// enter returns the current state with one running call counted on its
// tracker; the caller ends it with s.calls.done().
//
// The count is checked against the state published after it was taken: a
// Swap between loading the state and counting the call may already have
// found the replaced children idle, and whoever waits for that may be
// closing them. Such a call is counted again on the newer state instead, so
// no call reaches children after their drained channel is closed.
func (c *CompositeBackend) enter() *compositeState {
	for {
		s := c.state.Load()
		s.calls.begin()
		if cur := c.state.Load(); cur.calls == s.calls {
			return cur
		}
		s.calls.done()
	}
}

// prefixMatch is the result of CompositeBackend.longestPrefix.
type prefixMatch struct {
	// isNamed is true when the matched backend is a directly-named entry
	// that the composite can dispatch to itself; false when the matched
	// prefix belongs to a passthrough sub-backend (the passthrough owns
	// the actual routing).
	isNamed bool
	// name is the backend name (the part before the underscore separator),
	// useful for trimming the prefix off the tool name.
	name string
	// backend is the named backend to dispatch to; only set when isNamed.
	backend ToolBackend
	// length is the byte length of the matching prefix including the
	// trailing underscore. Used as the tie-breaker key.
	length int
}

// longestPrefix scans every candidate prefix — both directly-named
// backends and passthrough sub-backends advertised via BackendSummarizer
// — and returns the longest match for toolName. Ties prefer named
// backends so explicit registration wins over aggregated discovery.
func (c *CompositeBackend) longestPrefix(toolName string, s *compositeState) (prefixMatch, bool) {
	return longestRoute(toolName, routesOf(s))
}

// route is a name the composite routes tool calls by: a named backend or a
// sub-backend that a passthrough reports.
type route struct {
	name    string
	named   bool
	backend ToolBackend // the named backend; nil for a passthrough's sub-backend
}

// routesOf lists the routes of a state, the named backends first.
func routesOf(s *compositeState) []route {
	out := make([]route, 0, len(s.backends))
	for name, b := range s.backends {
		out = append(out, route{name: name, named: true, backend: b})
	}
	for _, b := range s.passthroughs {
		sum, ok := b.(BackendSummarizer)
		if !ok {
			continue
		}
		for _, info := range sum.BackendSummaries() {
			if info.Name != "" {
				out = append(out, route{name: info.Name})
			}
		}
	}
	return out
}

// routePrefixes reports whether toolName belongs under the route name: it
// starts with the name followed by "_".
func routePrefixes(name, toolName string) bool {
	return len(toolName) > len(name) && toolName[len(name)] == '_' && strings.HasPrefix(toolName, name)
}

// longestRoute returns the route with the longest name under which toolName
// falls. Of two equally long names the one listed first wins, so a named
// backend wins over a passthrough's sub-backend (named registration is
// explicit; passthrough surfacing is derivative).
func longestRoute(toolName string, routes []route) (prefixMatch, bool) {
	var best prefixMatch
	found := false
	for _, r := range routes {
		if !routePrefixes(r.name, toolName) {
			continue
		}
		length := len(r.name) + 1 // with the "_"
		if !found || length > best.length {
			best = prefixMatch{isNamed: r.named, name: r.name, backend: r.backend, length: length}
			found = true
		}
	}
	return best, found
}

// routesNested reports whether a route name starts another or two routes
// share a name, or whether a passthrough reports no names at all. Only then
// can a tool a backend lists be routed to another backend: a named backend
// lists its tools under its own name, and a passthrough under the names it
// reports in BackendSummaries, as the MCP adapter does. A passthrough that
// reports none may list any name, so its tools are checked one by one.
func routesNested(s *compositeState, routes []route) bool {
	for _, b := range s.passthroughs {
		if _, ok := b.(BackendSummarizer); !ok {
			return true
		}
	}
	for i, a := range routes {
		for j, b := range routes {
			if i != j && (a.name == b.name || routePrefixes(a.name, b.name)) {
				return true
			}
		}
	}
	return false
}

// listingRoute returns the longest name of a passthrough's sub-backend under
// which toolName falls: the backend that lists the tool.
func listingRoute(toolName string, routes []route) string {
	best := ""
	for _, r := range routes {
		if !r.named && len(r.name) > len(best) && routePrefixes(r.name, toolName) {
			best = r.name
		}
	}
	return best
}

// unreachableTool is a tool that a backend lists and that calls cannot
// reach, because its name is routed to another backend.
type unreachableTool struct {
	backend  string // the backend that lists the tool
	tool     string // the tool's name
	routedTo string // the backend a call of the name is routed to
}

// maxUnreachableRemembered bounds the tools reportUnreachable remembers
// across incomplete listings.
const maxUnreachableRemembered = 1000

// reportUnreachable logs the tools of a listing that calls cannot reach,
// each once while it stays unreachable, and at most maxLoggedToolNames per
// listing: a backend chooses its tool names and their number. After a
// complete listing it remembers just the tools found; a listing that missed
// a child, whose tools may still be unreachable, adds to what it remembers,
// up to maxUnreachableRemembered tools.
func (c *CompositeBackend) reportUnreachable(found []unreachableTool, complete bool) {
	c.unreachableMu.Lock()
	defer c.unreachableMu.Unlock()
	if len(found) == 0 && len(c.unreachableLogged) == 0 {
		return
	}
	current := make(map[unreachableTool]struct{}, len(found))
	var fresh []unreachableTool
	for _, u := range found {
		current[u] = struct{}{}
		if _, done := c.unreachableLogged[u]; !done {
			fresh = append(fresh, u)
		}
	}
	if !complete && len(c.unreachableLogged)+len(fresh) <= maxUnreachableRemembered {
		for u := range c.unreachableLogged {
			current[u] = struct{}{}
		}
	}
	c.unreachableLogged = current
	logger := c.logger.Load()
	if logger == nil {
		return
	}
	for i, u := range fresh {
		if i == maxLoggedToolNames {
			logger.Warn("more tools are not reachable: their names are routed to another backend",
				"more", len(fresh)-i,
			)
			break
		}
		logger.Warn("tool is not reachable: its name is routed to another backend, rename one of the two backends to expose it",
			"backend", u.backend,
			"tool", loggedToolName(u.tool),
			"routed_to", u.routedTo,
		)
	}
}

// ListTools aggregates tools from all backends. A tool whose name is routed
// to another backend than the one that lists it is left out and logged:
// calls of the name reach the other backend, so listing it would describe a
// tool the name does not reach.
func (c *CompositeBackend) ListTools(ctx context.Context) ([]ToolDescriptor, error) {
	s := c.state.Load()

	routes := routesOf(s)
	// Only where one route's name starts another's can a listed tool be
	// routed elsewhere. Most configurations have no such names, and the
	// check per tool is skipped.
	nested := routesNested(s, routes)
	var unreachable []unreachableTool
	complete := true // every child answered; see reportUnreachable

	var all []ToolDescriptor

	// Named backends — prefix tool names with underscore separator
	// (MCP spec requires tool names to match [a-zA-Z0-9_-])
	for _, name := range s.sortedNames() {
		b := s.backends[name]
		tools, err := b.ListTools(ctx)
		if err != nil {
			complete = false
			continue
		}
		for _, t := range tools {
			full := name + "_" + t.Name
			if nested {
				if m, _ := longestRoute(full, routes); !m.isNamed || m.name != name {
					unreachable = append(unreachable, unreachableTool{backend: name, tool: full, routedTo: m.name})
					continue
				}
			}
			all = append(all, ToolDescriptor{
				Name:        full,
				Description: t.Description,
				InputSchema: t.InputSchema,
				Backend:     t.Backend,
				Access:      t.Access,
				Unranked:    t.Unranked,
			})
		}
	}

	// Passthrough backends — tools already have prefixes
	for _, b := range s.passthroughs {
		tools, err := b.ListTools(ctx)
		if err != nil {
			complete = false
			continue
		}
		if !nested {
			all = append(all, tools...)
			continue
		}
		for _, t := range tools {
			if m, ok := longestRoute(t.Name, routes); ok && m.isNamed {
				unreachable = append(unreachable, unreachableTool{backend: listingRoute(t.Name, routes), tool: t.Name, routedTo: m.name})
				continue
			}
			all = append(all, t)
		}
	}

	c.reportUnreachable(unreachable, complete)
	return all, nil
}

// AddNamed adds a named backend after construction. A guard installed with
// SetChildGuard is applied to b before b becomes reachable.
func (c *CompositeBackend) AddNamed(name string, b ToolBackend) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.applyGuardLocked(b)
	c.followChild(b)
	old := c.state.Load()
	newMap := make(map[string]ToolBackend, len(old.backends)+1)
	for k, v := range old.backends {
		newMap[k] = v
	}
	newMap[name] = b
	c.state.Store(&compositeState{
		backends:     newMap,
		passthroughs: old.passthroughs,
		calls:        old.calls,
	})
	c.version.Add(1)
}

// Swap atomically replaces the entire composite state (named backends and
// passthroughs) with the provided values. Concurrent readers see either the
// old or the new state — never a mix. Use this for hot-reload scenarios.
// A guard installed with SetChildGuard is applied to every new backend before
// the new state is published.
//
// The returned channel is closed once every Execute call that was routed to
// the replaced children has returned, at once when none is running. Calls
// that start after the swap reach the new children only. Closing a replaced
// backend before then would cut off calls still running on it; the
// composite does not close anything itself, as the caller may hand the same
// backend on to the new state.
func (c *CompositeBackend) Swap(backends map[string]ToolBackend, passthroughs []ToolBackend) <-chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, b := range backends {
		c.applyGuardLocked(b)
		c.followChild(b)
	}
	for _, b := range passthroughs {
		c.applyGuardLocked(b)
		c.followChild(b)
	}
	old := c.state.Load()
	c.state.Store(&compositeState{
		backends:     backends,
		passthroughs: passthroughs,
		calls:        newCallTracker(),
	})
	c.version.Add(1)
	return old.calls.retire()
}

// ToolSetVersion implements [ToolSetVersioner]: Swap, AddNamed and
// AddPassthrough each bump it once the new state is published, and so does
// a child that reports a change of its own tool list, such as an MCP server
// that added or removed a tool (see followChild).
func (c *CompositeBackend) ToolSetVersion() uint64 {
	return c.version.Load()
}

// LookupTool routes the lookup to the matching named backend (by tool name
// prefix) or falls back to passthrough backends. Returns the descriptor with
// the Access classification when available, or false if no backend owns the
// tool. Backends that do not implement ToolMetadataLookup are skipped silently.
//
// Uses the same longest-prefix-wins rule as Execute so AuthZ/Gate
// classification observes the same routing decision as the actual call.
//
// As with Execute, callers are expected to pass canonical "<backend>_<tool>"
// names; the handler resolves bare-name aliases ahead of this call.
func (c *CompositeBackend) LookupTool(toolName string) (ToolDescriptor, bool) {
	s := c.state.Load()

	if match, ok := c.longestPrefix(toolName, s); ok && match.isNamed {
		lookup, ok := match.backend.(ToolMetadataLookup)
		if !ok {
			return ToolDescriptor{}, false
		}
		realTool := strings.TrimPrefix(toolName, match.name+"_")
		desc, found := lookup.LookupTool(realTool)
		if !found {
			return ToolDescriptor{}, false
		}
		// Re-apply the public prefix so callers receive the same name they
		// passed in (named backends store tools under their bare names).
		desc.Name = toolName
		return desc, true
	}

	// Either no prefix matched, or a passthrough owns the longest prefix.
	for _, b := range s.passthroughs {
		lookup, ok := b.(ToolMetadataLookup)
		if !ok {
			continue
		}
		if desc, found := lookup.LookupTool(toolName); found {
			return desc, true
		}
	}

	return ToolDescriptor{}, false
}

// ValidateToolParams implements ParamValidator by routing to the backend that
// owns toolName, with the same longest-prefix rule as Execute. Backends that
// do not implement ParamValidator, and names no backend owns, yield params
// unchanged.
func (c *CompositeBackend) ValidateToolParams(ctx context.Context, toolName string, params map[string]any) (map[string]any, error) {
	s := c.state.Load()
	if match, ok := c.longestPrefix(toolName, s); ok && match.isNamed {
		if pv, ok := match.backend.(ParamValidator); ok {
			return pv.ValidateToolParams(ctx, strings.TrimPrefix(toolName, match.name+"_"), params)
		}
		return params, nil
	}
	for _, b := range s.passthroughs {
		if pv, ok := b.(ParamValidator); ok {
			out, err := pv.ValidateToolParams(ctx, toolName, params)
			if err != nil {
				return nil, err
			}
			params = out
		}
	}
	return params, nil
}

// ResolveBackendName reports which backend owns toolName, resolved with the
// same longest-prefix routing [CompositeBackend.Execute] uses, so the answer
// always matches where the call would actually go. Both directly-named
// backends and passthrough sub-backends are covered.
func (c *CompositeBackend) ResolveBackendName(toolName string) (string, bool) {
	match, ok := c.longestPrefix(toolName, c.state.Load())
	if !ok || match.name == "" {
		return "", false
	}
	return match.name, true
}

// BackendNames returns the names under which this CompositeBackend will
// route tool calls — both directly-named entries and the sub-backends
// surfaced via passthrough BackendSummaries. Use this for collision
// detection before registering a new named backend so a name conflict can
// be rejected at startup rather than silently overwriting state.
func (c *CompositeBackend) BackendNames() []string {
	s := c.state.Load()
	seen := make(map[string]struct{}, len(s.backends))
	for name := range s.backends {
		seen[name] = struct{}{}
	}
	for _, b := range s.passthroughs {
		sum, ok := b.(BackendSummarizer)
		if !ok {
			continue
		}
		for _, info := range sum.BackendSummaries() {
			if info.Name != "" {
				seen[info.Name] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for name := range seen {
		out = append(out, name)
	}
	return out
}

// BackendSummaries collects summaries from all backends that implement BackendSummarizer.
func (c *CompositeBackend) BackendSummaries() []BackendInfo {
	s := c.state.Load()

	var all []BackendInfo
	for _, name := range s.sortedNames() {
		if sum, ok := s.backends[name].(BackendSummarizer); ok {
			all = append(all, sum.BackendSummaries()...)
		}
	}
	for _, b := range s.passthroughs {
		if sum, ok := b.(BackendSummarizer); ok {
			all = append(all, sum.BackendSummaries()...)
		}
	}
	return all
}

// PromotedTools aggregates direct-exposed tools from all child backends that
// implement [ToolPromoter] and resolves bare-name conflicts.
//
// Each child returns Promotions with bare Descriptor.Name (e.g. "web_search")
// and an explicit Canonical "<backend>_<tool>" routing form. The composite
// demotes a bare name to its Canonical form when either:
//
//  1. two backends would advertise the same bare name, or
//  2. the bare name collides with a built-in tool type reserved by a known
//     upstream LLM client (see [IsReservedClientToolName]), or
//  3. the bare name is the name of one of ToolMesh's own tools (see
//     [IsBuiltinToolName]): the name keeps calling the built-in tool, and
//     tools/list carries it once, with the built-in tool's hints.
//
// Non-conflicting bare names pass through unchanged. Cases (2) and (3) emit
// a WARN log once per canonical name so operators can see that their
// expose_tools configuration triggered the fallback.
//
// A promotion whose canonical name is the name of a built-in tool (the tool
// code of a unit or backend named execute is execute_code) is dropped,
// whatever its bare name, with a WARN once per canonical name: a call of
// it, under its bare name as well, is routed by the canonical name and
// reaches the built-in tool, so there is no name left to list it under.
// [CompositeBackend.ResolveAlias] therefore never returns the name of a
// built-in tool for a name it was not given.
//
// Returns Promotions in their resolved form so the handler can advertise
// Descriptor directly. Use [CompositeBackend.ResolveAlias] to translate the
// advertised name back to the canonical routing form on dispatch.
func (c *CompositeBackend) PromotedTools() []Promotion {
	s := c.state.Load()

	collect := func(b ToolBackend) []Promotion {
		if p, ok := b.(ToolPromoter); ok {
			return p.PromotedTools()
		}
		return nil
	}

	// A promotion whose canonical name is routed to another backend would
	// advertise one backend's tool for calls that reach the other one;
	// ListTools leaves such a tool out and logs it, and so does this, without
	// logging it a second time.
	routes := routesOf(s)
	nested := routesNested(s, routes)
	all := make([]Promotion, 0, len(s.backends)+len(s.passthroughs))
	for _, name := range s.sortedNames() {
		for _, p := range collect(s.backends[name]) {
			if nested {
				if m, _ := longestRoute(p.Canonical, routes); !m.isNamed || m.name != name {
					continue
				}
			}
			all = append(all, p)
		}
	}
	for _, b := range s.passthroughs {
		for _, p := range collect(b) {
			if nested {
				if m, ok := longestRoute(p.Canonical, routes); ok && m.isNamed {
					continue
				}
			}
			all = append(all, p)
		}
	}

	// Count bare names so we can detect cross-backend collisions.
	bareCounts := make(map[string]int, len(all))
	for _, p := range all {
		bareCounts[p.Descriptor.Name]++
	}

	// Resolve: conflicting bare names AND names reserved by upstream LLM
	// clients get demoted to their canonical form. De-dup by final advertised
	// name in case two backends both ended up with the same canonical
	// (shouldn't happen — backend names are unique — but a cheap safeguard
	// keeps the public surface well-defined).
	out := make([]Promotion, 0, len(all))
	seen := make(map[string]struct{}, len(all))
	for _, p := range all {
		bareName := p.Descriptor.Name
		switch {
		case bareCounts[bareName] > 1:
			p.Descriptor.Name = p.Canonical
		case IsReservedClientToolName(bareName):
			p.Descriptor.Name = p.Canonical
			c.warnPromotedName(reservedAliasWarning, bareName, p.Canonical)
		case IsBuiltinToolName(bareName):
			p.Descriptor.Name = p.Canonical
			c.warnPromotedName(builtinAliasWarning, bareName, p.Canonical)
		}
		// The canonical name can itself be the name of a built-in tool: the
		// tool code of a backend or unit named execute is execute_code. A
		// call of the tool is routed by that name and reaches the built-in
		// tool, whatever name the tool would be listed under: the canonical
		// name (a unit's promotion, a demoted one) or the bare one, which
		// ResolveAlias maps onto the canonical name.
		if IsBuiltinToolName(p.Canonical) {
			c.warnPromotedName(builtinCanonicalWarning, bareName, p.Canonical)
			continue
		}
		if _, dup := seen[p.Descriptor.Name]; dup {
			continue
		}
		seen[p.Descriptor.Name] = struct{}{}
		out = append(out, p)
	}
	return out
}

// The WARNs of PromotedTools: a bare expose_tools alias demoted to its
// canonical form, and a promotion dropped because its canonical name is
// the name of a built-in tool.
const (
	reservedAliasWarning    = "expose_tools alias collides with a reserved upstream tool name; promoting under canonical form to keep the MCP surface compatible with OpenAI's Responses API"
	builtinAliasWarning     = "expose_tools alias is the name of a ToolMesh built-in tool; promoting under canonical form so that the name keeps calling the built-in tool"
	builtinCanonicalWarning = "promoted tool's canonical name is the name of a ToolMesh built-in tool; not promoting it, since the name keeps calling the built-in tool (rename the backend or unit to promote it)"
)

// promotedNameWarning is the key of a WARN of PromotedTools: one message
// for one canonical name.
type promotedNameWarning struct {
	msg       string
	canonical string
}

// warnPromotedName emits a one-shot WARN log when PromotedTools demotes a
// bare expose_tools alias to its canonical form, because it collides with
// a name reserved by an upstream LLM client or with a built-in tool, or
// drops a promotion whose canonical name is the name of a built-in tool.
// The dedup keys on the message and the canonical name, so each backend's
// promotion logs each message at most once per process lifetime —
// PromotedTools may be called per tools/list request and we do not want to
// spam.
func (c *CompositeBackend) warnPromotedName(msg, bareName, canonical string) {
	if _, already := c.warnedReservedAlias.LoadOrStore(promotedNameWarning{msg: msg, canonical: canonical}, struct{}{}); already {
		return
	}
	logger := c.logger.Load()
	if logger == nil {
		return
	}
	logger.Warn(msg,
		"bare_name", bareName,
		"canonical_name", canonical,
	)
}

// ResolveAlias maps a bare promoted-tool name to its routing canonical
// "<backend>_<tool>" form, returning the input unchanged when no alias
// applies (i.e. the caller already used the canonical name, or the name is
// not a promoted tool at all). Computed against the live state on every
// call — no caching — so hot-reload of backends takes effect immediately.
func (c *CompositeBackend) ResolveAlias(name string) string {
	for _, p := range c.PromotedTools() {
		if p.Descriptor.Name == name && p.Descriptor.Name != p.Canonical {
			return p.Canonical
		}
	}
	return name
}

// Healthy returns nil if at least one backend is healthy.
func (c *CompositeBackend) Healthy(ctx context.Context) error {
	s := c.state.Load()

	for _, b := range s.backends {
		if err := b.Healthy(ctx); err == nil {
			return nil
		}
	}
	for _, b := range s.passthroughs {
		if err := b.Healthy(ctx); err == nil {
			return nil
		}
	}
	return fmt.Errorf("no healthy backends")
}
