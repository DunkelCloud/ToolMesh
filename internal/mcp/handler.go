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
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/grants"
	"github.com/DunkelCloud/ToolMesh/internal/metrics"
	"github.com/DunkelCloud/ToolMesh/internal/toolindex"
	"github.com/DunkelCloud/ToolMesh/internal/tsdef"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
	"github.com/DunkelCloud/ToolMesh/internal/userlimit"
)

// Built-in MCP meta-tool names. These do not pass through the executor and
// are dispatched directly inside [Handler.HandleToolCall].
const (
	toolDiscoverTools  = "discover_tools"
	toolExecuteCode    = "execute_code"
	toolTellMeMyRights = executor.RightsToolName
	toolDebugEcho      = "debug_echo"
	toolDebugGenerate  = "debug_generate"
)

// Handler processes incoming MCP tool calls and routes them through the executor.
type Handler struct {
	executor      *executor.Executor
	backend       backend.ToolBackend
	aliasResolver backend.ToolAliasResolver // resolves promoted bare tool names → canonical
	codeRunner    *CodeRunner
	coercer       *tsdef.Coercer
	rawTS         string // raw TypeScript content for built-in tools
	metrics       *metrics.Registry
	logger        *slog.Logger
	// searches bounds the searches of discover_tools of each user, and
	// matchTime how long the pattern of one is matched; 0 is
	// maxDiscoverMatchTime.
	searches   *userlimit.Limit
	matchTime  time.Duration
	debugTools bool          // when true, expose debug_echo and debug_generate
	hints      *hintNotifier // first-use backend hint delivery; nil = disabled

	// accessHints maps an access class to the config.AccessHints* value
	// whose MCP hints the tools of that class under expose_tools get
	// instead of the default ones (TOOLMESH_ACCESS_ANNOTATIONS); nil keeps
	// the defaults. Set by SetAccessAnnotations before the handler serves,
	// only read afterwards.
	accessHints map[string]string

	// grants handles request_grant and the grants shown by
	// tell_me_my_rights; nil when kits cannot be granted.
	grants *grants.Service

	// File broker plumbing for the upload_file built-in (nil = tool hidden).
	blobStore         *blob.Store
	uploadLimits      blob.UploadLimits
	uploadFetchClient *http.Client
}

// NewHandler creates a new MCP tool call handler. The metrics registry is
// optional; pass nil to disable instrumentation. Set debugTools to true to
// expose the diagnostic tools (debug_echo, debug_generate); off in production.
func NewHandler(exec *executor.Executor, back backend.ToolBackend, coercer *tsdef.Coercer, rawTS string, m *metrics.Registry, logger *slog.Logger, debugTools bool) *Handler {
	// A backend whose tool set can change at runtime (the composite that a
	// hot reload of backends.yaml swaps) is followed by the code runner. Its
	// version is read before the listing, so a reload that lands in between
	// reaches the first script.
	versioned, _ := back.(versionedToolSource)
	var version uint64
	if versioned != nil {
		version = versioned.ToolSetVersion()
	}

	// The resolver decides which of two tools keeps a sandbox name they
	// share (see sandboxNames) and labels the code runner's metrics.
	resolver, _ := back.(backend.BackendNameResolver)

	// Build the sandbox name table from all registered tools.
	tools, _ := back.ListTools(context.Background())
	runner := NewCodeRunner(tools, resolver, exec, coercer, logger)
	nameMap := runner.view.Load().nameMap
	for sanitized, canonical := range nameMap {
		logger.Debug("codeParser nameMap entry", "sanitized", sanitized, "canonical", canonical)
	}
	logger.Info("codeParser initialized", "nameMapSize", len(nameMap), "toolCount", len(tools))
	if versioned != nil {
		runner.followToolSet(versioned, version)
	}

	h := &Handler{
		executor:   exec,
		backend:    back,
		codeRunner: runner,
		coercer:    coercer,
		rawTS:      rawTS,
		metrics:    m,
		logger:     logger,
		debugTools: debugTools,
		searches:   newSearchLimit(),
	}
	if r, ok := back.(backend.ToolAliasResolver); ok {
		h.aliasResolver = r
	}
	// One notifier shared with the code runner, so a backend's hint is
	// delivered once per principal no matter which surface the call came
	// through — a direct tool call or one made from inside execute_code.
	h.hints = newHintNotifier(back)
	runner.hints = h.hints
	runner.metaTools = map[string]metaTool{
		toolTellMeMyRights: h.codeModeMetaTool(toolTellMeMyRights, h.handleTellMeMyRights),
		toolRequestGrant:   h.codeModeMetaTool(toolRequestGrant, h.handleRequestGrant),
	}
	runner.metrics = m
	runner.initSwallowedErrors(tools)
	warnUnmatchedHintEntries(back, tools, logger)
	return h
}

// codeModeMetaTool wraps a built-in tool for calls from inside execute_code,
// recorded in the metrics like a direct call. The tool audits itself.
func (h *Handler) codeModeMetaTool(name string, fn metaTool) metaTool {
	return func(ctx context.Context, params map[string]any) *backend.ToolResult {
		start := time.Now()
		res := fn(ctx, params)
		outcome := outcomeSuccess
		if res == nil || res.IsError {
			outcome = outcomeError
		}
		h.metrics.RecordToolCall(metricsBackendBuiltin, name, outcome, time.Since(start))
		return res
	}
}

// SetCodeTimeout overrides the wall-clock budget for a single execute_code
// run (default codeTimeout). A non-positive duration keeps the default.
func (h *Handler) SetCodeTimeout(d time.Duration) {
	if h.codeRunner != nil {
		h.codeRunner.SetTimeout(d)
	}
}

// SetCodeMaxConcurrent bounds the execute_code runs in progress at once
// (TOOLMESH_CODE_MAX_CONCURRENT). n <= 0 removes the bound.
func (h *Handler) SetCodeMaxConcurrent(n int) {
	if h.codeRunner != nil {
		h.codeRunner.SetMaxConcurrent(n)
	}
}

// SetCodeOnError sets how a failed tool call reaches an execute_code script
// that does not choose with on_error (TOOLMESH_CODE_ON_ERROR): OnErrorThrow, the
// default, or OnErrorReturn.
func (h *Handler) SetCodeOnError(mode string) error {
	if h.codeRunner == nil {
		return nil
	}
	return h.codeRunner.SetOnError(mode)
}

// codeOnError returns how a failed tool call reaches an execute_code script
// by default.
func (h *Handler) codeOnError() string {
	if h.codeRunner == nil {
		return OnErrorThrow
	}
	return h.codeRunner.OnError()
}

// listsTool reports whether a backend has a tool with this name. The name of
// an MCP server's tool may have characters the MCP specification does not
// allow.
func (h *Handler) listsTool(name string) bool {
	lookup, ok := h.backend.(backend.ToolMetadataLookup)
	if !ok {
		return false
	}
	_, listed := lookup.LookupTool(name)
	return listed
}

// isBuiltinTool reports whether a tool name is dispatched directly by the
// handler instead of through the executor.
func (h *Handler) isBuiltinTool(name string) bool {
	switch name {
	case toolDiscoverTools, toolExecuteCode, toolTellMeMyRights:
		return true
	case toolUploadFile, toolCreateUploadURL:
		return h.blobStore != nil
	case toolRequestGrant:
		return h.grants != nil
	case toolDebugEcho, toolDebugGenerate:
		return h.debugTools
	}
	return false
}

// offersBuiltinTool reports whether a tool name is a built-in tool that
// BuildToolList offers: an isBuiltinTool, except request_grant without a kit
// to ask for.
func (h *Handler) offersBuiltinTool(name string) bool {
	if name == toolRequestGrant {
		return h.offersRequestGrant()
	}
	return h.isBuiltinTool(name)
}

// resolveAlias maps the name of a promoted tool to its canonical
// "<backend>_<tool>" name and returns any other name unchanged. A canonical
// name that is the name of a built-in tool is not followed: dispatched by
// it, the call would reach the built-in tool instead of the promoted one.
// The composite promotes no such tool; the check keeps any other resolver
// from turning a call of a backend tool into one of a built-in tool such as
// execute_code.
func (h *Handler) resolveAlias(name string) string {
	if h.aliasResolver == nil {
		return name
	}
	canonical := h.aliasResolver.ResolveAlias(name)
	if canonical != name && backend.IsBuiltinToolName(canonical) {
		return name
	}
	return canonical
}

// HandleToolCall processes a single tool call through the execution pipeline.
func (h *Handler) HandleToolCall(ctx context.Context, toolName string, params map[string]any) (result *backend.ToolResult, err error) {
	h.logger.InfoContext(ctx, "handling tool call", logKeyTool, toolName)
	h.logger.DebugContext(ctx, "tool call params", logKeyTool, toolName, "params", redactedForLog{params})

	// Resolve promoted bare-name aliases (e.g. "web_search") to their
	// canonical "<backend>_<tool>" form before anything downstream sees the
	// name. This keeps authz, gate, audit, and metrics consistently keyed on
	// the canonical identifier regardless of which surface the caller used.
	// Built-in meta-tools (discover_tools, execute_code, ...) never have
	// aliases registered, so the resolver is a no-op for them: the
	// composite lists a tool promoted under such a name under its
	// canonical name, and does not promote one whose canonical name is
	// such a name (backend.IsBuiltinToolName). No alias resolves onto
	// such a name either (see resolveAlias).
	if canonical := h.resolveAlias(toolName); canonical != toolName {
		h.logger.DebugContext(ctx, "resolved promoted tool alias",
			"alias", toolName,
			"canonical", canonical,
		)
		toolName = canonical
	}

	// Instrument only the built-in meta-tools here. Real tool calls — both
	// direct ones from the default branch and individual calls extracted from
	// inside execute_code's JS body — are recorded by the executor with their
	// actual backend/tool labels, so instrumenting them here too would double-count.
	// The executor also records the tools of the file broker.
	if h.isBuiltinTool(toolName) && h.fileTool(toolName) == nil {
		start := time.Now()
		defer func() {
			outcome := outcomeSuccess
			if err != nil || (result != nil && result.IsError) {
				outcome = outcomeError
			}
			h.metrics.RecordToolCall(metricsBackendBuiltin, toolName, outcome, time.Since(start))
		}()
	}

	switch toolName {
	case toolDiscoverTools:
		return h.handleDiscoverTools(ctx, params)
	case toolExecuteCode:
		return h.handleExecuteCode(ctx, params), nil
	case toolTellMeMyRights:
		return h.handleTellMeMyRights(ctx, params), nil
	case toolRequestGrant:
		// handleRequestGrant reports that kits cannot be granted itself when
		// there is no grant service; the tool is only advertised with one.
		return h.handleRequestGrant(ctx, params), nil
	case toolUploadFile, toolCreateUploadURL:
		// They put data into the file broker and upload_file requests a URL,
		// so they go through authorization, the gate policies and the audit
		// trail like the tool of a backend.
		return h.callFileTool(ctx, toolName, params)
	case toolDebugEcho:
		if !h.debugTools {
			return debugDisabledResult(toolName), nil
		}
		return h.handleDebugEcho(params), nil
	case toolDebugGenerate:
		if !h.debugTools {
			return debugDisabledResult(toolName), nil
		}
		return h.handleDebugGenerate(params), nil
	default:
		// Apply type coercion before execution
		if h.coercer != nil {
			coerced, cerr := h.coercer.Coerce(toolName, params)
			if cerr != nil {
				h.logger.DebugContext(ctx, "coercion failed", logKeyTool, toolName, outcomeError, cerr)
				return &backend.ToolResult{
					IsError: true,
					Content: []any{map[string]any{
						contentKeyType: contentKeyText,
						contentKeyText: fmt.Sprintf("Parameter coercion failed: %s", cerr),
					}},
				}, nil
			}
			if fmt.Sprintf("%v", coerced) != fmt.Sprintf("%v", params) {
				h.logger.DebugContext(ctx, "params after coercion", logKeyTool, toolName, "coerced", redactedForLog{coerced})
			}
			params = coerced
		}

		result, err = h.executor.ExecuteTool(ctx, executor.ExecuteToolRequest{
			ToolName: toolName,
			Params:   params,
		})
		if err != nil {
			h.logger.DebugContext(ctx, "tool execution error", logKeyTool, toolName, outcomeError, err)
			return nil, err
		}
		h.attachBackendHint(ctx, toolName, result)
		attachSetupHelp(result)
		h.logger.DebugContext(ctx, "tool execution result", logKeyTool, toolName, "isError", result.IsError)
		return result, nil
	}
}

// attachBackendHint prepends the owning backend's configured hint to a result
// the first time a principal calls into that backend.
//
// The notice rides as its own text content block ahead of the payload, never
// merged into it: consumers read the response body as a unit — response
// transforms and the code sandbox both parse the first text block as JSON —
// so text mixed into it would corrupt the result rather than annotate it.
// Logged at info level so the delivery can be correlated with what the caller
// did next.
func (h *Handler) attachBackendHint(ctx context.Context, toolName string, result *backend.ToolResult) {
	if result == nil {
		return
	}
	notice := h.hints.noticeFor(ctx, toolName)
	if notice == "" {
		return
	}
	h.logger.InfoContext(ctx, "delivered backend hint on first use", logKeyTool, toolName)
	result.Content = append([]any{map[string]any{
		contentKeyType: contentKeyText,
		contentKeyText: notice,
	}}, result.Content...)
}

// attachSetupHelp adds the pointer to help with the setup to the result of a
// failed call, as a text block of its own after the failure itself.
func attachSetupHelp(result *backend.ToolResult) {
	if result == nil || result.SetupHelp == "" {
		return
	}
	result.Content = append(slices.Clone(result.Content), map[string]any{
		contentKeyType: contentKeyText,
		contentKeyText: result.SetupHelp,
	})
}

func (h *Handler) handleDiscoverTools(ctx context.Context, params map[string]any) (*backend.ToolResult, error) {
	// pattern is optional. An empty or missing pattern is treated as ".*"
	// (return every visible tool) — making the common "list everything"
	// case work without an explicit magic-string argument.
	patternStr, _ := params[argNamePattern].(string)
	if patternStr == "" {
		patternStr = ".*"
	}

	queryStr, _ := params[argNameQuery].(string)
	if len(queryStr) > maxDiscoverQueryBytes {
		return discoverErrorResult(fmt.Sprintf("The query has %d bytes, at most %d are allowed: a few words that describe the tool are enough", len(queryStr), maxDiscoverQueryBytes)), nil
	}

	detail, _ := params[argNameDetail].(string)
	if detail == "" {
		detail = detailAuto
	}
	switch detail {
	case detailAuto, detailFull, detailSummary, detailNames, detailOverview:
	default:
		return discoverErrorResult(fmt.Sprintf(
			"Invalid detail %q: must be one of %q, %q, %q, %q, %q",
			detail, detailAuto, detailFull, detailSummary, detailNames, detailOverview)), nil
	}

	limit := discoverLimitParam(params)

	re, refused := compilePattern(patternStr)
	if refused != "" {
		return discoverErrorResult(refused), nil
	}

	release, err := startSearch(ctx, h.searches)
	if err != nil {
		return discoverErrorResult(toolDiscoverTools + ": " + err.Error()), nil
	}
	defer release()

	tools, err := h.backend.ListTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("list tools: %w", err)
	}
	// Every name printed below is a sandbox name, so a tool that lost its
	// sandbox name to another tool is left out: under that name the sandbox
	// reaches the other one.
	tools = h.sandboxTools(tools)

	matchTime := h.matchTime
	if matchTime <= 0 {
		matchTime = maxDiscoverMatchTime
	}
	matchCtx, cancel := context.WithTimeout(ctx, matchTime)
	defer cancel()
	filtered, err := matchTools(matchCtx, re, tools)
	if err != nil {
		if ctx.Err() == nil {
			err = errors.New("the pattern takes too long to match")
		}
		return discoverErrorResult(toolDiscoverTools + ": " + err.Error()), nil
	}

	// Filter through authorization: return the tools the caller can execute
	// and those a kit covers, marked grant_required.
	var notes grantNotes
	if h.executor != nil {
		uc := userctx.FromContext(ctx)
		if uc != nil {
			filtered, notes = visibleTools(ctx, h.executor, uc, filtered)
		}
	}

	// Ranked free-text mode: re-order the (pattern- and authz-filtered)
	// candidates by BM25 relevance. The corpus is small and changes with
	// hot-reload, so the index is built per call — a few milliseconds for
	// a few thousand short docs.
	if queryStr != "" {
		filtered = rankByQuery(ctx, filtered, queryStr)
		if limit == 0 {
			limit = discoverQueryLimit
		}
	}

	matched := len(filtered)
	shown := filtered
	if limit > 0 && len(shown) > limit {
		shown = shown[:limit]
	}

	effectiveDetail := detail
	if effectiveDetail == detailAuto {
		effectiveDetail = autoDetail(len(shown))
	}

	var body string
	switch effectiveDetail {
	case detailFull:
		// Include raw TypeScript for built-in tools only when the pattern
		// matches their content; skipped in query mode (no regex semantics)
		// and in cheaper tiers (it would dwarf the tool list itself).
		if queryStr == "" && h.rawTS != "" && re.MatchString(h.rawTS) {
			body = h.rawTS + "\n\n"
		}
		body += GenerateToolDefinitions(shown, notes, h.codeOnError())
	case detailSummary:
		body = GenerateToolSummaries(shown, notes)
	case detailNames:
		body = GenerateToolNames(shown, notes)
	case detailOverview:
		// Counts are computed over every match — cutting them to `limit`
		// would defeat the purpose of an overview.
		body = GenerateBackendOverview(filtered, notes)
	}

	// Fail-safe: no single discovery response may exceed the byte cap,
	// regardless of tier and explicit detail choice.
	truncated := false
	if len(body) > discoverMaxBytes {
		cut := strings.LastIndexByte(body[:discoverMaxBytes], '\n')
		if cut <= 0 {
			cut = discoverMaxBytes
		}
		body = body[:cut] + "\n// [TRUNCATED: output exceeded the " +
			fmt.Sprintf("%d", discoverMaxBytes/1000) + " KB cap — narrow the search or use a coarser detail tier]\n"
		truncated = true
	}

	grantRequired := 0
	for _, t := range filtered {
		if len(notes[t.Name]) > 0 {
			grantRequired++
		}
	}
	definitions := errorContractNote(h.codeOnError()) + body +
		discoveryFooter(matched, len(tools), len(shown), effectiveDetail, detail == detailAuto, queryStr, grantRequired)

	h.logger.InfoContext(ctx, "discover_tools",
		argNamePattern, patternStr,
		argNameQuery, queryStr,
		argNameDetail, effectiveDetail,
		"matched", matched,
		"shown", len(shown),
		"total", len(tools),
		"truncated", truncated,
	)

	return &backend.ToolResult{
		Content: []any{map[string]any{
			contentKeyType: contentKeyText,
			contentKeyText: definitions,
		}},
	}, nil
}

// sandboxTools keeps the tools of a listing that a sandbox name reaches, by
// the rule the code runner applies (see sandboxNames), in listing order.
func (h *Handler) sandboxTools(tools []backend.ToolDescriptor) []backend.ToolDescriptor {
	var resolver backend.BackendNameResolver
	if h.codeRunner != nil {
		resolver = h.codeRunner.backends
	}
	return newSandboxNames(tools, resolver).tools
}

// discoverErrorResult wraps a parameter validation message into an MCP error
// result (the call itself succeeded; the arguments were unusable).
func discoverErrorResult(msg string) *backend.ToolResult {
	return &backend.ToolResult{
		IsError: true,
		Content: []any{map[string]any{
			contentKeyType: contentKeyText,
			contentKeyText: msg,
		}},
	}
}

// discoverLimitParam extracts the optional limit argument. JSON numbers
// arrive as float64; other numeric types are accepted for direct Go callers.
// Numeric strings are accepted too — clients holding a stale tool schema
// serialize unknown parameters as strings. Invalid or negative values fall
// back to 0 (no explicit limit).
func discoverLimitParam(params map[string]any) int {
	switch n := params[argNameLimit].(type) {
	case float64:
		if n > 0 {
			return int(n)
		}
	case int:
		if n > 0 {
			return n
		}
	case int64:
		if n > 0 {
			return int(n)
		}
	case string:
		if v, err := strconv.Atoi(strings.TrimSpace(n)); err == nil && v > 0 {
			return v
		}
	}
	return 0
}

// rankByQuery orders descriptors by BM25 relevance to the free-text query.
// Descriptors that match no query term are dropped, and so are unranked ones
// (see backend.ToolDescriptor.Unranked).
func rankByQuery(ctx context.Context, descs []backend.ToolDescriptor, query string) []backend.ToolDescriptor {
	docs := make([]toolindex.Doc, 0, len(descs))
	byName := make(map[string]backend.ToolDescriptor, len(descs))
	for _, d := range descs {
		if d.Unranked {
			continue
		}
		docs = append(docs, descriptorDoc(d, d.Name))
		byName[d.Name] = d
	}

	ranked := toolindex.Build(docs).Search(ctx, query, 0)
	out := make([]backend.ToolDescriptor, 0, len(ranked))
	for _, r := range ranked {
		if d, ok := byName[r.Doc.Name]; ok {
			out = append(out, d)
		}
	}
	return out
}

// discoveryFooter renders the trailing status line appended to every
// discover_tools response. Always present so the caller can tell how much
// of the catalog it is looking at and how to refine. grantRequired is the
// number of matched tools the caller can only call with a kit.
func discoveryFooter(matched, total, shown int, detail string, auto bool, query string, grantRequired int) string {
	mode := detail
	if auto {
		mode += " (auto)"
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "\n// ── %d of %d tools matched", matched, total)
	if shown < matched {
		if query != "" {
			fmt.Fprintf(&sb, ", showing top %d", shown)
		} else {
			fmt.Fprintf(&sb, ", showing first %d", shown)
		}
	}
	fmt.Fprintf(&sb, " — detail: %s.\n", mode)
	if grantRequired > 0 {
		// The marker comes from the kit definitions alone, so it must not
		// promise more than they do: a deny can still block a covered tool.
		verb, them := "are", "them"
		if grantRequired == 1 {
			verb, them = "is", "it"
		}
		fmt.Fprintf(&sb, "// %d of them %s marked grant_required: you cannot call %s yet; the named kit covers %s, though a deny can still block a tool for you. "+
			"Plan before you ask: %s({tools: [...]}) checks every tool your task needs at once.\n", grantRequired, verb, them, them, toolTellMeMyRights)
	}
	sb.WriteString("// Refine: narrower pattern, query:\"<free text>\" for ranked results, detail:\"full\"|\"summary\"|\"names\"|\"overview\", limit:N.\n")
	return sb.String()
}

func (h *Handler) handleExecuteCode(ctx context.Context, params map[string]any) *backend.ToolResult {
	codeRaw, ok := params[argNameCode]
	if !ok {
		return &backend.ToolResult{
			IsError: true,
			Content: []any{map[string]any{
				contentKeyType: contentKeyText,
				contentKeyText: "Missing required parameter: code",
			}},
		}
	}

	code, ok := codeRaw.(string)
	if !ok {
		return &backend.ToolResult{
			IsError: true,
			Content: []any{map[string]any{
				contentKeyType: contentKeyText,
				contentKeyText: "Parameter 'code' must be a string",
			}},
		}
	}

	h.logger.DebugContext(ctx, "execute_code input", argNameCode, redactUploadURLs(code))

	// include_results is optional; accept a real boolean or its string form
	// (some clients serialize booleans as strings).
	includeResults := false
	switch v := params[argNameIncludeResults].(type) {
	case bool:
		includeResults = v
	case string:
		if parsed, perr := strconv.ParseBool(v); perr == nil {
			includeResults = parsed
		}
	}

	proofs, ok := proofsParam(params[argNameProofs])
	if !ok {
		return &backend.ToolResult{
			IsError: true,
			Content: []any{map[string]any{
				contentKeyType: contentKeyText,
				contentKeyText: "Parameter 'proofs' must be a list of strings, as a refused call prints it",
			}},
		}
	}

	// on_error is optional: this run's choice of how a failed call reaches
	// the code. Anything but the two modes is refused rather than ignored,
	// since the caller wrote the code for the mode it asked for.
	onError := ""
	if raw, given := params[argNameOnError]; given && raw != nil {
		mode, isString := raw.(string)
		mode = strings.ToLower(strings.TrimSpace(mode))
		// An empty string is an argument left out, as some clients send it.
		if !isString || (mode != "" && !ValidOnError(mode)) {
			return &backend.ToolResult{
				IsError: true,
				Content: []any{map[string]any{
					contentKeyType: contentKeyText,
					contentKeyText: fmt.Sprintf("Parameter 'on_error' must be %q or %q", OnErrorThrow, OnErrorReturn),
				}},
			}
		}
		onError = mode
	}

	result, err := h.codeRunner.ExecuteWithOptions(ctx, code, ExecuteOptions{IncludeResults: includeResults, Proofs: proofs, OnError: onError})
	if err != nil {
		h.logger.WarnContext(ctx, "execute_code failed", outcomeError, truncateForLog(err.Error()))
		// If we got a partial result (e.g. some calls succeeded before error),
		// keep it and append the real error so the caller doesn't only see the
		// runner's "no tool calls found in code" placeholder.
		if result != nil {
			result.IsError = true
			result.Content = append(result.Content, map[string]any{
				contentKeyType: contentKeyText,
				contentKeyText: fmt.Sprintf("execute_code failed: %s", err),
			})
			return result
		}
		return &backend.ToolResult{
			IsError: true,
			Content: []any{map[string]any{
				contentKeyType: contentKeyText,
				contentKeyText: fmt.Sprintf("execute_code failed: %s", err),
			}},
		}
	}

	return result
}

// executeCodeErrorNote is the part of the execute_code description that
// says how a failed tool call reaches the code on this server.
func executeCodeErrorNote(onError string) string {
	if onError == OnErrorReturn {
		return "On this server a failed tool call does not throw (on_error \"return\"): it resolves to undefined, an {error, tool} object or the error text, " +
			"so check each result before using it; on_error:\"throw\" makes it reject with a ToolError (e.code, e.message, ...) instead."
	}
	return "A failed tool call throws a ToolError: e.code (the API's failure such as not_found, conflict or rate_limited, or invalid_input, denied, gate_rejected, timeout, tool_error), " +
		"e.message, e.tool, e.backend, e.trace_id, e.retryable, for an API's answer e.http_status, e.provider_code and e.api_message, " +
		"and e.result when the backend answered the failure with a JSON object (the exit_code and stdout of a failed command). " +
		"Uncaught, it ends the script; wrap a call in try/catch where the script should go on, per item in a loop."
}

// proofsParam reads the proofs argument of execute_code: a list of proof
// strings. A single string is taken as one proof, and a string that holds
// a JSON list as that list, since some clients serialize lists as strings.
// It is false for anything else.
func proofsParam(arg any) ([]string, bool) {
	switch v := arg.(type) {
	case nil:
		return nil, true
	case []string:
		return v, true
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	case string:
		text := strings.TrimSpace(v)
		if text == "" {
			return nil, true
		}
		if strings.HasPrefix(text, "[") {
			var out []string
			if err := json.Unmarshal([]byte(text), &out); err != nil {
				return nil, false
			}
			return out, true
		}
		return []string{text}, true
	}
	return nil, false
}

// warnUnmatchedHintEntries logs the hint_required_for entries that cover no
// tool of their backend, such as a misspelled tool name. The operator meant
// those calls to be refused until the hint was received, and nothing is.
func warnUnmatchedHintEntries(back backend.ToolBackend, tools []backend.ToolDescriptor, logger *slog.Logger) {
	resolver, hasResolver := back.(backend.BackendNameResolver)
	summarizer, hasSummaries := back.(backend.BackendSummarizer)
	if !hasResolver || !hasSummaries {
		return
	}
	byBackend := map[string][]backend.ToolDescriptor{}
	for _, t := range tools {
		if name, ok := resolver.ResolveBackendName(t.Name); ok {
			byBackend[name] = append(byBackend[name], t)
		}
	}
	for _, info := range summarizer.BackendSummaries() {
		owned := byBackend[info.Name]
		if len(owned) == 0 {
			// A backend that has not delivered its tools yet proves nothing.
			continue
		}
		for _, entry := range info.UnmatchedHintEntries(owned) {
			logger.Warn("hint_required_for entry covers no tool of the backend",
				argNameBackend, info.Name,
				"entry", entry,
			)
		}
	}
}

// BuildToolList returns all tools including Code Mode tools.
// The execute_code description is dynamically enriched with available backend
// names and hints so an LLM scanning the MCP tool list sees the discovery
// surface immediately. The discover_tools description stays intentionally
// short: duplicating the backend block in both descriptions wastes thousands
// of context tokens for no information gain — the same content is reachable
// by calling discover_tools itself.
func (h *Handler) BuildToolList(ctx context.Context) ([]ToolDefinition, error) {
	backendDesc := h.buildBackendDescription()

	discoverToolsDesc := "Discovery tool for ToolMesh. Two search modes: `pattern` (case-insensitive regex matched against tool names and descriptions, e.g. \"github\" or \"^netbox_list\") and `query` (free text, BM25-ranked, returns the top 25 most relevant tools — preferred for exploratory searches like \"dns record management\"). Output detail auto-scales with result count: few matches return full TypeScript signatures, more matches return one-line summaries, then names only, then a per-backend overview; override with detail:\"full\"|\"summary\"|\"names\"|\"overview\" and cap results with limit:N. Every response ends with a footer stating matched/shown counts and refine hints. Call this as a SEPARATE MCP tool — inside execute_code use toolmesh.discover(query) and toolmesh.describe(name) instead."
	executeCodeDesc := "Executes JavaScript that calls backend tools via toolmesh.<backend>_<function>(...). Tools are exposed as a flat snake_case namespace — `toolmesh.github_list_user_repos`, NOT `toolmesh.github.list_user_repos`. Example: `const repos = await toolmesh.github_list_user_repos({username: \"octocat\"}); return repos.slice(0, 5);`. The value you `return` is the response — project/filter inside the code and return only what you need; each tool call is then listed as a compact {tool, status, resultBytes} entry (failed calls keep their full error). " + executeCodeErrorNote(h.codeOnError()) + " Without an explicit `return`, the full results of all calls are returned in order; include_results:true forces full results alongside a return value. In-sandbox discovery: `toolmesh.discover(\"<free text>\", limit?)` returns ranked {name, description, backend} matches and `toolmesh.describe(\"<tool_name>\")` returns the full parameter schema — use them instead of guessing function names or parameters. Rights: `toolmesh.tell_me_my_rights({tools: [...]})` tells which tools you may call and which kits would add the rest, `toolmesh.request_grant({kit, reason})` asks for a kit; the same calls exist as separate MCP tools where listed.discover_tools is NOT a toolmesh.* member and must NOT be invoked from inside this `code` parameter"
	if backendDesc != "" {
		executeCodeDesc += ". " + backendDesc
	}

	tools := []ToolDefinition{
		{
			Name:        toolDiscoverTools,
			Description: discoverToolsDesc,
			InputSchema: map[string]any{
				contentKeyType: jsonTypeObject,
				schemaKeyProperties: map[string]any{
					argNamePattern: map[string]any{
						contentKeyType:       jsonTypeString,
						schemaKeyDescription: "Optional case-insensitive regex matched against tool names and descriptions. Defaults to \".*\" (all tools) when omitted or empty.",
					},
					argNameQuery: map[string]any{
						contentKeyType:       jsonTypeString,
						schemaKeyDescription: "Optional free-text search (e.g. \"dns record management\"). Results are BM25-ranked by relevance; the top 25 are returned unless limit is set. Combinable with pattern (pattern filters first, query ranks within).",
					},
					argNameDetail: map[string]any{
						contentKeyType: jsonTypeString,
						schemaKeyEnum:  []string{detailAuto, detailFull, detailSummary, detailNames, detailOverview},
						schemaKeyDescription: "Output detail level. \"auto\" (default) scales with result count: ≤" +
							fmt.Sprintf("%d", discoverFullMax) + " full TypeScript signatures, ≤" +
							fmt.Sprintf("%d", discoverSummaryMax) + " one-line summaries, ≤" +
							fmt.Sprintf("%d", discoverNamesMax) + " names only, above that a per-backend overview.",
					},
					argNameLimit: map[string]any{
						contentKeyType:       jsonTypeInteger,
						schemaKeyDescription: "Optional maximum number of tools to return. Defaults to 25 for query searches, unlimited for pattern searches.",
					},
				},
			},
			Annotations: discoverToolsAnnotations(),
		},
		{
			Name:        toolExecuteCode,
			Description: executeCodeDesc,
			// A script can call every tool the caller may call, dangerous
			// ones and those of any backend included.
			Annotations: &backend.ToolAnnotations{ReadOnlyHint: new(false), DestructiveHint: new(true), OpenWorldHint: new(true)},
			InputSchema: map[string]any{
				contentKeyType: jsonTypeObject,
				schemaKeyProperties: map[string]any{
					argNameCode: map[string]any{
						contentKeyType:       jsonTypeString,
						schemaKeyDescription: "JavaScript body that calls toolmesh.<backend>_<function>(...). Tools are flat snake_case — `toolmesh.github_list_user_repos`, NOT `toolmesh.github.list_user_repos` (the latter throws TypeError because `toolmesh.<backend>` is undefined). Top-level await is supported. Example: `const r = await toolmesh.github_list_user_repos({username: \"octocat\"}); return r[0].name;`. The sandbox provides atob, btoa, TextEncoder and TextDecoder (UTF-8) for base64 payloads; it has no fetch and no timers.",
					},
					argNameIncludeResults: map[string]any{
						contentKeyType:       jsonTypeBoolean,
						schemaKeyDescription: "Include the full result of every tool call in the response even when the code returns a value. Default false: with an explicit return, successful calls are compacted to {tool, status, resultBytes} and only the return value carries data.",
					},
					argNameOnError: map[string]any{
						contentKeyType: jsonTypeString,
						schemaKeyEnum:  []string{OnErrorThrow, OnErrorReturn},
						schemaKeyDescription: "How a failed tool call reaches the code. \"throw\": the call rejects with a ToolError that try/catch handles. " +
							"\"return\": the call resolves to undefined, an {error, tool} object or the error text, and the code has to check every result. " +
							"Leave it out for this server's default, \"" + h.codeOnError() + "\".",
					},
					argNameProofs: map[string]any{
						contentKeyType:       jsonTypeArray,
						"items":              map[string]any{contentKeyType: jsonTypeString},
						schemaKeyDescription: "Proofs that you have received the notes of backends, as a refused call prints them. Leave it out until a call is refused with a note; then pass the printed list with every execute_code call. A proof is valid until the end of the day (UTC).",
					},
				},
				schemaKeyRequired: []string{argNameCode},
			},
		},
		rightsToolDefinition(),
	}

	// Append backend-promoted tools (configured per-backend via the YAML
	// `expose_tools` field). These are reachable via Code Mode and
	// discover_tools too — listing them at the MCP root is purely a
	// convenience for high-frequency tools where the discovery round-trip
	// would waste context.
	if h.offersRequestGrant() {
		tools = append(tools, requestGrantToolDefinition())
	}
	tools = append(tools, h.fileToolDefinitions(ctx)...)

	tools = append(tools, h.promotedToolDefinitions(ctx)...)

	if h.debugTools {
		tools = append(tools, debugToolDefinitions()...)
	}

	return tools, nil
}

// listAuthzTimeout bounds the authorization checks for the file broker's
// tools in tools/list.
const listAuthzTimeout = 5 * time.Second

// fileToolDefinitions returns the definitions of the file broker's tools
// that the caller may call, as promotedToolDefinitions does for those of
// backends.
func (h *Handler) fileToolDefinitions(ctx context.Context) []ToolDefinition {
	tools := h.fileTools()
	if uc := userctx.FromContext(ctx); uc != nil && h.executor != nil && len(tools) > 0 {
		// An authorization server that does not answer must not hold up the
		// list for long: it then lacks these tools.
		checkCtx, cancel := context.WithTimeout(ctx, listAuthzTimeout)
		defer cancel()
		tools = h.executor.FilterAuthorizedTools(checkCtx, uc, tools)
	}
	out := make([]ToolDefinition, 0, len(tools))
	for _, t := range tools {
		switch t.Name {
		case toolUploadFile:
			out = append(out, uploadFileToolDefinition())
		case toolCreateUploadURL:
			out = append(out, createUploadURLToolDefinition())
		}
	}
	return out
}

// promotedToolDefinitions returns the direct tool definitions for backends
// that opted in via expose_tools, filtered through the executor's
// authorization check just like discover_tools so callers never see entries
// they cannot invoke.
//
// Authz operates on the canonical "<backend>_<tool>" name (matching the
// keys policy tuples and audit logs use), but the advertised tool keeps
// the public Descriptor.Name (bare alias when unambiguous, or canonical
// when a cross-backend bare-name conflict forced a fallback).
func (h *Handler) promotedToolDefinitions(ctx context.Context) []ToolDefinition {
	promoter, ok := h.backend.(backend.ToolPromoter)
	if !ok {
		return nil
	}
	proms := promoter.PromotedTools()
	if len(proms) == 0 {
		return nil
	}

	if h.executor != nil {
		if uc := userctx.FromContext(ctx); uc != nil {
			canonicalDescs := make([]backend.ToolDescriptor, len(proms))
			for i, p := range proms {
				d := p.Descriptor
				d.Name = p.Canonical
				canonicalDescs[i] = d
			}
			allowed := h.executor.FilterAuthorizedTools(ctx, uc, canonicalDescs)
			allowedSet := make(map[string]struct{}, len(allowed))
			for _, d := range allowed {
				allowedSet[d.Name] = struct{}{}
			}
			filtered := proms[:0]
			for _, p := range proms {
				if _, ok := allowedSet[p.Canonical]; ok {
					filtered = append(filtered, p)
				}
			}
			proms = filtered
		}
	}

	out := make([]ToolDefinition, 0, len(proms))
	for _, p := range proms {
		out = append(out, ToolDefinition{
			Name:        p.Descriptor.Name,
			Description: p.Descriptor.Description,
			InputSchema: p.Descriptor.InputSchema,
			Annotations: h.promotedAnnotations(p.Descriptor),
		})
	}
	return out
}

// buildBackendDescription generates a summary of available backends and their hints
// for inclusion in the execute_code tool description. Backends that share a
// DADL spec (matched by BackendInfo.SpecID) are grouped into a single hint
// line so multiple instances of one API do not bloat the description with
// duplicate text.
func (h *Handler) buildBackendDescription() string {
	summarizer, ok := h.backend.(backend.BackendSummarizer)
	if !ok {
		return ""
	}

	infos := summarizer.BackendSummaries()
	if len(infos) == 0 {
		return ""
	}

	// "Available backends" line keeps every instance name — the grouping is
	// only an optimization for the hints block. Listing every name here is
	// what lets the LLM address each instance individually via execute_code.
	names := make([]string, 0, len(infos))
	for _, info := range infos {
		names = append(names, info.Name)
	}
	desc := "Available backends: " + strings.Join(names, ", ") + ", and more — call discover_tools to discover all current backends and their tool signatures"

	hints := buildGroupedHints(infos)
	if hints != "" {
		desc += ". Hints: " + hints
	}

	return desc
}

// buildGroupedHints renders a "name1: blurb; name2, name3: blurb; ..." line by
// collapsing infos that share a non-empty SpecID into one entry. Backends with
// an empty SpecID are rendered individually. Group ordering follows the
// position of the first member in the input slice; instance names within a
// group are sorted alphabetically. Infos with nothing to say are skipped.
//
// The blurb is the backend's Description — what the API is — falling back to
// the operator Hint for backends that carry no description of their own
// (upstream MCP servers). The first-use notice takes the opposite view and
// delivers only Hint: this catalog line describes the shelf, the notice passes
// on what the operator wants known before someone reaches for it.
func buildGroupedHints(infos []backend.BackendInfo) string {
	type hintGroup struct {
		names []string
		hint  string
	}

	groups := make([]*hintGroup, 0, len(infos))
	groupBySpec := make(map[string]*hintGroup) // populated only for non-empty SpecID

	for _, info := range infos {
		blurb := info.Description
		if blurb == "" {
			blurb = info.Hint
		}
		if blurb == "" {
			continue
		}
		if info.SpecID != "" {
			if g, ok := groupBySpec[info.SpecID]; ok {
				g.names = append(g.names, info.Name)
				continue
			}
			g := &hintGroup{names: []string{info.Name}, hint: blurb}
			groupBySpec[info.SpecID] = g
			groups = append(groups, g)
			continue
		}
		groups = append(groups, &hintGroup{names: []string{info.Name}, hint: blurb})
	}

	if len(groups) == 0 {
		return ""
	}

	parts := make([]string, 0, len(groups))
	for _, g := range groups {
		sort.Strings(g.names)
		parts = append(parts, strings.Join(g.names, ", ")+": "+g.hint)
	}
	return strings.Join(parts, "; ")
}

// ToolDefinition represents a tool exposed by the MCP server.
type ToolDefinition struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	// Annotations are the tool's MCP behavior hints; nil lists none, and a
	// client then applies the protocol's defaults.
	Annotations *backend.ToolAnnotations `json:"annotations,omitempty"`
}
