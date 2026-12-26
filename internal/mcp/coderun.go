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
	"maps"
	"math"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/metrics"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// codeRun is the server's side of one execute_code run: it answers the calls
// of the script's process and keeps what they leave for the response. The
// process runs the script and could send anything, should the script have
// found a flaw in the engine: every call is checked here, against the run's
// tool set and its limits, as if the script made it directly.
type codeRun struct {
	r      *CodeRunner
	ctx    context.Context
	code   string
	view   *toolView
	opts   ExecuteOptions
	throws bool // on_error "throw"

	calls    int   // tool calls so far
	lookups  int   // calls of discover and describe so far
	argBytes int64 // bytes of the arguments of the calls so far
	results  []any
	console  int // lines the script logged
	failed   map[failedCall]struct{}
	// stopped is what the run was stopped for: a *hintStop or errCallLimit.
	stopped any
	// scanned: the process has reported the static analysis, so the script
	// parsed.
	scanned bool
	// refusal is the result of a script refused after its scan.
	refusal *backend.ToolResult
}

// job is the job of the script's process: the script and the members of
// the toolmesh object. A backend tool takes its sandbox name; a built-in
// tool and a helper only a name no backend tool has.
func (c *codeRun) job() codeJob {
	taken := func(name string) bool {
		_, ok := c.view.nameMap[name]
		return ok
	}
	job := codeJob{
		Code:            c.code,
		Tools:           slices.Sorted(maps.Keys(c.view.nameMap)),
		Discover:        !taken(sandboxDiscoverFn),
		Describe:        !taken(sandboxDescribeFn),
		ToolErrorMember: !taken(toolerr.Name),
	}
	for _, name := range slices.Sorted(maps.Keys(c.r.metaTools)) {
		if !taken(name) {
			job.Tools = append(job.Tools, name)
		}
	}
	for _, name := range []string{toolDiscoverTools, toolExecuteCode} {
		if !taken(name) {
			job.Guards = append(job.Guards, name)
		}
	}
	return job
}

// host is how the script's process reaches this run.
func (c *codeRun) host() scriptproc.Host {
	return scriptproc.Host{
		Call: c.answer,
		// The process keeps the lines and reports their number at the end;
		// a line that comes all the same is counted, not kept.
		Log: func(string) { c.console++ },
	}
}

// answer answers the call name of the script's process.
func (c *codeRun) answer(name string, args json.RawMessage) any {
	switch name {
	case codeCallScan:
		return c.scan(args)
	case codeCallTool:
		return c.tool(args)
	case codeCallDiscover:
		return c.discover(args)
	case codeCallDescribe:
		return c.describe(args)
	}
	return errorReply("execute_code: no such call: " + name)
}

// errorReply answers a call with an error the script gets as an exception.
func errorReply(message string) codeReply {
	return codeReply{Kind: replyError, Message: message}
}

// textResult is the error result of a run with text.
func textResult(text string) *backend.ToolResult {
	return &backend.ToolResult{
		IsError: true,
		Content: []any{map[string]any{
			contentKeyType: contentKeyText,
			contentKeyText: text,
		}},
	}
}

// scan takes the static analysis of the script and decides whether it runs.
// A script that does not parse, or uses forbidden patterns, is refused. So
// is a script that names a tool whose backend hint the caller has yet to
// receive: refused here with the hint, it does not stop halfway at that
// call.
func (c *codeRun) scan(args json.RawMessage) codeReply {
	if c.scanned {
		return codeReply{Kind: replyRefused}
	}
	c.scanned = true
	var scan codeScan
	if err := json.Unmarshal(args, &scan); err != nil {
		c.refusal = textResult("execute_code: the script could not be checked")
		return codeReply{Kind: replyRefused}
	}
	if scan.ParseError != "" {
		c.refusal = textResult(fmt.Sprintf("execute_code: the script does not parse: %s", scan.ParseError))
		return codeReply{Kind: replyRefused}
	}
	if len(scan.Violations) > 0 {
		msgs := make([]string, 0, len(scan.Violations))
		for _, v := range scan.Violations {
			msgs = append(msgs, fmt.Sprintf("line %d: %s", v.Line, v.Message))
		}
		c.refusal = textResult(fmt.Sprintf("execute_code: static analysis found forbidden patterns:\n%s", strings.Join(msgs, "\n")))
		return codeReply{Kind: replyRefused}
	}
	if c.r.executor != nil {
		if refusal := c.r.executor.HintPreflight(c.ctx, c.view.namedTools(c.code), c.opts.Proofs); refusal != "" {
			c.refusal = textResult(refusal)
			return codeReply{Kind: replyRefused}
		}
	}
	return codeReply{Kind: replyRun}
}

// stop stops the run for reason and keeps the reason for stoppedRun.
func (c *codeRun) stop(reason any) codeReply {
	if c.stopped == nil {
		c.stopped = reason
	}
	return codeReply{Kind: replyStop}
}

// stoppedRun is the error of the run's stop, nil if there was none: a call
// refused for want of a hint proof, or more calls than a run may make.
func (c *codeRun) stoppedRun() error {
	if c.stopped == nil {
		return nil
	}
	return stoppedFor(c.stopped)
}

// tool answers a toolmesh.<name>(...) call of the script.
func (c *codeRun) tool(args json.RawMessage) codeReply {
	if !c.cleared() {
		return errorReply("execute_code: a call of a script that was not cleared to run")
	}
	var call codeToolCall
	if err := json.Unmarshal(args, &call); err != nil {
		return errorReply("execute_code: the call could not be read")
	}
	canonical, isBackend := c.view.nameMap[call.Name]
	meta, isMeta := c.r.metaTools[call.Name]
	if !isBackend && !isMeta {
		return errorReply(fmt.Sprintf("execute_code: toolmesh.%s is not a tool", call.Name))
	}
	if c.stoppedRun() != nil {
		return codeReply{Kind: replyUndefined}
	}
	c.calls++
	if c.calls > maxCodeCalls {
		// An interrupt, not an exception: a script that catches the
		// failure of every call would catch this one too, and run on
		// reporting calls that were never made as failed ones.
		return c.stop(errCallLimit)
	}
	if c.ctx.Err() != nil {
		return errorReply(fmt.Sprintf("execute_code: %v", c.ctx.Err()))
	}
	if call.Refused != "" {
		return errorReply(call.Refused)
	}
	// The arguments of a run's calls stay in the server while the run
	// lasts, those of a failed call in its listing; their total is bounded.
	c.argBytes += int64(len(call.Args))
	if c.argBytes > maxRunArgBytes {
		return errorReply(fmt.Sprintf("toolmesh.%s: the arguments of this run's calls take more than %d MB together; the call was not made", call.Name, maxRunArgBytes>>20))
	}
	params, err := callParams(call.Args)
	if err != nil {
		return errorReply(argumentRefused(call.Name, err).Error())
	}
	if isBackend {
		return c.backendTool(call.Name, canonical, params)
	}
	return c.metaTool(call.Name, meta, params)
}

// maxRunArgBytes bounds the arguments of all calls of one run, in bytes of
// their JSON.
const maxRunArgBytes = scriptproc.MaxValueBytes

// cleared reports whether the scan let the script run.
func (c *codeRun) cleared() bool {
	return c.scanned && c.refusal == nil
}

// callParams reads the arguments of a call: a JSON object, or none.
func callParams(data json.RawMessage) (map[string]any, error) {
	if len(data) == 0 {
		return map[string]any{}, nil
	}
	v, err := scriptproc.DecodeValue(data)
	if err != nil {
		return nil, &scriptValueError{problem: "could not be read"}
	}
	params, ok := v.(map[string]any)
	if !ok {
		return nil, &scriptValueError{problem: "is not a plain object; pass the parameters as one object, such as {id: 1}"}
	}
	return params, nil
}

// failCall hands a failed call to the script and lists it in the response.
// The entry carries what such an entry has always carried, plus the failure
// in structured form. With on_error "throw" the call rejects with that
// failure as a ToolError; with "return" it resolves to returned, the value
// it resolved to before the ToolError existed, and the failure counts as
// swallowed should the script run to its end.
func (c *codeRun) failCall(entry map[string]any, te *toolerr.Error, swallowed failedCall, returned codeReply) codeReply {
	fields := te.Fields()
	entry[resultKeyToolError] = fields
	c.results = append(c.results, entry)
	if !c.throws {
		c.failed[swallowed] = struct{}{}
		return returned
	}
	return codeReply{Kind: replyThrow, Fields: fields, Result: te.Result}
}

// backendTool runs a call of the backend tool cn, which the script made as
// toolmesh.<sn>.
func (c *codeRun) backendTool(sn, cn string, toolParams map[string]any) codeReply {
	r, ctx := c.r, c.ctx
	r.logger.DebugContext(ctx, "execute_code dispatching",
		"jsFn", sn,
		logKeyTool, cn,
		"params", redactedForLog{toolParams},
	)

	if r.coercer != nil {
		coerced, err := r.coercer.Coerce(cn, toolParams)
		if err != nil {
			r.logger.DebugContext(ctx, "execute_code coercion failed",
				logKeyTool, cn,
				outcomeError, err,
			)
			text := fmt.Sprintf("coercion failed: %s", err)
			return c.failCall(
				map[string]any{
					logKeyTool:      cn,
					outcomeError:    text,
					resultKeyParams: listedParams(toolParams),
				},
				r.toolError(sn, cn, toolerr.New(dadl.ErrCodeInvalidInput, text)),
				failedCall{r.backendLabel(cn), metrics.SwallowedCoercion},
				codeReply{Kind: replyUndefined},
			)
		}
		toolParams = coerced
	}

	result, err := r.executor.ExecuteTool(ctx, executor.ExecuteToolRequest{
		ToolName:   cn,
		Params:     toolParams,
		HintProofs: c.opts.Proofs,
	})
	if err != nil {
		r.logger.DebugContext(ctx, "execute_code tool error",
			logKeyTool, cn,
			outcomeError, err.Error(),
		)
		te := toolerr.From(err)
		entry := map[string]any{
			logKeyTool:      cn,
			outcomeError:    err.Error(),
			resultKeyParams: listedParams(toolParams),
		}
		addNotice(entry, te.SetupHelp)
		return c.failCall(
			entry,
			r.toolError(sn, cn, te),
			failedCall{r.backendLabel(cn), metrics.SwallowedDispatch},
			codeReply{Kind: replyValue, Value: map[string]any{outcomeError: err.Error(), logKeyTool: cn}},
		)
	}

	// A call refused for want of a hint proof ends the script. The refusal
	// carries the backend's hint, which the caller is meant to read before
	// it goes on; handed to the script as an error value, a script that
	// does not check its results would carry on and report success. The
	// scan has refused every script that names such a tool, so this one
	// computed the name.
	if hintBackend, refused := hintRefused(result); refused {
		ran := len(c.results)
		// The run ends here and is repeated with the proof. What it read can
		// be read again, so those results shrink to their size: a script
		// typically reads before it writes, and echoing a page it is about
		// to fetch a second time costs the caller the page twice. What it
		// wrote stays in full, because the caller needs the answers of calls
		// it must not repeat.
		cut := !c.opts.IncludeResults
		if cut {
			c.results = compactReadResults(c.results, c.view.isReadTool)
		}
		c.results = append(c.results, map[string]any{
			logKeyTool:      cn,
			outcomeError:    "not executed: hint proof for " + hintBackend + " missing or expired",
			resultKeyParams: listedParams(toolParams),
		})
		// An interrupt, not an exception: a script cannot catch it, so the
		// run ends here whatever the script does with errors, and the
		// refusal reaches the caller.
		return c.stop(&hintStop{text: hintStopText(result, ran, cut)})
	}

	if contentJSON, merr := json.Marshal(result.Content); merr == nil {
		r.logger.DebugContext(ctx, "execute_code tool result",
			logKeyTool, cn,
			"isError", result.IsError,
			"content", redactUploadURLs(string(contentJSON)),
		)
	}

	// Collect result for the wire-format output. A first-use backend hint
	// travels as a sibling key: the script reads the result itself, so the
	// note must not be inside it. So do the arguments of a failed call.
	entry := map[string]any{
		logKeyTool:      cn,
		resultKeyResult: result,
	}
	if notice := r.hints.noticeFor(ctx, cn); notice != "" {
		r.logger.InfoContext(ctx, "delivered backend hint on first use", logKeyTool, cn)
		addNotice(entry, notice)
	}
	if result.IsError {
		addNotice(entry, result.SetupHelp)
		entry[resultKeyParams] = listedParams(toolParams)
		te := r.toolError(sn, cn, backend.ToolErrorOf(result))
		te.Result = errorResultObject(result)
		return c.failCall(
			entry,
			te,
			failedCall{r.backendLabel(cn), metrics.SwallowedToolError},
			codeReply{Kind: replyValue, Value: resultValue(result)},
		)
	}
	c.results = append(c.results, entry)

	// The actual API response content for the script, not the ToolMesh
	// wrapper: the script uses result.field directly instead of
	// result.Content[0].text.
	return codeReply{Kind: replyValue, Value: resultValue(result)}
}

// addNotice adds a note of the gateway to the entry of a call, after one
// that is there already. An empty note changes nothing.
func addNotice(entry map[string]any, note string) {
	if note == "" {
		return
	}
	if first, ok := entry[resultKeyNotice].(string); ok {
		note = first + "\n\n" + note
	}
	entry[resultKeyNotice] = note
}

// metaTool runs a call of the built-in tool mn.
func (c *codeRun) metaTool(mn string, mfn metaTool, params map[string]any) codeReply {
	result := mfn(c.ctx, params)
	entry := map[string]any{logKeyTool: mn, resultKeyResult: result}
	if result == nil || result.IsError {
		entry[resultKeyParams] = listedParams(params)
		te := backend.ToolErrorOf(result)
		if te == nil {
			te = toolerr.New(toolerr.CodeToolError, "the tool gave no result")
		}
		// A built-in tool belongs to no backend.
		te.Tool, te.Backend = mn, ""
		te.Message = sandboxCallFailed(mn, te.Message)
		te.Result = errorResultObject(result)
		return c.failCall(
			entry,
			te,
			failedCall{metricsBackendBuiltin, metrics.SwallowedToolError},
			codeReply{Kind: replyValue, Value: resultValue(result)},
		)
	}
	c.results = append(c.results, entry)
	return codeReply{Kind: replyValue, Value: resultValue(result)}
}

// lookup admits a call of discover or describe and reads its arguments into
// req. The answer is the reason when it does not.
func (c *codeRun) lookup(name string, args json.RawMessage, req any) (refused *codeReply) {
	refuse := func(reason string) *codeReply {
		reply := errorReply("toolmesh." + name + ": " + reason)
		return &reply
	}
	if !c.cleared() {
		return refuse("the call could not be read")
	}
	c.lookups++
	switch {
	case c.lookups > maxCodeLookups:
		return refuse(fmt.Sprintf("a script may call discover and describe %d times together", maxCodeLookups))
	case c.ctx.Err() != nil:
		return refuse(c.ctx.Err().Error())
	case len(args) > maxLookupArgBytes:
		return refuse(fmt.Sprintf("the argument is too long, at most %d bytes are allowed", maxDiscoverQueryBytes))
	case json.Unmarshal(args, req) != nil:
		return refuse("the call could not be read")
	}
	return nil
}

// discover answers toolmesh.discover(query, limit?): a BM25 search over the
// run's tool set, without a backend round trip.
func (c *codeRun) discover(args json.RawMessage) codeReply {
	var req codeDiscover
	if refused := c.lookup("discover", args, &req); refused != nil {
		return *refused
	}
	query := strings.TrimSpace(req.Query)
	if query == "" || query == "undefined" {
		return errorReply("toolmesh.discover: pass a non-empty free-text query, e.g. toolmesh.discover(\"dns record\")")
	}
	if len(query) > maxDiscoverQueryBytes {
		return errorReply(fmt.Sprintf("toolmesh.discover: the query has %d bytes, at most %d are allowed: a few words that describe the tool are enough", len(query), maxDiscoverQueryBytes))
	}
	limit := int64(discoverQueryLimit)
	if req.Limit > 0 {
		limit = req.Limit
	}

	descs, notes := c.r.visibleMatches(c.ctx, c.view, query)
	if int64(len(descs)) > limit {
		descs = descs[:limit]
	}

	out := make([]any, len(descs))
	for i, d := range descs {
		m := map[string]any{
			jsonKeyName:          sanitizeName(d.Name),
			schemaKeyDescription: d.Description,
			argNameBackend:       d.Backend,
		}
		if d.Access != "" {
			m["access"] = d.Access
		}
		if kits := notes[d.Name]; len(kits) > 0 {
			m[jsonKeyGrantRequired] = plainValue(kits)
		}
		out[i] = m
	}
	return codeReply{Kind: replyValue, Value: out}
}

// describe answers toolmesh.describe(name) from the run's tool set.
func (c *codeRun) describe(args json.RawMessage) codeReply {
	var req codeDescribe
	if refused := c.lookup("describe", args, &req); refused != nil {
		return *refused
	}
	name := req.Name
	d, ok := c.view.descBySanitized[name]
	if !ok {
		d, ok = c.view.descBySanitized[sanitizeName(name)]
	}
	var kits []string
	if ok {
		// A tool the caller may neither invoke nor get a kit for is
		// deliberately indistinguishable from "not found", so the sandbox
		// cannot probe for it.
		ok, kits = c.r.visibleTool(c.ctx, d)
	}
	if !ok {
		return errorReply(fmt.Sprintf(
			"toolmesh.describe: unknown tool %q — use toolmesh.discover(\"<free text>\") to find available tools", name))
	}

	desc := map[string]any{
		jsonKeyName:          sanitizeName(d.Name),
		schemaKeyDescription: d.Description,
		argNameBackend:       d.Backend,
		"inputSchema":        plainValue(d.InputSchema),
	}
	if d.Access != "" {
		desc["access"] = d.Access
	}
	if len(kits) > 0 {
		desc[jsonKeyGrantRequired] = plainValue(kits)
	}
	return codeReply{Kind: replyValue, Value: desc}
}

// resultValue is the content of a tool result as a script gets it: the first
// text block, parsed when it is JSON and as text otherwise, or, without a
// text block, the result under the names of its fields. nil, for undefined,
// when there is no result or no content.
func resultValue(result *backend.ToolResult) any {
	if result == nil || len(result.Content) == 0 {
		return nil
	}
	for _, item := range result.Content {
		m, ok := item.(map[string]any)
		if !ok || m[contentKeyType] != contentKeyText {
			continue
		}
		text, ok := m[contentKeyText].(string)
		if !ok {
			continue
		}
		var parsed any
		if err := json.Unmarshal([]byte(text), &parsed); err == nil {
			return parsed
		}
		return text
	}
	return plainValue(map[string]any{
		"Content":  result.Content,
		"IsError":  result.IsError,
		"Metadata": result.Metadata,
	})
}

// plainValue is v as a JSON value: maps and slices of other types, and Go
// values that are no JSON value, in their JSON encoding; null for what has
// none, NaN and the infinities among it.
func plainValue(v any) any {
	switch x := v.(type) {
	case nil, string, bool, int, int64:
		return x
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil
		}
		return x
	case map[string]any:
		if x == nil {
			return nil
		}
		out := make(map[string]any, len(x))
		for k, item := range x {
			out[k] = plainValue(item)
		}
		return out
	case []any:
		if x == nil {
			return nil
		}
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = plainValue(item)
		}
		return out
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	var generic any
	if err := json.Unmarshal(b, &generic); err != nil {
		return nil
	}
	return plainValue(generic)
}

// maxListedText is how much of a text argument the listing of a failed call
// keeps, in bytes.
const maxListedText = 4096

// maxListedValues is how many values the listing of a failed call keeps of
// its arguments.
const maxListedValues = 10000

// listedParams is the arguments of a failed call as its listing shows them:
// secrets redacted, a long text cut to its start and its length, and no more
// than maxListedValues values, the rest replaced by a note.
func listedParams(params map[string]any) map[string]any {
	sanitized := executor.SanitizeParams(params)
	if sanitized == nil {
		return nil
	}
	c := &clipper{left: maxListedValues}
	out := make(map[string]any, min(len(sanitized), maxListedValues))
	for _, k := range slices.Sorted(maps.Keys(sanitized)) {
		if c.left <= 0 {
			out[elidedKey] = c.elided(len(sanitized) - len(out))
			break
		}
		out[k] = c.clip(sanitized[k])
	}
	return out
}

// elidedKey is the member of a listed object that stands for the members
// the listing leaves out.
const elidedKey = "…"

// clipper clips listed values and counts how many may still be kept.
type clipper struct {
	left int
}

// elided is the note for n values left out.
func (c *clipper) elided(n int) string {
	return fmt.Sprintf("… (%d more not listed)", n)
}

// clip is v with a text longer than maxListedText cut short, and with values
// past the clipper's count left out.
func (c *clipper) clip(v any) any {
	c.left--
	switch x := v.(type) {
	case string:
		if len(x) <= maxListedText {
			return x
		}
		cut := maxListedText
		for cut > 0 && !utf8.RuneStart(x[cut]) {
			cut--
		}
		return x[:cut] + fmt.Sprintf("… (%d bytes)", len(x))
	case map[string]any:
		out := make(map[string]any, min(len(x), max(c.left, 0)+1))
		for _, k := range slices.Sorted(maps.Keys(x)) {
			if c.left <= 0 {
				out[elidedKey] = c.elided(len(x) - len(out))
				break
			}
			out[k] = c.clip(x[k])
		}
		return out
	case []any:
		out := make([]any, 0, min(len(x), max(c.left, 0)+1))
		for _, item := range x {
			if c.left <= 0 {
				out = append(out, c.elided(len(x)-len(out)))
				break
			}
			out = append(out, c.clip(item))
		}
		return out
	}
	return v
}
