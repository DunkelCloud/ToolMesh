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

package unit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
	"github.com/DunkelCloud/ToolMesh/internal/urlredact"
)

// identifierRE accepts the same identifier shape as JS plus the dash that
// MCP tool names sometimes use. We disallow dashes for the tool name itself
// (it must be a valid JS identifier so we can call it from RunString) but
// allow them for sub-backend names where lookup goes through map indexing.
var (
	toolNameRE       = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	subBackendNameRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_-]*$`)
)

// callDescribe loads the JavaScript source into a sandboxed goja runtime
// and invokes the top-level describe() function, in a process of its own
// (see scriptproc). The returned descriptors have their Name and InputSchema
// fields populated; Backend stays empty here and is stamped by the caller.
func callDescribe(ctx context.Context, unitName, source, sourcePath string, subBackendNames []string) ([]backend.ToolDescriptor, error) {
	resolved, err := runUnitJob(ctx, unitJob{Unit: unitName, Source: source, SourcePath: sourcePath, Describe: true}, nil)
	if err != nil {
		return nil, err
	}

	descs, err := descriptorsFromDescribeResult(resolved)
	if err != nil {
		return nil, fmt.Errorf("unit %s: %w", unitName, err)
	}

	// Ensure no described tool collides with a sub-backend name — that
	// would make the api binding ambiguous to a reader of the JS code,
	// even if Go-side namespacing keeps it unambiguous.
	subSet := make(map[string]struct{}, len(subBackendNames))
	for _, n := range subBackendNames {
		subSet[n] = struct{}{}
	}
	for _, d := range descs {
		if _, clash := subSet[d.Name]; clash {
			return nil, fmt.Errorf("unit %s: tool %q collides with sub-backend name", unitName, d.Name)
		}
	}
	return descs, nil
}

// callExportedFunction runs the unit's source, looks up the exported
// function by toolName, and invokes it with the params object, in a process
// of its own (see scriptproc). The api.* proxy is installed first so the
// function can reach its sub-backends; their calls run here, in the server.
// The returned value is the resolved Promise result (or the direct value if
// the function is synchronous).
func callExportedFunction(
	ctx context.Context,
	unitName, source, sourcePath, toolName string,
	params map[string]any,
	subBackends map[string]backend.ToolBackend,
	maxCallDepth, maxAPICalls int,
) (any, error) {
	if !toolNameRE.MatchString(toolName) {
		return nil, fmt.Errorf("unit %s: invalid tool name %q", unitName, toolName)
	}
	host, err := newAPIHost(ctx, unitName, subBackends, maxCallDepth, maxAPICalls)
	if err != nil {
		return nil, fmt.Errorf("unit %s: install api: %w", unitName, err)
	}
	if params == nil {
		params = map[string]any{}
	}
	paramsJSON, err := json.Marshal(params)
	if err != nil {
		return nil, fmt.Errorf("unit %s: parameters have no JSON form: %w", unitName, err)
	}
	job := unitJob{
		Unit:       unitName,
		Source:     source,
		SourcePath: sourcePath,
		Tool:       toolName,
		Params:     paramsJSON,
		Subs:       host.toolNames(),
	}
	return runUnitJob(ctx, job, host)
}

// runUnitJob runs job in a process of its own and returns the resolved value
// it ended with. host answers its api.* calls; nil for a job that makes
// none.
func runUnitJob(ctx context.Context, job unitJob, host *apiHost) (any, error) {
	call := func(string, json.RawMessage) any { return unitReply{Message: "no api calls here"} }
	if host != nil {
		call = host.answer
	}
	raw, err := scriptproc.Run(ctx, jobUnit, job, scriptproc.Host{Call: call})
	if err != nil {
		if ctx.Err() != nil && (errors.Is(err, scriptproc.ErrStopped) || errors.Is(err, ctx.Err())) {
			return nil, fmt.Errorf("unit %s: interrupted: unit %s: %w", job.Unit, job.Unit, ctx.Err())
		}
		return nil, fmt.Errorf("unit %s: %w", job.Unit, err)
	}
	var end unitEnd
	if err := json.Unmarshal(raw, &end); err != nil {
		return nil, fmt.Errorf("unit %s: read how the script ended: %w", job.Unit, err)
	}
	if end.Error != "" {
		return nil, host.failure(end)
	}
	if len(end.Value) == 0 {
		return nil, nil
	}
	v, err := scriptproc.DecodeValueWithin(end.Value, scriptproc.MaxTrustedValues, scriptproc.MaxTrustedDepth)
	if err != nil {
		return nil, fmt.Errorf("unit %s: read the result: %w", job.Unit, err)
	}
	return v, nil
}

// apiHost is the server's side of the api.<sub>.<tool>(args) bindings of one
// unit invocation: it runs the calls on the sub-backends. A shared depth
// counter enforces maxCallDepth across all api.* calls in this invocation,
// matching the call-stack-tracking semantics required by the unit-backends
// architecture. The process could send anything, should the script have
// found a flaw in the engine: every call is checked here.
type apiHost struct {
	ctx          context.Context
	unitName     string
	subBackends  map[string]backend.ToolBackend
	tools        map[string]map[string]bool // sub-backend name → its bound tools
	maxCallDepth int
	maxAPICalls  int

	callDepth int
	callCount int
	// failures are the errors of the failed calls, each wrapped as the
	// script saw it; a reply names one by its position, counted from 1.
	failures []error
}

// newAPIHost lists the tools of every sub-backend that can be bound as
// api.<sub>.<tool>.
func newAPIHost(ctx context.Context, unitName string, subBackends map[string]backend.ToolBackend, maxCallDepth, maxAPICalls int) (*apiHost, error) {
	h := &apiHost{
		ctx:          ctx,
		unitName:     unitName,
		subBackends:  subBackends,
		tools:        make(map[string]map[string]bool, len(subBackends)),
		maxCallDepth: maxCallDepth,
		maxAPICalls:  maxAPICalls,
	}
	for subName, sub := range subBackends {
		if !subBackendNameRE.MatchString(subName) {
			return nil, fmt.Errorf("invalid sub-backend name %q", subName)
		}
		// Discover the sub-backend's tools so each one is bound as a
		// callable on the sub-namespace.
		tools, err := sub.ListTools(ctx)
		if err != nil {
			return nil, fmt.Errorf("list tools on sub-backend %q: %w", subName, err)
		}
		bound := make(map[string]bool, len(tools))
		for _, td := range tools {
			// Sub-backends may expose tool names with chars that cannot be
			// bound as JS identifiers; those are skipped.
			if toolNameRE.MatchString(td.Name) {
				bound[td.Name] = true
			}
		}
		h.tools[subName] = bound
	}
	return h, nil
}

// toolNames lists the bound tools per sub-backend, for the process.
func (h *apiHost) toolNames() map[string][]string {
	out := make(map[string][]string, len(h.tools))
	for sub, tools := range h.tools {
		out[sub] = slices.Sorted(maps.Keys(tools))
	}
	return out
}

// answer runs one api.<sub>.<tool>(args) call of the process.
func (h *apiHost) answer(name string, args json.RawMessage) any {
	var call unitAPICall
	if name != unitCallAPI || json.Unmarshal(args, &call) != nil || !h.tools[call.Sub][call.Tool] {
		return unitReply{Message: fmt.Sprintf("unit %s: no such api call", h.unitName)}
	}
	subName, toolName := call.Sub, call.Tool

	h.callDepth++
	h.callCount++
	defer func() { h.callDepth-- }()
	if h.callDepth > h.maxCallDepth {
		return unitReply{Message: fmt.Sprintf("unit %s: api.%s.%s: max call depth %d exceeded", h.unitName, subName, toolName, h.maxCallDepth)}
	}
	if h.callCount > h.maxAPICalls {
		return unitReply{Message: fmt.Sprintf("unit %s: api.%s.%s: exceeded %d api.* calls per invocation", h.unitName, subName, toolName, h.maxAPICalls)}
	}
	if err := h.ctx.Err(); err != nil {
		return h.fail(fmt.Errorf("unit %s: api.%s.%s: %w", h.unitName, subName, toolName, err))
	}

	params := map[string]any{}
	if len(call.Params) > 0 {
		v, err := scriptproc.DecodeValueWithin(call.Params, scriptproc.MaxTrustedValues, scriptproc.MaxTrustedDepth)
		m, ok := v.(map[string]any)
		if err != nil || !ok {
			return unitReply{Message: fmt.Sprintf("unit %s: api.%s.%s: the arguments could not be read", h.unitName, subName, toolName)}
		}
		params = m
	}

	result, err := h.subBackends[subName].Execute(h.ctx, toolName, params)
	if err != nil {
		return h.fail(fmt.Errorf("unit %s: api.%s.%s: %w", h.unitName, subName, toolName, err))
	}
	// Marshal result through JSON so the JS side sees a plain object
	// rather than a Go-typed wrapper that goja exposes inconsistently.
	raw, err := json.Marshal(result)
	if err != nil {
		return h.fail(fmt.Errorf("unit %s: api.%s.%s: marshal result: %w", h.unitName, subName, toolName, err))
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return h.fail(fmt.Errorf("unit %s: api.%s.%s: unmarshal result: %w", h.unitName, subName, toolName, err))
	}
	return unitReply{Value: generic}
}

// fail answers a call that failed with err, which the host keeps: should the
// function throw it, the invocation's error has err as its cause.
func (h *apiHost) fail(err error) unitReply {
	h.failures = append(h.failures, err)
	return unitReply{Message: err.Error(), Failure: len(h.failures)}
}

// failure is the error of an invocation that ended as end says. When the
// function threw the error of a failed api.* call, that error is the cause,
// so that it is reached through the invocation's error, also by the URL
// redaction of the executor; the unit's code is the operator's own, not a
// caller's. Otherwise a URL of a failed call is cut from the text here.
func (h *apiHost) failure(end unitEnd) error {
	if h == nil || len(h.failures) == 0 {
		return errors.New(end.Error)
	}
	if end.Thrown > 0 && end.Thrown <= len(h.failures) {
		return &unitError{text: end.Error, causes: []error{h.failures[end.Thrown-1]}}
	}
	return errors.New(urlredact.URLErrors(&unitError{text: end.Error, causes: h.failures}).Error())
}

// unitError is the error of a unit invocation as its process reported it,
// with the errors of the failed api.* calls behind it.
type unitError struct {
	text   string
	causes []error
}

// Error returns the text.
func (e *unitError) Error() string { return e.text }

// Unwrap returns the causes.
func (e *unitError) Unwrap() []error { return e.causes }

// descriptorsFromDescribeResult validates the JS-side describe() output
// and converts it to ToolDescriptors. The expected shape is
// { tools: [{ name, description?, params?, access? }, ...] } — see the
// dice unit for a canonical example.
func descriptorsFromDescribeResult(v any) ([]backend.ToolDescriptor, error) {
	root, ok := v.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("describe() must return an object")
	}
	rawTools, ok := root["tools"].([]any)
	if !ok {
		return nil, fmt.Errorf("describe().tools must be an array")
	}
	descs := make([]backend.ToolDescriptor, 0, len(rawTools))
	for i, rt := range rawTools {
		tm, ok := rt.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("describe().tools[%d] must be an object", i)
		}
		name, _ := tm["name"].(string)
		if !toolNameRE.MatchString(name) {
			return nil, fmt.Errorf("describe().tools[%d].name=%q is not a valid identifier", i, name)
		}
		desc, _ := tm["description"].(string)
		access, _ := tm["access"].(string)
		params, _ := tm["params"].(map[string]any)
		schema, err := paramsToSchema(params)
		if err != nil {
			return nil, fmt.Errorf("describe().tools[%d] %s: %w", i, name, err)
		}
		descs = append(descs, backend.ToolDescriptor{
			Name:        name,
			Description: desc,
			InputSchema: schema,
			Access:      access,
		})
	}
	return descs, nil
}

// paramsToSchema converts the describe()-style params block into a JSON
// Schema object. Recognized keys per parameter: type, description, required,
// enum. Anything else is passed through verbatim so the unit author can
// supply richer JSON Schema fragments when needed.
func paramsToSchema(params map[string]any) (map[string]any, error) {
	schema := map[string]any{schemaKeyType: schemaTypeObject}
	if len(params) == 0 {
		schema["properties"] = map[string]any{}
		return schema, nil
	}
	props := make(map[string]any, len(params))
	var required []any
	for paramName, raw := range params {
		pm, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("params[%s] must be an object", paramName)
		}
		entry := map[string]any{}
		for k, v := range pm {
			if k == "required" {
				if isTrue(v) {
					required = append(required, paramName)
				}
				continue
			}
			entry[k] = v
		}
		if _, hasType := entry["type"]; !hasType {
			entry["type"] = "string"
		}
		props[paramName] = entry
	}
	schema["properties"] = props
	if len(required) > 0 {
		schema["required"] = required
	}
	return schema, nil
}

func isTrue(v any) bool {
	switch x := v.(type) {
	case bool:
		return x
	case string:
		return x == "true"
	default:
		return false
	}
}

// toolResultFromJS converts the JS-side return value from an exported unit
// function into the canonical ToolResult shape. Three forms are accepted:
//
//   - { content: [...], _meta?: {...} }  — already in MCP shape
//   - { ... }                            — any other object, wrapped as a single
//     JSON text block
//   - any non-object value               — stringified via fmt.Sprint and
//     wrapped as a text block.
func toolResultFromJS(v any) *backend.ToolResult {
	if v == nil {
		return &backend.ToolResult{Content: []any{}}
	}
	if m, ok := v.(map[string]any); ok {
		if rawContent, hasContent := m["content"].([]any); hasContent {
			res := &backend.ToolResult{Content: rawContent}
			if meta, ok := m["_meta"].(map[string]any); ok {
				res.Metadata = meta
			}
			return res
		}
		// Fall through: treat as a structured payload.
	}
	raw, err := json.Marshal(v)
	if err != nil {
		raw = []byte(fmt.Sprintf("%v", v))
	}
	return &backend.ToolResult{
		Content: []any{map[string]any{
			schemaKeyType:   contentTypeText,
			contentTypeText: string(raw),
		}},
	}
}
