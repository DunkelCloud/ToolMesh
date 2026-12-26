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

// Package gate implements the Gate — a goja-based JavaScript policy engine
// that evaluates tool calls in two phases: pre-execution (input validation)
// and post-execution (output filtering/masking).
package gate

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/composite"
	"github.com/DunkelCloud/ToolMesh/internal/jsonsize"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
	"github.com/DunkelCloud/ToolMesh/internal/userlimit"
	"github.com/dop251/goja"
	jsast "github.com/dop251/goja/ast"
	"github.com/dop251/goja/file"
)

// PolicyEvaluator is the name of the evaluator that runs the JavaScript
// policies.
const PolicyEvaluator = "goja"

func init() {
	RegisterEvaluator(PolicyEvaluator, func(config map[string]string) (Evaluator, error) {
		dir := config["policies_dir"]
		if dir == "" {
			dir = "/app/policies"
		}
		logger := slog.Default()
		g, err := New(dir, logger)
		if err != nil {
			return nil, err
		}
		return g, nil
	})
}

// Gate evaluates JavaScript policies against tool results.
type Gate struct {
	policies    []policy
	rateLimiter *RateLimiter
	room        *userlimit.Limit // memory of the policy runs, see roomFor
	logger      *slog.Logger
}

type policy struct {
	name   string
	source string
	// program is the policy compiled once when it is loaded; it runs in a
	// fresh runtime for every evaluation, so that compiling, which costs most
	// for regular expressions, is not paid per call. Nil when the source does
	// not compile, and such a policy refuses every call it runs for, or when
	// its program cannot be shared (see compilePolicy); evalPolicy then
	// compiles the source for each evaluation.
	program *goja.Program
	// enforceWithKit is set by the directive "// toolmesh: enforce-with-kit"
	// in the policy's header comment: the policy runs in the pre-execution
	// phase even when a kit the caller holds covers the tool. Without it the
	// policy yields to the kit and is skipped in that phase.
	enforceWithKit bool
}

// Values of the "pre_gate_with_kit" attribute of the "loaded policy" log
// line: what the policy does in the pre-execution phase when a kit the
// caller holds covers the tool.
const (
	withKitEnforced = "enforced"
	withKitSkipped  = "skipped"
)

// New creates a Gate by loading all .js files from the given directory.
func New(policiesDir string, logger *slog.Logger) (*Gate, error) {
	g := &Gate{
		rateLimiter: NewRateLimiter(),
		room:        userlimit.New(maxCtxBytes, 2*maxCtxBytes, 0),
		logger:      logger,
	}

	entries, err := os.ReadDir(policiesDir)
	if err != nil {
		if os.IsNotExist(err) {
			logger.Warn("policies directory not found, running without policies", "dir", policiesDir)
			return g, nil
		}
		return nil, fmt.Errorf("read policies dir %s: %w", policiesDir, err)
	}

	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".js" {
			continue
		}

		path := filepath.Join(policiesDir, entry.Name())
		data, err := os.ReadFile(path) //nolint:gosec // path from trusted policies dir
		if err != nil {
			return nil, fmt.Errorf("read policy %s: %w", path, err)
		}

		d := parseDirectives(string(data))
		program, shared, cerr := compilePolicy(string(data))
		switch {
		case cerr != nil:
			logger.Error("policy does not compile, every call it runs for is refused", "name", entry.Name(), "error", cerr)
		case !shared:
			logger.Warn("policy uses a tagged template and is compiled for every evaluation", "name", entry.Name())
		}
		g.policies = append(g.policies, policy{
			name:           entry.Name(),
			source:         string(data),
			program:        program,
			enforceWithKit: d.enforceWithKit,
		})
		withKit := withKitSkipped
		if d.enforceWithKit {
			withKit = withKitEnforced
		}
		logger.Info("loaded policy", "name", entry.Name(), "pre_gate_with_kit", withKit)
		for _, name := range d.unknown {
			logger.Warn("policy declares an unknown directive", "name", entry.Name(), "directive", name, "known", []string{DirectiveEnforceWithKit})
		}
	}

	return g, nil
}

// Name returns the evaluator name.
func (g *Gate) Name() string {
	return PolicyEvaluator
}

// PolicyFiles returns the names of the files the policies were loaded from.
func (g *Gate) PolicyFiles() []string {
	names := make([]string, 0, len(g.policies))
	for _, p := range g.policies {
		names = append(names, p.name)
	}
	return names
}

// HasPolicies reports whether a policy is loaded.
func (g *Gate) HasPolicies() bool { return len(g.policies) > 0 }

// Evaluate runs all policies against the given context.
// Policies can modify the response or throw an error to reject the request.
// Returned EvalResult.Modifications captures every before/after mutation
// produced by a policy — one entry per (policy, target) where the JSON
// representation changed. Policies that leave the data untouched produce
// no entries, so an empty list is a positive proof of "no mutation".
//
// In the pre-execution phase of a call that a kit the caller holds covers
// (gctx.KitCovered), only policies with the directive enforce-with-kit run;
// the others are skipped and named in EvalResult.Skipped. The post-execution
// phase runs every policy.
//
// A preflight (gctx.Preflight) asks the policies without a call behind it:
// it is not recorded for rate limiting, so that a caller's lookups do not
// count as calls, and a refusal is logged at debug level only (see
// logRejection).
func (g *Gate) Evaluate(gctx GateContext) (*EvalResult, error) {
	// Record the request once for rate limiting, separate from the Check call
	// exposed to policies (which is read-only to prevent counter pollution).
	if !gctx.Preflight {
		g.rateLimiter.Record(gctx.User.UserID)
	}

	var mods []audit.PolicyModification
	var skipped []string
	for _, p := range g.policies {
		if gctx.KitCovered && gctx.Phase == PhasePre && !p.enforceWithKit {
			skipped = append(skipped, p.name)
			continue
		}
		policyMods, err := g.evalPolicy(p, gctx)
		if err != nil {
			g.logRejection(p.name, gctx, err)
			return &EvalResult{Allowed: false, Policy: p.name, Reason: fmt.Sprintf("policy %s: %s", p.name, err)}, nil
		}
		if len(policyMods) > 0 {
			mods = append(mods, policyMods...)
		}
	}
	return &EvalResult{Allowed: true, Modifications: mods, Skipped: skipped}, nil
}

// Log messages of a policy's refusal.
const (
	msgPolicyRejectedRequest   = "policy rejected request"
	msgPolicyRejectedPreflight = "policy rejected preflight"
)

// logRejection logs the refusal of the policy: a call's as a warning, a
// preflight's at debug level under a message of its own. A preflight is no
// call, and one overview of tell_me_my_rights asks the policies about every
// tool the caller may use, so its refusals as warnings would bury the
// refusals of calls.
func (g *Gate) logRejection(policy string, gctx GateContext, err error) {
	attrs := []any{
		"policy", policy,
		"tool", gctx.Tool,
		"user", gctx.User.UserID,
		"error", err,
	}
	if gctx.Preflight {
		g.logger.Debug(msgPolicyRejectedPreflight, attrs...)
		return
	}
	g.logger.Warn(msgPolicyRejectedRequest, attrs...)
}

// scriptName is the name goja's RunString gives the script it runs; policies
// are compiled under it, so that errors and stack traces read as they did
// when each evaluation compiled the source itself.
const scriptName = ""

// compilePolicy compiles the source of a policy as RunString would, into a
// program that runtimes share. It returns a nil program with shared false
// when the policy has a tagged template: goja builds the strings array of
// such a template on memory of the program, so that Object.freeze in one
// runtime writes what another reads. Such a policy is compiled for every
// evaluation, as are policies that do not compile (err), which refuse every
// call they run for.
func compilePolicy(src string) (program *goja.Program, shared bool, err error) {
	parsed, err := goja.Parse(scriptName, src)
	if err != nil {
		return nil, false, err
	}
	tagged := hasTaggedTemplate(parsed)
	// Compiled also when it is not kept, so that an error the compiler
	// finds is reported as one.
	program, err = goja.CompileAST(parsed, false)
	if err != nil {
		return nil, false, err
	}
	if tagged {
		return nil, false, nil
	}
	return program, true, nil
}

var (
	templateLiteralType = reflect.TypeFor[*jsast.TemplateLiteral]()
	sourceFileType      = reflect.TypeFor[*file.File]()
)

// hasTaggedTemplate reports whether a tagged template appears anywhere in
// the program. It walks every node by reflection rather than by a list of
// node types, so that no kind of node can hide one.
func hasTaggedTemplate(program *jsast.Program) bool {
	type visit struct {
		ptr uintptr
		typ reflect.Type
	}
	seen := map[visit]bool{}
	var walk func(v reflect.Value) bool
	walk = func(v reflect.Value) bool {
		switch v.Kind() {
		case reflect.Pointer:
			if v.IsNil() || v.Type() == sourceFileType {
				return false
			}
			if v.Type() == templateLiteralType && !v.Elem().FieldByName("Tag").IsNil() {
				return true
			}
			key := visit{v.Pointer(), v.Type()}
			if seen[key] {
				return false
			}
			seen[key] = true
			return walk(v.Elem())
		case reflect.Interface:
			return !v.IsNil() && walk(v.Elem())
		case reflect.Struct:
			for i := range v.NumField() {
				if walk(v.Field(i)) {
					return true
				}
			}
		case reflect.Slice, reflect.Array:
			for i := range v.Len() {
				if walk(v.Index(i)) {
					return true
				}
			}
		case reflect.Map:
			for it := v.MapRange(); it.Next(); {
				if walk(it.Value()) {
					return true
				}
			}
		default:
			// Scalars, strings and functions hold no nodes.
		}
		return false
	}
	return walk(reflect.ValueOf(program))
}

// gatePolicyTimeout is the maximum time a gate policy may run before being interrupted.
const gatePolicyTimeout = 5 * time.Second

// maxJSCallStackDepth bounds the policy goja runtime call stack so unbounded
// JS recursion throws a catchable RangeError rather than growing the runtime
// stack toward an out-of-memory condition.
const maxJSCallStackDepth = 2000

func (g *Gate) evalPolicy(p policy, gctx GateContext) ([]audit.PolicyModification, error) {
	vm := goja.New()
	// Cap JS call-stack depth so unbounded recursion throws a catchable
	// RangeError instead of growing the runtime stack toward an OOM.
	vm.SetMaxCallStackSize(maxJSCallStackDepth)

	// Defense-in-depth: lock down the runtime even though policies are from trusted files
	composite.LockdownRuntime(vm)

	// Marshal the context to a JS-friendly object
	ctxJSON, err := json.Marshal(gctx)
	if err != nil {
		return nil, fmt.Errorf("marshal gate context: %w", err)
	}
	release, err := g.roomFor(ctxJSON, gctx.User)
	if err != nil {
		return nil, err
	}
	defer release()

	var ctxObj map[string]any
	if err := json.Unmarshal(ctxJSON, &ctxObj); err != nil {
		return nil, fmt.Errorf("unmarshal gate context: %w", err)
	}
	// A caller without kits has an empty array, not null, so that policies
	// can call ctx.kits.indexOf(...) without a guard.
	if ctxObj["kits"] == nil {
		ctxObj["kits"] = []any{}
	}

	// Snapshot before policy run. We capture the exact JSON the policy will
	// see for params (pre-phase) and response.content (post-phase) so we
	// can diff against the post-run state and emit an audit modification
	// only if the policy actually changed something.
	beforeParams, err := marshalForDiff(ctxObj["params"])
	if err != nil {
		return nil, fmt.Errorf("snapshot params before %s: %w", p.name, err)
	}
	beforeResponseContent, err := snapshotResponseContent(ctxObj)
	if err != nil {
		return nil, fmt.Errorf("snapshot response.content before %s: %w", p.name, err)
	}

	// Add rate limit check function
	userID := gctx.User.UserID
	ctxObj["rateLimitExceeded"] = func(call goja.FunctionCall) goja.Value {
		limit := 100
		if len(call.Arguments) > 0 {
			if v, ok := call.Arguments[0].Export().(int64); ok {
				limit = int(v)
			}
		}
		return vm.ToValue(g.rateLimiter.Check(userID, limit))
	}

	if err := vm.Set("ctx", nativeValue(vm, ctxObj)); err != nil {
		return nil, fmt.Errorf("set ctx: %w", err)
	}

	// Set up timeout to prevent infinite loops in policies
	ctx, cancel := context.WithTimeout(context.Background(), gatePolicyTimeout)
	defer cancel()
	go func() {
		<-ctx.Done()
		if ctx.Err() == context.DeadlineExceeded {
			vm.Interrupt(fmt.Errorf("gate policy %s: execution timeout exceeded", p.name))
		}
	}()

	// A policy without a program is compiled here: one that does not
	// compile refuses the call with its SyntaxError, as it always did, and
	// one whose program cannot be shared runs from a program of its own.
	if p.program != nil {
		_, err = vm.RunProgram(p.program)
	} else {
		_, err = vm.RunString(p.source)
	}
	if err != nil {
		var jsErr *goja.Exception
		if errors.As(err, &jsErr) {
			return nil, fmt.Errorf("%s", jsErr.Value().String())
		}
		return nil, err
	}

	// Read back the post-run state. Policies can mutate ctx.response.content
	// (mask PII, filter fields) or, by extension, ctx.params. Both targets
	// are checked for changes against the pre-run snapshots.
	exported, err := exportCtx(vm)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		// The runtime is not interrupted in code of its own.
		return nil, fmt.Errorf("gate policy %s: execution timeout exceeded", p.name)
	}
	afterParams, err := marshalForDiff(exported["params"])
	if err != nil {
		return nil, fmt.Errorf("snapshot params after %s: %w", p.name, err)
	}
	afterResponseContent, err := snapshotResponseContent(exported)
	if err != nil {
		return nil, fmt.Errorf("snapshot response.content after %s: %w", p.name, err)
	}

	// Propagate response-content mutations back to the live GateContext so
	// downstream evaluators and the executor observe the masked/filtered
	// content.
	if gctx.Response != nil {
		content, err := contentAfter(exported)
		if err != nil {
			return nil, err
		}
		if bytes.Equal(beforeResponseContent, afterResponseContent) {
			content, err = contentAfter(ctxObj)
		} else {
			err = decodeChanged(afterResponseContent, &content)
			// A block that was deleted leaves a hole, which is null in JSON.
			if err == nil && slices.Contains(content, nil) {
				content = slices.DeleteFunc(content, func(block any) bool { return block == nil })
				afterResponseContent, err = marshalForDiff(content)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("read response.content after %s: %w", p.name, err)
		}
		if content == nil {
			content = []any{}
		}
		gctx.Response.Content = content
	}

	// Propagate params mutations back to the live params map in pre-phase
	// so the executor's req.Params reflects the change before the backend
	// call. ctxObj is a deep JSON copy of the params, so any mutation the
	// policy performs lives only on the copy until we explicitly merge it
	// back. We update in place (delete + insert) because gctx is passed by
	// value — replacing gctx.Params with a new map would not be visible to
	// the caller. Post-phase mutations of params are intentionally ignored:
	// the backend has already run, so changes would only mislead the audit.
	if gctx.Phase == PhasePre && gctx.Params != nil {
		newParams, ok := exported["params"].(map[string]any)
		if !ok {
			return nil, errors.New("ctx.params is no object")
		}
		clear(newParams)
		if err := decodeChanged(afterParams, &newParams); err != nil {
			return nil, fmt.Errorf("read params after %s: %w", p.name, err)
		}
		for k := range gctx.Params {
			delete(gctx.Params, k)
		}
		for k, v := range newParams {
			gctx.Params[k] = v
		}
	}

	var mods []audit.PolicyModification
	// Params modifications are only persisted in pre-phase (see the
	// writeback above). In post-phase the backend has already executed, so
	// recording a params diff would be pure noise — the change has no
	// effect. The audit must reflect what actually happened, not what the
	// policy attempted on a discarded copy.
	if gctx.Phase == PhasePre && !bytes.Equal(beforeParams, afterParams) {
		mods = append(mods, audit.PolicyModification{
			Policy: p.name,
			Phase:  string(gctx.Phase),
			Target: audit.ModificationTargetParams,
			Before: append(json.RawMessage(nil), beforeParams...),
			After:  append(json.RawMessage(nil), afterParams...),
		})
	}
	if !bytes.Equal(beforeResponseContent, afterResponseContent) {
		mods = append(mods, audit.PolicyModification{
			Policy: p.name,
			Phase:  string(gctx.Phase),
			Target: audit.ModificationTargetResponseContent,
			Before: append(json.RawMessage(nil), beforeResponseContent...),
			After:  append(json.RawMessage(nil), afterResponseContent...),
		})
	}

	return mods, nil
}

// A policy gets ctx as objects of its runtime, which take many times the
// memory of their JSON. These are estimates of what a run takes at its peak:
// for a list or an object, and for each comma and colon in it.
const (
	ctxContainerBytes = 1000
	ctxMemberBytes    = 250
)

const (
	// maxCtxBytes is what the ctx of one policy run may take by that
	// estimate, and all runs of one user at a time. All runs together may
	// take twice as much; a further one waits.
	maxCtxBytes = 128 << 20
	// freeCtxBytes is the estimate up to which a run does not count.
	freeCtxBytes = 1 << 20
)

// roomFor waits for the memory that a policy run with ctxJSON takes, and
// returns the function that gives it back. It refuses the call when that is
// more than a run may take: skipping the policy is no choice.
func (g *Gate) roomFor(ctxJSON []byte, user userctx.UserContext) (release func(), err error) {
	containers, members := jsonsize.Count(ctxJSON)
	size := int64(containers)*ctxContainerBytes + int64(members)*ctxMemberBytes
	if size <= freeCtxBytes {
		return func() {}, nil
	}
	if size > maxCtxBytes {
		return nil, fmt.Errorf("the call has too many values for a policy to look at: %d lists and objects with %d members, about %d MB of memory, and at most %d MB are allowed", containers, members, size>>20, maxCtxBytes>>20)
	}
	ctx, cancel := context.WithTimeout(userctx.WithUserContext(context.Background(), &user), gatePolicyTimeout)
	defer cancel()
	release, err = g.room.Acquire(ctx, size)
	if err != nil {
		return nil, fmt.Errorf("other large calls left no room to look at this one: %w", err)
	}
	return release, nil
}

// decodeChanged decodes what a policy left, as JSON. A number becomes a
// float64, as in the arguments of every call. One that cannot, such as a
// BigInt beyond 2^53, is an error: the call would go out with another number.
func decodeChanged(data []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(into); err != nil {
		return err
	}
	switch into := into.(type) {
	case *map[string]any:
		_, err := floatNumbers(*into)
		return err
	case *[]any:
		_, err := floatNumbers(*into)
		return err
	default:
		return fmt.Errorf("cannot decode into %T", into)
	}
}

// floatNumbers replaces each json.Number in v by its float64, in place.
func floatNumbers(v any) (any, error) {
	var err error
	switch v := v.(type) {
	case map[string]any:
		for key, elem := range v {
			if v[key], err = floatNumbers(elem); err != nil {
				return nil, err
			}
		}
	case []any:
		for i, elem := range v {
			if v[i], err = floatNumbers(elem); err != nil {
				return nil, err
			}
		}
	case json.Number:
		f, err := v.Float64()
		if err != nil {
			return nil, err
		}
		if !isExactly(f, v.String()) {
			return nil, fmt.Errorf("the number %s is not exact; use a string", v)
		}
		return f, nil
	}
	return v, nil
}

// isExactly reports whether f is the number that text, a JSON number of the
// runtime, stands for: the shortest text of a float, or a BigInt with all of
// its digits.
func isExactly(f float64, text string) bool {
	if again, err := json.Marshal(f); err == nil && string(again) == text {
		return true
	}
	whole, ok := new(big.Int).SetString(text, 10)
	if !ok {
		return false
	}
	exact, _ := big.NewFloat(f).Int(nil)
	return exact.Cmp(whole) == 0
}

// exportCtx returns the post-run ctx object as a map, or an empty map when
// the policy somehow removed or replaced ctx with a non-object value (which
// our lockdown should prevent, but we still degrade gracefully).
func exportCtx(vm *goja.Runtime) (exported map[string]any, err error) {
	// Reading an object can run code of the policy, such as a getter. Try
	// returns what it throws and lets through what ends the runtime.
	defer func() {
		if x := recover(); x != nil {
			exported, err = nil, fmt.Errorf("read ctx: %v", x)
		}
	}()
	if thrown := vm.Try(func() {
		if val := vm.Get("ctx"); val != nil {
			exported, _ = val.Export().(map[string]any)
		}
	}); thrown != nil {
		return nil, fmt.Errorf("read ctx: %w", thrown)
	}
	if exported == nil {
		exported = map[string]any{}
	}
	return exported, nil
}

// nativeValue returns decoded JSON as objects and arrays of the runtime.
// goja would wrap Go maps and slices as they are, and a wrapped slice that a
// policy makes longer, as push does, moves to a new array: what the policy
// does with it from then on would not show in the object it is part of.
func nativeValue(vm *goja.Runtime, v any) goja.Value {
	switch v := v.(type) {
	case map[string]any:
		obj := vm.NewObject()
		for _, key := range slices.SortedFunc(maps.Keys(v), byProperty) {
			// Defined, not set: "__proto__" is a key like any other here.
			_ = obj.DefineDataProperty(key, nativeValue(vm, v[key]), goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_TRUE)
		}
		return obj
	case []any:
		items := make([]any, len(v))
		for i, item := range v {
			items[i] = nativeValue(vm, item)
		}
		return vm.NewArray(items...)
	default:
		return vm.ToValue(v)
	}
}

// byProperty is the order JavaScript has for the properties of an object:
// first those that are indexes, as numbers, then the others, here as text.
// The runtime brings them into it when it lists them, which takes time
// quadratic to the number of indexes that are out of place.
func byProperty(a, b string) int {
	i, aIndex := propertyIndex(a)
	j, bIndex := propertyIndex(b)
	switch {
	case aIndex && bIndex:
		return cmp.Compare(i, j)
	case aIndex:
		return -1
	case bIndex:
		return 1
	default:
		return cmp.Compare(a, b)
	}
}

// propertyIndex returns the index a property name is, such as "0" or "17",
// but not "01".
func propertyIndex(name string) (index uint64, ok bool) {
	if name == "" || name[0] < '0' || name[0] > '9' {
		return 0, false
	}
	index, err := strconv.ParseUint(name, 10, 32)
	return index, err == nil && index < math.MaxUint32 && (len(name) == 1 || name[0] != '0')
}

// contentAfter returns ctx.response.content as a policy left it. One that sets
// it, or ctx.response, to null or deletes it withholds the result. Any other
// value that is no list of content blocks is an error, which refuses the
// call: the policy meant the caller to see something else than the result.
func contentAfter(exported map[string]any) ([]any, error) {
	resp, ok := exported["response"].(map[string]any)
	if !ok && exported["response"] != nil {
		return nil, errors.New("ctx.response is no object")
	}
	content, ok := resp["content"].([]any)
	if !ok && resp["content"] != nil {
		return nil, errors.New("ctx.response.content is no array")
	}
	return content, nil
}

// snapshotResponseContent returns the JSON encoding of ctx.response.content
// for diffing. A missing or non-array content slot collapses to JSON null,
// so policies that leave it untouched produce byte-equal snapshots.
func snapshotResponseContent(ctxObj map[string]any) ([]byte, error) {
	resp, ok := ctxObj["response"].(map[string]any)
	if !ok {
		return marshalForDiff(nil)
	}
	return marshalForDiff(resp["content"])
}

// marshalForDiff JSON-encodes v for byte-equality diffing. nil collapses to
// the JSON literal null so an absent and a present-but-nil value compare
// equal — matching how the policy sees them.
func marshalForDiff(v any) ([]byte, error) {
	if v == nil {
		return []byte("null"), nil
	}
	return json.Marshal(v)
}
