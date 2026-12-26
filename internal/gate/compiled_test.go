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

package gate

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
	"github.com/dop251/goja"
)

// Policies of the tests of compiled policies, loaded next to the shipped
// examples.
const (
	policyFileStrip   = "zz-strip.js"
	policyFileState   = "zz-state.js"
	policyFilePollute = "zz-pollute.js"
	policyFileChecked = "zz-polluted.js" // runs after zz-pollute.js
	policyFileCtor    = "zz-regexp-ctor.js"
	policyFileType    = "zz-type-error.js"
	policyFileEscape  = "zz-escape.js"
	policyFileBroken  = "broken.js"
)

// compiledTestPolicies are policies whose verdicts and changes depend on the
// context, on regular expressions (literals with state, built at run time),
// on errors of the script and on what an earlier evaluation or policy could
// leave behind in a runtime.
var compiledTestPolicies = map[string]string{
	policyFileStrip: `// toolmesh: enforce-with-kit
var trailer = /^.*(?:Co-Authored-By|Generated with).*$/;
if (ctx.phase === "pre" && ctx.params && typeof ctx.params.body === "string") {
  var lines = ctx.params.body.split(/\r?\n/);
  while (lines.length > 0 && trailer.test(lines[lines.length - 1])) { lines.pop(); }
  ctx.params.body = lines.join("\n");
}
if (ctx.phase === "post" && ctx.response && ctx.response.content) {
  for (var i = 0; i < ctx.response.content.length; i++) {
    var c = ctx.response.content[i];
    if (c.type === "text") { c.text = c.text.replace(/[a-z]+@example\.(?:com|org)/gi, "[MAIL]"); }
  }
}`,
	// A runtime is never used twice: a global of an earlier evaluation
	// would be visible here.
	policyFileState: `if (typeof seen !== "undefined") { throw "state of an earlier evaluation leaked: " + seen; }
var seen = ctx.tool;`,
	policyFilePollute: `Object.prototype.zzPolluted = ctx.tool;
Array.prototype.zzPolluted = ctx.tool;`,
	policyFileChecked: `if (({}).zzPolluted !== undefined || [].zzPolluted !== undefined) { throw "prototype polluted by another policy"; }`,
	policyFileCtor: `var forbidden = new RegExp("^(?:" + ["db", "runpod"].join("|") + ")_(?:delete|create)", "i");
if (ctx.phase === "pre" && forbidden.test(ctx.tool) && !ctx.kitCovered) { throw new Error("tool " + ctx.tool + " needs a kit"); }`,
	policyFileType: `// toolmesh: enforce-with-kit
if (ctx.phase === "pre" && !ctx.preflight && ctx.toolAccess === "read") { ctx.params.missing.value = 1; }`,
	policyFileEscape: `var reached = false;
try { reached = (function(){}).constructor("return true")() === true; } catch (e) {}
try { reached = reached || [].constructor.constructor("return true")() === true; } catch (e) {}
if (reached) { throw "constructor chain reached"; }`,
}

// allExamples keeps every shipped example policy.
func allExamples(string) bool { return true }

// compiledTestGate loads the shipped example policies that keep accepts and
// the given ones.
func compiledTestGate(t testing.TB, extra map[string]string, keep func(example string) bool, logger *slog.Logger) *Gate {
	t.Helper()
	dir := t.TempDir()
	entries, err := os.ReadDir(examplePoliciesDir)
	if err != nil {
		t.Fatalf("read examples: %v", err)
	}
	policies := maps.Clone(extra)
	if policies == nil {
		policies = map[string]string{}
	}
	for _, e := range entries {
		if filepath.Ext(e.Name()) != ".js" || !keep(e.Name()) {
			continue
		}
		src, err := os.ReadFile(filepath.Join(examplePoliciesDir, e.Name())) //nolint:gosec // G304: fixed directory inside the repository
		if err != nil {
			t.Fatalf("read example %s: %v", e.Name(), err)
		}
		policies[e.Name()] = string(src)
	}
	for name, src := range policies {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(src), 0o600); err != nil { //nolint:gosec // G703: test helper with controlled path
			t.Fatalf("write policy %s: %v", name, err)
		}
	}
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return g
}

// sourceGate is g as every evaluation compiled each policy before policies
// were compiled at load: the same policies without their programs, and a
// rate limiter of its own.
func sourceGate(g *Gate) *Gate {
	ref := &Gate{policies: slices.Clone(g.policies), rateLimiter: NewRateLimiter(), room: g.room, logger: g.logger}
	for i := range ref.policies {
		ref.policies[i].program = nil
	}
	return ref
}

// compiledTestContext returns the i-th context of a fixed sequence that
// varies caller, tool, access class, kits, phase, parameters and response.
// Each call returns a context of its own, so that two gates can be given
// the same one.
func compiledTestContext(i int) GateContext {
	rng := rand.New(rand.NewPCG(uint64(i), 0x5eed)) //nolint:gosec // G404: a fixed test sequence, no secret
	users := []userctx.UserContext{
		{UserID: "u1", CompanyID: "c1", Plan: "pro", Roles: []string{prodAccessAdmin}, Authenticated: true, CallerID: "agent", CallerClass: prodClassStandard},
		{UserID: "u2", Plan: "free", Authenticated: true, CallerID: "ci-runner", CallerClass: prodClassTrusted},
		{UserID: "u3", Authenticated: true, CallerClass: prodClassRestricted},
		{UserID: testUserAnonymous, CallerClass: testCallerUntrust},
		{UserID: "u5", Authenticated: true},
	}
	tools := []string{"github_create_pull", "github_list_repos", testToolShelly, testToolDeleteUser, "runpod_create_pod",
		"runpod_list_pods", "cancellus_send_mail", "gitlab_merge_merge_request", "graylog_delete_stream", "memorizer_memorize"}
	access := []string{prodAccessRead, prodAccessWrite, prodAccessAdmin, prodAccessDangerous, "send", prodAccessNone}
	kits := [][]string{{}, {"ops-admin"}, {"ops-admin", "mail-send"}}
	params := []func() map[string]any{
		func() map[string]any { return nil },
		func() map[string]any { return map[string]any{} },
		func() map[string]any {
			return map[string]any{"body": "Fix the parser\n\nCo-Authored-By: Someone <someone@example.com>\n"}
		},
		func() map[string]any { return map[string]any{"force": true, "id": float64(62), "branch": "main"} },
		func() map[string]any {
			return map[string]any{"email": "jane@example.org", "missing": map[string]any{"value": float64(0)}}
		},
	}
	c := GateContext{
		User:       users[rng.IntN(len(users))],
		Tool:       tools[rng.IntN(len(tools))],
		ToolAccess: access[rng.IntN(len(access))],
		Params:     params[rng.IntN(len(params))](),
		Kits:       slices.Clone(kits[rng.IntN(len(kits))]),
		Phase:      PhasePre,
	}
	c.User.Roles = slices.Clone(c.User.Roles)
	c.KitCovered = len(c.Kits) > 0 && rng.IntN(2) == 0
	if rng.IntN(3) == 0 {
		c.Phase = PhasePost
		c.Response = &backend.ToolResult{Content: []any{map[string]any{
			testContentKeyType: testContentText,
			testContentText:    "Contact jane@example.org or +1 202 555 0143, card 4111 1111 1111 1111, host 192.0.2.7, key " + "AKIA" + "IOSFODNN7EXAMPLE",
		}}}
	} else {
		c.Preflight = rng.IntN(2) == 0
	}
	return c
}

// evalSnapshot evaluates c and renders the outcome, the result and what the
// policies left of the parameters and the response, as JSON.
func evalSnapshot(t testing.TB, g *Gate, c GateContext) string {
	t.Helper()
	res, err := g.Evaluate(c)
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	var content []any
	if c.Response != nil {
		content = c.Response.Content
	}
	out, err := json.Marshal(map[string]any{"result": res, "params": c.Params, "content": content})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(out)
}

// TestGate_CompiledPoliciesMatchSource: policies compiled once at load give
// the same verdicts, reasons, skipped policies, changes and audit records as
// compiling each policy for every evaluation did, across callers, tools,
// access classes, kits, phases, parameters and responses.
func TestGate_CompiledPoliciesMatchSource(t *testing.T) {
	g := compiledTestGate(t, compiledTestPolicies, allExamples, slog.New(slog.NewTextHandler(io.Discard, nil)))
	for _, p := range g.policies {
		if p.program == nil {
			t.Fatalf("policy %s was not compiled at load", p.name)
		}
	}
	ref := sourceGate(g)

	verdicts := map[bool]int{}
	refusedBy := map[string]bool{}
	for i := range 160 {
		got := evalSnapshot(t, g, compiledTestContext(i))
		want := evalSnapshot(t, ref, compiledTestContext(i))
		if got != want {
			t.Fatalf("context %d (%+v):\ncompiled %s\nsource   %s", i, compiledTestContext(i), got, want)
		}
		var snap struct {
			Result EvalResult `json:"result"`
		}
		if err := json.Unmarshal([]byte(got), &snap); err != nil {
			t.Fatal(err)
		}
		verdicts[snap.Result.Allowed]++
		refusedBy[snap.Result.Policy] = true
	}
	// The sequence has to reach both verdicts and the policies that refuse,
	// or the comparison proves little.
	if verdicts[true] == 0 || verdicts[false] == 0 {
		t.Errorf("verdicts = %v, want both", verdicts)
	}
	for _, name := range []string{policyFileCtor, policyFileType, "default.js"} {
		if !refusedBy[name] {
			t.Errorf("no context was refused by %s (refused by %v)", name, refusedBy)
		}
	}
	for _, name := range []string{policyFileState, policyFileChecked, policyFileEscape} {
		if refusedBy[name] {
			t.Errorf("%s refused a call: a runtime carried state, or the lockdown did not apply", name)
		}
	}
}

// TestGate_PolicyThatDoesNotCompile: a policy with a syntax error is loaded
// without a program, logged at load, and refuses every call with the
// SyntaxError, as it did when each evaluation compiled it.
func TestGate_PolicyThatDoesNotCompile(t *testing.T) {
	var logs bytes.Buffer
	dir := t.TempDir()
	writePolicy(t, dir, policyFileBroken, `if (ctx.phase === "pre" { throw "never"; }`)
	writePolicy(t, dir, policyFileStrip, compiledTestPolicies[policyFileStrip])
	g, err := New(dir, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if g.policies[0].name != policyFileBroken || g.policies[0].program != nil || g.policies[1].program == nil {
		t.Fatalf("programs: %s=%v %s=%v, want only the second", g.policies[0].name, g.policies[0].program != nil, g.policies[1].name, g.policies[1].program != nil)
	}
	if !strings.Contains(logs.String(), "level=ERROR") || !strings.Contains(logs.String(), policyFileBroken) {
		t.Errorf("load log = %q, want an error naming %s", logs.String(), policyFileBroken)
	}
	ref := sourceGate(g)
	for i := range 20 {
		got, want := evalSnapshot(t, g, compiledTestContext(i)), evalSnapshot(t, ref, compiledTestContext(i))
		if got != want {
			t.Fatalf("context %d:\ncompiled %s\nsource   %s", i, got, want)
		}
		if c := compiledTestContext(i); c.KitCovered && c.Phase == PhasePre {
			continue // the policy yields to the kit
		}
		res, err := g.Evaluate(compiledTestContext(i))
		if err != nil || res.Allowed || res.Policy != policyFileBroken || !strings.HasPrefix(res.Reason, "policy "+policyFileBroken+": SyntaxError") {
			t.Errorf("context %d = %+v, %v; want a refusal by %s with the SyntaxError", i, res, err, policyFileBroken)
		}
	}
}

// TestGate_CompiledPoliciesConcurrent: one gate evaluates from many
// goroutines at once, as concurrent calls do, and each evaluation gives the
// verdict and changes it gives alone: the compiled programs are shared, the
// runtimes and the regular expressions' state are not. Run with -race.
// Of the examples it loads pii_protection.js, whose global regular
// expression literals keep state between matches; role_field_filter.js,
// which compiles regular expressions at run time, would only make the test
// slow enough under -race to reach the policy timeout.
func TestGate_CompiledPoliciesConcurrent(t *testing.T) {
	pii := func(name string) bool { return name == "pii_protection.js" }
	g := compiledTestGate(t, compiledTestPolicies, pii, slog.New(slog.NewTextHandler(io.Discard, nil)))
	const contexts, workers = 40, 8
	// Preflight contexts only: they leave the rate limiter alone, so that
	// the order of the evaluations cannot change a verdict.
	var idx []int
	for i := 0; len(idx) < contexts; i++ {
		if c := compiledTestContext(i); c.Preflight || c.Phase == PhasePost {
			idx = append(idx, i)
		}
	}
	want := make(map[int]string, contexts)
	for _, i := range idx {
		c := compiledTestContext(i)
		c.Preflight = true
		want[i] = evalSnapshot(t, g, c)
	}
	var wg sync.WaitGroup
	errs := make(chan string, workers*contexts)
	for w := range workers {
		wg.Go(func() {
			for k := range idx {
				i := idx[(k+w*5)%len(idx)]
				c := compiledTestContext(i)
				c.Preflight = true
				res, err := g.Evaluate(c)
				if err != nil {
					errs <- err.Error()
					continue
				}
				var content []any
				if c.Response != nil {
					content = c.Response.Content
				}
				out, _ := json.Marshal(map[string]any{"result": res, "params": c.Params, "content": content})
				if string(out) != want[i] {
					errs <- fmt.Sprintf("context %d: %s != %s", i, out, want[i])
				}
			}
		})
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Error(e)
	}
}

// BenchmarkGate_EvaluatePre measures one pre-execution evaluation of the
// shipped example policies, the cost a call and every tool of a
// tell_me_my_rights answer pay.
func BenchmarkGate_EvaluatePre(b *testing.B) {
	g := compiledTestGate(b, nil, allExamples, slog.New(slog.NewTextHandler(io.Discard, nil)))
	user := userctx.UserContext{UserID: "u1", Authenticated: true, CallerClass: prodClassStandard}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := g.Evaluate(GateContext{User: user, Tool: "github_list_repos", ToolAccess: prodAccessRead, Params: map[string]any{}, Kits: []string{}, Phase: PhasePre, Preflight: true}); err != nil {
			b.Fatal(err)
		}
	}
}

// TestHasTaggedTemplate: a tagged template is found wherever it stands; an
// untagged one, and a backtick in a string, a comment or a regular
// expression, is no tagged template.
func TestHasTaggedTemplate(t *testing.T) {
	tests := []struct {
		src  string
		want bool
	}{
		{"var s = String.raw`a`;", true},
		{"function f() { return [1].map(function (x) { return tag`${x}`; }); }", true},
		{"var g = (a = t`d`) => a;", true},
		{"class C { m() { return x.y`z`; } }", true},
		{"if (ctx.tool) { var o = {k: [f()`a``b`]}; }", true},
		{"try { throw 1; } catch (e) { var m = id /* c */ `x`; }", true},
		{"var s = `plain ${ctx.tool}`;", false},
		{"var s = \"tag`x`\"; // tag`y`\nvar r = /tag`z`/;", false},
		{"", false},
	}
	for _, tc := range tests {
		parsed, err := goja.Parse(scriptName, tc.src)
		if err != nil {
			t.Fatalf("parse %q: %v", tc.src, err)
		}
		if got := hasTaggedTemplate(parsed); got != tc.want {
			t.Errorf("hasTaggedTemplate(%q) = %v, want %v", tc.src, got, tc.want)
		}
	}
}

// TestGate_TaggedTemplatePolicyNotShared: goja builds the strings array of
// a tagged template on memory of the program, so a policy with one gets no
// shared program, is named at load, and still decides as written.
func TestGate_TaggedTemplatePolicyNotShared(t *testing.T) {
	var logs bytes.Buffer
	dir := t.TempDir()
	writePolicy(t, dir, "tagged.js", "var parts = Object.freeze(String.raw`a${ctx.tool}b`.split(\"\"));\n"+
		`if (ctx.tool === "`+testToolDeleteUser+`") { throw "refused " + parts.length; }`)
	writePolicy(t, dir, policyFileStrip, compiledTestPolicies[policyFileStrip])
	g, err := New(dir, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if g.policies[0].name != "tagged.js" || g.policies[0].program != nil || g.policies[1].program == nil {
		t.Fatalf("programs: %s=%v %s=%v, want only the second", g.policies[0].name, g.policies[0].program != nil, g.policies[1].name, g.policies[1].program != nil)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "tagged template") {
		t.Errorf("load log = %q, want a warning about the tagged template", logs.String())
	}
	user := userctx.UserContext{UserID: "u1", Authenticated: true}
	res, err := g.Evaluate(GateContext{User: user, Tool: testToolDeleteUser, Params: map[string]any{}, Kits: []string{}, Phase: PhasePre})
	if err != nil || res.Allowed || res.Reason != "policy tagged.js: refused "+strconv.Itoa(len("a"+testToolDeleteUser+"b")) {
		t.Errorf("%s = %+v, %v; want refused by tagged.js", testToolDeleteUser, res, err)
	}
	if res, err := g.Evaluate(GateContext{User: user, Tool: testToolName, Params: map[string]any{}, Kits: []string{}, Phase: PhasePre}); err != nil || !res.Allowed {
		t.Errorf("%s = %+v, %v; want allowed", testToolName, res, err)
	}
}

// TestCompilePolicy_TaggedTemplateWithCompileError: a policy with a tagged
// template and an error only the compiler finds is reported as a policy that
// does not compile, not as one compiled per evaluation.
func TestCompilePolicy_TaggedTemplateWithCompileError(t *testing.T) {
	program, shared, err := compilePolicy("var s = String.raw`x`;\nlet a; let a;")
	if err == nil || program != nil || shared {
		t.Errorf("compilePolicy = %v, %v, %v; want the compiler's error", program != nil, shared, err)
	}
	program, shared, err = compilePolicy("var s = String.raw`x`;")
	if err != nil || program != nil || shared {
		t.Errorf("compilePolicy = %v, %v, %v; want no shared program and no error", program != nil, shared, err)
	}
}
