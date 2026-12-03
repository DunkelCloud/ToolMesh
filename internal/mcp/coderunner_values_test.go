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
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
	"github.com/DunkelCloud/ToolMesh/internal/tsdef"
	"github.com/dop251/goja"
)

// Fixture names of the argument value tests: a REST backend with a tool
// that takes a string in the query and one that takes an array in the body.
const (
	avBackend = "valuesvc"
	avLookup  = "valuesvc_lookup"
	avStore   = "valuesvc_store"
	avTerm    = "term"
	avCodes   = "codes"
	avAfter   = "after-refusal"
	avInQuery = "query"

	// avNoObject is the refusal of a first argument that is no object.
	avNoObject = "argument is not a plain object; pass the parameters as one object"

	avSpecURL  = "https://dadl.ai/spec/dadl-spec-v0.2.md"
	avTypeREST = "rest"
)

// refusedAsWrapperEscape reports whether execute_code refused a script
// before it ran because the script closes the function it is wrapped in.
// Where a static check does that, the paths outside the wrapper cannot be
// reached, so a test of those paths holds either way.
func refusedAsWrapperEscape(t *testing.T, res *backend.ToolResult, err error) bool {
	t.Helper()
	return err == nil && res != nil && res.IsError &&
		strings.Contains(ecResultText(t, res), "closes the function it runs in")
}

// avPolicy refuses a value of codes that is not a list, the form the
// argument is declared with.
const avPolicy = `if (ctx.phase === "pre" && ctx.tool === "valuesvc_store" && !Array.isArray(ctx.params.codes)) {
	throw "codes must be a list";
}`

// avScript makes the call under test, catches what it throws, then makes
// one call that is fine and returns the message it caught.
const avScript = `let refused = "";
try { await %s; } catch (e) { refused = String(e && e.message !== undefined ? e.message : e); }
await toolmesh.valuesvc_lookup({term: "after-refusal"});
return refused;`

// avFixture is a code runner over the pipeline with a REST backend and the
// SQLite audit store, and the requests the API received.
type avFixture struct {
	ctx    context.Context
	runner *CodeRunner
	store  *audit.SQLiteStore

	mu   sync.Mutex
	sent []string
}

func newAVFixture(t *testing.T, withPolicy bool) *avFixture {
	t.Helper()
	f := &avFixture{ctx: testCtx()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		line := r.Method + " " + r.URL.Path
		if r.URL.RawQuery != "" {
			line += "?" + r.URL.RawQuery
		}
		if b := strings.TrimSpace(string(body)); b != "" {
			line += " " + b
		}
		f.mu.Lock()
		f.sent = append(f.sent, line)
		f.mu.Unlock()
		w.Header().Set(ecHeaderCT, ecContentJSON)
		_, _ = w.Write([]byte(`{"stored":true}`))
	}))
	t.Cleanup(srv.Close)

	spec := &dadl.Spec{
		Spec: avSpecURL,
		Backend: dadl.BackendDef{
			Name: avBackend, Type: avTypeREST, BaseURL: srv.URL,
			Tools: map[string]dadl.ToolDef{
				"lookup": {Method: http.MethodGet, Path: "/lookup", Params: map[string]dadl.ParamDef{
					avTerm: {Type: ecTypeString, In: avInQuery, Required: true},
				}},
				"store": {Method: http.MethodPost, Path: "/store", Params: map[string]dadl.ParamDef{
					avCodes: {Type: jsonTypeArray, In: "body", Required: true},
				}},
			},
		},
	}
	logger := handlerTestLogger()
	adapter, err := backend.NewRESTAdapter(spec, nil, logger, backend.RESTAdapterOptions{AllowPrivateURL: true, Unbound: true})
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}
	cb := backend.NewCompositeBackend(map[string]backend.ToolBackend{avBackend: adapter})

	policies := t.TempDir()
	if withPolicy {
		if err := os.WriteFile(filepath.Join(policies, "values.js"), []byte(avPolicy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g, err := gate.New(policies, logger)
	if err != nil {
		t.Fatalf("gate.New: %v", err)
	}
	f.store, err = audit.NewSQLiteStore(t.TempDir(), 90)
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	t.Cleanup(func() { _ = f.store.Close() })

	exec := executor.New(nil, nil, cb, gate.NewPipeline([]gate.Evaluator{g}), f.store, 10*time.Second, logger, nil, nil)
	f.runner = NewHandler(exec, cb, nil, "", nil, logger, false).codeRunner
	return f
}

// requests returns the requests the API received, as "METHOD path?query body".
func (f *avFixture) requests() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sent)
}

// audited returns the audit entries as "tool params status", oldest first.
func (f *avFixture) audited(t *testing.T) []string {
	t.Helper()
	entries, err := f.store.Query(f.ctx, audit.AuditFilter{})
	if err != nil {
		t.Fatalf("audit query: %v", err)
	}
	out := make([]string, 0, len(entries))
	for i := len(entries) - 1; i >= 0; i-- {
		params, _ := json.Marshal(entries[i].Params)
		out = append(out, entries[i].Tool+" "+string(params)+" "+entries[i].Status)
	}
	return out
}

// TestCodeMode_ArgumentsWithoutJSONForm runs a call whose arguments hold a
// value JSON has no form for, or a typed array, against a REST backend with
// the SQLite audit store, without and with a gate policy. NaN is refused
// before the gate with the path to it, so nothing is sent; a typed array is
// sent as the list of numbers it holds. Every request the API received has
// its audit entry, with the arguments as the gate and the API saw them.
//
// Before, toolmesh.valuesvc_lookup({term: NaN}) sent /lookup?term=NaN and
// left no audit entry, and a NaN in an array or a Uint8Array reached the gate
// and the API as something else than the script passed.
func TestCodeMode_ArgumentsWithoutJSONForm(t *testing.T) {
	const (
		afterRequest = "GET /lookup?term=" + avAfter
		afterAudit   = avLookup + ` {"term":"` + avAfter + `"} success`
	)
	cases := []struct {
		name    string
		call    string
		refusal string
		sent    []string
		audited []string
	}{
		{
			name:    "NaN in a string parameter",
			call:    "toolmesh.valuesvc_lookup({term: NaN})",
			refusal: `toolmesh.valuesvc_lookup: argument "term" is NaN, which JSON cannot carry; the call was not made`,
			sent:    []string{afterRequest},
			audited: []string{afterAudit},
		},
		{
			name:    "NaN in an array parameter",
			call:    "toolmesh.valuesvc_store({codes: [1, NaN]})",
			refusal: `toolmesh.valuesvc_store: argument "codes[1]" is NaN, which JSON cannot carry; the call was not made`,
			sent:    []string{afterRequest},
			audited: []string{afterAudit},
		},
		{
			name:    "Infinity in an array parameter",
			call:    "toolmesh.valuesvc_store({codes: [-1 / 0]})",
			refusal: `toolmesh.valuesvc_store: argument "codes[0]" is -Infinity, which JSON cannot carry; the call was not made`,
			sent:    []string{afterRequest},
			audited: []string{afterAudit},
		},
		{
			name:    "typed array",
			call:    "toolmesh.valuesvc_store({codes: new Uint8Array([1, 2, 3])})",
			sent:    []string{`POST /store {"codes":[1,2,3]}`, afterRequest},
			audited: []string{avStore + ` {"codes":[1,2,3]} success`, afterAudit},
		},
	}

	for _, withPolicy := range []bool{false, true} {
		for _, tc := range cases {
			name := tc.name
			if withPolicy {
				name += " with a policy"
			}
			t.Run(name, func(t *testing.T) {
				f := newAVFixture(t, withPolicy)
				code := strings.Replace(avScript, "%s", tc.call, 1)
				res, err := f.runner.Execute(f.ctx, code)
				if err != nil {
					t.Fatalf("execute_code: %v", err)
				}
				text := ecResultText(t, res)
				if res.IsError {
					t.Fatalf("execute_code failed: %s", text)
				}
				var entries []map[string]json.RawMessage
				if err := json.Unmarshal([]byte(text), &entries); err != nil {
					t.Fatalf("decode %s: %v", text, err)
				}
				var refusal string
				if err := json.Unmarshal(entries[len(entries)-1][resultKeyReturn], &refusal); err != nil {
					t.Fatalf("return value of %s: %v", text, err)
				}

				if !strings.Contains(refusal, tc.refusal) || (tc.refusal == "" && refusal != "") {
					t.Errorf("script caught %q, want %q", refusal, tc.refusal)
				}
				if got := f.requests(); !slices.Equal(got, tc.sent) {
					t.Errorf("API received %q, want %q", got, tc.sent)
				}
				if got := f.audited(t); !slices.Equal(got, tc.audited) {
					t.Errorf("audit has %q, want %q", got, tc.audited)
				}
				if calls := len(entries) - 1; calls != len(tc.audited) {
					t.Errorf("the result lists %d calls, the audit %d", calls, len(tc.audited))
				}
			})
		}
	}
}

// TestCodeMode_ReturnValueWithoutJSONForm pins that a return value JSON has
// no form for ends the run with an error that names the path to the value,
// and that the calls the script made are still listed. Before, the whole
// response was the error "marshal results: json: unsupported value: NaN".
func TestCodeMode_ReturnValueWithoutJSONForm(t *testing.T) {
	f := newAVFixture(t, false)

	res, err := f.runner.Execute(f.ctx, `await toolmesh.valuesvc_lookup({term: "avg"}); return {stats: {avg: 0 / 0}};`)
	if err == nil || !strings.Contains(err.Error(), `return value "stats.avg" is NaN, which JSON cannot carry`) {
		t.Fatalf("error = %v, want the NaN named by its path", err)
	}
	if res == nil {
		t.Fatal("the calls the script made are not listed")
	}
	var entries []map[string]any
	if err := json.Unmarshal([]byte(ecResultText(t, res)), &entries); err != nil {
		t.Fatalf("decode listing: %v", err)
	}
	if len(entries) != 1 || entries[0][logKeyTool] != avLookup || entries[0][resultKeyResult] == nil {
		t.Errorf("listing = %v, want the call in full", entries)
	}

	if _, err := f.runner.Execute(f.ctx, `return [1, Infinity];`); err == nil ||
		!strings.Contains(err.Error(), `return value "[1]" is Infinity`) {
		t.Errorf("error without calls = %v, want the Infinity named by its path", err)
	}

	res, err = f.runner.Execute(f.ctx, `return {bytes: new Uint8Array([7, 8])};`)
	if err != nil {
		t.Fatalf("typed array return value: %v", err)
	}
	if got := ecResultText(t, res); got != `{"bytes":[7,8]}` {
		t.Errorf("typed array return value = %s, want the list of numbers", got)
	}

	// A Map or Set that contains itself is refused like an object that does;
	// before, its export did not end. A getter that throws ends the run.
	for code, want := range map[string]string{
		`const m = new Map(); m.set("me", m); return m;`:               `return value "[0][1]" contains itself`,
		`const s = new Set(); s.add(s); return {s};`:                   `return value "s[0]" contains itself`,
		`return {get broken() { throw new Error("getter failed"); }};`: "return value: Error: getter failed",
	} {
		if _, err := f.runner.Execute(f.ctx, code); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", code, err, want)
		}
	}
	res, err = f.runner.Execute(f.ctx, `return {m: new Map([["k", 1]]), s: new Set([2, 3])};`)
	if err != nil {
		t.Fatalf("Map and Set return value: %v", err)
	}
	if got := ecResultText(t, res); got != `{"m":[["k",1]],"s":[2,3]}` {
		t.Errorf("Map and Set return value = %s, want their lists", got)
	}
}

// TestCodeMode_ReturnValueGetterStops pins that a getter of the return
// value that still runs when the run is interrupted, or that calls too
// deeply, ends the run as such a run ends anywhere in the script, with the
// calls the script made listed. Before, goja handed the interrupt over as a
// panic, which left ExecuteWithOptions.
func TestCodeMode_ReturnValueGetterStops(t *testing.T) {
	t.Run("end of the run's time", func(t *testing.T) {
		f := newAVFixture(t, false)
		f.runner.timeout = 300 * time.Millisecond
		res, err := f.runner.Execute(f.ctx, `await toolmesh.valuesvc_lookup({term: "before-timeout"}); return {get endless() { for (;;) {} }};`)
		if err == nil || !strings.Contains(err.Error(), "execute_code: interrupted: ") || !strings.Contains(err.Error(), "deadline exceeded") {
			t.Fatalf("error = %v, want the run interrupted at its deadline", err)
		}
		if res == nil || !strings.Contains(ecResultText(t, res), `"tool":"`+avLookup+`"`) {
			t.Errorf("result = %v, want the call the script made listed", res)
		}
	})

	t.Run("call stack too deep", func(t *testing.T) {
		f := newAVFixture(t, false)
		_, err := f.runner.Execute(f.ctx, `const down = (n) => down(n + 1) + 1; return {get deep() { return down(0); }};`)
		if err == nil || !strings.Contains(err.Error(), "execute_code: return value: stack overflow at ") {
			t.Fatalf("error = %v, want the return value and the stack overflow named", err)
		}
	})

	t.Run("hint stop", func(t *testing.T) {
		runner, b := newProofRunner(t, time.Date(2026, 3, 14, 10, 0, 0, 0, time.UTC))
		res, err := runner.Execute(ctxForUser("alice"), `await toolmesh.test_bar({});
return {get late() { toolmesh["test_" + "foo"]({title: "From a getter"}); return 1; }};`)
		if err == nil || !strings.Contains(err.Error(), "The script stopped at this call. The 1 call(s) before it were executed") {
			t.Fatalf("error = %v, want the hint stop after one call", err)
		}
		if got := calledTools(b); len(got) != 1 || got[0] != testToolBar {
			t.Errorf("backend calls = %v, want only the call before the getter", got)
		}
		if res == nil {
			t.Error("no partial result, want the call before the getter listed")
		}
	})
}

// TestCodeMode_ThrownValueWithoutText pins that a run whose script throws a
// value without a text form, such as an object without a prototype or one
// whose toString throws, ends with an error that says so, with the calls
// the script made listed; a toString that still runs at the end of the
// run's time ends it like any timeout. Before, goja handed what the toString
// threw over as a panic: for a rejection it left ExecuteWithOptions and the
// request ended with an internal error, elsewhere the error read as fmt's
// marker of a panic.
func TestCodeMode_ThrownValueWithoutText(t *testing.T) {
	const noText = "a thrown value without a text form"
	for _, tc := range []struct{ code, want string }{
		{`throw Object.create(null);`, "execute_code: promise rejected: " + noText},
		{`await Promise.reject({toString() { throw new Error("no text"); }});`, "promise rejected: " + noText},
		{`return {get a() { throw {toString() { throw new Error("inner"); }}; }};`, "execute_code: return value: " + noText},
		{"})();\nthrow {toString() { throw new Error(\"outside\"); }};\n(async function() {", "execute_code: " + noText},
		{`throw {toString() { for (;;) {} }};`, "deadline exceeded"},
	} {
		f := newAVFixture(t, false)
		f.runner.timeout = 300 * time.Millisecond
		res, err := f.runner.Execute(f.ctx, "toolmesh.valuesvc_lookup({term: \"before-throw\"});\n"+tc.code)
		if refusedAsWrapperEscape(t, res, err) {
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.code, err, tc.want)
		}
		if res == nil || !strings.Contains(ecResultText(t, res), `"tool":"`+avLookup+`"`) {
			t.Errorf("%s: result = %v, want the call the script made listed", tc.code, res)
		}
	}
}

// TestCodeMode_ProxyThrownOutsideTheWrapper pins that a run whose script
// throws a Proxy outside the function it is wrapped in ends with the error
// of the script and lists the call it made; goja runs none of the Proxy's
// traps for that. Before, errors.As looked for an interrupt in the
// exception, and goja walked the prototype chain of the thrown value for it
// outside the run: a revoked Proxy, or a getPrototypeOf trap that threw,
// ran into the end of the run's time or was the refused call, left
// ExecuteWithOptions as a panic without the calls listed, and a call such a
// trap made was not listed either.
func TestCodeMode_ProxyThrownOutsideTheWrapper(t *testing.T) {
	day := time.Date(2026, 3, 14, 10, 0, 0, 0, time.UTC)
	for name, thrown := range map[string]string{
		"revoked":              `const r = Proxy.revocable({}, {}); r.revoke(); throw r.proxy;`,
		"trap that throws":     `throw new Proxy({}, {getPrototypeOf() { throw new Error("trap"); }});`,
		"trap that loops":      `throw new Proxy({}, {getPrototypeOf() { for (;;) {} }});`,
		"refused call as trap": `throw new Proxy({}, {getPrototypeOf: toolmesh["test_" + "foo"]});`,
		"trap that calls":      `throw new Proxy({}, {getPrototypeOf() { toolmesh.test_bar({}); throw 1; }});`,
	} {
		t.Run(name, func(t *testing.T) {
			runner, b := newProofRunner(t, day)
			runner.timeout = 300 * time.Millisecond
			result, err := runner.Execute(ctxForUser("alice"), "await toolmesh.test_bar({});\n})();\n"+thrown+"\n(async function() {")
			if refusedAsWrapperEscape(t, result, err) {
				t.Skip("this build refuses a script that closes its wrapper before it runs")
			}
			if err == nil || !strings.HasPrefix(err.Error(), "execute_code: ") {
				t.Errorf("error = %v, want the error of the script", err)
			}
			if got := calledTools(b); len(got) != 1 || got[0] != testToolBar {
				t.Errorf("backend calls = %v, want only the call of the script", got)
			}
			if result == nil {
				t.Error("no partial result, want the call listed")
			}
		})
	}
}

// TestCodeMode_ReturnValueMapRunsNoScript pins that reading a Map of the
// return value runs no code of the script, also not a promise reaction a
// getter left pending. Before, goja ran such reactions when the Map was
// read: one could still make a call, and the interrupt that ended an
// endless one became a refusal of the Map.
func TestCodeMode_ReturnValueMapRunsNoScript(t *testing.T) {
	f := newAVFixture(t, false)
	f.runner.timeout = 300 * time.Millisecond
	res, err := f.runner.Execute(f.ctx, `return {
  get a() { Promise.resolve().then(() => { toolmesh.valuesvc_lookup({term: "pending"}); for (;;) {} }); return 1; },
  m: new Map([[1, 2]]),
};`)
	if err != nil {
		t.Fatalf("execute_code: %v", err)
	}
	if got := ecResultText(t, res); got != `{"a":1,"m":[[1,2]]}` {
		t.Errorf("result = %s, want the getter's value and the Map's pairs", got)
	}
	if got := f.requests(); len(got) != 0 {
		t.Errorf("requests = %v, want none: the reaction does not run", got)
	}
}

// TestCodeMode_ResultsAreScriptValues pins that what a tool,
// toolmesh.describe and toolmesh.discover return reaches the script as its
// own objects and arrays: a value it stores into them stays what it is,
// also a Map that contains itself. Before, they were Go maps and slices,
// and goja exported a value stored into one, an export that did not end
// for such a Map. TextDecoder.decode exported its argument the same way.
func TestCodeMode_ResultsAreScriptValues(t *testing.T) {
	f := newAVFixture(t, false)
	res, err := f.runner.Execute(f.ctx, `const r = await toolmesh.valuesvc_lookup({term: "stores"});
const loop = new Map(); loop.set("me", loop);
r.loop = loop;
const d = toolmesh.describe("valuesvc_lookup"); d.loop = loop;
const found = toolmesh.discover("lookup"); found.push(loop);
let decoded = "";
try { new TextDecoder().decode(loop); } catch (e) { decoded = "refused"; }
return {stored: r.stored, kept: r.loop === loop && d.loop === loop, list: Array.isArray(found), decoded};`)
	if err != nil {
		t.Fatalf("execute_code: %v", err)
	}
	if got := ecResultText(t, res); !strings.Contains(got, `"return":{"decoded":"refused","kept":true,"list":true,"stored":true}`) {
		t.Errorf("result = %s, want the stored values kept", got)
	}
}

// TestPathText_CutShort pins that the path an error names stays short,
// however long the keys on it.
func TestPathText_CutShort(t *testing.T) {
	steps := make([]pathStep, 0, 200)
	for range 200 {
		steps = append(steps, keyStep("nested"))
	}
	got := pathText(steps)
	if n := utf8.RuneCountInString(got); n != maxPathText+1 || !strings.HasSuffix(got, "…") {
		t.Errorf("path of 200 members has %d characters (%q), want %d and an ellipsis", n, got, maxPathText+1)
	}
	if got := pathText([]pathStep{indexStep(2), keyStep("short")}); got != "[2].short" {
		t.Errorf("short path = %q", got)
	}
}

// TestMapEntries_Budget pins that a Map is read no further than the values
// left allow, at three per entry: its array, its key and its value. Before,
// a Map of up to 1,000,000 entries was read in full, an array made for
// each, before it was found too large.
func TestMapEntries_Budget(t *testing.T) {
	rt := goja.New()
	sb := newScriptSandbox(rt)
	m, err := rt.RunString(`const sevenEntries = new Map(); for (let i = 0; i < 7; i++) sevenEntries.set(i, i); sevenEntries`)
	if err != nil {
		t.Fatalf("make the Map: %v", err)
	}
	for left, wantErr := range map[int]bool{21: false, 20: true} {
		c := &scriptConverter{ctx: context.Background(), sb: sb, onPath: map[*goja.Object]struct{}{}, values: maxScriptValues - left}
		entries, err := c.mapEntries(m.(*goja.Object))
		if gotErr := err != nil; gotErr != wantErr || !wantErr && len(entries) != 7 {
			t.Errorf("%d values left: %d entries, error %v; want an error: %v", left, len(entries), err, wantErr)
		}
	}
}

// TestCodeMode_ArgumentValues pins how values of a script reach a tool, for
// backend tools and built-in tools alike: as JSON values, or refused with
// the path to the value.
func TestCodeMode_ArgumentValues(t *testing.T) {
	cases := []struct {
		name    string
		prelude string
		args    string
		want    string // the arguments the tool received, as JSON
		refused string // the error the call ends with instead
	}{
		{name: "date", args: "{when: new Date(Date.UTC(2026, 11, 3, 10, 4, 5, 6))}", want: `{"when":"2026-12-03T10:04:05.006Z"}`},
		{name: "invalid date", args: "{when: new Date(NaN)}", want: `{"when":null}`},
		{name: "date beyond year 9999", args: "{when: new Date(Date.UTC(10000, 0, 1))}", want: `{"when":"+010000-01-01T00:00:00.000Z"}`},
		{name: "Float32Array", args: "{f: new Float32Array([0.5, -2])}", want: `{"f":[0.5,-2]}`},
		{name: "Int16Array", args: "{i: new Int16Array([-1, 300])}", want: `{"i":[-1,300]}`},
		{name: "Uint8ClampedArray", args: "{c: new Uint8ClampedArray([300, 4])}", want: `{"c":[255,4]}`},
		{name: "TextEncoder bytes", args: `{b: new TextEncoder().encode("hi")}`, want: `{"b":[104,105]}`},
		{name: "DataView", args: "{d: new DataView(new ArrayBuffer(2))}", want: `{"d":{}}`},
		{name: "object used twice", prelude: "const x = {a: 1};", args: "{p: x, q: [x]}", want: `{"p":{"a":1},"q":[{"a":1}]}`},
		{name: "value toolmesh.describe returned", prelude: `const d = toolmesh.describe("test_bar");`, args: "{tool: d.name, list: [d]}", want: `"tool":"test_bar"`},
		{name: "NaN in a nested key", args: `{filter: {"content-type": [1, NaN]}}`, refused: `argument "filter['content-type'][1]" is NaN`},
		{name: "infinite limit", args: "{limit: Infinity}", refused: `argument "limit" is Infinity`},
		{name: "NaN in a Float64Array", args: "{f: new Float64Array([1, NaN])}", refused: `argument "f[1]" is NaN`},
		{name: "BigInt", args: "{n: 10n}", refused: `argument "n" is a BigInt`},
		{name: "BigInt64Array", args: "{n: new BigInt64Array(2)}", refused: `argument "n" is a BigInt64Array`},
		{name: "BigUint64Array", args: "{n: new BigUint64Array(1)}", refused: `argument "n" is a BigUint64Array`},
		{name: "ArrayBuffer", args: "{buf: new ArrayBuffer(4)}", refused: `argument "buf" is an ArrayBuffer`},
		{name: "function", args: "{fn: () => 1}", refused: `argument "fn" is a function`},
		{name: "class", args: "{c: class Point {}}", refused: `argument "c" is a function`},
		{name: "Promise", args: "{p: Promise.resolve(1)}", refused: `argument "p" is a Promise; await it`},
		{name: "Proxy", args: "{p: new Proxy({}, {})}", refused: `argument "p" is a Proxy`},
		{name: "object that contains itself", prelude: "const o = {a: 1}; o.loop = o;", args: "{o}", refused: `argument "o.loop" contains itself`},
		{name: "Map", args: `{m: new Map([["k", 1], [2, {x: true}]])}`, want: `{"m":[["k",1],[2,{"x":true}]]}`},
		{name: "Set", args: `{s: new Set([1, "two"])}`, want: `{"s":[1,"two"]}`},
		{name: "String object", args: `{s: new String("wrapped")}`, want: `{"s":"wrapped"}`},
		{name: "undefined member", args: "{u: undefined}", want: `{"u":null}`},
		{name: "no arguments", args: "null", want: `{}`},
		{name: "Map that contains itself", prelude: `const m = new Map(); m.set("me", m);`, args: "{m}", refused: `argument "m[0][1]" contains itself`},
		{name: "Set that contains itself", prelude: "const s = new Set(); s.add(s);", args: "{s}", refused: `argument "s[0]" contains itself`},
		{name: "Map in a Map that holds it", prelude: `const outer = new Map(); outer.set("in", new Map([["out", outer]]));`, args: "{outer}", refused: `argument "outer[0][1][0][1]" contains itself`},
		{name: "Symbol", args: `{s: Symbol("tag")}`, refused: `argument "s" is a Symbol`},
		{name: "Symbol object", args: `{sym: Object(Symbol("tag"))}`, refused: `argument "sym" is a Symbol`},
		{name: "member key with a lone surrogate", args: `{filter: {"\uD800": 1}}`, refused: `argument "filter" has a member key with a lone surrogate`},
		{name: "member keys that read alike", args: `{"\uD800": 1, "\uD801": 2}`, refused: "argument has a member key with a lone surrogate, which is not valid text"},
		{name: "long member key", prelude: `const long = "k".repeat(5000000);`, args: "{[long]: NaN}", refused: `argument "['` + strings.Repeat("k", maxPathKey) + `…']" is NaN`},
		{name: "Map with an endless iterator of its own", prelude: "const own = new Map([[\"k\", 1]]); own[Symbol.iterator] = function* () { for (;;) yield 0; };", args: "{own}", want: `{"own":[["k",1]]}`},
		{name: "Map after Map.prototype changed", prelude: `Map.prototype.forEach = function () {}; Map.prototype[Symbol.iterator] = function* () { yield ["forged", 0]; };`, args: `{changed: new Map([["k", 2]])}`, want: `{"changed":[["k",2]]}`},
		{name: "nested too deeply", prelude: "let deep = [1]; for (let i = 0; i < 1500; i++) deep = [deep];", args: "{deep}", refused: `argument "deep" is nested more than 1000 levels deep`},
		{name: "parts shared many times over", prelude: "let dag = [1]; for (let i = 0; i < 30; i++) dag = [dag, dag];", args: "{dag}", refused: "argument is too large: more than 1000000 values"},
		{name: "array of length 2**32-1", prelude: "const sparse = []; sparse.length = 2 ** 32 - 1;", args: "{sparse}", refused: "argument is too large"},
		{name: "large typed array", args: "{bytes: new Uint8Array(1000001)}", refused: "argument is too large:"},
		{name: "array instead of an object", args: "[{id: 1}]", refused: avNoObject},
		{name: "Proxy around the arguments", args: "new Proxy({id: 1}, {})", refused: avNoObject},
		{name: "Map instead of an object", args: `new Map([["id", 1]])`, refused: avNoObject},
		{name: "number instead of an object", args: "42", refused: avNoObject},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mb := &codeRunnerTestBackend{}
			runner := newTestCodeRunner(t, mb)
			var metaParams map[string]any
			runner.metaTools = map[string]metaTool{
				"probe_meta": func(_ context.Context, params map[string]any) *backend.ToolResult {
					metaParams = params
					return &backend.ToolResult{Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: "{}"}}}
				},
			}

			for _, fn := range []string{"test_foo", "probe_meta"} {
				mb.calls = nil
				metaParams = nil
				_, err := runner.Execute(testCtx(), tc.prelude+"\nawait toolmesh."+fn+"("+tc.args+"); return 1;")
				if tc.refused != "" {
					if err == nil || !strings.Contains(err.Error(), "toolmesh."+fn+": "+tc.refused) {
						t.Errorf("%s: error = %v, want %q", fn, err, tc.refused)
					}
					if len(mb.calls) != 0 || metaParams != nil {
						t.Errorf("%s: the call was made", fn)
					}
					continue
				}
				if err != nil {
					t.Fatalf("%s: %v", fn, err)
				}
				received := metaParams
				if fn == "test_foo" && len(mb.calls) == 1 {
					received = mb.calls[0].Params
				}
				got, err := json.Marshal(received)
				if err != nil || !strings.Contains(string(got), tc.want) {
					t.Errorf("%s received %s (%v), want %s", fn, got, err, tc.want)
				}
			}
		})
	}
}

// TestCodeMode_NumberTextsWithoutJSONForm pins that the type coercion of a
// tool with a TypeScript definition refuses a text that reads as NaN or an
// infinite number for a number parameter, so the call is not made. Before,
// toolmesh.test_foo({limit: "NaN"}) passed the script's check as a string
// and reached the gate and the backend as the number NaN.
func TestCodeMode_NumberTextsWithoutJSONForm(t *testing.T) {
	mb := &codeRunnerTestBackend{}
	logger := handlerTestLogger()
	exec := executor.New(nil, nil, mb, nil, nil, 10*time.Second, logger, nil, nil)
	tools, err := mb.ListTools(context.Background())
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	coercer := tsdef.NewCoercer([]tsdef.ToolDef{{
		Name:   testToolFoo,
		Params: []tsdef.ParamDef{{Name: "limit", Type: tsdef.ParamType{Kind: jsonTypeNumber}}},
	}}, logger)
	runner := NewCodeRunner(tools, nil, exec, coercer, logger)

	for _, text := range []string{"NaN", "Infinity", "-inf"} {
		mb.calls = nil
		res, err := runner.Execute(testCtx(), `try { await toolmesh.test_foo({limit: "`+text+`"}); } catch (e) {} return 1;`)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if got := ecResultText(t, res); !strings.Contains(got, `cannot coerce \"`+text+`\" to number`) {
			t.Errorf("%s: result = %s, want the coercion refused", text, got)
		}
		if len(mb.calls) != 0 {
			t.Errorf("%s: the backend got %v", text, mb.calls[0].Params)
		}
	}

	mb.calls = nil
	if _, err := runner.Execute(testCtx(), `await toolmesh.test_foo({limit: "12"}); return 1;`); err != nil {
		t.Fatalf("number text: %v", err)
	}
	if len(mb.calls) != 1 || mb.calls[0].Params["limit"] != float64(12) {
		t.Errorf("backend calls = %+v, want limit 12", mb.calls)
	}
}
