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

package composite

import (
	"strings"
	"testing"
)

func TestScanCode(t *testing.T) {
	tests := []struct {
		name           string
		code           string
		wantViolations int
		wantContains   string
	}{
		{
			name:           "clean code — no violations",
			code:           `const x = 1 + 2; const arr = [1,2,3].map(x => x * 2);`,
			wantViolations: 0,
		},
		{
			name:           "fetch is forbidden",
			code:           `const data = fetch("http://evil.com");`,
			wantViolations: 1,
			wantContains:   jsIdentFetch,
		},
		{
			name:           "require is forbidden",
			code:           `const fs = require("fs");`,
			wantViolations: 1,
			wantContains:   jsIdentRequire,
		},
		{
			name:           "eval call is forbidden",
			code:           `const x = eval("1+1");`,
			wantViolations: 1,
			wantContains:   "eval",
		},
		{
			name:           "Function call is forbidden",
			code:           `const fn = Function("return 1");`,
			wantViolations: 1,
			wantContains:   "Function",
		},
		{
			name:           "process.env is forbidden",
			code:           `const secret = process.env.API_KEY;`,
			wantViolations: 1,
			wantContains:   jsIdentProcess,
		},
		{
			name:           "globalThis access is forbidden",
			code:           `const g = globalThis.fetch;`,
			wantViolations: 1,
			wantContains:   jsIdentGlobalThis,
		},
		{
			name:           "setTimeout is forbidden",
			code:           `setTimeout(() => {}, 1000);`,
			wantViolations: 1,
			wantContains:   jsIdentSetTimeout,
		},
		{
			name:           "multiple violations",
			code:           `fetch("x"); require("y"); eval("z");`,
			wantViolations: 3,
		},
		{
			name:           "window.location is forbidden",
			code:           `const loc = window.location;`,
			wantViolations: 1,
			wantContains:   jsIdentWindow,
		},
		{
			name:           "violations have line numbers",
			code:           "const a = 1;\nfetch('evil');\nconst b = 2;",
			wantViolations: 1,
			wantContains:   jsIdentFetch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			violations, err := ScanCode(tt.code, "test")
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			if len(violations) != tt.wantViolations {
				t.Errorf("got %d violations, want %d: %v", len(violations), tt.wantViolations, violations)
			}
			if tt.wantContains != "" && len(violations) > 0 {
				found := false
				for _, v := range violations {
					if strings.Contains(v.Message, tt.wantContains) {
						found = true
						break
					}
				}
				if !found {
					t.Errorf("no violation message contains %q: %v", tt.wantContains, violations)
				}
			}
		})
	}
}

func TestScanCode_MemberAccessBypass(t *testing.T) {
	tests := []struct {
		name          string
		code          string
		wantViolation bool // true: at least one violation expected
	}{
		// Member access to blocklisted property names must be flagged.
		{"dot constructor", `const F = (function(){}).constructor;`, true},
		{"bracket constructor", `const F = obj["constructor"];`, true},
		{"chained constructor", `const F = [].constructor.constructor;`, true},
		{"dot __proto__", `const p = obj.__proto__;`, true},
		{"bracket __proto__", `const p = r['__proto__'];`, true},
		{"dot Reflect", `const g = obj.Reflect;`, true},
		{"template constructor", "const F = obj[`constructor`];", true},
		{"optional constructor", `const F = obj?.constructor;`, true},
		{"optional bracket constructor", `const F = obj?.["constructor"];`, true},
		{"async function constructor", `const F = Object.getPrototypeOf(async function(){}).constructor;`, true},
		{"dot getOwnPropertyDescriptor", `const d = Object.getOwnPropertyDescriptor(o, "x");`, true},
		// Global names stay refused as variables and as members of a base
		// that names the global object.
		{"require call", `const m = require("fs");`, true},
		{"require reference", `const r = require;`, true},
		{"require shorthand", `const o = {require};`, true},
		{"this require", `const r = this.require;`, true},
		{"this bracket require", `const r = this["require"];`, true},
		{"this template require", "const r = this[`require`];", true},
		{"this optional require", `const r = this?.require;`, true},
		{"this optional bracket fetch", `const f = this?.["fetch"];`, true},
		{"globalThis require", `const r = globalThis.require;`, true},
		{"globalThis bracket require", `const r = globalThis["require"];`, true},
		{"globalThis optional require", `const r = globalThis?.require;`, true},
		{"window fetch", `const f = window.fetch;`, true},
		{"self bracket process", `const p = self["process"];`, true},
		{"global require", `const r = global.require;`, true},
		// The same checks apply in loop heads, parameter lists and
		// destructuring patterns, not only in plain expressions.
		{"for initializer require call", `for (let r = require('fs');;) { break; }`, true},
		{"for initializer this require", `for (let r = this.require;;) { break; }`, true},
		{"for var initializer fetch", `for (var f = fetch; f;) { break; }`, true},
		{"for expression initializer constructor", `let F; for (F = obj.constructor;;) { break; }`, true},
		{"for-of target constructor", `for (obj.constructor of list) {}`, true},
		{"for-of destructured constructor", `for (const {constructor: c} of list) {}`, true},
		{"for-of assignment pattern constructor", `let c; for ({constructor: c} of list) {}`, true},
		{"for-in source require", `for (const k in require) {}`, true},
		{"private member base fetch", `class A { #x; m() { return fetch.#x; } }`, true},
		{"parameter default this require", `function f(a = this.require) {} f();`, true},
		{"arrow parameter default fetch", `const f = (a = fetch) => a;`, true},
		{"rest parameter default require", `const f = (...[a = require]) => a;`, true},
		{"method parameter default", `const o = { m(a = process) { return a; } };`, true},
		{"class method parameter default", `class A { m(a = this.fetch) { return a; } }`, true},
		{"array pattern default this fetch", `const [a = this.fetch] = [];`, true},
		{"object pattern default fetch", `const {a = fetch} = {};`, true},
		{"object pattern this require", `const {require: q} = this;`, true},
		{"object pattern this shorthand require", `const {require} = this;`, true},
		{"object pattern this computed require", `const {["require"]: q} = this;`, true},
		{"object pattern constructor", `const {constructor: c} = obj;`, true},
		{"object pattern shorthand constructor", `const {constructor} = obj;`, true},
		{"object pattern getOwnPropertyDescriptor", `const {getOwnPropertyDescriptor: g} = Object;`, true},
		{"object pattern computed key require", `const {[require]: q} = obj;`, true},
		{"nested pattern constructor", `const {a: {constructor: c}} = obj;`, true},
		{"parameter pattern constructor", `function f({constructor: c}) { return c; }`, true},
		{"catch pattern constructor", `try { x(); } catch ({constructor: c}) { }`, true},
		{"assignment pattern constructor", `let c; ({constructor: c} = obj);`, true},
		{"assignment pattern this require", `let q; ({require: q} = this);`, true},
		{"assignment array pattern default", `let a; [a = fetch] = [];`, true},
		{"with statement", `with (obj) { require; }`, true},
		// A script that closes the function it runs in would run the rest in
		// sloppy mode, where `this` in a plain call is the global object.
		{"wrapper closed, statements after", "return 1;\n})();\nvar g = (function(){ return this; })();\n(async function(){ return g;", true},
		{"wrapper closed, with after", "return 1;\n})();\nvar o = (function(){ with ((function(){ return this; })()) { return typeof toolmesh; } })();\n(async function(){ return o;", true},
		{"wrapper closed in one expression", "})(), (async function(){ return typeof (function(){ return this; })(); })() || (async function(){", true},
		{"wrapper closed in an argument", "})((function(){ return this; })(), function(){", true},
		{"wrapper closed, member call", "}).call((function(){ return this; })(), function(){", true},
		// Functions, blocks and braces in strings and comments inside the
		// script keep it in the wrapper.
		{"nested async function", "const f = async function() { return 1; };\nreturn await f();", false},
		{"brace in a string and a comment", "const s = \"})();\"; // })();\nreturn s;", false},
		{"brace in a template", "return `})(); (async function(){`;", false},
		{"non-ASCII text and CRLF", "const s = \"naïve café € 😀\";\r\nreturn s;\r\n", false},
		// Destructuring a global name out of a data object reads data.
		{"object pattern composer require", `const {require: deps} = pkg;`, false},
		{"object pattern device os", `const {os: platform} = device;`, false},
		{"nested pattern this", `const {a: {require: q}} = this;`, false},
		{"parameter pattern require", `function f({require: deps}) { return deps; }`, false},
		{"for-of destructured self link", `for (const {self: link} of links) {}`, false},
		// Reads with non-literal members and legitimate property definitions
		// must NOT be flagged (no false positives).
		{"dynamic index", `const v = arr[i];`, false},
		{"quoted object key", `const o = {"constructor": 1};`, false},
		{"normal property", `const n = obj.value;`, false},
		{"global name as object key", `const o = {require: 1, fetch: 2};`, false},
		// A global name as the key of a data object is data, not the global.
		{"composer require optional", `const v = j.require?.php;`, false},
		{"composer require bracket", `const v = j["require"].php;`, false},
		{"composer require template", "const v = j[`require`];", false},
		{"optional base require", `const v = j?.require;`, false},
		{"device os", `const v = devices.map(d => d.os);`, false},
		{"json api self link", `const v = r.links.self.href;`, false},
		{"process status", `const v = job.process.status;`, false},
		{"maintenance window", `const v = cfg["window"].start;`, false},
		// A variable of a global name stays refused where it is used.
		{"variable named os", `const os = device.os; return os;`, true},
		// The documented way to read a data key named constructor.
		{"constructor key through entries", `const c = Object.entries(obj).find(([k]) => k === "constructor")?.[1];`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			violations, err := ScanCode(tt.code, "test")
			if err != nil {
				t.Fatalf("unexpected parse error: %v", err)
			}
			if tt.wantViolation && len(violations) == 0 {
				t.Errorf("expected a violation for %q, got none", tt.code)
			}
			if !tt.wantViolation && len(violations) != 0 {
				t.Errorf("expected no violation for %q, got %v", tt.code, violations)
			}
		})
	}
}

// TestScanCode_MemberNamesByBlocklist checks every blocklisted name in the
// member position: a name of scanPropertyBlocklist is refused on any base, a
// name that is dangerous only as a global is refused on `this` and passes as
// the key of a data object.
func TestScanCode_MemberNamesByBlocklist(t *testing.T) {
	for name := range scanBlocklist {
		n := string(name)
		onData := scanPropertyBlocklist[name]
		cases := []struct {
			code string
			want bool
		}{
			{"const v = data." + n + ";", onData},
			{"const v = data[\"" + n + "\"];", onData},
			{"const v = data?." + n + ";", onData},
			{"const v = this." + n + ";", true},
			{"const v = this[\"" + n + "\"];", true},
		}
		for _, c := range cases {
			violations, err := ScanCode(c.code, "test")
			if err != nil {
				t.Fatalf("unexpected parse error for %q: %v", c.code, err)
			}
			if got := len(violations) > 0; got != c.want {
				t.Errorf("%q: violation = %v, want %v (%v)", c.code, got, c.want, violations)
			}
		}
	}
	// Every name refused on any base is also refused as a variable.
	for name := range scanPropertyBlocklist {
		if !scanBlocklist[name] {
			t.Errorf("%s is in scanPropertyBlocklist but not in scanBlocklist", name)
		}
	}
}

// TestScanCode_ConstructorMessage pins the message for the prototype route to
// the AsyncFunction constructor, which must stay refused.
func TestScanCode_ConstructorMessage(t *testing.T) {
	violations, err := ScanCode(`const F = Object.getPrototypeOf(async function(){}).constructor;`, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 1 || violations[0].Message != "forbidden property access: .constructor" {
		t.Errorf("violations = %v, want one \"forbidden property access: .constructor\"", violations)
	}
}

// TestScanCode_ThisMessage pins the messages for a global name read through
// `this`.
func TestScanCode_ThisMessage(t *testing.T) {
	tests := []struct {
		code string
		want string
	}{
		{`const r = this.require;`, "forbidden access to this.require"},
		{`const r = this["require"];`, `forbidden access to this["require"]`},
	}
	for _, tt := range tests {
		violations, err := ScanCode(tt.code, "test")
		if err != nil {
			t.Fatal(err)
		}
		if len(violations) != 1 || violations[0].Message != tt.want {
			t.Errorf("%q: violations = %v, want one %q", tt.code, violations, tt.want)
		}
	}
}

func TestScanCode_LineNumbers(t *testing.T) {
	code := "const a = 1;\nconst b = fetch('x');\nconst c = 3;"
	violations, err := ScanCode(code, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 1 {
		t.Fatalf("expected 1 violation, got %d", len(violations))
	}
	if violations[0].Line != 2 {
		t.Errorf("violation line = %d, want 2", violations[0].Line)
	}
}

func TestScanCode_InvalidSyntax(t *testing.T) {
	_, err := ScanCode("function {{{", "test")
	if err == nil {
		t.Fatal("expected parse error, got nil")
	}
}

// TestScanCode_ParseErrorLine pins that a parse error names the line of the
// script, not the line of the wrapper around it.
func TestScanCode_ParseErrorLine(t *testing.T) {
	_, err := ScanCode("const a = 1;\nconst b = ;", "test")
	if err == nil || !strings.Contains(err.Error(), "Line 2:") {
		t.Errorf("err = %v, want a parse error at line 2", err)
	}
}

// TestScanCode_WrapperBreakoutMessage pins the message and the position of a
// script that closes the function it runs in: the brace that closes it.
func TestScanCode_WrapperBreakoutMessage(t *testing.T) {
	violations, err := ScanCode("const a = 1;\n  return a;\n  })();\n(async function(){", "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(violations) != 1 {
		t.Fatalf("violations = %v, want one", violations)
	}
	v := violations[0]
	if v.Line != 3 || v.Column != 3 || !strings.Contains(v.Message, "closes the function it runs in") {
		t.Errorf("violation = %+v, want line 3 column 3, closes the function it runs in", v)
	}
}
