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

package grants

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"

	"github.com/dop251/goja"
)

// jsSelection runs the page's selection.js on the entries of a kit, as
// ToolMesh describes them to the page.
type jsSelection struct {
	t       *testing.T
	vm      *goja.Runtime
	entries []entryView
}

func newJSSelection(t *testing.T, scopes, tools []string, coverage []EntryCoverage, shares ...ToolShare) *jsSelection {
	t.Helper()
	src, err := webFiles.ReadFile("web/selection.js")
	if err != nil {
		t.Fatal(err)
	}
	entries := entryViews(scopes, tools, coverage)
	data, err := json.Marshal(entries)
	if err != nil {
		t.Fatal(err)
	}
	split, err := json.Marshal(shareViews(shares, coverage, entries))
	if err != nil {
		t.Fatal(err)
	}
	vm := goja.New()
	if _, err := vm.RunScript("selection.js", string(src)); err != nil {
		t.Fatalf("load selection.js: %v", err)
	}
	if _, err := vm.RunString("const sel = ToolMeshSelection.select(" + string(data) + ", " + string(split) + "); const on = sel.on;"); err != nil {
		t.Fatalf("select: %v", err)
	}
	return &jsSelection{t: t, vm: vm, entries: entries}
}

func (j *jsSelection) eval(expr string) string {
	j.t.Helper()
	v, err := j.vm.RunString(expr)
	if err != nil {
		j.t.Fatalf("%s: %v", expr, err)
	}
	return v.String()
}

// do runs an action, with the names of entries and backends in place of
// their numbers: "entry graylog:read on", "entry graylog:read off",
// "backend graylog", "all" or "withoutDangerous".
func (j *jsSelection) do(action string) {
	j.t.Helper()
	f := strings.Fields(action)
	switch f[0] {
	case "entry":
		for i, e := range j.entries {
			if e.Entry == f[1] {
				j.eval(fmt.Sprintf("sel.setEntry(%d, %t)", i, f[2] == "on"))
				return
			}
		}
		j.t.Fatalf("no entry %q", f[1])
	case "backend":
		k := j.eval(fmt.Sprintf("sel.groups.findIndex((g) => g.backend === %q)", f[1]))
		if k == "-1" {
			j.t.Fatalf("no backend %q", f[1])
		}
		j.eval("sel.toggleBackend(" + k + ")")
	default:
		j.eval("sel." + f[0] + "()")
	}
}

// granted returns the entries still granted, by the array the page reads.
func (j *jsSelection) granted() string {
	j.t.Helper()
	var out []string
	for i, e := range j.entries {
		if j.eval(fmt.Sprintf("on[%d]", i)) == "true" {
			out = append(out, e.Entry)
		}
	}
	return strings.Join(out, " ")
}

// states returns the state of each backend's checkbox.
func (j *jsSelection) states() string {
	return j.eval("sel.groups.map((g, k) => (g.backend || '-') + '=' + sel.state(k)).join(' ')")
}

// The entries the kits of these tests have, and the choices they lead to.
const (
	testBooksAdmin  = "books:admin"
	testBooksDanger = "books:dangerous"
	testBank        = "bank"
	testBankRead    = "bank:read"
	testBankDanger  = "bank:dangerous"
	testBankTool    = "bank_pay"
	testAccessWrite = "write"

	presetAll    = "all"
	presetSafe   = "safe"
	presetCustom = "custom"

	// Actions of jsSelection.do that several tests take.
	actBankOff       = "entry bank off"
	actBankDangerOff = "entry bank:dangerous off"
)

// The checkbox of a backend, the presets and the switches of the entries
// work on the same choice. Nothing taken out comes back unasked.
func TestSelection(t *testing.T) {
	scopes := []string{testBooksAdmin, testBooksDanger, testBankRead, testBankDanger, "mail:dangerous"}
	const (
		everything = "books:dangerous bank:dangerous mail:dangerous books:admin bank:read"
		harmless   = testBooksAdmin + " " + testBankRead

		allTicked      = "books=on bank=on mail=on"
		harmlessTicked = "books=some bank=some mail=off"
		bankOffTicked  = "books=some bank=off mail=off"
	)
	for _, tc := range []struct {
		name    string
		actions string // separated by commas
		granted string
		states  string
		preset  string
	}{
		{"as requested", "",
			everything, allTicked, presetAll},
		{"a backend out", "backend books",
			"bank:dangerous mail:dangerous bank:read", "books=off bank=on mail=on", presetCustom},
		{"a backend out and back", "backend books, backend books",
			everything, allTicked, presetAll},
		{"every backend out", "backend books, backend bank, backend mail",
			"", "books=off bank=off mail=off", presetCustom},
		{"without dangerous", "withoutDangerous",
			harmless, harmlessTicked, presetSafe},
		{"a backend taken out stays out without dangerous", "backend books, withoutDangerous",
			testBankRead, "books=off bank=some mail=off", presetSafe},
		{"and comes back without its dangerous entries", "backend books, withoutDangerous, backend books",
			harmless, harmlessTicked, presetSafe},
		{"a backend in part goes out, not on", "withoutDangerous, backend bank",
			testBooksAdmin, bankOffTicked, presetSafe},
		{"and comes back in part", "withoutDangerous, backend bank, backend bank",
			harmless, harmlessTicked, presetSafe},
		{"a backend with dangerous entries only, asked for", "withoutDangerous, backend mail",
			"mail:dangerous books:admin bank:read", "books=some bank=some mail=on", presetCustom},
		{"an entry switched off stays off with its backend", "entry bank:dangerous off, backend bank, backend bank",
			"books:dangerous mail:dangerous books:admin bank:read", "books=on bank=some mail=on", presetCustom},
		{"an entry of a backend taken out comes back alone", "backend bank, entry bank:read on",
			"books:dangerous mail:dangerous books:admin bank:read", "books=on bank=some mail=on", presetCustom},
		{"the last entry switched off unticks the backend", "entry mail:dangerous off",
			"books:dangerous bank:dangerous books:admin bank:read", "books=on bank=on mail=off", presetCustom},
		{"a backend emptied by hand comes back as the preset has it", "withoutDangerous, entry bank:read off, backend bank",
			harmless, harmlessTicked, presetSafe},
		{"an entry switched off stays off without dangerous", "entry bank:read off, withoutDangerous",
			testBooksAdmin, bankOffTicked, presetSafe},
		{"the rest of a backend taken out stays out without dangerous", "backend books, entry books:dangerous on, withoutDangerous",
			testBankRead, "books=off bank=some mail=off", presetSafe},
		{"an entry switched off after without dangerous", "withoutDangerous, entry bank:read off",
			testBooksAdmin, bankOffTicked, presetCustom},
		{"a preset chosen before as requested is forgotten", "withoutDangerous, all, entry books:admin off, entry books:dangerous off, backend books",
			everything, allTicked, presetAll},
		{"back to the kit as requested", "backend books, entry bank:read off, all",
			everything, allTicked, presetAll},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJSSelection(t, scopes, nil, nil)
			for _, a := range strings.Split(tc.actions, ", ") {
				if a != "" {
					j.do(a)
				}
			}
			if got := j.granted(); got != tc.granted {
				t.Errorf("granted = %q, want %q", got, tc.granted)
			}
			if got := j.states(); got != tc.states {
				t.Errorf("backends = %q, want %q", got, tc.states)
			}
			if got := j.eval("sel.preset()"); got != tc.preset {
				t.Errorf("preset = %q, want %q", got, tc.preset)
			}
		})
	}
}

// "Without dangerous actions" leaves out a scope that covers a whole backend,
// as that includes the dangerous actions. It is no choice for a kit that is
// the same or empty without them, and says beforehand what it would grant.
func TestSelection_WithoutDangerous(t *testing.T) {
	for _, tc := range []struct {
		name    string
		scopes  []string
		hasSafe bool
		granted string
	}{
		{"a whole backend", []string{testBooksAdmin, testBank}, true, testBooksAdmin},
		{"every tool", []string{testBooksAdmin, "*"}, true, testBooksAdmin},
		{"nothing dangerous", []string{testBooksAdmin, testBankRead}, false, testBooksAdmin + " " + testBankRead},
		{"nothing else", []string{testBooksDanger, testBank}, false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJSSelection(t, tc.scopes, nil, nil)
			if got := j.eval("sel.hasSafe"); got != strconv.FormatBool(tc.hasSafe) {
				t.Errorf("hasSafe = %s, want %t", got, tc.hasSafe)
			}
			announced := j.eval("sel.safeMask().join()")
			j.do("withoutDangerous")
			if got := j.granted(); got != tc.granted {
				t.Errorf("granted = %q, want %q", got, tc.granted)
			}
			if got := j.eval("on.join()"); got != announced {
				t.Errorf("granted = %s, announced %s", got, announced)
			}
		})
	}

	j := newJSSelection(t, []string{testBooksAdmin, testBankRead}, nil, nil)
	j.do("backend bank")
	if got := j.eval("sel.preset()"); got != presetCustom {
		t.Errorf("preset of a kit without dangerous actions and a backend out = %q, want %q", got, presetCustom)
	}

	j = newJSSelection(t, []string{testBooksDanger, testBankRead}, nil, nil)
	j.do("backend bank")
	if got := j.eval("sel.safeMask().some(Boolean)"); got != "false" {
		t.Error("without dangerous actions would grant something, though only dangerous ones are left")
	}
}

// What a statement was written for does not follow later changes.
func TestSelection_Snapshot(t *testing.T) {
	j := newJSSelection(t, []string{testBooksAdmin, testBankRead, "bank:write", "mail:read"}, []string{testBankTool, "other_tool"}, nil)
	j.do("entry bank:write off")
	j.do("entry other_tool off")
	j.do("backend mail")
	j.eval("const kept = sel.snapshot()")
	j.do("backend bank")
	j.do("backend mail")
	if got, want := j.eval("kept.preset + ' ' + kept.states.join()"), "custom on,some,some,off"; got != want {
		t.Errorf("snapshot after a change = %q, want %q", got, want)
	}
	const want = `{"granted":[{"backend":"books","part":false,"entries":["books:admin"]},` +
		`{"backend":"","part":true,"entries":["bank_pay"]},` +
		`{"backend":"bank","part":true,"entries":["bank:read"]}],` +
		`"left":[{"backend":"mail","part":false,"entries":["mail:read"]}]}`
	if got := j.eval("JSON.stringify(sel.summary(kept))"); got != want {
		t.Errorf("summary after a change = %s, want %s", got, want)
	}
}

// An entry switched off is still granted when one that stays on covers it,
// and the page says so instead of showing it as left out.
func TestSelection_Covered(t *testing.T) {
	bankTool := []EntryCoverage{{Entry: testBankTool, Tool: true, Backend: testBank, Access: testAccessWrite, Tools: 1}}
	for _, tc := range []struct {
		name     string
		scopes   []string
		tools    []string
		actions  []string
		coverage string // by the entry in brackets when it is another one
		states   string
	}{
		{"by the whole backend", []string{testBank, testBankDanger, testBooksAdmin}, nil, []string{actBankDangerOff},
			"bank bank:dangerous(bank) books:admin", "bank=on books=on"},
		{"a tool by a scope", []string{"bank:write", testBooksAdmin}, []string{testBankTool}, []string{"entry bank_pay off"},
			"books:admin bank:write bank_pay(bank:write)", "books=on bank=on"},
		{"a tool of another class", []string{testBankRead, testBooksAdmin}, []string{testBankTool}, []string{"entry bank_pay off"},
			"books:admin bank_pay(-) bank:read", "books=on bank=some"},
		{"not by one narrower", []string{testBank, testBankRead, testBooksAdmin}, nil, []string{actBankOff},
			"bank(-) books:admin bank:read", "bank=some books=on"},
		{"by every backend", []string{"*:read", testBankRead}, nil, []string{"entry bank:read off"},
			"*:read bank:read(*:read)", "-=on bank=on"},
		{"not once the backend is out", []string{testBank, testBankDanger, testBooksAdmin}, nil, []string{actBankDangerOff, "backend bank"},
			"bank(-) bank:dangerous(-) books:admin", "bank=off books=on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJSSelection(t, tc.scopes, tc.tools, bankTool)
			for _, a := range tc.actions {
				j.do(a)
			}
			by := strings.Split(j.eval("sel.coveredBy(on).join()"), ",")
			got := make([]string, len(j.entries))
			for i, e := range j.entries {
				got[i] = e.Entry
				if k, _ := strconv.Atoi(by[i]); k < 0 {
					got[i] += "(-)"
				} else if k != i {
					got[i] += "(" + j.entries[k].Entry + ")"
				}
			}
			if s := strings.Join(got, " "); s != tc.coverage {
				t.Errorf("covered = %q, want %q", s, tc.coverage)
			}
			if s := j.states(); s != tc.states {
				t.Errorf("backends = %q, want %q", s, tc.states)
			}
		})
	}
}

// A tool counts once, however many of the granted entries cover it, and under
// the most far-reaching of them.
func TestSelection_Count(t *testing.T) {
	const everyAdmin = "*:admin"
	scopes := []string{testBankDanger, testBank, testBooksAdmin, everyAdmin}
	coverage := []EntryCoverage{
		{Entry: testBankDanger, Tools: 4, New: 4}, {Entry: testBank, Tools: 10, New: 6},
		{Entry: testBooksAdmin, Tools: 3, New: 3}, {Entry: everyAdmin, Tools: 5, New: 5},
	}
	shares := []ToolShare{
		{Entries: []int{0, 1}, Tools: 4, New: 4}, {Entries: []int{1}, Tools: 5, New: 1}, {Entries: []int{1, 3}, Tools: 1, New: 1},
		{Entries: []int{2, 3}, Tools: 3, New: 3}, {Entries: []int{3}, Tools: 1, New: 1},
	}
	const inBank = "sel.groups.findIndex((g) => g.backend === 'bank')"
	for _, tc := range []struct {
		name     string
		scopes   []string
		shares   []ToolShare
		action   string
		args     string
		tools    int
		fresh    int
		all      int
		byEffect string
	}{
		{"everything", scopes, shares, "all", "on", 14, 10, 14, `{"all":10,"admin":4}`},
		{"an entry another one covers", scopes, shares, actBankDangerOff, "on", 14, 10, 14, `{"all":10,"admin":4}`},
		{"an entry others cover in part", scopes, shares, actBankOff, "on", 9, 9, 14, `{"dangerous":4,"admin":5}`},
		{"a class of every backend", scopes, shares, "entry *:admin off", "on", 13, 9, 14, `{"all":10,"admin":3}`},
		{"nothing", scopes, shares, "all", "on.map(() => false)", 0, 0, 14, `{}`},
		{"one backend", scopes, shares, actBankOff, "on, " + inBank, 5, 5, 10, `{"dangerous":4,"admin":1}`},
		{"no overlap", []string{testBankDanger, testBooksAdmin}, nil, actBankDangerOff, "on", 3, 3, 7, `{"admin":3}`},
		{"covered, without shares", scopes[:2], nil, actBankDangerOff, "on", 14, 10, 14, `{"all":14}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJSSelection(t, tc.scopes, nil, coverage, tc.shares...)
			j.do(tc.action)
			want := fmt.Sprintf(`{"tools":%d,"fresh":%d,"all":%d,"by":%s}`, tc.tools, tc.fresh, tc.all, tc.byEffect)
			if got := j.eval("JSON.stringify(sel.count(" + tc.args + "))"); got != want {
				t.Errorf("count = %s, want %s", got, want)
			}
		})
	}
}

// A choice by backend is offered only where it holds: with several backends
// and without an entry that covers every backend. A single tool belongs to
// the backend its calls go to; one without a known backend is shown apart.
func TestSelection_ByBackend(t *testing.T) {
	bankTool := []EntryCoverage{{Entry: testBankTool, Tool: true, Backend: testBank, Access: testAccessWrite, Tools: 1}}
	for _, tc := range []struct {
		name     string
		scopes   []string
		tools    []string
		coverage []EntryCoverage
		want     bool
		backends string
	}{
		{"several backends", []string{testBooksAdmin, testBank}, nil, nil, true, "bank=on books=on"},
		{"one backend", []string{testBooksAdmin, "books:read"}, nil, nil, false, "books=on"},
		{"every backend", []string{"*:admin", "*:dangerous"}, nil, nil, false, "-=on"},
		{"every backend for one class", []string{"*:read", testBooksAdmin, "bank:admin"}, nil, nil, false, "books=on bank=on -=on"},
		{"a tool of a backend", []string{testBooksAdmin, testBankRead}, []string{testBankTool}, bankTool, true, "books=on bank=on"},
		{"a tool without a known backend", []string{testBooksAdmin}, []string{testBankTool}, nil, true, "books=on -=on"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := newJSSelection(t, tc.scopes, tc.tools, tc.coverage)
			if got := j.eval("sel.byBackend"); got != strconv.FormatBool(tc.want) {
				t.Errorf("byBackend = %s, want %t", got, tc.want)
			}
			if got := j.states(); got != tc.backends {
				t.Errorf("backends = %q, want %q", got, tc.backends)
			}
		})
	}

	j := newJSSelection(t, []string{testBooksAdmin, testBankRead}, []string{testBankTool}, bankTool)
	j.do("backend bank")
	if got := j.granted(); got != testBooksAdmin {
		t.Errorf("without the backend bank granted = %q, want its tool left out as well", got)
	}
}
