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

package authz

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// CheckFile returns everything that is wrong with a file, ParseFile the first
// of it.
func TestCheckFile_AllProblems(t *testing.T) {
	const doc = `preset: teem
grants:
  - user: a
    all_tools: true
  - all_tools: true
  - user: a
    backend: [b]
denies:
  - role: r
kits:
  one:
    description: One
    grants: [":read"]
  two:
    grants: ["*"]
approvers:
  - name: bob
  - name: bob
    key_sha256: "00000000000000000000000000000000000000000000000000000000000000aa"
    kits: [three, one]
`
	f, problems := CheckFile([]byte(doc))
	want := []string{
		"7: field backend not found",
		`1: unknown preset "teem"`,
		"5: grant 2: name exactly one",
		"6: grant 3: name at least one",
		"9: deny 1: name at least one",
		`11: kit "one"`,
		`14: kit "two"`,
		`17: approver "bob": give a key_sha256`,
		`18: approver "bob" is defined twice`,
		`18: approver "bob": there is no kit "three"`,
	}
	for i, p := range problems {
		got := fmt.Sprintf("%d: %v", p.Line, p.Err)
		if i >= len(want) {
			t.Errorf("not expected: %s", got)
			continue
		}
		line, text, _ := strings.Cut(want[i], ": ")
		if !strings.HasPrefix(got, line+": ") || !strings.Contains(got, text) {
			t.Errorf("problem %d = %q, want %q", i, got, want[i])
		}
	}
	if len(problems) < len(want) {
		t.Errorf("%d problems, want %d", len(problems), len(want))
	}
	if len(f.Grants) != 3 || len(f.Approvers) != 2 {
		t.Errorf("the file holds %d grants and %d approvers, want 3 and 2", len(f.Grants), len(f.Approvers))
	}
	if _, err := ParseFile([]byte(doc)); err == nil || err.Error() != problems[0].Err.Error() {
		t.Errorf("ParseFile = %v, want the first problem", err)
	}
}

func TestFile_References(t *testing.T) {
	const doc = `preset: team
grants:
  - user: alice
    all_tools: true
  - role: support
    backends: [items]
    tools:
      - items_list
      - items_get
denies:
  - plan: free
    access: [write]
  - company: example
    backends: [wiki]
  - everyone: true
    tools: [items_drop]
kits:
  zeta:
    description: Z
    tools: [items_drop]
  alpha:
    description: A
    grants: ["*", items, "wiki:read", "*:admin", ":broken"]
approvers:
  - name: bob
    kits: [alpha]
`
	f, _ := CheckFile([]byte(doc))
	refs := f.References([]byte(doc))
	got := make([]string, 0, len(refs))
	for _, r := range refs {
		name := r.Name
		if r.Backend != "" {
			name = r.Backend + ":" + name
		}
		got = append(got, fmt.Sprintf("%d %s: %s %s", r.Line, r.Rule, r.Kind, name))
	}
	want := []string{
		"3 grant 1: user alice",
		"5 grant 2: role support",
		"6 grant 2: backend items",
		"8 grant 2: tool items_list",
		"9 grant 2: tool items_get",
		"11 deny 1: plan free",
		"12 deny 1: access write",
		"13 deny 2: company example",
		"14 deny 2: backend wiki",
		"16 deny 3: tool items_drop",
		`23 kit "alpha": backend items`,
		`23 kit "alpha": backend wiki`,
		`23 kit "alpha": access wiki:read`,
		`23 kit "alpha": access admin`,
		`20 kit "zeta": tool items_drop`,
	}
	if !slices.Equal(got, want) {
		t.Errorf("References:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// CheckNames reports the rules whose names the engine does not take, each at
// its line, and says nothing about others.
func TestFile_CheckNames(t *testing.T) {
	long := strings.Repeat("x", 600)
	doc := fmt.Sprintf(`grants:
  - user: a name with spaces
    tools: ["items_list#1"]
  - user: %[1]s
    all_tools: true
denies:
  - everyone: true
    tools: [%[1]s]
kits:
  one:
    description: One
    grants: ["*:%[1]s"]
  two:
    description: Two
    grants: ["*:read"]
`, long)
	f, problems := CheckFile([]byte(doc))
	if len(problems) > 0 {
		t.Fatalf("CheckFile = %v", problems)
	}
	want := []string{"4: grant 2: a name", "7: deny 1: a name", `10: kit "one": a name`}
	named := f.CheckNames([]byte(doc))
	got := make([]string, 0, len(named))
	for _, p := range named {
		got = append(got, fmt.Sprintf("%d: %v", p.Line, p.Err))
	}
	if !slices.EqualFunc(got, want, strings.HasPrefix) {
		t.Errorf("problems:\n%q\nwant:\n%q", got, want)
	}
	// The engine refuses the same.
	e := openTestEngine(t, filepath.Join(t.TempDir(), "authz.db"), false)
	if _, err := e.Apply(t.Context(), f.Grants, nil); err == nil {
		t.Error("the engine takes the names")
	}
}
