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
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestGate_UnknownToolRefs(t *testing.T) {
	const known = "items_list"
	dir := t.TempDir()
	for name, source := range map[string]string{
		"a.js":      "// \"items_dropped\" in a comment\nif (ctx.tool === \"items_list\") {}\nif (ctx.tool === \"items_lst\") {}\n",
		"b.js":      "switch (ctx.tool) {\ncase \"other\": break;\n}\nvar names = [\n\"items_remove\"];\n",
		"notes.txt": "ctx.tool === \"items_x\"",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g, err := New(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := g.PolicyFiles(), []string{"a.js", "b.js"}; !slices.Equal(got, want) {
		t.Errorf("PolicyFiles = %q, want %q", got, want)
	}
	var got []string
	for _, r := range g.UnknownToolRefs([]string{known}) {
		got = append(got, fmt.Sprintf("%s:%d %s %v", r.Policy, r.Line, r.Literal, r.CloseMatches))
	}
	want := []string{"a.js:3 items_lst [items_list]", "b.js:2 other []", "b.js:5 items_remove []"}
	if !slices.Equal(got, want) {
		t.Errorf("UnknownToolRefs = %q, want %q", got, want)
	}
	if got := g.UnknownToolRefs(nil); got != nil {
		t.Errorf("without tools to compare with: %+v", got)
	}
}

func TestCloseMatches_OfAnyLength(t *testing.T) {
	const github, items = "github", "items_list"
	known := []string{github, "gitlab", "echo", items, "", "nope_at_all"}
	for name, want := range map[string][]string{
		"githb":           {github},
		"gitub":           {github},
		"ecko":            {"echo"},
		"gone":            {},
		"items":           {items},
		"items_list_more": {items},
		"items_lisst":     {items},
	} {
		if got := CloseMatches(name, known); !slices.Equal(got, want) {
			t.Errorf("CloseMatches(%q) = %q, want %q", name, got, want)
		}
	}
	if len(known) != 6 || known[4] != "" {
		t.Errorf("the names passed in changed: %q", known)
	}
}
