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
	"fmt"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
)

// executeCodeDescription returns the description execute_code has with the
// given backends.
func executeCodeDescription(t *testing.T, infos []backend.BackendInfo) string {
	t.Helper()
	h := NewHandler(nil, &summarizingBackend{infos: infos}, nil, "", nil, newQuietMCPLogger(), false)
	tools, err := h.BuildToolList(context.Background())
	if err != nil {
		t.Fatalf("BuildToolList: %v", err)
	}
	for _, tool := range tools {
		if tool.Name == toolExecuteCode {
			return tool.Description
		}
	}
	t.Fatal("no execute_code in the tool list")
	return ""
}

// longText returns a text of n characters made of words.
func longText(n int) string {
	return strings.Repeat("lorem ipsum ", n/12+1)[:n-1] + "."
}

// TestExecuteCodeDescription_KeepsToTheLimit pins that no number of backends
// and no length of their texts makes the description longer than what Claude
// Code keeps of it, and that the hints of the operator survive whole.
func TestExecuteCodeDescription_KeepsToTheLimit(t *testing.T) {
	const operatorHint = "Query this FIRST before you search the web."
	for _, tc := range []struct {
		name            string
		backends, chars int
	}{
		{name: "few with short texts", backends: 3, chars: 80},
		{name: "one with a very long text", backends: 1, chars: 60000},
		{name: "many", backends: 70, chars: 300},
		{name: "very many", backends: 400, chars: 300},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var infos []backend.BackendInfo
			for i := range tc.backends {
				infos = append(infos, backend.BackendInfo{Name: fmt.Sprintf("api-%03d", i), Description: longText(tc.chars)})
			}
			infos = append(infos, backend.BackendInfo{Name: "zz-notes", Hint: operatorHint})
			desc := executeCodeDescription(t, infos)

			if n := textLen(desc); n > maxToolDescription {
				t.Errorf("description has %d characters, more than %d", n, maxToolDescription)
			}
			if !strings.Contains(desc, "zz-notes: "+operatorHint) {
				t.Error("the hint of the operator is missing or shortened")
			}
			for _, info := range infos {
				if !strings.Contains(desc, info.Name) {
					t.Errorf("backend %s is not named", info.Name)
				}
			}
		})
	}
}

// TestBuildGroupedHints_Room pins what is shortened first when the texts do
// not fit, and what stays.
func TestBuildGroupedHints_Room(t *testing.T) {
	const short = "Task tracker."
	long := longText(400)
	infos := []backend.BackendInfo{
		{Name: "alpha", Description: long},
		{Name: "beta", Description: short},
		{Name: "gamma", Description: long, SpecID: "g"},
		{Name: "gamma-2", Description: long, SpecID: "g"},
		{Name: "omega", Hint: longText(200)},
	}

	t.Run("hints of the operator come first", func(t *testing.T) {
		got := buildGroupedHints(infos, maxToolDescription)
		want := "omega: " + longText(200) + "; alpha: " + long + "; beta: " + short + "; gamma, gamma-2: " + long
		if got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	})

	t.Run("only the long descriptions are shortened, to one length", func(t *testing.T) {
		got := buildGroupedHints(infos, 500)
		if n := textLen(got); n > 500 || n < 450 {
			t.Errorf("%d characters, want the room of 500 used", n)
		}
		parts := strings.Split(got, catalogSeparator)
		if len(parts) != 4 {
			t.Fatalf("%d entries, want 4: %q", len(parts), got)
		}
		if parts[0] != "omega: "+longText(200) {
			t.Errorf("the hint of the operator is shortened: %q", parts[0])
		}
		if parts[2] != "beta: "+short {
			t.Errorf("the short description is changed: %q", parts[2])
		}
		a, g := strings.TrimPrefix(parts[1], "alpha: "), strings.TrimPrefix(parts[3], "gamma, gamma-2: ")
		if a != g || !strings.HasSuffix(a, "…") {
			t.Errorf("the long descriptions differ or have no ellipsis: %q, %q", a, g)
		}
	})

	t.Run("descriptions go before the hint does", func(t *testing.T) {
		if got, want := buildGroupedHints(infos, 230), "omega: "+longText(200); got != want {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	})

	t.Run("a hint too long for the room is shortened", func(t *testing.T) {
		got := buildGroupedHints(infos, 100)
		if n := textLen(got); n > 100 || !strings.HasPrefix(got, "omega: lorem") || !strings.HasSuffix(got, "…") {
			t.Errorf("%d characters: %q", n, got)
		}
	})

	for _, room := range []int{20, 0, -5} {
		if got := buildGroupedHints(infos, room); got != "" {
			t.Errorf("room %d: got %q, want nothing", room, got)
		}
	}
}

func TestShortenText(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		limit      int
		want       string
	}{
		{name: "fits", text: "all of it", limit: 9, want: "all of it"},
		{name: "ends after a word", text: "tasks and boards", limit: 12, want: "tasks and…"},
		{name: "cut exactly at a space", text: "one two three", limit: 8, want: "one two…"},
		{name: "no punctuation before the ellipsis", text: "one, two, three", limit: 11, want: "one, two…"},
		{name: "a long word is cut where it is", text: "see https://example.com/a/very/long/path", limit: 20, want: "see https://example…"},
		{name: "umlauts count once", text: "übergrößen über alles", limit: 12, want: "übergrößen…"},
		{name: "a character outside the BMP counts twice", text: "ab😀😀😀", limit: 6, want: "ab😀…"},
		{name: "no room", text: "a few words", limit: 0, want: "…"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := shortenText(tc.text, tc.limit)
			if got != tc.want {
				t.Errorf("shortenText(%q, %d) = %q, want %q", tc.text, tc.limit, got, tc.want)
			}
			if n := textLen(got); n > max(tc.limit, 1) {
				t.Errorf("%d characters, limit %d", n, tc.limit)
			}
		})
	}
}
