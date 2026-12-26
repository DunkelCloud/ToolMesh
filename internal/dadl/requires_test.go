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

package dadl

import (
	"slices"
	"strings"
	"testing"
)

func TestParseVersion(t *testing.T) {
	tests := []struct {
		in     string
		want   [3]int
		wantOK bool
	}{
		{"0.9.0", [3]int{0, 9, 0}, true},
		{"1.2", [3]int{1, 2, 0}, true},
		{"v1.2.3", [3]int{1, 2, 3}, true},
		{" 1.0.0 ", [3]int{1, 0, 0}, true},
		{testVersionDev, [3]int{}, false},
		{"1.0.0-rc1", [3]int{}, false},
		{"1", [3]int{}, false},
		{"", [3]int{}, false},
	}
	for _, tt := range tests {
		got, ok := parseVersion(tt.in)
		if ok != tt.wantOK {
			t.Errorf("parseVersion(%q) ok = %v, want %v", tt.in, ok, tt.wantOK)
			continue
		}
		if ok && got != tt.want {
			t.Errorf("parseVersion(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestVersionRange(t *testing.T) {
	tests := []struct {
		name      string
		rangeExpr string
		current   string
		want      bool
		wantErr   string
	}{
		{name: "gte satisfied exact", rangeExpr: testRangeGte090, current: "0.9.0", want: true},
		{name: "gte satisfied above", rangeExpr: testRangeGte090, current: "1.4.2", want: true},
		{name: "gte unsatisfied", rangeExpr: testRangeGte090, current: "0.8.9", want: false},
		{name: "and both hold", rangeExpr: ">=0.9.0, <2.0.0", current: "1.5.0", want: true},
		{name: "and upper bound violated", rangeExpr: ">=0.9.0, <2.0.0", current: "2.0.0", want: false},
		{name: "exact match", rangeExpr: "=1.2.3", current: testVersion123, want: true},
		{name: "exact mismatch", rangeExpr: "=1.2.3", current: "1.2.4", want: false},
		{name: "bare version means exact", rangeExpr: testVersion123, current: testVersion123, want: true},
		{name: "gt patch above short form", rangeExpr: ">1.0", current: "1.0.1", want: true},
		{name: "lte satisfied", rangeExpr: "<=1.0.0", current: testVersion100, want: true},
		{name: "malformed operator", rangeExpr: "~1.0.0", current: testVersion100, wantErr: "invalid version"},
		{name: "empty clause", rangeExpr: ">=1.0.0,,<2.0.0", current: "1.5.0", wantErr: "empty clause"},
		{name: "garbage version", rangeExpr: ">=banana", current: testVersion100, wantErr: "invalid version"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clauses, err := parseVersionRange(tt.rangeExpr)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("parseVersionRange(%q) error = %v, want containing %q", tt.rangeExpr, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("parseVersionRange(%q) unexpected error: %v", tt.rangeExpr, err)
			}
			current, ok := parseVersion(tt.current)
			if !ok {
				t.Fatalf("bad test fixture version %q", tt.current)
			}
			got := true
			for _, c := range clauses {
				if !c.satisfiedBy(current) {
					got = false
					break
				}
			}
			if got != tt.want {
				t.Errorf("range %q vs %s = %v, want %v", tt.rangeExpr, tt.current, got, tt.want)
			}
		})
	}
}

func TestCheckRequires(t *testing.T) {
	tests := []struct {
		name        string
		requires    *RequiresConfig
		version     string
		wantErr     string
		wantWarning string
	}{
		{
			name:     "nil requires passes",
			requires: nil,
			version:  testVersion100,
		},
		{
			name:     "implemented features pass",
			requires: &RequiresConfig{Features: []string{"composites", "file_url", "refresh_token"}},
			version:  testVersion100,
		},
		{
			// A file lists it so that a version sending arrays in a
			// query as one Go-formatted value refuses the file.
			name:     "array_query is implemented",
			requires: &RequiresConfig{Features: []string{"array_query"}},
			version:  testVersion100,
		},
		{
			// The last identifier of spec v0.2 to be implemented; it was
			// the example of a refused one until then.
			name:     "refresh_token_rotation is implemented",
			requires: &RequiresConfig{Features: []string{FeatureRefreshTokenRotation}},
			version:  testVersion100,
		},
		{
			name:     "unknown feature identifier refused",
			requires: &RequiresConfig{Features: []string{"warp_drive"}},
			version:  testVersion100,
			wantErr:  `requires feature "warp_drive"`,
		},
		{
			name:     "empty feature identifier refused",
			requires: &RequiresConfig{Features: []string{""}},
			version:  testVersion100,
			wantErr:  "empty feature identifier",
		},
		{
			name:     "version range satisfied",
			requires: &RequiresConfig{ToolMesh: testRangeGte090},
			version:  testVersion100,
		},
		{
			name:     "version range unsatisfied",
			requires: &RequiresConfig{ToolMesh: ">=2.0.0"},
			version:  testVersion100,
			wantErr:  `requires toolmesh ">=2.0.0"`,
		},
		{
			name:     "malformed range is an error even on dev builds",
			requires: &RequiresConfig{ToolMesh: "banana"},
			version:  testVersionDev,
			wantErr:  "requires.toolmesh",
		},
		{
			name:        "non-semver build skips range with warning",
			requires:    &RequiresConfig{ToolMesh: ">=99.0.0"},
			version:     testVersionDev,
			wantWarning: "not checked",
		},
		{
			name:     "feature check runs before version skip",
			requires: &RequiresConfig{ToolMesh: ">=0.1.0", Features: []string{"warp_drive"}},
			version:  testVersionDev,
			wantErr:  `requires feature "warp_drive"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec := &Spec{Requires: tt.requires}
			err := checkRequires(spec, tt.version)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("checkRequires() error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("checkRequires() unexpected error: %v", err)
			}
			if tt.wantWarning != "" {
				if len(spec.Warnings) != 1 || !strings.Contains(spec.Warnings[0], tt.wantWarning) {
					t.Fatalf("warnings = %v, want one containing %q", spec.Warnings, tt.wantWarning)
				}
			} else if len(spec.Warnings) != 0 {
				t.Fatalf("unexpected warnings: %v", spec.Warnings)
			}
		})
	}
}

// TestParseBytes_RequiresGate exercises the gate end-to-end through
// ParseBytes. The test binary carries version.Version == "dev", so the
// toolmesh range path is covered by the dev-skip warning case.
func TestParseBytes_RequiresGate(t *testing.T) {
	base := `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
%s
backend:
  name: test-api
  type: rest
  base_url: https://api.example.com
  tools:
    get_item:
      method: GET
      path: /items/{id}
      params:
        id: { type: integer, in: path, required: true }
`
	t.Run("satisfied features load", func(t *testing.T) {
		yaml := strings.Replace(base, "%s", "requires:\n  features: [composites, file_url]", 1)
		spec, err := ParseBytes([]byte(yaml))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(spec.Warnings) != 0 {
			t.Errorf("unexpected warnings: %v", spec.Warnings)
		}
	})
	t.Run("missing feature refuses load", func(t *testing.T) {
		yaml := strings.Replace(base, "%s", "requires:\n  features: [warp_drive]", 1)
		_, err := ParseBytes([]byte(yaml))
		if err == nil || !strings.Contains(err.Error(), "refusing to load dadl") || !strings.Contains(err.Error(), `"warp_drive"`) {
			t.Fatalf("error = %v, want refusal naming warp_drive", err)
		}
	})
	t.Run("dev build skips version range with warning", func(t *testing.T) {
		yaml := strings.Replace(base, "%s", "requires:\n  toolmesh: \">=99.0.0\"", 1)
		spec, err := ParseBytes([]byte(yaml))
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(spec.Warnings) != 1 || !strings.Contains(spec.Warnings[0], "not checked") {
			t.Fatalf("warnings = %v, want dev-skip note", spec.Warnings)
		}
	})
	t.Run("empty requires block loads", func(t *testing.T) {
		yaml := strings.Replace(base, "%s", "requires: {}", 1)
		if _, err := ParseBytes([]byte(yaml)); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})
}

func TestParseBytes_UnknownKeyWarnings(t *testing.T) {
	yaml := `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
frobnicate: true
_workspace:
  reusable: &anchor "x"
backend:
  name: test-api
  type: rest
  base_url: https://api.example.com
  heartbeat:
    tool: get_item
  tools:
    get_item:
      method: GET
      path: /items/{id}
      stream_mode: chunked
      params:
        id: { type: integer, in: path, required: true, descriptionn: "typo" }
`
	spec, err := ParseBytes([]byte(yaml))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	wantSubstrings := []string{
		`unknown key "frobnicate" in top level`,
		`unknown key "heartbeat" in backend`,
		`unknown key "stream_mode" in tool definition`,
		`unknown key "descriptionn" in parameter definition`,
	}
	if len(spec.Warnings) != len(wantSubstrings) {
		t.Fatalf("got %d warnings, want %d: %v", len(spec.Warnings), len(wantSubstrings), spec.Warnings)
	}
	for i, want := range wantSubstrings {
		if !strings.Contains(spec.Warnings[i], want) {
			t.Errorf("warning[%d] = %q, want containing %q", i, spec.Warnings[i], want)
		}
		if !strings.Contains(spec.Warnings[i], "line ") {
			t.Errorf("warning[%d] = %q, want a line number", i, spec.Warnings[i])
		}
	}
	if spec.ContentHash == "" {
		t.Error("ContentHash must still be computed when warnings exist")
	}
}

// TestParseBytes_UnknownKeyWarningsDeduped pins the aggregation: the same
// unknown key across many tools yields one warning carrying a count.
//
// The fixture key must be one the runtime does not implement — it was
// max_body_size until that landed, at which point this test started asserting
// on a key that no longer warns. stream_mode matches the sibling test above;
// if it is ever implemented, swap in another unimplemented key rather than
// weakening the assertion.
func TestParseBytes_UnknownKeyWarningsDeduped(t *testing.T) {
	yaml := `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
backend:
  name: test-api
  type: rest
  base_url: https://api.example.com
  tools:
    upload_a:
      method: POST
      path: /a
      stream_mode: chunked
    upload_b:
      method: POST
      path: /b
      stream_mode: buffered
`
	spec, err := ParseBytes([]byte(yaml))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(spec.Warnings) != 1 {
		t.Fatalf("got %d warnings, want 1 deduped: %v", len(spec.Warnings), spec.Warnings)
	}
	if !strings.Contains(spec.Warnings[0], `unknown key "stream_mode"`) ||
		!strings.Contains(spec.Warnings[0], "2 occurrences") {
		t.Errorf("warning = %q, want stream_mode with occurrence count", spec.Warnings[0])
	}
}

// TestParseBytes_SpecConformantKeysDoNotWarn pins the documentation
// passthrough: every key the spec defines and the runtime deliberately
// leaves uninterpreted must parse without an unknown-key warning.
func TestParseBytes_SpecConformantKeysDoNotWarn(t *testing.T) {
	yaml := `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
credits:
  - "Jane Doe (@janedoe)"
source_name: "Example API"
source_url: https://docs.example.com
date: "2026-08-05"
_anchors:
  shared: &page_size 50
backend:
  name: test-api
  type: rest
  base_url: https://api.example.com
  arazzo_source: workflows.arazzo.yaml
  coverage:
    focus: "items and search"
    areas: [items]
  hints:
    get_item:
      rate_limit: "10/s"
  setup:
    credential: EXAMPLE_TOKEN
    steps: ["create a token"]
  examples:
    - title: "Fetch one item"
      code: "await api.get_item({id: 1})"
  tools:
    get_item:
      method: GET
      path: /items/{id}
      description: "Fetch a single item"
      depends_on: [list_items]
      params:
        id: { type: integer, in: path, required: true, description: "Item id" }
    list_items:
      method: GET
      path: /items
      description: "List items"
`
	spec, err := ParseBytes([]byte(yaml))
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(spec.Warnings) != 0 {
		t.Fatalf("spec-conformant keys must not warn, got: %v", spec.Warnings)
	}
	if spec.Backend.Tools["get_item"].Params["id"].Description != "Item id" {
		t.Error("param description not parsed")
	}
	if got := spec.Backend.Tools["get_item"].DependsOn; len(got) != 1 || got[0] != testToolListItems {
		t.Errorf("tool depends_on not parsed, got %v", got)
	}
}

// requiredRedactDoc builds a file whose requires block lists features and
// whose tools and defaults are given as YAML below backend.
func requiredRedactDoc(features, body string) []byte {
	requires := ""
	if features != "" {
		requires = "requires:\n  features: [" + features + "]\n"
	}
	return []byte("spec: \"https://dadl.ai/spec/dadl-spec-v0.2.md\"\n" + requires + `backend:
  name: test-api
  type: rest
  base_url: https://api.example.com
` + body)
}

// TestRequiredRedact pins that a file listing redact in requires.features
// is refused when a key that ToolMesh would ignore may be its masking. The
// first case is the one that let a secret through until v0.7.0.
func TestRequiredRedact(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		wantErr string // "" = loads when redact is listed
		// wantWarnings is the number of warnings of the same file without
		// the requires entry, which must load in every case.
		wantWarnings int
	}{
		{
			name: "misspelled redact",
			body: `  tools:
    list_hooks:
      method: GET
      path: /hooks
      response:
        redcat: ["$[*].secret"]
`,
			wantErr:      `the key "redcat" in response (line 13)`,
			wantWarnings: 1,
		},
		{
			name: "misspelled in one tool, right in another",
			body: `  tools:
    get_hook:
      method: GET
      path: /hooks/{id}
      params:
        id: { type: string, in: path, required: true }
      response:
        redact: ["$.secret"]
    list_hooks:
      method: GET
      path: /hooks
      response:
        redacted: ["$[*].secret"]
`,
			wantErr:      `the key "redacted" in response`,
			wantWarnings: 1,
		},
		{
			name: "misspelled in defaults",
			body: `  defaults:
    response:
      redcat: ["$.secret"]
  tools:
    t: { method: GET, path: /x }
`,
			wantErr:      `the key "redcat" in response`,
			wantWarnings: 1,
		},
		{
			name: "one level too high",
			body: `  tools:
    list_hooks:
      method: GET
      path: /hooks
      redact: ["$[*].secret"]
`,
			wantErr:      `the key "redact" in tool definition (line 12) is not read there`,
			wantWarnings: 1,
		},
		{
			name: "below a misnamed response",
			body: `  tools:
    get_hook:
      method: GET
      path: /hook
      response:
        redact: ["$.secret"]
    list_hooks:
      method: GET
      path: /hooks
      resp:
        redact: ["$[*].secret"]
`,
			wantErr:      `the key "resp" in tool definition (line 17)`,
			wantWarnings: 1,
		},
		{
			name: "below a misnamed response that is an alias",
			body: `  defaults:
    response: &masked
      redact: ["$.secret"]
  tools:
    list_hooks:
      method: GET
      path: /hooks
      resp: *masked
`,
			wantErr:      `the key "resp" in tool definition`,
			wantWarnings: 1,
		},
		{
			name: "misspelled in an anchor that is merged in",
			body: `  defaults:
    response:
      redact: ["$.secret"]
  tools:
    get_hook:
      method: GET
      path: /hook
      response: &masked
        redcat: ["$.token"]
    list_hooks:
      method: GET
      path: /hooks
      response:
        <<: *masked
        max_items: 5
`,
			wantErr:      `the key "redcat" in response (line 16)`,
			wantWarnings: 1,
		},
		{
			name: "no redact path at all",
			body: `  tools:
    t: { method: GET, path: /x }
`,
			wantErr: "no response block declares a redact path",
		},
		{
			name: "redact without a value",
			body: `  tools:
    t:
      method: GET
      path: /x
      response:
        redact:
`,
			wantErr: "no response block declares a redact path",
		},
		{
			name: "redact in a tool",
			body: `  tools:
    t:
      method: GET
      path: /x
      response:
        redact: ["$.secret"]
`,
		},
		{
			name: "redact in defaults",
			body: `  defaults:
    response:
      redact: ["$.secret"]
  tools:
    t: { method: GET, path: /x }
`,
		},
		{
			// An unknown key elsewhere cannot be the masking, so the
			// tolerance of spec §15.3 stays.
			name: "unknown key outside the response",
			body: `  shiny_new_key: { a: 1 }
  tools:
    t:
      method: GET
      path: /x
      response:
        redact: ["$.secret"]
`,
			wantWarnings: 1,
		},
		{
			// The decoder skips the value of an unknown key, so nothing
			// before the check has met the loop.
			name: "unknown key whose value refers to itself",
			body: `  shiny_new_key: &loop
    a: *loop
  tools:
    t:
      method: GET
      path: /x
      response:
        redact: ["$.secret"]
`,
			wantWarnings: 1,
		},
		{
			name: "a parameter named redact",
			body: `  tools:
    t:
      method: GET
      path: /x
      params:
        redact: { type: boolean, in: query }
      response:
        redact: ["$.secret"]
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseBytes(requiredRedactDoc(FeatureRedact, tt.body))
			switch {
			case tt.wantErr == "" && err != nil:
				t.Errorf("with requires: unexpected error: %v", err)
			case tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)):
				t.Errorf("with requires: error = %v, want containing %q", err, tt.wantErr)
			}

			spec, err := ParseBytes(requiredRedactDoc("", tt.body))
			if err != nil {
				t.Fatalf("without requires: a runtime warns and ignores (spec 15.3), got error: %v", err)
			}
			if len(spec.Warnings) != tt.wantWarnings {
				t.Errorf("without requires: warnings = %v, want %d", spec.Warnings, tt.wantWarnings)
			}
		})
	}
}

func TestUndeclaredFeatures(t *testing.T) {
	const (
		redactTool = `  tools:
    t:
      method: GET
      path: /x
      response:
        redact: ["$.secret"]
`
		redactDefaults = `  defaults:
    response:
      redact: ["$.secret"]
  tools:
    t: { method: GET, path: /x }
`
		idempotentTool = `  tools:
    t:
      method: POST
      path: /x
      idempotency: { header: Idempotency-Key }
`
		plain = `  tools:
    t: { method: GET, path: /x }
`
	)
	tests := []struct {
		name, features, body string
		want                 []string
	}{
		{"redact in a tool", "", redactTool, []string{FeatureRedact}},
		{"redact in defaults", "", redactDefaults, []string{FeatureRedact}},
		{"redact listed", FeatureRedact, redactTool, nil},
		{"redact used, another feature listed", "composites", redactTool, []string{FeatureRedact}},
		{"idempotency", "", idempotentTool, []string{FeatureIdempotency}},
		{"idempotency listed", FeatureIdempotency, idempotentTool, nil},
		{"nothing to declare", "", plain, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := ParseBytes(requiredRedactDoc(tt.features, tt.body))
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := UndeclaredFeatures(spec); !slices.Equal(got, tt.want) {
				t.Errorf("UndeclaredFeatures = %v, want %v", got, tt.want)
			}
		})
	}
}
