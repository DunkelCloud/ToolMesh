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

package openapi2dadl

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

func convertFixture(t *testing.T) *Result {
	t.Helper()
	specData, err := os.ReadFile(filepath.Join("testdata", "mini.json")) //nolint:gosec // G304: fixed test fixture
	if err != nil {
		t.Fatal(err)
	}
	profData, err := os.ReadFile(filepath.Join("testdata", "mini.profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	prof, err := LoadProfile(profData)
	if err != nil {
		t.Fatalf("LoadProfile: %v", err)
	}
	doc, err := LoadDocument(specData)
	if err != nil {
		t.Fatalf("LoadDocument: %v", err)
	}
	res, err := Convert(doc, prof, Options{SourceName: "mini.json", SourceSHA256: "0123abcd"})
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}
	return res
}

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path) //nolint:gosec // G304: fixed test fixture
	if err != nil {
		t.Fatalf("%v (run go test -update to create it)", err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s differs from the conversion; run go test ./internal/openapi2dadl -update and review the diff\n--- got ---\n%s", name, got)
	}
}

func TestConvertGolden(t *testing.T) {
	res := convertFixture(t)
	golden(t, "mini.dadl", res.DADL)
	golden(t, "mini.coverage.md", res.Report)
}

func TestConvertOutputLoads(t *testing.T) {
	res := convertFixture(t)
	spec, err := dadl.ParseBytes(res.DADL)
	if err != nil {
		t.Fatalf("generated DADL does not load: %v", err)
	}
	if len(spec.Warnings) > 0 {
		t.Fatalf("generated DADL loads with warnings: %v", spec.Warnings)
	}
	tools := spec.Backend.Tools

	// Filters, scope and unsupported bodies or responses leave these out.
	for _, gone := range []string{"list_gadgets_beta", "list_account_gadgets_old", "list_account_gadgets_hidden",
		"get_other", "export_widgets", "replace_gadgets", "update_account_widgets_script", "list_any_widgets"} {
		if _, ok := tools[gone]; ok {
			t.Errorf("tool %s should have been left out", gone)
		}
	}

	create, ok := tools["create_widgets"]
	if !ok {
		t.Fatalf("create_widgets missing; tools: %v", sortedKeys(tools))
	}
	if create.Access != accessWrite {
		t.Errorf("create_widgets access = %q, want write", create.Access)
	}
	if _, ok := create.Params["Authorization"]; ok {
		t.Error("a header parameter the backend sets itself must not become a tool parameter")
	}
	if _, ok := create.Params["id"]; ok {
		t.Error("a readOnly body property must not become a parameter")
	}
	if p := create.Params["notes"]; p.In != inQuery {
		t.Errorf("notes: query parameter must win over the optional body property, got in=%q", p.In)
	}
	if _, ok := create.Params["X-Trace"]; !ok {
		t.Error("an ordinary header parameter must be kept")
	}
	if p := create.Params["ids"]; p.Type != typeString {
		t.Errorf("ids: a query array with explode false must become a string, got %q", p.Type)
	}
	if !strings.Contains(create.Description, "Values of kind: big, small.") {
		t.Errorf("required enum values must reach the tool description without markup, got %q", create.Description)
	}
	for _, gone := range []string{"clash_widgets", "elsewhere_widgets", "events_widgets", "odd_widgets"} {
		if _, ok := tools[gone]; ok {
			t.Errorf("%s must be left out (required name clash, own server, event stream, odd placeholder)", gone)
		}
	}
	if p := create.Params["size"]; p.Type != typeNumber {
		t.Errorf("size: integer|number should be number, got %q", p.Type)
	}
	if p := create.Params["meta"]; p.Type != typeString {
		t.Errorf("meta: string|object is narrowed to string, got %q", p.Type)
	}
	if p := create.Params["mode"]; p.Type != typeString {
		t.Errorf("mode: enum of strings should be string, got %q", p.Type)
	}
	for name, p := range create.Params {
		if p.Default != nil {
			t.Errorf("%s: no default may be generated, got %v", name, p.Default)
		}
	}
	if !create.Params["name"].Required {
		t.Error("name is required in the request body")
	}

	edit := tools["edit_widgets"]
	for name, p := range edit.Params {
		if p.In == inBody && p.Required {
			t.Errorf("edit_widgets.%s: a property of oneOf variants must not be required", name)
		}
	}
	if !strings.Contains(edit.Params["kind"].Description, "round, square") {
		t.Errorf("kind: enums of all variants expected, got %q", edit.Params["kind"].Description)
	}
	if edit.Params["label"].Description != "" {
		t.Errorf("label: variants disagree, no description expected, got %q", edit.Params["label"].Description)
	}

	get := tools["get_widgets"]
	if _, ok := get.Params["stale"]; ok {
		t.Error("a path parameter that is not in the template must be dropped")
	}
	if p := get.Params["widget_id"]; p.Type != typeInteger || !p.Required {
		t.Errorf("widget_id = %+v", p)
	}
	if get.Pagination != paginationNone {
		t.Errorf("get_widgets pagination = %v, want none", get.Pagination)
	}

	list := tools["list_widgets"]
	if list.Pagination != nil {
		t.Errorf("list_widgets has page/per_page and inherits the defaults, got %v", list.Pagination)
	}
	if list.Response != nil {
		t.Errorf("list_widgets answers in the envelope and keeps the default response, got %+v", list.Response)
	}
	if _, ok := list.Params["session"]; ok {
		t.Error("cookie parameters must be dropped")
	}

	gadgets := tools["list_gadgets"]
	if _, ok := gadgets.Pagination.(map[string]any); !ok {
		t.Errorf("list_gadgets should carry the cursor pagination object, got %T", gadgets.Pagination)
	}
	if gadgets.Response == nil || gadgets.Response.ResultPath != "$" {
		t.Errorf("list_gadgets keeps the envelope so the cursor reaches the caller, got %+v", gadgets.Response)
	}

	// Two operations want get_zones_settings; both move to path names,
	// whose verb follows what the answer holds (one object).
	for _, n := range []string{"get_zone_settings_a", "get_zone_settings_b"} {
		if _, ok := tools[n]; !ok {
			t.Errorf("collision: %s missing; tools: %v", n, sortedKeys(tools))
		}
	}
	if r := tools["get_zone_settings_a"].Response; r == nil || r.ResultPath != "$" {
		t.Errorf("a JSON answer without the envelope must get result_path $, got %+v", r)
	}
	if r := tools["list_account_widgets_script"].Response; r == nil || r.ResultPath != "" {
		t.Errorf("a text answer must not get result_path, got %+v", r)
	}
}

func TestConvertDeterministic(t *testing.T) {
	first := convertFixture(t)
	for i := 0; i < 5; i++ {
		again := convertFixture(t)
		if !bytes.Equal(first.DADL, again.DADL) || !bytes.Equal(first.Report, again.Report) {
			t.Fatal("two conversions of the same input differ")
		}
	}

	// The same document with its paths in another order, as YAML.
	specData, err := os.ReadFile(filepath.Join("testdata", "mini.json"))
	if err != nil {
		t.Fatal(err)
	}
	var generic map[string]any
	if err := json.Unmarshal(specData, &generic); err != nil {
		t.Fatal(err)
	}
	reordered := yamlWithReversedPaths(t, generic)
	profData, err := os.ReadFile(filepath.Join("testdata", "mini.profile.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	prof, err := LoadProfile(profData)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := LoadDocument(reordered)
	if err != nil {
		t.Fatalf("LoadDocument(YAML): %v", err)
	}
	res, err := Convert(doc, prof, Options{SourceName: "mini.json", SourceSHA256: "0123abcd"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first.DADL, res.DADL) {
		t.Error("the YAML form with reordered paths converts differently")
	}
}

// yamlWithReversedPaths writes the document as YAML with the paths and
// every parameter list in reverse order and response codes as YAML
// integers.
func yamlWithReversedPaths(t *testing.T, doc map[string]any) []byte {
	t.Helper()
	paths := doc["paths"].(map[string]any)
	reverse := func(m map[string]any) {
		if ps, ok := m["parameters"].([]any); ok {
			for i, j := 0, len(ps)-1; i < j; i, j = i+1, j-1 {
				ps[i], ps[j] = ps[j], ps[i]
			}
		}
	}
	for _, item := range paths {
		im, _ := item.(map[string]any)
		reverse(im)
		for _, op := range im {
			if om, ok := op.(map[string]any); ok {
				reverse(om)
			}
		}
	}
	keys := sortedKeys(paths)
	var b strings.Builder
	b.WriteString("openapi: \"3.0.3\"\n")
	info, _ := json.Marshal(doc["info"])
	b.WriteString("info: " + string(info) + "\n")
	comps, _ := json.Marshal(doc["components"])
	b.WriteString("components: " + string(comps) + "\n")
	b.WriteString("paths:\n")
	for i := len(keys) - 1; i >= 0; i-- {
		item, _ := json.Marshal(paths[keys[i]])
		// Unquoted 200/201/204 keys become YAML integers.
		s := strings.NewReplacer(`"200":`, `200: `, `"201":`, `201: `, `"204":`, `204: `).Replace(string(item))
		b.WriteString("  " + strconvQuote(keys[i]) + ": " + s + "\n")
	}
	return []byte(b.String())
}

func strconvQuote(s string) string {
	q, _ := json.Marshal(s)
	return string(q)
}

func TestLoadProfileRejects(t *testing.T) {
	base := "header:\n  backend:\n    name: x\n"
	cases := map[string]string{
		"unknown key":            base + "filterz: {}\n",
		"tools in header":        "header:\n  backend:\n    tools: {}\n",
		"coverage in header":     "header:\n  backend:\n    coverage: {}\n",
		"composites in header":   "header:\n  backend:\n    composites: {}\n",
		"no backend":             "header:\n  spec: x\n",
		"half naming":            base + "naming:\n  group_extension: x-a\n",
		"scope rule with both":   base + "scope:\n  - {group: a, path: /b}\n",
		"lower-case method":      base + "access:\n  get: read\n",
		"rule without condition": base + "pagination:\n  - inherit: true\n",
		"rule with both":         base + "pagination:\n  - {when_query: [p], inherit: true, config: {strategy: page}}\n",
		"unknown strategy":       base + "pagination:\n  - {when_query: [p], config: {strategy: pages}}\n",
		"misspelled config key":  base + "pagination:\n  - {when_query: [p], config: {strategy: page, requests: {}}}\n",
		"empty":                  "",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadProfile([]byte(src)); err == nil {
				t.Errorf("profile accepted:\n%s", src)
			}
		})
	}
}

func TestLoadDocumentRejects(t *testing.T) {
	cases := map[string]string{
		"swagger 2":  `{"swagger": "2.0", "paths": {"/a": {}}}`,
		"no paths":   `{"openapi": "3.0.0"}`,
		"empty":      ``,
		"bad yaml":   "openapi: [3.0\n",
		"not object": `[1,2]`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadDocument([]byte(src)); err == nil {
				t.Errorf("document accepted: %s", src)
			}
		})
	}
}

func TestRefCycleEndsInError(t *testing.T) {
	doc := &Document{Components: Components{Schemas: map[string]*Schema{
		"a": {Ref: "#/components/schemas/b"},
		"b": {Ref: "#/components/schemas/a"},
	}}}
	if _, err := doc.resolveSchema(&Schema{Ref: "#/components/schemas/a"}); err == nil {
		t.Error("a $ref cycle must end in an error")
	}
	if _, err := doc.resolveSchema(&Schema{Ref: "https://example.com/schema.json"}); err == nil {
		t.Error("a remote $ref must be refused")
	}
	if _, err := doc.resolveSchema(&Schema{Ref: "#/components/schemas/missing"}); err == nil {
		t.Error("a dangling $ref must be refused")
	}
}

func TestRecursiveSchemaTerminates(t *testing.T) {
	node := &Schema{Type: json.RawMessage(`"object"`)}
	node.Properties = map[string]*Schema{"child": node}
	node.AllOf = []*Schema{node}
	doc := &Document{}
	v, err := doc.objectView(node)
	if err != nil {
		t.Fatal(err)
	}
	if len(v.Props) != 1 {
		t.Errorf("props = %v", v.Props)
	}
	ti, err := doc.dadlType(node)
	if err != nil || ti.Type != typeObject {
		t.Errorf("dadlType = %+v, %v", ti, err)
	}
}
