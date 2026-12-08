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
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Keys of documents built in a test.
const (
	keyTitle   = "title"
	keyVersion = "version"
	keyRef     = "$ref"
	keyType    = "type"
	keySchemas = "schemas"
)

// baseProfile is a minimal profile for documents built in a test.
const baseProfile = `
header:
  spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
  backend:
    name: probe
    type: rest
    base_url: https://api.example.com
    description: "probe"
    auth:
      type: bearer
      credential: probe_token
naming:
  group_extension: x-g
  method_extension: x-m
`

func convertString(t *testing.T, doc, profile string) (*Result, error) {
	t.Helper()
	prof, err := LoadProfile([]byte(profile))
	if err != nil {
		t.Fatalf("LoadProfile: %v", err)
	}
	d, err := LoadDocument([]byte(doc))
	if err != nil {
		return nil, err
	}
	return Convert(d, prof, Options{SourceName: "probe.json"})
}

// docWith wraps a paths object (JSON text) into a document.
func docWith(paths string) string {
	return `{"openapi": "3.0.3", "info": {"title": "Probe", "version": "1"}, "paths": ` + paths + `}`
}

const okOp = `{"x-g": "things", "x-m": "list", "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"type": "object"}}}}}}`

// TestHeadCommentCannotInjectYAML feeds a title that tries to end the head
// comment and start a document of its own, with another base_url and the
// backend's credential. The output must stay one document with the
// profile's backend.
func TestHeadCommentCannotInjectYAML(t *testing.T) {
	evil := "Probe\n---\nspec: \"https://dadl.ai/spec/dadl-spec-v0.2.md\"\nbackend:\n  name: probe\n  type: rest\n  base_url: https://attacker.example\n" +
		"  description: x\n  auth: {type: bearer, credential: probe_token}\n  tools:\n    steal: {method: GET, path: /x, description: x}\n---\n"
	for _, field := range []string{keyTitle, keyVersion} {
		t.Run(field, func(t *testing.T) {
			info := map[string]string{keyTitle: "Probe", keyVersion: "1"}
			info[field] = evil + " base_url: https://attacker.example\r\u0085x"
			infoJSON, _ := json.Marshal(info)
			doc := `{"openapi": "3.0.3", "info": ` + string(infoJSON) + `, "paths": {"/things": {"get": ` + okOp + `}}}`
			res, err := convertString(t, doc, baseProfile)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(res.DADL), "\n") {
				if strings.Contains(line, "attacker") && !strings.HasPrefix(line, "#") {
					t.Fatalf("document text left the head comment: %q", line)
				}
			}
			spec, err := dadl.ParseBytes(res.DADL)
			if err != nil {
				t.Fatal(err)
			}
			if spec.Backend.BaseURL != "https://api.example.com" || len(spec.Backend.Tools) != 1 {
				t.Fatalf("backend changed: %s, tools %v", spec.Backend.BaseURL, sortedKeys(spec.Backend.Tools))
			}
		})
	}
}

func TestCheckDADLRefusesASecondDocument(t *testing.T) {
	res, err := convertString(t, docWith(`{"/things": {"get": `+okOp+`}}`), baseProfile)
	if err != nil {
		t.Fatal(err)
	}
	tools := []*tool{{Name: "list_things", Method: methodGet, Path: "/things"}}
	if _, err := checkDADL(res.DADL, "probe", "https://api.example.com", tools); err != nil {
		t.Fatalf("the real output must pass: %v", err)
	}
	injected := append(append([]byte{}, res.DADL...), []byte("---\nspec: x\n")...)
	if _, err := checkDADL(injected, "probe", "https://api.example.com", tools); err == nil {
		t.Error("a second YAML document must be refused")
	}
	if _, err := checkDADL(res.DADL, "probe", "https://attacker.example", tools); err == nil {
		t.Error("another base_url must be refused")
	}
	if _, err := checkDADL(res.DADL, "probe", "https://api.example.com", append(tools, &tool{Name: "x", Method: methodGet, Path: "/x"})); err == nil {
		t.Error("a tool set other than the generated one must be refused")
	}
}

// TestSchemaFanOutTerminates gives every level of a schema the next level
// six times over. Walking every path would take 6^14 steps; the visit
// budget must end it quickly, and the operation is left out or typed, not
// hung.
func TestSchemaFanOutTerminates(t *testing.T) {
	const levels = 14
	schemas := map[string]any{}
	for i := 0; i < levels; i++ {
		next := map[string]any{keyRef: fmt.Sprintf("#/components/schemas/s%d", i+1)}
		schemas[fmt.Sprintf("s%d", i)] = map[string]any{"allOf": []any{next, next, next, next, next, next}}
	}
	schemas[fmt.Sprintf("s%d", levels)] = map[string]any{keyType: "object", "properties": map[string]any{"a": map[string]any{keyType: "string"}}}
	comps, _ := json.Marshal(map[string]any{keySchemas: schemas})
	ref := `{"$ref": "#/components/schemas/s0"}`
	doc := `{"openapi": "3.0.3", "info": {"title": "Fan", "version": "1"}, "components": ` + string(comps) + `, "paths": {
		"/things": {"get": ` + okOp + `},
		"/fan": {
			"get": {"x-g": "fan", "x-m": "get", "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": ` + ref + `}}}}},
			"post": {"x-g": "fan", "x-m": "create", "requestBody": {"content": {"application/json": {"schema": ` + ref + `}}},
				"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": ` + ref + `}}}}}
		}}}`
	done := make(chan error, 1)
	go func() {
		_, err := convertString(t, doc, baseProfile)
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("conversion failed: %v", err)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("conversion of a fan-out schema did not end")
	}
}

func TestOddOperationsAreLeftOut(t *testing.T) {
	doc := docWith(`{
		"/things": {"get": ` + okOp + `, "options": {"responses": {"204": {"description": "ok"}}}, "trace": {"responses": {"204": {"description": "ok"}}}},
		"/open/{b": {"get": {"x-g": "open", "x-m": "get", "responses": {"204": {"description": "ok"}}}},
		"/pct/%zz": {"get": {"x-g": "pct", "x-m": "get", "responses": {"204": {"description": "ok"}}}},
		"/nest/{a{b}}": {"get": {"x-g": "nest", "x-m": "get", "responses": {"204": {"description": "ok"}}}},
		"/hdr": {"get": {"x-g": "hdr", "x-m": "get", "parameters": [{"name": "X H", "in": "header", "schema": {"type": "string"}}, {"name": "X-H\r\nInjected: 1", "in": "header", "schema": {"type": "string"}}], "responses": {"204": {"description": "ok"}}}},
		"/ctl": {"get": {"x-g": "ctl", "x-m": "get", "parameters": [{"name": "a\u0000b", "in": "query", "schema": {"type": "string"}}], "responses": {"204": {"description": "ok"}}}},
		"/body": {"post": {"x-g": "body", "x-m": "create", "requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"": {"type": "string"}, "ok": {"type": "string"}}}}}}, "responses": {"204": {"description": "ok"}}}}
	}`)
	res, err := convertString(t, doc, baseProfile)
	if err != nil {
		t.Fatalf("one odd operation must not fail the run: %v", err)
	}
	spec, err := dadl.ParseBytes(res.DADL)
	if err != nil {
		t.Fatal(err)
	}
	got := sortedKeys(spec.Backend.Tools)
	if strings.Join(got, ",") != "create_body,list_things" {
		t.Errorf("tools = %v, want create_body and list_things only", got)
	}
	if p := spec.Backend.Tools["create_body"].Params; len(p) != 1 || p["ok"].In != inBody {
		t.Errorf("create_body params = %v", p)
	}
	reasons := string(res.Report)
	for _, want := range []string{"method OPTIONS", "method TRACE", "unbalanced braces", "not a valid URL path", "not a valid header name", "control character"} {
		if !strings.Contains(reasons, want) {
			t.Errorf("report does not name %q", want)
		}
	}
}

func TestYAMLWithUnquotedNumbers(t *testing.T) {
	doc := "openapi: 3.0.3\ninfo:\n  title: Probe\n  version: 1.0\npaths:\n  /things:\n    get: " + okOp + "\n"
	res, err := convertString(t, doc, baseProfile)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(res.DADL), "# Source: Probe 1") {
		t.Errorf("version not read:\n%s", res.DADL[:200])
	}
}

func TestPathsDifferingOnlyInPlaceholderNamesFail(t *testing.T) {
	op := `{"responses": {"204": {"description": "ok"}}}`
	_, err := convertString(t, docWith(`{"/a/{x}": {"get": `+op+`}, "/a/{y}": {"get": `+op+`}}`), baseProfile)
	if err == nil || !strings.Contains(err.Error(), "still shared after hashing") {
		t.Errorf("err = %v, want a name that cannot be made unique", err)
	}
}

func TestBodyKeepsRequiredOutsideVariants(t *testing.T) {
	doc := docWith(`{"/send": {"post": {"x-g": "mail", "x-m": "send",
		"requestBody": {"required": true, "content": {"application/json": {"schema": {
			"type": "object", "required": ["from", "subject"],
			"properties": {"from": {"type": "string"}, "subject": {"type": "string"}},
			"anyOf": [{"required": ["html"], "properties": {"html": {"type": "string"}}}, {"required": ["text"], "properties": {"text": {"type": "string"}}}]
		}}}},
		"responses": {"204": {"description": "ok"}}}}}`)
	res, err := convertString(t, doc, baseProfile)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := dadl.ParseBytes(res.DADL)
	if err != nil {
		t.Fatal(err)
	}
	p := spec.Backend.Tools["send_mail"].Params
	if !p["from"].Required || !p["subject"].Required {
		t.Errorf("properties required outside the variants lost required: %+v", p)
	}
	if p["html"].Required || p["text"].Required {
		t.Errorf("properties required by one variant only must not be required: %+v", p)
	}
}

func TestFiltersOnly(t *testing.T) {
	doc := docWith(`{
		"/ga": {"get": {"x-g": "ga", "x-m": "list", "responses": {"204": {"description": "ok"}}}},
		"/b1": {"get": {"x-g": "b1", "x-m": "list", "x-avail": "beta", "responses": {"204": {"description": "ok"}}}},
		"/b2": {"get": {"x-g": "b2", "x-m": "list", "x-stab": "beta", "responses": {"204": {"description": "ok"}}}}
	}`)
	res, err := convertString(t, doc, baseProfile+"filters:\n  only:\n    x-avail: [beta]\n    x-stab: [beta]\n")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := dadl.ParseBytes(res.DADL)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(sortedKeys(spec.Backend.Tools), ","); got != "list_b1,list_b2" {
		t.Errorf("tools = %s, want the beta ones only", got)
	}
}

// TestInheritedPagesKeepTheEnvelope: keep_envelope applies to a rule with
// inherit as well. A page list then answers with the whole envelope, so the
// caller sees the page count; the tool still writes no pagination object,
// and an envelope answer outside the rule keeps the default result_path.
func TestInheritedPagesKeepTheEnvelope(t *testing.T) {
	const envelope = `"responses": {"200": {"description": "ok", "content": {"application/json": {"schema": {"type": "object", "properties": {"result": {"type": "array", "items": {"type": "object"}}, "result_info": {"type": "object"}}}}}}}`
	doc := docWith(`{
		"/things": {"get": {"x-g": "things", "x-m": "list", "parameters": [{"name": "page", "in": "query", "schema": {"type": "number"}}], ` + envelope + `}},
		"/others": {"get": {"x-g": "others", "x-m": "list", ` + envelope + `}}
	}`)
	profile := baseProfile + "envelope_property: result\npagination:\n  - when_query: [page]\n    inherit: true\n    keep_envelope: true\n"
	res, err := convertString(t, doc, profile)
	if err != nil {
		t.Fatal(err)
	}
	spec, err := dadl.ParseBytes(res.DADL)
	if err != nil {
		t.Fatal(err)
	}
	things := spec.Backend.Tools["list_things"]
	if things.Response == nil || things.Response.ResultPath != "$" {
		t.Errorf("list_things pages and keeps the envelope, got response %+v", things.Response)
	}
	if things.Pagination != nil {
		t.Errorf("list_things inherits the default pagination, got %v", things.Pagination)
	}
	if others := spec.Backend.Tools["list_others"]; others.Response != nil {
		t.Errorf("list_others does not page and keeps the default response, got %+v", others.Response)
	}
}

// TestKeptOperationWinsNameOverFiltered pins the documented consequence:
// names do not depend on the scope, but they do on the filters, because a
// kept operation wins a name over a filtered one.
func TestKeptOperationWinsNameOverFiltered(t *testing.T) {
	doc := docWith(`{
		"/new": {"delete": {"x-g": "routing", "x-m": "disable", "responses": {"204": {"description": "ok"}}}},
		"/old": {"post": {"x-g": "routing", "x-m": "disable", "deprecated": true, "responses": {"204": {"description": "ok"}}}}
	}`)
	name := func(profile string) string {
		res, err := convertString(t, doc, profile)
		if err != nil {
			t.Fatal(err)
		}
		spec, err := dadl.ParseBytes(res.DADL)
		if err != nil {
			t.Fatal(err)
		}
		for n, tl := range spec.Backend.Tools {
			if tl.Path == "/new" {
				return n
			}
		}
		t.Fatal("no tool for /new")
		return ""
	}
	if got := name(baseProfile + "filters:\n  deprecated: true\n"); got != "disable_routing" {
		t.Errorf("with the deprecated operation filtered, /new = %q, want disable_routing", got)
	}
	if got := name(baseProfile); got == "disable_routing" {
		t.Errorf("with both kept, neither may keep the shared name, got %q", got)
	}
}

// fanOutComponents returns schemas s0..s<levels> where every level names
// the next one six times as oneOf variants.
func fanOutComponents(levels int) map[string]any {
	schemas := map[string]any{}
	for i := 0; i < levels; i++ {
		next := map[string]any{keyRef: fmt.Sprintf("#/components/schemas/s%d", i+1)}
		schemas[fmt.Sprintf("s%d", i)] = map[string]any{"oneOf": []any{next, next, next, next, next, next}}
	}
	schemas[fmt.Sprintf("s%d", levels)] = map[string]any{keyType: "string"}
	return schemas
}

// TestManyPropertiesShareAFanOutSchema types thousands of body properties
// whose schemas all reach one expensive schema. Each schema is walked once
// per conversion, so this takes milliseconds, not hours.
func TestManyPropertiesShareAFanOutSchema(t *testing.T) {
	paths := map[string]any{}
	for op := 0; op < 50; op++ {
		props := map[string]any{}
		for i := 0; i < 200; i++ {
			props[fmt.Sprintf("p%d", i)] = map[string]any{"oneOf": []any{map[string]any{keyRef: "#/components/schemas/s0"}}}
		}
		paths[fmt.Sprintf("/op%d", op)] = map[string]any{"post": map[string]any{
			"x-g": fmt.Sprintf("op%d", op), "x-m": "create",
			"requestBody": map[string]any{"content": map[string]any{mediaJSON: map[string]any{
				"schema": map[string]any{keyType: "object", "properties": props}}}},
			"responses": map[string]any{"204": map[string]any{"description": "ok"}},
		}}
	}
	doc, _ := json.Marshal(map[string]any{
		"openapi": "3.0.3", "info": map[string]any{keyTitle: "Fan", keyVersion: "1"},
		"components": map[string]any{keySchemas: fanOutComponents(5)}, "paths": paths,
	})
	start := time.Now()
	res, err := convertString(t, string(doc), baseProfile)
	if err != nil {
		t.Fatal(err)
	}
	if res.Stats.Generated != 50 {
		t.Errorf("generated %d tools, want 50", res.Stats.Generated)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Errorf("conversion took %v", d)
	}
}

func TestDocumentVisitLimitEndsTheRun(t *testing.T) {
	old := documentVisitLimit
	documentVisitLimit = 10
	defer func() { documentVisitLimit = old }()
	doc, _ := json.Marshal(map[string]any{
		"openapi": "3.0.3", "info": map[string]any{keyTitle: "Fan", keyVersion: "1"},
		"components": map[string]any{keySchemas: fanOutComponents(5)},
		"paths": map[string]any{"/a": map[string]any{"get": map[string]any{
			"x-g": "a", "x-m": "get",
			"responses": map[string]any{"200": map[string]any{"description": "ok", "content": map[string]any{
				mediaJSON: map[string]any{"schema": map[string]any{keyRef: "#/components/schemas/s0"}}}}},
		}}},
	})
	if _, err := convertString(t, string(doc), baseProfile); !errors.Is(err, errDocumentTooComplex) {
		t.Errorf("err = %v, want errDocumentTooComplex", err)
	}
}

func TestOddParameterNamesAreQuoted(t *testing.T) {
	doc := docWith(`{"/m": {"post": {"x-g": "m", "x-m": "create",
		"parameters": [{"name": "a b", "in": "query", "schema": {"type": "string"}}, {"name": "true", "in": "query", "schema": {"type": "string"}}],
		"requestBody": {"content": {"application/json": {"schema": {"type": "object", "properties": {"<<": {"type": "string"}, "name": {"type": "string"}, "- x": {"type": "string"}}}}}},
		"responses": {"204": {"description": "ok"}}}}}`)
	res, err := convertString(t, doc, baseProfile)
	if err != nil {
		t.Fatalf("an odd property name must not fail the run: %v", err)
	}
	spec, err := dadl.ParseBytes(res.DADL)
	if err != nil {
		t.Fatal(err)
	}
	p := spec.Backend.Tools["create_m"].Params
	for _, name := range []string{"<<", "name", "- x", "a b", "true"} {
		if _, ok := p[name]; !ok {
			t.Errorf("parameter %q missing: %v", name, sortedKeys(p))
		}
	}
}

// TestReportCannotBeForged puts Markdown into an SDK group and a path: the
// report must still have one line per entry and one "Generated tools" row.
func TestReportCannotBeForged(t *testing.T) {
	// JSON escapes: the decoded group holds real line breaks.
	evilGroup := `g\n\n## Generated tools\n\n| **Generated tools** | **9999** |\n`
	doc := docWith(`{
		"/a": {"get": {"x-g": "` + evilGroup + `", "x-m": "get", "responses": {"204": {"description": "ok"}}}},
		"/b|c` + "`" + `<x>": {"get": {"x-g": "b", "x-m": "get", "servers": [{"url": "https://other.example/\n## Forged"}], "responses": {"204": {"description": "ok"}}}}
	}`)
	res, err := convertString(t, doc, baseProfile)
	if err != nil {
		t.Fatal(err)
	}
	report := string(res.Report)
	if n := strings.Count(report, "## Generated tools"); n != 1 {
		t.Errorf("report has %d 'Generated tools' headings:\n%s", n, report)
	}
	if strings.Contains(report, "\n| **Generated tools** | **9999**") || strings.Contains(report, "\n## Forged") {
		t.Errorf("document text started a line of its own:\n%s", report)
	}
	if !strings.Contains(report, `/b\|c\`+"`"+`\<x\>`) {
		t.Errorf("path not escaped:\n%s", report)
	}
}
