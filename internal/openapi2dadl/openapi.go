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
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Document is the part of an OpenAPI 3.x document the converter reads.
// Everything else in the file is ignored.
type Document struct {
	OpenAPI    lenientString        `json:"openapi"`
	Info       Info                 `json:"info"`
	Paths      map[string]*PathItem `json:"paths"`
	Components Components           `json:"components"`

	// cache holds the results of schema walks during a conversion.
	cache *schemaCache
}

// Info is the document's info object.
type Info struct {
	Title   lenientString `json:"title"`
	Version lenientString `json:"version"`
}

// lenientString takes a JSON string, number or boolean as text. YAML
// documents often write `version: 1.0` without quotes, which decodes as a
// number.
type lenientString string

// UnmarshalJSON accepts a string, a number, a boolean or null.
func (l *lenientString) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err == nil {
		*l = lenientString(s)
		return nil
	}
	var n json.Number
	if err := json.Unmarshal(data, &n); err == nil {
		*l = lenientString(n.String())
		return nil
	}
	var b *bool
	if err := json.Unmarshal(data, &b); err == nil {
		if b != nil {
			*l = lenientString(strconv.FormatBool(*b))
		}
		return nil
	}
	return fmt.Errorf("expected a string, got %s", data)
}

// Components holds the reusable objects a local $ref can point to.
type Components struct {
	Schemas       map[string]*Schema      `json:"schemas"`
	Parameters    map[string]*Parameter   `json:"parameters"`
	RequestBodies map[string]*RequestBody `json:"requestBodies"`
	Responses     map[string]*Response    `json:"responses"`
}

// PathItem is one entry of the paths object.
type PathItem struct {
	Parameters []*Parameter `json:"parameters"`
	Servers    []Server     `json:"servers"`
	Get        *Operation   `json:"get"`
	Put        *Operation   `json:"put"`
	Post       *Operation   `json:"post"`
	Delete     *Operation   `json:"delete"`
	Patch      *Operation   `json:"patch"`
	Head       *Operation   `json:"head"`
	Options    *Operation   `json:"options"`
	Trace      *Operation   `json:"trace"`
}

// Operation is one HTTP method on one path. Extensions holds every
// "x-" key of the operation object, decoded as plain JSON values.
type Operation struct {
	OperationID string               `json:"operationId"`
	Summary     string               `json:"summary"`
	Description string               `json:"description"`
	Deprecated  bool                 `json:"deprecated"`
	Parameters  []*Parameter         `json:"parameters"`
	RequestBody *RequestBody         `json:"requestBody"`
	Responses   map[string]*Response `json:"responses"`
	Servers     []Server             `json:"servers"`
	Extensions  map[string]any       `json:"-"`
}

// Server is an entry of a servers list.
type Server struct {
	URL string `json:"url"`
}

// UnmarshalJSON decodes the operation and collects its extensions.
func (o *Operation) UnmarshalJSON(data []byte) error {
	type plain Operation
	var p plain
	if err := json.Unmarshal(data, &p); err != nil {
		return err
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	for k, v := range raw {
		if !strings.HasPrefix(k, "x-") {
			continue
		}
		var val any
		if err := json.Unmarshal(v, &val); err != nil {
			return fmt.Errorf("extension %s: %w", k, err)
		}
		if p.Extensions == nil {
			p.Extensions = make(map[string]any)
		}
		p.Extensions[k] = val
	}
	*o = Operation(p)
	return nil
}

// Parameter is a path, query, header or cookie parameter.
type Parameter struct {
	Ref         string                `json:"$ref"`
	Name        string                `json:"name"`
	In          string                `json:"in"`
	Description string                `json:"description"`
	Required    bool                  `json:"required"`
	Deprecated  bool                  `json:"deprecated"`
	Style       string                `json:"style"`
	Explode     *bool                 `json:"explode"`
	Schema      *Schema               `json:"schema"`
	Content     map[string]*MediaType `json:"content"`
}

// RequestBody is an operation's request body.
type RequestBody struct {
	Ref         string                `json:"$ref"`
	Description string                `json:"description"`
	Required    bool                  `json:"required"`
	Content     map[string]*MediaType `json:"content"`
}

// Response is one entry of an operation's responses.
type Response struct {
	Ref         string                `json:"$ref"`
	Description string                `json:"description"`
	Content     map[string]*MediaType `json:"content"`
}

// MediaType is one content type of a body.
type MediaType struct {
	Schema *Schema `json:"schema"`
}

// Schema is the subset of a JSON Schema object the converter reads.
type Schema struct {
	Ref                  string             `json:"$ref"`
	Type                 json.RawMessage    `json:"type"`
	Format               string             `json:"format"`
	Description          string             `json:"description"`
	Enum                 []any              `json:"enum"`
	Properties           map[string]*Schema `json:"properties"`
	Required             []string           `json:"required"`
	Items                *Schema            `json:"items"`
	AllOf                []*Schema          `json:"allOf"`
	OneOf                []*Schema          `json:"oneOf"`
	AnyOf                []*Schema          `json:"anyOf"`
	AdditionalProperties json.RawMessage    `json:"additionalProperties"`
	Nullable             bool               `json:"nullable"`
	Deprecated           bool               `json:"deprecated"`
	ReadOnly             bool               `json:"readOnly"`
}

// Types returns the schema's declared types without "null": OpenAPI 3.0
// writes one string, 3.1 may write a list.
func (s *Schema) Types() []string {
	if s == nil || len(s.Type) == 0 {
		return nil
	}
	var one string
	if err := json.Unmarshal(s.Type, &one); err == nil {
		if one == "" || one == "null" {
			return nil
		}
		return []string{one}
	}
	var many []string
	if err := json.Unmarshal(s.Type, &many); err != nil {
		return nil
	}
	out := make([]string, 0, len(many))
	for _, t := range many {
		if t != "" && t != "null" {
			out = append(out, t)
		}
	}
	return out
}

// pathItemMethods lists the operations of a path item in a fixed order.
var pathItemMethods = []struct {
	method string
	op     func(*PathItem) *Operation
}{
	{methodGet, func(p *PathItem) *Operation { return p.Get }},
	{methodPut, func(p *PathItem) *Operation { return p.Put }},
	{methodPost, func(p *PathItem) *Operation { return p.Post }},
	{methodDelete, func(p *PathItem) *Operation { return p.Delete }},
	{methodPatch, func(p *PathItem) *Operation { return p.Patch }},
	{methodHead, func(p *PathItem) *Operation { return p.Head }},
	{methodOptions, func(p *PathItem) *Operation { return p.Options }},
	{methodTrace, func(p *PathItem) *Operation { return p.Trace }},
}

// LoadDocument decodes an OpenAPI 3.x document from JSON or YAML.
func LoadDocument(data []byte) (*Document, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty document")
	}
	if trimmed[0] != '{' {
		converted, err := yamlToJSON(data)
		if err != nil {
			return nil, err
		}
		data = converted
	}
	var doc Document
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode OpenAPI document: %w", err)
	}
	if !strings.HasPrefix(string(doc.OpenAPI), "3.") {
		return nil, fmt.Errorf("unsupported OpenAPI version %q: only 3.x documents are read", doc.OpenAPI)
	}
	if len(doc.Paths) == 0 {
		return nil, fmt.Errorf("the document has no paths")
	}
	return &doc, nil
}

// yamlToJSON converts a YAML document to JSON. Mapping keys that YAML
// decodes as numbers or booleans (response codes such as 200) become
// strings, as they are in JSON.
func yamlToJSON(data []byte) ([]byte, error) {
	var v any
	if err := yaml.Unmarshal(data, &v); err != nil {
		return nil, fmt.Errorf("decode YAML document: %w", err)
	}
	out, err := json.Marshal(stringKeys(v))
	if err != nil {
		return nil, fmt.Errorf("convert YAML document to JSON: %w", err)
	}
	return out, nil
}

func stringKeys(v any) any {
	switch t := v.(type) {
	case map[string]any:
		for k, e := range t {
			t[k] = stringKeys(e)
		}
		return t
	case map[any]any:
		m := make(map[string]any, len(t))
		for k, e := range t {
			m[fmt.Sprint(k)] = stringKeys(e)
		}
		return m
	case []any:
		for i, e := range t {
			t[i] = stringKeys(e)
		}
		return t
	}
	return v
}

// maxRefHops bounds a chain of $ref that point to further $ref, so that a
// cycle of references ends in an error instead of a loop.
const maxRefHops = 32

// refName returns the component name a local reference of the given kind
// points to ("#/components/schemas/Foo" → "Foo"), with JSON pointer
// escapes undone.
func refName(ref, kind string) (string, error) {
	prefix := "#/components/" + kind + "/"
	if !strings.HasPrefix(ref, prefix) {
		return "", fmt.Errorf("unsupported $ref %q: only local references to components/%s are read", ref, kind)
	}
	name := ref[len(prefix):]
	if name == "" || strings.Contains(name, "/") {
		return "", fmt.Errorf("unsupported $ref %q", ref)
	}
	return strings.NewReplacer("~1", "/", "~0", "~").Replace(name), nil
}

// resolveSchema follows a schema's $ref chain to the schema it names.
func (d *Document) resolveSchema(s *Schema) (*Schema, error) {
	for hops := 0; s != nil && s.Ref != ""; hops++ {
		if hops == maxRefHops {
			return nil, fmt.Errorf("$ref chain longer than %d (cycle?) at %q", maxRefHops, s.Ref)
		}
		name, err := refName(s.Ref, "schemas")
		if err != nil {
			return nil, err
		}
		next, ok := d.Components.Schemas[name]
		if !ok || next == nil {
			return nil, fmt.Errorf("$ref %q points to no schema", s.Ref)
		}
		s = next
	}
	return s, nil
}

// resolveParameter follows a parameter's $ref chain.
func (d *Document) resolveParameter(p *Parameter) (*Parameter, error) {
	for hops := 0; p != nil && p.Ref != ""; hops++ {
		if hops == maxRefHops {
			return nil, fmt.Errorf("$ref chain longer than %d (cycle?) at %q", maxRefHops, p.Ref)
		}
		name, err := refName(p.Ref, "parameters")
		if err != nil {
			return nil, err
		}
		next, ok := d.Components.Parameters[name]
		if !ok || next == nil {
			return nil, fmt.Errorf("$ref %q points to no parameter", p.Ref)
		}
		p = next
	}
	return p, nil
}

// resolveRequestBody follows a request body's $ref chain.
func (d *Document) resolveRequestBody(b *RequestBody) (*RequestBody, error) {
	for hops := 0; b != nil && b.Ref != ""; hops++ {
		if hops == maxRefHops {
			return nil, fmt.Errorf("$ref chain longer than %d (cycle?) at %q", maxRefHops, b.Ref)
		}
		name, err := refName(b.Ref, "requestBodies")
		if err != nil {
			return nil, err
		}
		next, ok := d.Components.RequestBodies[name]
		if !ok || next == nil {
			return nil, fmt.Errorf("$ref %q points to no request body", b.Ref)
		}
		b = next
	}
	return b, nil
}

// resolveResponse follows a response's $ref chain.
func (d *Document) resolveResponse(r *Response) (*Response, error) {
	for hops := 0; r != nil && r.Ref != ""; hops++ {
		if hops == maxRefHops {
			return nil, fmt.Errorf("$ref chain longer than %d (cycle?) at %q", maxRefHops, r.Ref)
		}
		name, err := refName(r.Ref, "responses")
		if err != nil {
			return nil, err
		}
		next, ok := d.Components.Responses[name]
		if !ok || next == nil {
			return nil, fmt.Errorf("$ref %q points to no response", r.Ref)
		}
		r = next
	}
	return r, nil
}

// sourceOp is one operation of the document with its location.
type sourceOp struct {
	Method string // upper case
	Path   string
	Item   *PathItem
	Op     *Operation
}

// key identifies the operation independently of any name.
func (o sourceOp) key() string { return o.Method + " " + o.Path }

// operations lists every operation of the document, sorted by path and
// then by the fixed method order, so that nothing depends on map order.
func (d *Document) operations() []sourceOp {
	paths := make([]string, 0, len(d.Paths))
	for p := range d.Paths {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []sourceOp
	for _, p := range paths {
		item := d.Paths[p]
		if item == nil {
			continue
		}
		for _, m := range pathItemMethods {
			if op := m.op(item); op != nil {
				out = append(out, sourceOp{Method: m.method, Path: p, Item: item, Op: op})
			}
		}
	}
	return out
}

// statusCodes returns the response keys of an operation sorted so that
// concrete codes come first in numeric order, then ranges ("2XX"), then
// "default".
func statusCodes(responses map[string]*Response) []string {
	codes := make([]string, 0, len(responses))
	for c := range responses {
		codes = append(codes, c)
	}
	rank := func(c string) (int, int) {
		if n, err := strconv.Atoi(c); err == nil {
			return 0, n
		}
		if len(c) == 3 && strings.HasSuffix(strings.ToUpper(c), "XX") && c[0] >= '1' && c[0] <= '5' {
			return 1, int(c[0]-'0') * 100
		}
		return 2, 0
	}
	sort.Slice(codes, func(i, j int) bool {
		gi, ni := rank(codes[i])
		gj, nj := rank(codes[j])
		if gi != gj {
			return gi < gj
		}
		if ni != nj {
			return ni < nj
		}
		return codes[i] < codes[j]
	})
	return codes
}

// isSuccess reports whether a response key stands for a 2xx answer.
func isSuccess(code string) bool {
	if n, err := strconv.Atoi(code); err == nil {
		return n >= 200 && n < 300
	}
	return strings.EqualFold(code, "2XX")
}
