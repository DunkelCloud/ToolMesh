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
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Parameter locations in the order a tool lists them, and the order in
// which one location wins over another when two declare the same name.
var paramLocations = []string{inPath, inQuery, inHeader, inBody}

// Response modes of a generated tool. The empty mode writes no response
// block: the backend's defaults (result_path into the envelope) apply.
const (
	// responseWhole writes `response: {result_path: "$"}`: the whole JSON
	// body, for answers without the envelope and for pages whose metadata
	// (a next cursor, the page count) sits next to the result.
	responseWhole = "whole"
	// responseRaw writes `response: {}`: a text body as it comes.
	responseRaw = "raw"
)

// tool is one generated DADL tool.
type tool struct {
	Name        string
	Method      string
	Path        string
	Access      string
	Description string
	Params      []param
	// Pagination is nil (inherit the defaults), the string "none", or a
	// mapping node from the profile.
	Pagination any
	// Response is one of the response modes.
	Response string

	op    *namedOp
	notes toolNotes
}

// param is one generated tool parameter.
type param struct {
	Name        string
	Type        string
	In          string
	Required    bool
	Description string
	// Enum holds the allowed values, for the tool description of a
	// required parameter.
	Enum []any
}

// toolNotes records what the conversion of one operation had to bend.
type toolNotes struct {
	Pagination      string // inherit, none, or the rule's strategy
	Response        string // envelope, json-without-envelope, text, no-content
	DroppedParams   []string
	AmbiguousTypes  []string
	FlattenedBody   bool
	AddedPathParams []string
	ReadOnlyDropped int
	ExplodeFalse    []string
}

// unsupportedError marks an operation the converter cannot express as a
// DADL tool. The operation is left out and counted in the report.
type unsupportedError struct{ reason string }

func (e *unsupportedError) Error() string { return e.reason }

func unsupported(format string, args ...any) error {
	return &unsupportedError{reason: fmt.Sprintf(format, args...)}
}

// converter holds the state of one conversion.
type converter struct {
	doc  *Document
	prof *Profile
	// reservedHeaders are header names the backend or the HTTP client sets
	// itself; a parameter must not override them.
	reservedHeaders map[string]bool
	// baseURL is the header's backend.base_url, "" when it declares none.
	baseURL string
	// backendName is the header's backend.name.
	backendName string
}

func newConverter(doc *Document, prof *Profile) *converter {
	c := &converter{doc: doc, prof: prof, reservedHeaders: reservedHeaderNames(prof)}
	backend := mappingValue(&prof.Header, "backend")
	if v := mappingValue(backend, "base_url"); v != nil && v.Kind == yaml.ScalarNode {
		c.baseURL = v.Value
	}
	if v := mappingValue(backend, "name"); v != nil && v.Kind == yaml.ScalarNode {
		c.backendName = v.Value
	}
	return c
}

// dadlMethods are the HTTP methods a DADL tool may use.
var dadlMethods = map[string]bool{
	methodGet: true, methodPost: true, methodPut: true, methodPatch: true, methodDelete: true, methodHead: true,
}

// convertOp turns one operation into a tool.
func (c *converter) convertOp(o sourceOp, n *namedOp) (*tool, error) {
	if !dadlMethods[o.Method] {
		return nil, unsupported("method %s is not one a DADL tool can use", o.Method)
	}
	if err := c.checkServers(o); err != nil {
		return nil, err
	}
	t := &tool{
		Name:   n.Name,
		Method: o.Method,
		Path:   o.Path,
		Access: c.prof.accessFor(o.Method),
		op:     n,
	}
	params, err := c.params(o, &t.notes)
	if err != nil {
		return nil, err
	}
	t.Params = params
	t.Description = withEnumHints(toolDescription(o), params)

	resp, err := c.responseKind(o.Op)
	if err != nil {
		return nil, err
	}
	t.notes.Response = resp
	switch resp {
	case respPlainJSON:
		t.Response = responseWhole
	case respText:
		t.Response = responseRaw
	}

	c.pagination(t)
	if err := checkTool(t); err != nil {
		return nil, err
	}
	return t, nil
}

// checkServers refuses an operation that the document sends to another
// server than the backend's base_url: a DADL tool has one base URL, and a
// path must never turn into an absolute URL taken from the document.
func (c *converter) checkServers(o sourceOp) error {
	servers := o.Op.Servers
	if len(servers) == 0 {
		servers = o.Item.Servers
	}
	if len(servers) == 0 {
		return nil
	}
	for _, s := range servers {
		if c.baseURL != "" && strings.TrimRight(s.URL, "/") == strings.TrimRight(c.baseURL, "/") {
			return nil
		}
	}
	urls := make([]string, 0, len(servers))
	for _, s := range servers {
		urls = append(urls, s.URL)
	}
	sort.Strings(urls)
	return unsupported("own server URL (%s)", strings.Join(urls, ", "))
}

// params collects the operation's parameters and body fields.
func (c *converter) params(o sourceOp, notes *toolNotes) ([]param, error) {
	byLoc := map[string]map[string]param{}
	for _, loc := range paramLocations {
		byLoc[loc] = map[string]param{}
	}

	// Path-level parameters first; the operation's own override them.
	declared := map[string]*Parameter{}
	var order []string
	for _, list := range [][]*Parameter{o.Item.Parameters, o.Op.Parameters} {
		for _, raw := range list {
			p, err := c.doc.resolveParameter(raw)
			if err != nil {
				return nil, unsupported("parameter: %v", err)
			}
			if p == nil || p.Name == "" {
				continue
			}
			if err := checkParamName(p.Name, p.In); err != nil {
				return nil, err
			}
			k := p.In + "\x00" + p.Name
			if _, seen := declared[k]; !seen {
				order = append(order, k)
			}
			declared[k] = p
		}
	}
	sort.Strings(order)

	templ := pathParams(o.Path)
	for _, k := range order {
		p := declared[k]
		switch p.In {
		case inPath:
			if !templ[p.Name] {
				notes.DroppedParams = append(notes.DroppedParams, p.Name+" (path, not in the path template)")
				continue
			}
		case inQuery, inHeader:
		case inCookie:
			if p.Required {
				return nil, unsupported("required cookie parameter %q", p.Name)
			}
			notes.DroppedParams = append(notes.DroppedParams, p.Name+" (cookie)")
			continue
		default:
			return nil, unsupported("parameter %q in unknown location %q", p.Name, p.In)
		}
		if p.In == inHeader && c.reservedHeaders[strings.ToLower(p.Name)] {
			if p.Required {
				return nil, unsupported("required header parameter %q is one the backend or the HTTP client sets", p.Name)
			}
			notes.DroppedParams = append(notes.DroppedParams, p.Name+" (header the backend or the HTTP client sets)")
			continue
		}
		schema := p.Schema
		if schema == nil {
			for _, ct := range sortedKeys(p.Content) {
				if mt := p.Content[ct]; mt != nil && mt.Schema != nil {
					schema = mt.Schema
					break
				}
			}
		}
		ti, err := c.doc.dadlType(schema)
		if err != nil {
			return nil, unsupported("parameter %q: %v", p.Name, err)
		}
		if ti.Ambiguous {
			notes.AmbiguousTypes = append(notes.AmbiguousTypes, p.Name+" ("+ti.Type+")")
		}
		// ToolMesh sends a query array as one pair per element. An API that
		// wants the values joined in one pair gets a string, which the
		// caller joins.
		if p.In == inQuery && ti.Type == typeArray && p.Explode != nil && !*p.Explode {
			ti.Type = typeString
			notes.ExplodeFalse = append(notes.ExplodeFalse, p.Name)
		}
		var enum []any
		if rs, err := c.doc.resolveSchema(schema); err == nil && rs != nil {
			enum = rs.Enum
		}
		byLoc[p.In][p.Name] = param{
			Name:        p.Name,
			Type:        ti.Type,
			In:          p.In,
			Required:    p.Required || p.In == inPath,
			Description: paramDescription(p.Description, enum),
			Enum:        enum,
		}
	}

	// Every {name} of the path must be a parameter, or the URL cannot be
	// built.
	for _, name := range sortedKeys(templ) {
		if _, ok := byLoc[inPath][name]; !ok {
			byLoc[inPath][name] = param{Name: name, Type: typeString, In: inPath, Required: true}
			notes.AddedPathParams = append(notes.AddedPathParams, name)
		}
	}

	if err := c.bodyParams(o.Op, byLoc[inBody], notes); err != nil {
		return nil, err
	}

	// One name, one parameter: path wins over query over header over body.
	// A required parameter that loses could never be sent, so the
	// operation cannot be called through the tool at all.
	var out []param
	taken := map[string]string{}
	for _, loc := range paramLocations {
		names := sortedKeys(byLoc[loc])
		if loc == inPath {
			names = pathOrder(o.Path, byLoc[loc])
		}
		for _, name := range names {
			if prev, ok := taken[name]; ok {
				if byLoc[loc][name].Required {
					return nil, unsupported("required %s parameter %q has the same name as a %s parameter", loc, name, prev)
				}
				notes.DroppedParams = append(notes.DroppedParams, fmt.Sprintf("%s (%s, same name as the %s parameter)", name, loc, prev))
				continue
			}
			taken[name] = loc
			out = append(out, byLoc[loc][name])
		}
	}
	return out, nil
}

// bodyParams adds one `in: body` parameter per top-level property of a
// JSON request body.
func (c *converter) bodyParams(op *Operation, into map[string]param, notes *toolNotes) error {
	if op.RequestBody == nil {
		return nil
	}
	rb, err := c.doc.resolveRequestBody(op.RequestBody)
	if err != nil {
		return unsupported("request body: %v", err)
	}
	if rb == nil || len(rb.Content) == 0 {
		return nil
	}
	ct, mt := jsonMediaType(rb.Content)
	if mt == nil {
		return unsupported("request body only as %s", strings.Join(sortedKeys(rb.Content), ", "))
	}
	if mt.Schema == nil {
		return unsupported("request body %s without schema", ct)
	}
	view, err := c.doc.objectView(mt.Schema)
	if err != nil {
		return unsupported("request body: %v", err)
	}
	switch {
	case view.NotObject:
		return unsupported("request body is not a JSON object")
	case view.Free:
		return unsupported("request body is an object without declared properties")
	}
	notes.FlattenedBody = view.Variants
	for _, name := range sortedKeys(view.Props) {
		if name == "" {
			notes.DroppedParams = append(notes.DroppedParams, `"" (body property without a name)`)
			continue
		}
		if err := checkParamName(name, inBody); err != nil {
			return err
		}
		schemas := view.Props[name]
		var resolved []*Schema
		readOnly := true
		for _, sc := range schemas {
			rs, err := c.doc.resolveSchema(sc)
			if err != nil {
				return unsupported("body property %q: %v", name, err)
			}
			resolved = append(resolved, rs)
			readOnly = readOnly && rs != nil && rs.ReadOnly
		}
		// A property the API only reports (an id, a timestamp) is not
		// something a caller sets.
		if readOnly {
			notes.ReadOnlyDropped++
			continue
		}
		ti, err := c.doc.dadlType(schemas...)
		if err != nil {
			return unsupported("body property %q: %v", name, err)
		}
		if ti.Ambiguous {
			notes.AmbiguousTypes = append(notes.AmbiguousTypes, name+" ("+ti.Type+")")
		}
		desc, enum := mergedDoc(resolved)
		into[name] = param{
			Name:        name,
			Type:        ti.Type,
			In:          inBody,
			Required:    rb.Required && view.Required[name],
			Description: paramDescription(desc, enum),
			Enum:        enum,
		}
	}
	return nil
}

// mergedDoc combines the documentation of a property that several variants
// declare: the description when all variants agree on it, and the union of
// their enumerations, in order of appearance.
func mergedDoc(schemas []*Schema) (desc string, enum []any) {
	seen := map[string]bool{}
	for i, s := range schemas {
		if s == nil {
			continue
		}
		if i == 0 {
			desc = s.Description
		} else if s.Description != desc {
			desc = ""
		}
		for _, e := range s.Enum {
			k := fmt.Sprintf("%T:%v", e, e)
			if !seen[k] {
				seen[k] = true
				enum = append(enum, e)
			}
		}
	}
	return desc, enum
}

// Response kinds, as the report counts them.
const (
	respEnvelope  = "envelope"
	respPlainJSON = "json-without-envelope"
	respText      = "text"
	respEmpty     = "no-content"
)

// successContent returns the first 2xx response that has a body, in the
// order of statusCodes.
func (c *converter) successContent(op *Operation) (string, *Response, error) {
	for _, code := range statusCodes(op.Responses) {
		if !isSuccess(code) {
			continue
		}
		r, err := c.doc.resolveResponse(op.Responses[code])
		if err != nil {
			return code, nil, unsupported("response %s: %v", code, err)
		}
		if r != nil && len(r.Content) > 0 {
			return code, r, nil
		}
	}
	return "", nil, nil
}

// responseKind classifies the operation's success answer.
func (c *converter) responseKind(op *Operation) (string, error) {
	code, r, err := c.successContent(op)
	if err != nil {
		return "", err
	}
	if r == nil {
		return respEmpty, nil
	}
	if _, mt := jsonMediaType(r.Content); mt != nil {
		if c.prof.EnvelopeProperty == "" {
			return respEnvelope, nil
		}
		if mt.Schema != nil {
			view, err := c.doc.objectView(mt.Schema)
			if err != nil {
				return "", unsupported("response %s: %v", code, err)
			}
			if _, ok := view.Props[c.prof.EnvelopeProperty]; ok {
				return respEnvelope, nil
			}
		}
		return respPlainJSON, nil
	}
	for _, ct := range sortedKeys(r.Content) {
		if isTextType(ct) {
			return respText, nil
		}
	}
	return "", unsupported("response %s is not JSON or text (%s)", code, strings.Join(sortedKeys(r.Content), ", "))
}

// returns tells whether a GET operation answers with a list or with one
// object, for the verb of its path name.
func (c *converter) returns(op *Operation, method string) int {
	if method != methodGet {
		return returnsUnknown
	}
	_, r, err := c.successContent(op)
	if err != nil || r == nil {
		return returnsUnknown
	}
	_, mt := jsonMediaType(r.Content)
	if mt == nil || mt.Schema == nil {
		return returnsUnknown
	}
	schema := mt.Schema
	if c.prof.EnvelopeProperty != "" {
		if view, err := c.doc.objectView(mt.Schema); err == nil {
			if inner := view.Props[c.prof.EnvelopeProperty]; len(inner) > 0 {
				schema = inner[0]
			}
		}
	}
	ti, err := c.doc.dadlType(schema)
	switch {
	case err != nil || ti.Ambiguous:
		return returnsUnknown
	case ti.Type == typeArray:
		return returnsList
	case ti.Type == typeObject:
		return returnsOne
	}
	return returnsUnknown
}

// pagination applies the first matching pagination rule.
func (c *converter) pagination(t *tool) {
	query := map[string]bool{}
	for _, p := range t.Params {
		if p.In == inQuery {
			query[p.Name] = true
		}
	}
	for _, r := range c.prof.Pagination {
		all := true
		for _, q := range r.WhenQuery {
			if !query[q] {
				all = false
				break
			}
		}
		if !all {
			continue
		}
		if r.Inherit {
			t.notes.Pagination = paginationInherit
		} else {
			cfg := r.Config
			t.Pagination = &cfg
			if s := mappingValue(&cfg, "strategy"); s != nil {
				t.notes.Pagination = s.Value
			}
		}
		if r.KeepEnvelope && t.notes.Response == respEnvelope {
			t.Response = responseWhole
		}
		return
	}
	if c.prof.headerDefaultsPagination() {
		t.Pagination = paginationNone
		t.notes.Pagination = paginationNone
		return
	}
	t.notes.Pagination = paginationInherit
}

// checkParamName refuses parameter names no request can carry: control
// characters anywhere, and for a header anything but an HTTP token.
func checkParamName(name, in string) error {
	for _, r := range name {
		if unsafeRune(r) {
			return unsupported("parameter name %q has a control character", name)
		}
	}
	if in == inHeader {
		for i := 0; i < len(name); i++ {
			if !isTokenChar(name[i]) {
				return unsupported("header parameter %q is not a valid header name", name)
			}
		}
	}
	return nil
}

// isTokenChar reports whether b may appear in an HTTP token (RFC 9110).
func isTokenChar(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}

// runtimePlaceholder is how ToolMesh finds {placeholders} in a tool path;
// a placeholder it does not see would be sent literally.
var runtimePlaceholder = regexp.MustCompile(`^\w+$`)

// checkTool applies, per tool, the checks the DADL parser applies to the
// whole file, so that one odd operation is left out instead of failing the
// run.
func checkTool(t *tool) error {
	if !strings.HasPrefix(t.Path, "/") || strings.Contains(t.Path, "://") || strings.ContainsAny(t.Path, "?#") {
		return unsupported("path %q is not a plain path", t.Path)
	}
	for _, seg := range strings.Split(t.Path, "/") {
		if seg == "." || seg == ".." {
			return unsupported("path %q has a dot segment", t.Path)
		}
	}
	depth := 0
	for _, r := range t.Path {
		switch r {
		case '{':
			depth++
		case '}':
			depth--
		}
		if depth < 0 || depth > 1 {
			return unsupported("path %q has unbalanced braces", t.Path)
		}
	}
	if depth != 0 {
		return unsupported("path %q has unbalanced braces", t.Path)
	}
	if _, err := url.Parse(placeholderRe.ReplaceAllString(t.Path, "x")); err != nil {
		return unsupported("path %q is not a valid URL path", t.Path)
	}
	if err := dadl.CheckToolPathAuthority(t.Path); err != nil {
		return unsupported("path: %v", err)
	}
	if err := dadl.CheckToolPathQuery(t.Path); err != nil {
		return unsupported("path: %v", err)
	}
	for name := range pathParams(t.Path) {
		if !runtimePlaceholder.MatchString(name) {
			return unsupported("path placeholder {%s} is not a word ToolMesh substitutes", name)
		}
	}
	return nil
}

// jsonMediaType returns the JSON media type of a content map, preferring
// application/json over other +json types.
func jsonMediaType(content map[string]*MediaType) (string, *MediaType) {
	var found string
	for _, ct := range sortedKeys(content) {
		base := mediaBase(ct)
		if base == mediaJSON {
			return ct, content[ct]
		}
		if found == "" && strings.HasSuffix(base, "+json") {
			found = ct
		}
	}
	if found != "" {
		return found, content[found]
	}
	return "", nil
}

func mediaBase(ct string) string {
	return strings.ToLower(strings.TrimSpace(strings.SplitN(ct, ";", 2)[0]))
}

// isTextType reports whether a content type is text a tool can return as
// it comes. An event stream is text but never ends, so it is not.
func isTextType(ct string) bool {
	base := mediaBase(ct)
	switch {
	case base == "text/event-stream":
		return false
	case strings.HasPrefix(base, "text/"):
		return true
	case base == "application/javascript", base == "application/xml", base == "application/yaml",
		base == "application/x-yaml", base == "application/x-ndjson", base == "application/jsonl":
		return true
	case strings.HasSuffix(base, "+xml"):
		return true
	}
	return false
}

// pathParams returns the {name} placeholders of a path template.
func pathParams(path string) map[string]bool {
	out := map[string]bool{}
	for {
		i := strings.IndexByte(path, '{')
		if i < 0 {
			return out
		}
		j := strings.IndexByte(path[i:], '}')
		if j < 0 {
			return out
		}
		if name := path[i+1 : i+j]; name != "" {
			out[name] = true
		}
		path = path[i+j+1:]
	}
}

// pathOrder returns the path parameters in the order the template names
// them.
func pathOrder(path string, params map[string]param) []string {
	var out []string
	seen := map[string]bool{}
	rest := path
	for {
		i := strings.IndexByte(rest, '{')
		if i < 0 {
			break
		}
		j := strings.IndexByte(rest[i:], '}')
		if j < 0 {
			break
		}
		name := rest[i+1 : i+j]
		if _, ok := params[name]; ok && !seen[name] {
			out = append(out, name)
			seen[name] = true
		}
		rest = rest[i+j+1:]
	}
	for _, name := range sortedKeys(params) {
		if !seen[name] {
			out = append(out, name)
		}
	}
	return out
}

// filterReason returns why the profile drops an operation, or "".
func (p *Profile) filterReason(o sourceOp) string {
	op := o.Op
	for _, g := range p.Filters.Paths {
		if matchGlob(g, o.Path) {
			return "path: " + g
		}
	}
	if p.Filters.Deprecated && op.Deprecated {
		return "deprecated"
	}
	if len(p.Filters.Only) > 0 && !p.Filters.selected(op) {
		return "not selected by filters.only"
	}
	for _, ext := range p.Filters.extensionNames() {
		val, ok := op.Extensions[ext]
		if !ok {
			continue
		}
		for _, want := range p.Filters.Extensions[ext] {
			if scalarEqual(val, want) {
				return fmt.Sprintf("%s: %v", ext, want)
			}
		}
	}
	return ""
}

// selected reports whether one of the extensions in Filters.Only holds one
// of its listed values.
func (f Filters) selected(op *Operation) bool {
	for _, ext := range sortedKeys(f.Only) {
		val, ok := op.Extensions[ext]
		if !ok {
			continue
		}
		for _, want := range f.Only[ext] {
			if scalarEqual(val, want) {
				return true
			}
		}
	}
	return false
}

// scalarEqual compares a decoded JSON value with a profile value.
func scalarEqual(got, want any) bool {
	switch w := want.(type) {
	case string:
		g, ok := got.(string)
		return ok && g == w
	case bool:
		g, ok := got.(bool)
		return ok && g == w
	case int:
		g, ok := got.(float64)
		return ok && g == float64(w)
	case float64:
		g, ok := got.(float64)
		return ok && g == w
	}
	return false
}

// inScope reports whether the profile's scope keeps an operation.
func (p *Profile) inScope(n *namedOp) bool {
	for _, r := range p.ScopeExclude {
		if r.matches(n) {
			return false
		}
	}
	if len(p.Scope) == 0 {
		return true
	}
	for _, r := range p.Scope {
		if r.matches(n) {
			return true
		}
	}
	return false
}

func (r ScopeRule) matches(n *namedOp) bool {
	if len(r.Methods) > 0 && !contains(r.Methods, n.Method) {
		return false
	}
	switch {
	case r.Group != "":
		return n.Group != "" && matchGlob(r.Group, n.Group)
	case r.Path != "":
		return matchGlob(r.Path, n.Path)
	}
	return false
}

// alwaysReservedHeaders are set by ToolMesh or the HTTP client for every
// request; a tool parameter of that name would fight them.
var alwaysReservedHeaders = []string{
	"accept", "accept-encoding", "authorization", "connection", "content-length",
	"content-type", inCookie, "host", "proxy-authorization", "transfer-encoding", "user-agent",
}

// reservedHeaderNames returns, lower-cased, the header names a parameter
// must not set: the always reserved ones, the auth header of the header's
// backend and its default headers.
func reservedHeaderNames(prof *Profile) map[string]bool {
	out := map[string]bool{}
	for _, h := range alwaysReservedHeaders {
		out[h] = true
	}
	backend := mappingValue(&prof.Header, "backend")
	if auth := mappingValue(backend, "auth"); auth != nil {
		for _, key := range []string{"header_name", inHeader} {
			if v := mappingValue(auth, key); v != nil && v.Kind == yaml.ScalarNode {
				out[strings.ToLower(v.Value)] = true
			}
		}
	}
	if h := mappingValue(mappingValue(backend, "defaults"), "headers"); h != nil && h.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(h.Content); i += 2 {
			out[strings.ToLower(h.Content[i].Value)] = true
		}
	}
	return out
}
