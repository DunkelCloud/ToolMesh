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

package backend

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

const (
	aqTypeArray   = "array"
	aqParamIDs    = "ids"
	aqParamCodes  = "codes[]" // a PHP-style list name, declared with its brackets
	aqParamQ      = "q"
	aqParamFlag   = "flag"
	aqToolList    = "list_records"
	aqCodeA       = "x1"
	aqCodeB       = "y2"
	aqWantCodesAB = "codes%5B%5D=x1&codes%5B%5D=y2"
	aqWantIDsAB   = "ids=x1&ids=y2"
	aqHeaderPages = "X-Total-Pages"
	aqPageOne     = `[{"id": 1}, {"id": 2}]`
	aqPageTwo     = `[{"id": 3}]`
)

// TestBuildQuery_ArrayValues pins the form of an array in a query: one pair
// per element under the declared name, in the caller's order, with scalars
// and the order of the names as before.
func TestBuildQuery_ArrayValues(t *testing.T) {
	decl := map[string]dadl.ParamDef{
		aqParamIDs:   {Type: aqTypeArray, In: paramInQuery},
		aqParamCodes: {Type: aqTypeArray, In: paramInQuery},
		aqParamQ:     {Type: schemaTypeString, In: paramInQuery},
		aqParamFlag:  {Type: schemaTypeBoolean, In: paramInQuery},
		"a":          {Type: schemaTypeString, In: paramInQuery},
		"a-b":        {Type: schemaTypeString, In: paramInQuery},
	}
	tests := []struct {
		name string
		args map[string]any
		want string
	}{
		{"scalar unchanged", map[string]any{aqParamQ: "a b"}, "q=a+b"},
		{"array under a plain name", map[string]any{aqParamIDs: []any{aqCodeA, aqCodeB}}, aqWantIDsAB},
		{"array under a name with brackets", map[string]any{aqParamCodes: []any{aqCodeA, aqCodeB}}, aqWantCodesAB},
		{"element order kept", map[string]any{aqParamIDs: []any{aqCodeB, aqCodeA}}, "ids=y2&ids=x1"},
		{"repeated element kept", map[string]any{aqParamIDs: []any{aqCodeA, aqCodeA}}, "ids=x1&ids=x1"},
		{"one element", map[string]any{aqParamCodes: []any{aqCodeA}}, "codes%5B%5D=x1"},
		{"empty array sends nothing", map[string]any{aqParamIDs: []any{}}, ""},
		{"nil element skipped", map[string]any{aqParamIDs: []any{aqCodeA, nil, aqCodeB}}, aqWantIDsAB},
		{"only nil elements send nothing", map[string]any{aqParamIDs: []any{nil}}, ""},
		{
			"numbers and booleans as scalars",
			map[string]any{aqParamIDs: []any{float64(1234567), 2.5, true, json.Number("42")}},
			"ids=1234567&ids=2.5&ids=true&ids=42",
		},
		{"elements escaped", map[string]any{aqParamIDs: []any{"a&b=c", "d e"}}, "ids=a%26b%3Dc&ids=d+e"},
		{"typed slice", map[string]any{aqParamIDs: []string{aqCodeA, aqCodeB}}, aqWantIDsAB},
		{
			"mixed with other params, sorted by name",
			map[string]any{aqParamQ: "s", aqParamFlag: true, aqParamIDs: []any{aqCodeA, aqCodeB}, aqParamCodes: []any{aqCodeB}},
			"codes%5B%5D=y2&flag=true&ids=x1&ids=y2&q=s",
		},
		{
			// "a-b=" sorts before "a=": the order of the whole pairs
			// before the change, which ordering by name alone would flip.
			"name order as before",
			map[string]any{"a": "2", "a-b": "1"},
			"a-b=1&a=2",
		},
	}
	var a RESTAdapter
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := a.buildQuery(&dadl.ToolDef{Params: decl}, tt.args)
			if err != nil {
				t.Fatalf("buildQuery: %v", err)
			}
			if got != tt.want {
				t.Errorf("query = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestBuildQuery_ArrayDefault pins that a declared array default goes out
// in the same form as an array the caller sends.
func TestBuildQuery_ArrayDefault(t *testing.T) {
	decl := map[string]dadl.ParamDef{
		aqParamCodes: {Type: aqTypeArray, In: paramInQuery, Default: []any{aqCodeA, aqCodeB}},
	}
	var a RESTAdapter
	for _, args := range []map[string]any{{}, {aqParamCodes: nil}} {
		got, err := a.buildQuery(&dadl.ToolDef{Params: decl}, args)
		if err != nil {
			t.Fatalf("buildQuery(%v): %v", args, err)
		}
		if got != aqWantCodesAB {
			t.Errorf("buildQuery(%v) = %q, want %q", args, got, aqWantCodesAB)
		}
	}
}

// TestBuildQuery_NestedElementRefused pins that an element without a query
// form fails the call instead of going out as Go's rendering of it.
func TestBuildQuery_NestedElementRefused(t *testing.T) {
	decl := map[string]dadl.ParamDef{aqParamIDs: {Type: aqTypeArray, In: paramInQuery}}
	for name, val := range map[string][]any{
		"array element":  {aqCodeA, []any{aqCodeB}},
		"object element": {aqCodeA, map[string]any{"k": aqCodeB}},
	} {
		t.Run(name, func(t *testing.T) {
			var a RESTAdapter
			got, err := a.buildQuery(&dadl.ToolDef{Params: decl}, map[string]any{aqParamIDs: val})
			if err == nil {
				t.Fatalf("buildQuery = %q, want an error", got)
			}
			if !strings.Contains(err.Error(), `query parameter "ids": element 1`) {
				t.Errorf("error = %v, want it to name the parameter and the element", err)
			}
		})
	}
}

// TestBuildInputSchema_ArrayQueryParam pins that an array query param is
// advertised as an array, the type Code Mode signatures are derived from.
func TestBuildInputSchema_ArrayQueryParam(t *testing.T) {
	schema := buildInputSchema(dadl.ToolDef{Params: map[string]dadl.ParamDef{
		aqParamCodes: {Type: aqTypeArray, In: paramInQuery},
	}})
	props, _ := schema[schemaKeyProperties].(map[string]any)
	prop, _ := props[aqParamCodes].(map[string]any)
	if prop[schemaKeyType] != aqTypeArray {
		t.Errorf("schema of %s = %v, want type array", aqParamCodes, prop)
	}
}

// arrayQueryServer records the raw query of every request and answers
// page 1 with two items and page 2 with one, announcing two pages.
type arrayQueryServer struct {
	mu      sync.Mutex
	queries []string
}

func (s *arrayQueryServer) start(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.queries = append(s.queries, r.URL.RawQuery)
		s.mu.Unlock()
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		w.Header().Set(aqHeaderPages, "2")
		if r.URL.Query().Get(testParamPage) == "2" {
			_, _ = w.Write([]byte(aqPageTwo))
			return
		}
		_, _ = w.Write([]byte(aqPageOne))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func (s *arrayQueryServer) seen() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.queries)
}

// newArrayQueryAdapter builds an adapter for one GET tool with an array
// query param under a bracketed name, a plain query param, the page param
// and, with paginate, automatic page-based pagination (from the defaults,
// the only place the adapter reads a pagination config from).
func newArrayQueryAdapter(t *testing.T, baseURL string, paginate bool) *RESTAdapter {
	t.Helper()
	tool := dadl.ToolDef{
		Method: testMethodGET, Path: testPathItems,
		Params: map[string]dadl.ParamDef{
			aqParamCodes:    {Type: aqTypeArray, In: paramInQuery},
			testParamFilter: {Type: schemaTypeString, In: paramInQuery},
			testParamPage:   {Type: schemaTypeInteger, In: paramInQuery},
		},
	}
	var defaults dadl.DefaultsConfig
	if paginate {
		defaults.Pagination = &dadl.PaginationConfig{
			Strategy: testParamPage,
			Request:  dadl.PaginationRequest{PageParam: testParamPage},
			Response: dadl.PaginationResponse{TotalPagesHeader: aqHeaderPages},
			Behavior: testPaginationAuto,
			MaxPages: 5,
		}
	}
	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: baseURL,
			Defaults: defaults,
			Tools:    map[string]dadl.ToolDef{aqToolList: tool},
			Composites: map[string]dadl.CompositeDef{
				"list_two_codes": {
					Description: "Lists the records of two codes",
					Code:        `return await api.list_records({"codes[]": ["x1", "y2"]});`,
				},
			},
		},
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.New(slog.NewTextHandler(io.Discard, nil)), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}
	a.SetChildGuard(AllowAllChildGuard{})
	return a
}

// TestExecute_ArrayQueryParam sends an array under a name declared with
// brackets: the API gets one key per element, as a PHP-style API reads a
// list, where it used to get the single value "[x1 y2]".
func TestExecute_ArrayQueryParam(t *testing.T) {
	var srv arrayQueryServer
	a := newArrayQueryAdapter(t, srv.start(t), false)

	result, err := a.Execute(context.Background(), aqToolList, map[string]any{aqParamCodes: []any{aqCodeA, aqCodeB}})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("result is an error: %s", resultText(t, result))
	}
	if got := srv.seen(); len(got) != 1 || got[0] != aqWantCodesAB {
		t.Errorf("queries = %q, want [%q]", got, aqWantCodesAB)
	}
}

// TestExecute_ArrayQueryParamFromComposite pins the same form for an array
// that composite code passes to api.*.
func TestExecute_ArrayQueryParamFromComposite(t *testing.T) {
	var srv arrayQueryServer
	a := newArrayQueryAdapter(t, srv.start(t), false)

	result, err := a.Execute(context.Background(), "list_two_codes", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("result is an error: %s", resultText(t, result))
	}
	if got := srv.seen(); len(got) != 1 || got[0] != aqWantCodesAB {
		t.Errorf("queries = %q, want [%q]", got, aqWantCodesAB)
	}
}

// TestExecute_ArrayQueryParamRefusals pins what never reaches the API: a
// JSON text of an array is a string, which the type check refuses, and an
// element without a query form fails the call.
func TestExecute_ArrayQueryParamRefusals(t *testing.T) {
	var srv arrayQueryServer
	a := newArrayQueryAdapter(t, srv.start(t), false)

	result, err := a.Execute(context.Background(), aqToolList, map[string]any{aqParamCodes: `["x1","y2"]`})
	if err != nil {
		t.Fatal(err)
	}
	if !result.IsError || result.Metadata[metadataKeyErrorCode] != dadl.ErrCodeInvalidInput {
		t.Fatalf("result = %v, want an invalid_input error", result.Content)
	}
	if text := resultText(t, result); !strings.Contains(text, `parameter "codes[]" must be array, got string`) {
		t.Errorf("message = %s, want the type mismatch", text)
	}

	if _, err := a.Execute(context.Background(), aqToolList, map[string]any{aqParamCodes: []any{[]any{aqCodeA}}}); err == nil {
		t.Error("a nested array went through, want an error")
	}

	if got := srv.seen(); len(got) != 0 {
		t.Errorf("the API got %q, want no request", got)
	}
}

// TestPaginate_ArrayQueryParamOnEveryPage pins that the pages after the
// first carry an array param as the first page did. The paginator works on
// text values; an array put through it went out as one value from page 2
// on, and a nil value as "<nil>".
func TestPaginate_ArrayQueryParamOnEveryPage(t *testing.T) {
	var srv arrayQueryServer
	a := newArrayQueryAdapter(t, srv.start(t), true)

	result, err := a.Execute(context.Background(), aqToolList, map[string]any{
		aqParamCodes:    []any{aqCodeA, aqCodeB},
		testParamFilter: nil,
		testParamPage:   1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("result is an error: %s", resultText(t, result))
	}
	want := []string{aqWantCodesAB + "&page=1", aqWantCodesAB + "&page=2"}
	if got := srv.seen(); !slices.Equal(got, want) {
		t.Errorf("queries = %q, want %q", got, want)
	}
	if text := resultText(t, result); !strings.Contains(text, `"id":3`) {
		t.Errorf("result = %s, want the items of both pages", text)
	}
}
