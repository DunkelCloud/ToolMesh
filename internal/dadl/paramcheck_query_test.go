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
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Parameters of the query array tests.
const (
	qaIDs        = "ids"
	qaRequired   = "ids[]"
	qaReqDefault = "codes"
	qaFileURL    = "src"
	qaFile       = "path"
	qaBodyURL    = "body_src"
	qaBodyList   = "labels"
	qaElem       = "x1"
)

// queryArrayParams declares an optional and a required array in a query,
// a required one with a default, file parameters in a query and in the
// body, and a required array in the body.
func queryArrayParams() map[string]ParamDef {
	return map[string]ParamDef{
		qaIDs:        {Type: jsTypeArray, In: paramInQuery},
		qaRequired:   {Type: jsTypeArray, In: paramInQuery, Required: true},
		qaReqDefault: {Type: jsTypeArray, In: paramInQuery, Required: true, Default: []any{qaElem}},
		qaFileURL:    {Type: ParamTypeFileURL, In: paramInQuery},
		qaFile:       {Type: paramTypeFile, In: paramInQuery},
		qaBodyURL:    {Type: ParamTypeFileURL, In: paramInBody},
		qaBodyList:   {Type: jsTypeArray, In: paramInBody, Required: true},
	}
}

// listOf returns a list of n copies of elem.
func listOf(n int, elem any) []any {
	out := make([]any, n)
	for i := range out {
		out[i] = elem
	}
	return out
}

// TestValidateParams_QueryArrays pins what an `in: query` array must be to
// pass the check that runs before the gate: a required one needs an element
// that is not null, every element is a scalar or null, there are at most
// MaxQueryArrayElements of them, and only a parameter declared array takes
// a list in a query.
func TestValidateParams_QueryArrays(t *testing.T) {
	// base satisfies the required parameters, so each case shows only its
	// own complaint.
	base := func(extra map[string]any) map[string]any {
		p := map[string]any{qaRequired: []any{qaElem}, qaBodyList: []any{}}
		for k, v := range extra {
			p[k] = v
		}
		return p
	}
	cases := []struct {
		name       string
		params     map[string]any
		missing    []string
		wrongType  string // the parameter reported with a wrong type
		queryValue string // the parameter reported as unsendable in a query
		message    string // a part of the error text
	}{
		{name: "required array with an element", params: base(nil)},
		{name: "required array with null and an element", params: base(map[string]any{qaRequired: []any{nil, qaElem}})},
		{name: "required empty array", params: base(map[string]any{qaRequired: []any{}}), missing: []string{qaRequired},
			message: `missing required parameter "ids[]"`},
		{name: "required array of null", params: base(map[string]any{qaRequired: []any{nil}}), missing: []string{qaRequired}},
		{name: "required typed empty slice", params: base(map[string]any{qaRequired: []string{}}), missing: []string{qaRequired}},
		{name: "required array missing", params: map[string]any{qaBodyList: []any{}}, missing: []string{qaRequired}},
		{name: "default stands in for an absent value", params: base(map[string]any{})},
		{name: "default stands in for null", params: base(map[string]any{qaReqDefault: nil})},
		{name: "default does not stand in for an empty array", params: base(map[string]any{qaReqDefault: []any{}}),
			missing: []string{qaReqDefault}},
		{name: "optional empty array", params: base(map[string]any{qaIDs: []any{}})},
		{name: "optional array of null", params: base(map[string]any{qaIDs: []any{nil, nil}})},
		{name: "required empty array in the body", params: base(map[string]any{qaBodyList: []any{}})},
		{name: "scalar elements", params: base(map[string]any{qaIDs: []any{"a", 1.5, true, json.Number("42"), nil}})},
		{name: "nested array element", params: base(map[string]any{qaIDs: []any{qaElem, []any{qaElem}}}), queryValue: qaIDs,
			message: `parameter "ids": element 1 is of type array`},
		{name: "object element", params: base(map[string]any{qaIDs: []any{map[string]any{"a": 1}}}), queryValue: qaIDs,
			message: `parameter "ids": element 0 is of type object`},
		{name: "nested element of a required array", params: base(map[string]any{qaRequired: []any{[]any{qaElem}}}), queryValue: qaRequired},
		{name: "elements up to the limit", params: base(map[string]any{qaIDs: listOf(MaxQueryArrayElements, "")})},
		{name: "elements beyond the limit", params: base(map[string]any{qaIDs: listOf(MaxQueryArrayElements+1, "")}), queryValue: qaIDs,
			message: "at most 1000 elements, got 1001"},
		{name: "null elements beyond the limit", params: base(map[string]any{qaIDs: listOf(MaxQueryArrayElements+1, nil)}), queryValue: qaIDs},
		{name: "list for a file_url in a query", params: base(map[string]any{qaFileURL: []any{"a", "b"}}), wrongType: qaFileURL,
			message: `parameter "src" must be file_url, got array`},
		{name: "list for a file in a query", params: base(map[string]any{qaFile: []any{"a"}}), wrongType: qaFile},
		{name: "file_url in a query as a string", params: base(map[string]any{qaFileURL: "https://example.com/a"})},
		{name: "list for a file_url in the body as before", params: base(map[string]any{qaBodyURL: []any{"a"}})},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ValidateParams("t", queryArrayParams(), c.params)
			if c.missing == nil && c.wrongType == "" && c.queryValue == "" {
				if err != nil {
					t.Fatalf("ValidateParams: %v", err)
				}
				return
			}
			var perr *ParamError
			if !errors.As(err, &perr) {
				t.Fatalf("err = %v, want a ParamError", err)
			}
			var apiErr *APIError
			if !errors.As(err, &apiErr) || apiErr.Code != ErrCodeInvalidInput {
				t.Errorf("err = %v, want it to unwrap to invalid_input", err)
			}
			if c.missing != nil && !slices.Equal(perr.MissingRequired, c.missing) {
				t.Errorf("missing = %v, want %v", perr.MissingRequired, c.missing)
			}
			if c.wrongType != "" {
				if _, ok := perr.WrongType[c.wrongType]; !ok || len(perr.WrongType) != 1 {
					t.Errorf("wrong type = %v, want %s", perr.WrongType, c.wrongType)
				}
			}
			if c.queryValue != "" {
				if _, ok := perr.QueryValue[c.queryValue]; !ok || len(perr.QueryValue) != 1 {
					t.Errorf("query value = %v, want %s", perr.QueryValue, c.queryValue)
				}
			}
			if !strings.Contains(err.Error(), c.message) {
				t.Errorf("message = %s, want it to contain %q", err, c.message)
			}
		})
	}
}

// TestValidateParams_QueryArrayOfComposite pins that a composite's
// parameters, which carry no `in:`, keep the general rules: an empty
// required array is supplied, and nested elements pass.
func TestValidateParams_QueryArrayOfComposite(t *testing.T) {
	declared := map[string]ParamDef{qaIDs: {Type: jsTypeArray, Required: true}}
	for _, val := range [][]any{{}, {nil}, {[]any{qaElem}}, listOf(MaxQueryArrayElements+1, "")} {
		if err := ValidateParams("c", declared, map[string]any{qaIDs: val}); err != nil {
			t.Errorf("ValidateParams(%d elements): %v", len(val), err)
		}
	}
}
