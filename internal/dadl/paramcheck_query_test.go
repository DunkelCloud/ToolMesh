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
	"math"
	"slices"
	"strings"
	"testing"
	"time"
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
		// An empty string is an element, as "" is a value of a required
		// string: the pair goes out with an empty value.
		{name: "required array with an empty string", params: base(map[string]any{qaRequired: []any{""}})},
		{name: "required array with an empty string and null", params: base(map[string]any{qaRequired: []any{"", nil}})},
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
		{name: "NaN element", params: base(map[string]any{qaIDs: []any{5.0, math.NaN()}}), queryValue: qaIDs,
			message: `parameter "ids": element 1 is NaN, but a query carries only finite numbers`},
		{name: "infinite element", params: base(map[string]any{qaIDs: []any{math.Inf(1)}}), queryValue: qaIDs,
			message: `parameter "ids": element 0 is +Inf`},
		{name: "byte slice", params: base(map[string]any{qaIDs: []uint8{7, 8, 9}}), queryValue: qaIDs,
			message: `parameter "ids": a byte array (such as a Uint8Array) is base64 text in JSON, not a list`},
		{name: "int16 slice", params: base(map[string]any{qaIDs: []int16{7, 8, 9}})},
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

// TestParse_QueryArrayDefaults pins that a DADL is refused when it is
// loaded if a query parameter's array default could not go out the way a
// caller's array does: the gate sees the default in place of an omitted
// value, and a default the request builder refuses would make every such
// call fail after the gate let it through. A composite's parameters carry
// no `in:`, so the same declarations load there.
func TestParse_QueryArrayDefaults(t *testing.T) {
	const (
		emptyRequired = "is required, but its default holds no element other than null"
		badDefault    = "has a default that cannot go into a query: "
	)
	tooMany := "type: array\ndefault: [" + strings.TrimSuffix(strings.Repeat("a, ", MaxQueryArrayElements+1), ", ") + "]"
	cases := []struct {
		name    string
		decl    string
		wantErr string
	}{
		{"optional with elements", "type: array\ndefault: [a, 1, true]", ""},
		{"optional and empty", "type: array\ndefault: []", ""},
		{"optional with only null", "type: array\ndefault: [null]", ""},
		{"required with an element", "type: array\nrequired: true\ndefault: [a]", ""},
		{"required with null and an element", "type: array\nrequired: true\ndefault: [null, a]", ""},
		{"required with an empty string", "type: array\nrequired: true\ndefault: [\"\"]", ""},
		{"elements up to the limit", strings.Replace(tooMany, "[a, ", "[", 1), ""},
		{"quoted date", "type: array\ndefault: [\"2026-01-31\"]", ""},
		{"required and empty", "type: array\nrequired: true\ndefault: []", emptyRequired},
		{"required with only null", "type: array\nrequired: true\ndefault: [null, null]", emptyRequired},
		{"nested array", "type: array\ndefault: [a, [b]]", badDefault + "element 1 is of type array"},
		{"object element", "type: array\ndefault: [{a: 1}]", badDefault + "element 0 is of type object"},
		{"unquoted date", "type: array\ndefault: [2026-01-31]", badDefault + "element 0 is of type time.Time"},
		{"NaN default", "type: array\ndefault: [1, .nan]", badDefault + "element 1 is NaN, but a query carries only finite numbers"},
		{"infinity", "type: array\ndefault: [.inf]", badDefault + "element 0 is +Inf"},
		{"negative infinity", "type: array\ndefault: [-.inf]", badDefault + "element 0 is -Inf"},
		{"elements beyond the limit", tooMany, badDefault + "an array in a query takes at most 1000 elements, got 1001"},
		{"file_url with an array", "type: file_url\ndefault: [a]", "is declared file_url, but its default is an array"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := ParseBytes([]byte(declYAML(c.decl, false)))
			switch {
			case c.wantErr == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case c.wantErr != "" && err == nil:
				t.Fatalf("accepted, want an error with %q", c.wantErr)
			case c.wantErr != "" && (!strings.Contains(err.Error(), c.wantErr) || !strings.Contains(err.Error(), `tool "list_things": parameter "p"`)):
				t.Errorf("error %q does not name the tool, the parameter and %q", err, c.wantErr)
			}
			if _, err := ParseBytes([]byte(declYAML(c.decl, true))); err != nil {
				t.Errorf("composite refused: %v", err)
			}
		})
	}
}

// TestQueryListProblem_ElementRule pins the element rule the parser, the
// argument check and the request builder share: strings, numbers, booleans
// and null pass, anything else names the first element that does not.
func TestQueryListProblem_ElementRule(t *testing.T) {
	date := time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		list any
		want string
	}{
		{"scalars and null", []any{"", "a", 1, 2.5, true, json.Number("7"), nil}, ""},
		{"typed slice", []string{"a", "b"}, ""},
		{"no elements", []any{}, ""},
		{"date", []any{"a", date}, "element 1 is of type time.Time"},
		{"nested typed slice", []any{[]string{"a"}}, "element 0 is of type array"},
		{"map", []any{map[string]string{"a": "b"}}, "element 0 is of type object"},
		// A Code Mode script's NaN and Infinity, and a YAML default's .nan
		// and .inf, have no JSON form, so the gate could not see them.
		{"NaN among numbers", []any{1, math.NaN()}, "element 1 is NaN, but a query carries only finite numbers"},
		{"infinity", []any{math.Inf(1)}, "element 0 is +Inf, but a query carries only finite numbers"},
		{"negative infinity", []any{"a", math.Inf(-1)}, "element 1 is -Inf"},
		{"float32 NaN", []float32{1, float32(math.NaN())}, "element 1 is NaN"},
		{"float64 slice with NaN", []float64{math.NaN()}, "element 0 is NaN"},
		{"finite float slice", []float64{1.5, -2}, ""},
		// A json.Number is text and passes only as a finite decimal.
		{"json.Number NaN", []any{json.Number("7"), json.Number("NaN")}, "element 1 is NaN, but a query carries only finite numbers"},
		{"json.Number Infinity", []any{json.Number("-Infinity")}, "element 0 is -Infinity"},
		{"json.Number beyond float64", []any{json.Number("1e400")}, "element 0 is 1e400"},
		{"json.Number decimal", []any{json.Number("-2.5e3"), json.Number("0.1")}, ""},
		// A Code Mode Uint8Array or Uint8ClampedArray arrives as []uint8,
		// which JSON writes as base64 text; other typed arrays are lists.
		{"byte slice", []uint8{7, 8, 9}, "a byte array (such as a Uint8Array) is base64 text in JSON"},
		{"empty byte slice", []byte{}, "a byte array"},
		{"int8 slice", []int8{7, 8, 9}, ""},
		{"uint16 slice", []uint16{7, 8, 9}, ""},
		{"Go array of bytes", [3]uint8{7, 8, 9}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := QueryListProblem(c.list)
			if (c.want == "" && got != "") || (c.want != "" && !strings.HasPrefix(got, c.want)) {
				t.Errorf("QueryListProblem = %q, want %q", got, c.want)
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
