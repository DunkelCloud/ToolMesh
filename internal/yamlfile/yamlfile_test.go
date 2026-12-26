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

package yamlfile

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

const testDocument = `# a comment
backends:
  - name: one
    tools:
      - a
      - b
  - name: two
    tools: &shared [c, d]
  - name: three
    tools: *shared
top: value
`

// Steps of the paths into testDocument.
const (
	inBackends = "backends"
	inTools    = "tools"
	inTop      = "top"
	inList     = "list"
	inName     = "name"
	inTexts    = "texts"
	notThere   = "url"
)

func TestIndex_Line(t *testing.T) {
	x := NewIndex([]byte(testDocument))
	for _, tc := range []struct {
		path []any
		want int
	}{
		{nil, 2},
		{[]any{inBackends}, 2},
		{[]any{inBackends, 0}, 3},
		{[]any{inBackends, 0, inTools}, 4},
		{[]any{inBackends, 0, inTools, Text(1)}, 6},
		{[]any{inBackends, 1, inTools, Text(1)}, 8},
		{[]any{inBackends, 2, inTools}, 10},
		{[]any{inBackends, 2, inTools, Text(0)}, 8}, // where the alias takes it from
		{[]any{inTop}, 11},
		// As far as the path leads.
		{[]any{inBackends, 0, notThere}, 3},
		{[]any{inBackends, 7, inName}, 2},
		{[]any{inBackends, -1}, 2},
		{[]any{inTop, 0}, 11},
		{[]any{inTop, "deeper"}, 11},
		{[]any{"nothing"}, 2},
	} {
		if got := x.Line(tc.path...); got != tc.want {
			t.Errorf("Line(%v) = %d, want %d", tc.path, got, tc.want)
		}
	}
	for name, data := range map[string]string{"empty": "", "not YAML": "a: [\n"} {
		if got := NewIndex([]byte(data)).Line("a"); got != 0 {
			t.Errorf("%s document: Line = %d, want 0", name, got)
		}
	}
}

// The items count as the decoder counts them, which drops what is empty and
// what is of another kind than the list.
func TestIndex_DroppedItems(t *testing.T) {
	const doc = "list:\n  -\n  - name: a\n  - b\n  - ~\n  - &c {name: c}\n  - *c\n  - names: [~, d, null, e]\nempty: [~]\nrefs:\n  - &none\n  - *none\n  - {name: f}\ntexts:\n  - [g]\n  - h: i\n  - &j j\n  - ~\n  - *j\n  - 7\n"
	type item struct {
		Name  string
		Names []string
	}
	var got struct {
		List, Refs []item
		Empty      []string
		Texts      []string
	}
	var types *yaml.TypeError
	if err := yaml.Unmarshal([]byte(doc), &got); !errors.As(err, &types) {
		t.Fatalf("err = %v, want the item of the wrong kind", err)
	}
	if len(got.List) != 4 || got.List[1].Name != "c" || len(got.List[3].Names) != 2 || len(got.Refs) != 1 || len(got.Empty) != 0 || !slices.Equal(got.Texts, []string{"j", "j", "7"}) {
		t.Fatalf("decoded: %+v", got)
	}
	x := NewIndex([]byte(doc))
	for _, tc := range []struct {
		path []any
		want int
	}{
		{[]any{inList, 0, inName}, 3},
		{[]any{inList, 1, inName}, 6},
		{[]any{inList, 2}, 7},
		{[]any{inList, 3, "names"}, 8},
		{[]any{inList, 3, "names", Text(1)}, 8},
		{[]any{inList, 4}, 1},
		{[]any{"empty", Text(0)}, 9},
		{[]any{"refs", 0}, 13},
		{[]any{inTexts, Text(0)}, 17},
		{[]any{inTexts, Text(1)}, 19},
		{[]any{inTexts, Text(2)}, 20},
		{[]any{inTexts, Text(3)}, 14},
	} {
		if got := x.Line(tc.path...); got != tc.want {
			t.Errorf("Line(%v) = %d, want %d", tc.path, got, tc.want)
		}
	}
}

func TestIndex_KeysAndValues(t *testing.T) {
	x := NewIndex([]byte(testDocument))
	if got := x.Keys("backends", 1); !slices.Equal(got, []string{"name", inTools}) {
		t.Errorf("Keys = %q", got)
	}
	for _, path := range [][]any{{inBackends}, {inTop}, {inBackends, 1, notThere}} {
		if got := x.Keys(path...); got != nil {
			t.Errorf("Keys(%v) = %q, want none", path, got)
		}
	}
	is := func(want string) func(string) bool { return func(v string) bool { return v == want } }
	for _, tc := range []struct {
		value string
		path  []any
		want  int
	}{
		{"b", nil, 6},
		{"two", nil, 7},
		{"d", []any{inBackends, 1}, 8},
		{"b", []any{inBackends, 1}, 0},
		{inTools, nil, 0}, // a key, not a value
		{"one", []any{inBackends, 0, notThere}, 0},
	} {
		if got := x.LineOfValue(is(tc.value), tc.path...); got != tc.want {
			t.Errorf("LineOfValue(%q, %v) = %d, want %d", tc.value, tc.path, got, tc.want)
		}
	}
}

func TestSecondDocument(t *testing.T) {
	for doc, want := range map[string]int{
		"":                  0,
		"a: 1\n":            0,
		"---\na: 1\n":       0,
		"---\na: 1\n---\n":  3,
		"a: 1\n...\n":       0,
		"a: 1\n---\nb: 1\n": 2,
		"a: 1\n---\nb: [\n": 3,
		"a: [\n---\nb: 1\n": 0, // no document at all
	} {
		if got := SecondDocument([]byte(doc)); got != want {
			t.Errorf("SecondDocument(%q) = %d, want %d", doc, got, want)
		}
	}
}

func TestLineOf(t *testing.T) {
	for text, want := range map[string]int{
		"yaml: line 12: did not find expected key": 12,
		"entries in lines 3 and 4":                 0,
		"no number":                                0,
		"line 99999999999999999999: too long":      0,
	} {
		if got := LineOf(errors.New(text)); got != want {
			t.Errorf("LineOf(%q) = %d, want %d", text, got, want)
		}
	}
	if got := LineOf(nil); got != 0 {
		t.Errorf("LineOf(nil) = %d", got)
	}
}

func TestFirst(t *testing.T) {
	if err := First(nil); err != nil {
		t.Errorf("First(nil) = %v", err)
	}
	one, two := errors.New("one"), errors.New("two")
	if err := First([]Problem{{Err: one}, {Err: two}}); !errors.Is(err, one) {
		t.Errorf("First = %v, want %v", err, one)
	}
}

// The texts say what is wrong in the words of a configuration file and repeat
// no value.
func TestExplain(t *testing.T) {
	type entry struct {
		Text   string         `yaml:"text"`
		Number int            `yaml:"number"`
		Yes    bool           `yaml:"yes"`
		List   []string       `yaml:"list"`
		Map    map[string]int `yaml:"map"`
	}
	for _, tc := range []struct {
		name, doc string
		want      []string
	}{
		{"wrong kinds", "text: [S3cret]\nnumber: S3cret\nyes: S3cret\nlist: S3cret\nmap: S3cret\n", []string{
			"1: the value is a list, expected is a text",
			"2: the value is a text, expected is a number",
			"3: the value is a text, expected is true or false",
			"4: the value is a text, expected is a list",
			"5: the value is a text, expected is a mapping of keys",
		}},
		{"document of another kind", "S3cret\n", []string{"1: the value is a text, expected is a mapping of keys"}},
		{"unknown key", "text: a\ntxt: S3cret\n", []string{`2: unknown key "txt"`}},
		{"value without a space in front", "{text: a, number:S3cret}\n", []string{`1: "number" needs a space after the colon`}},
		{"the same twice", "{number:S3cret, number:S3cret}\n", []string{`1: the key "number" is already set in line 1`}},
		{"key twice", "text: S3cret\ntext: S3cret\n", []string{`2: the key "text" is already set in line 1`}},
		{"unknown alias", "text: *S3cret\n", []string{"0: the file is not valid YAML: unknown anchor referenced"}},
		{"syntax", "text: a\nlist: [\n", []string{"2: the file is not valid YAML, on this line or after it: did not find expected node content"}},
	} {
		dec := yaml.NewDecoder(strings.NewReader(tc.doc))
		dec.KnownFields(true)
		err := dec.Decode(&entry{})
		if !FromDecoder(err) || !FromDecoder(fmt.Errorf("parse it: %w", err)) {
			t.Errorf("%s: FromDecoder(%v) = false", tc.name, err)
			continue
		}
		problems := Explain(fmt.Errorf("parse it: %w", err))
		got := make([]string, 0, len(problems))
		for _, p := range problems {
			got = append(got, fmt.Sprintf("%d: %v", p.Line, p.Err))
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s (%v):\n%q\nwant:\n%q", tc.name, err, got, tc.want)
		}
	}
	for _, err := range []error{nil, errors.New("user 2 has no username"), errors.New("unit.yaml: implementation path is required")} {
		if FromDecoder(err) {
			t.Errorf("FromDecoder(%v) = true", err)
		}
	}
}
