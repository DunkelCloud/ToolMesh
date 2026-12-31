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

// Package yamlfile finds the lines of a YAML configuration file that a
// message about its content is about.
package yamlfile

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// Problem is one thing wrong with a configuration file.
type Problem struct {
	// Line is where it is, 0 when it is about no single line.
	Line int
	Err  error
}

// First returns the error of the first problem, nil without one: the loaders
// stop at the first, "toolmesh check" reports all of them.
func First(problems []Problem) error {
	if len(problems) == 0 {
		return nil
	}
	return problems[0].Err
}

// Index finds the lines of a document. The zero value and an Index of a
// document that does not parse know none and answer 0.
type Index struct {
	data   []byte
	root   *yaml.Node
	parsed bool
}

// NewIndex returns the index of a document. It is parsed with the first
// question, so an index nobody asks costs nothing.
func NewIndex(data []byte) *Index { return &Index{data: data} }

// Root returns the outermost value of the document, nil without one.
func (x *Index) Root() *yaml.Node {
	if !x.parsed {
		x.parsed = true
		var doc yaml.Node
		if yaml.Unmarshal(x.data, &doc) == nil && len(doc.Content) > 0 {
			x.root = resolve(doc.Content[0])
		}
	}
	return x.root
}

// Text is a position in a list of texts, from 0, for a path of an Index.
type Text int

// Line returns the line of the value a path leads to, or of the last value on
// the way that exists. A path consists of the keys of mappings (string) and
// the positions in lists of mappings (int, from 0) and of texts (Text); the
// line of a key's value is that of the key.
func (x *Index) Line(path ...any) int {
	_, line, _ := x.find(path)
	return line
}

// Keys returns the keys of the mapping a path leads to, in the order of the
// document.
func (x *Index) Keys(path ...any) []string {
	node, _, ok := x.find(path)
	if !ok || node.Kind != yaml.MappingNode {
		return nil
	}
	keys := make([]string, 0, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		keys = append(keys, node.Content[i].Value)
	}
	return keys
}

// LineOfValue returns the line of the first text below a path for which match
// is true, 0 when there is none.
func (x *Index) LineOfValue(match func(value string) bool, path ...any) int {
	node, _, ok := x.find(path)
	if !ok {
		return 0
	}
	return lineOfValue(node, match)
}

func lineOfValue(node *yaml.Node, match func(value string) bool) int {
	if node.Kind == yaml.ScalarNode {
		if match(node.Value) {
			return node.Line
		}
		return 0
	}
	// An alias has no children here: what it stands for is found where it is
	// written.
	for i, child := range node.Content {
		if node.Kind == yaml.MappingNode && i%2 == 0 {
			continue // a key
		}
		if line := lineOfValue(child, match); line > 0 {
			return line
		}
	}
	return 0
}

// SecondDocument returns the line at which a second YAML document begins in
// data, 0 when there is one at most. ToolMesh reads the first document of a
// file and nothing after it.
func SecondDocument(data []byte) int {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var first, second yaml.Node
	if dec.Decode(&first) != nil {
		return 0
	}
	if err := dec.Decode(&second); err != nil {
		return LineOf(err) // io.EOF has none
	}
	return max(second.Line, 1)
}

// find follows a path as far as it leads: to the value of its last step that
// exists and the line of it. ok says whether that is the whole path.
func (x *Index) find(path []any) (node *yaml.Node, line int, ok bool) {
	node = x.Root()
	if node == nil {
		return nil, 0, false
	}
	line = node.Line
	for _, step := range path {
		var next *yaml.Node
		at := 0
		switch s := step.(type) {
		case string:
			next, at = value(node, s)
		case int:
			next, at = item(node, s, yaml.MappingNode)
		case Text:
			next, at = item(node, int(s), yaml.ScalarNode)
		}
		if next == nil {
			return node, line, false
		}
		node, line = resolve(next), at
	}
	return node, line, true
}

// item returns the item of a sequence that is at a position after the YAML
// package decoded it into a list of one kind, and its line. The package drops
// the items that are empty or of another kind.
func item(node *yaml.Node, position int, kind yaml.Kind) (found *yaml.Node, line int) {
	if node.Kind != yaml.SequenceNode {
		return nil, 0
	}
	for _, n := range node.Content {
		if v := resolve(n); v.Kind != kind || v.ShortTag() == tagNull {
			continue
		}
		if position == 0 {
			return n, n.Line
		}
		position--
	}
	return nil, 0
}

// value returns the value of a key in a mapping and the line of the key.
func value(node *yaml.Node, key string) (found *yaml.Node, line int) {
	if node.Kind != yaml.MappingNode {
		return nil, 0
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if k := node.Content[i]; k.Value == key {
			return node.Content[i+1], k.Line
		}
	}
	return nil, 0
}

// resolve follows an alias to the value it stands for.
func resolve(node *yaml.Node) *yaml.Node {
	for node != nil && node.Kind == yaml.AliasNode {
		node = node.Alias
	}
	return node
}

// lineNumber finds the line an error of the YAML package names.
var lineNumber = regexp.MustCompile(`\bline (\d+)`)

// LineOf returns the line an error names in its text, 0 when it names none.
func LineOf(err error) int {
	if err == nil {
		return 0
	}
	return lineIn(err.Error())
}

func lineIn(text string) int {
	m := lineNumber.FindStringSubmatch(text)
	if m == nil {
		return 0
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return n
}

// decoderPrefix opens the text of a syntax error of the YAML package.
const decoderPrefix = "yaml: "

// FromDecoder reports whether err comes from reading the document as YAML,
// and not from a rule about its content.
func FromDecoder(err error) bool {
	var types *yaml.TypeError
	return errors.As(err, &types) || err != nil && decoderText.MatchString(err.Error())
}

// decoderText finds decoderPrefix, and not the end of a file name in front
// of a message, as in "unit.yaml: ".
var decoderText = regexp.MustCompile(`(?:^|\s)` + decoderPrefix)

// UnknownKeyError is a key that a document must not have.
type UnknownKeyError struct {
	Key string
	// NoSpace reports that the key goes on after a colon in the document:
	// without a space behind it, the colon does not end the key, and what was
	// meant as the value is a part of it. Key ends before the colon, as the
	// value may be a secret.
	NoSpace bool
}

// Error implements error.
func (e *UnknownKeyError) Error() string {
	if e.NoSpace {
		return fmt.Sprintf("%q needs a space after the colon", e.Key)
	}
	return fmt.Sprintf("unknown key %q", e.Key)
}

// Explain returns the single problems of an error for which FromDecoder is
// true: the YAML package collects every value it cannot decode in one error.
// The texts name the kind of a value that does not fit, in the words of a
// configuration file and not of the program, and never the value: what stands
// in the wrong place may be a secret.
func Explain(err error) []Problem {
	var types *yaml.TypeError
	if errors.As(err, &types) {
		out := make([]Problem, len(types.Errors))
		for i, text := range types.Errors {
			out[i] = Problem{Line: lineIn(text), Err: explain(text)}
		}
		return out
	}
	// The line of a syntax error is often that of the block the error is in.
	text := err.Error()
	text = text[decoderText.FindStringIndex(text)[1]:]
	line, where := lineIn(text), ""
	if line > 0 {
		where = ", on this line or after it"
	}
	text = namedAnchor.ReplaceAllString(leadingLine.ReplaceAllString(text, ""), "anchor")
	return []Problem{{Line: line, Err: fmt.Errorf("the file is not valid YAML%s: %s", where, text)}}
}

var (
	leadingLine = regexp.MustCompile(`^line \d+: `)
	unknownKey  = regexp.MustCompile(`^field (.+) not found in type \S+$`)
	wrongKind   = regexp.MustCompile(`(?s)^cannot unmarshal (\S+).* into (\S+)$`)
	definedKey  = regexp.MustCompile(`(?s)^mapping key (.+) already defined at line (\d+)$`)
	namedAnchor = regexp.MustCompile(`\banchor '[^']*'`)
)

// explain says in other words what the decoder says about one value.
func explain(text string) error {
	text = leadingLine.ReplaceAllString(text, "")
	if m := unknownKey.FindStringSubmatch(text); m != nil {
		key, _, noSpace := strings.Cut(m[1], ":")
		return &UnknownKeyError{Key: key, NoSpace: noSpace}
	}
	if m := wrongKind.FindStringSubmatch(text); m != nil {
		return fmt.Errorf("the value is %s, expected is %s", kindOfTag(m[1]), kindOfType(m[2]))
	}
	if m := definedKey.FindStringSubmatch(text); m != nil {
		key, err := strconv.Unquote(m[1])
		if err != nil {
			key = m[1]
		}
		key, _, _ = strings.Cut(key, ":")
		return fmt.Errorf("the key %q is already set in line %s", key, m[2])
	}
	return errors.New("the value cannot be read")
}

// kindOfTag names what a YAML tag stands for.
func kindOfTag(tag string) string {
	switch tag {
	case tagText:
		return kindText
	case "!!int", "!!float":
		return kindNumber
	case "!!bool":
		return kindBool
	case tagList:
		return kindList
	case tagMapping:
		return kindMapping
	case tagNull:
		return "empty"
	}
	return "of another kind"
}

// kindOfType names what a Go type is read from.
func kindOfType(goType string) string {
	switch {
	case strings.HasPrefix(goType, "[]"):
		return kindList
	case strings.HasPrefix(goType, "map["):
		return kindMapping
	case goType == "string":
		return kindText
	case goType == "bool":
		return kindBool
	case goType == "time.Duration":
		return "a duration such as 30m or 8h"
	case strings.HasPrefix(goType, "int"), strings.HasPrefix(goType, "uint"), strings.HasPrefix(goType, "float"):
		return kindNumber
	}
	return kindMapping // a struct
}

const (
	kindText    = "a text"
	kindNumber  = "a number"
	kindBool    = "true or false"
	kindList    = "a list"
	kindMapping = "a mapping of keys"
)

// The tags of YAML that the functions here tell apart or write.
const (
	tagNull    = "!!null"
	tagText    = "!!str"
	tagList    = "!!seq"
	tagMapping = "!!map"
	tagMerge   = "!!merge"
)
