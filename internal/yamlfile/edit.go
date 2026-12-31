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
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// The functions of this file change one entry of a list in a configuration
// file, such as the users in users.yaml. They change the text and leave every
// line that is not part of the entry as it is: comments, blank lines, the
// order of the entries and the way a value is quoted belong to the person who
// wrote the file, and encoding the document again would lose them.
//
// Every edit is checked before it is returned: the new text is parsed and has
// to hold the document it had before plus the change and nothing else. A
// document that is written in a way these functions cannot edit is an error
// and stays as it is.

// Quoted is a text that is written in double quotes, also where YAML could do
// without them.
type Quoted string

// Field is a key of an entry and its value: a string, a Quoted or a list of
// texts ([]string).
type Field struct {
	Key   string
	Value any
}

// AppendItem adds an entry at the end of the list under a key at the top
// level of a document. A document without the key gets it, and an empty one,
// or nil, becomes a document with only this list.
func AppendItem(data []byte, list string, item []Field) ([]byte, error) {
	d, err := parseDocument(data)
	if err != nil {
		return nil, err
	}
	added, lines, err := renderItem(item, d.eol)
	if err != nil {
		return nil, err
	}
	key, node, err := d.list(list)
	if err != nil {
		return nil, err
	}
	if key == nil && d.root != nil && slices.ContainsFunc(entryKeys(d.root), func(n *yaml.Node) bool { return n.ShortTag() == tagMerge }) {
		// The list can be among what is merged, and a key of its own would
		// take the place of that one.
		return nil, fmt.Errorf("the file has no key %s of its own and takes over other keys with <<; write the list out and run the command again", list)
	}
	d.endLastLine()
	want := []*yaml.Node{added}
	switch {
	case key == nil:
		at := len(d.lines)
		indent := ""
		if d.root != nil {
			at = d.endOf(len(d.lines), 0)
			indent = strings.Repeat(" ", d.root.Column-1)
		}
		block := append([]string{indent + list + ":" + d.eol}, indented(lines, indent+"  ")...)
		d.lines = slices.Insert(d.lines, at, block...)
	case len(node.Content) == 0:
		if err := d.cutEmptyList(node); err != nil {
			return nil, err
		}
		d.lines = slices.Insert(d.lines, key.Line, indented(lines, strings.Repeat(" ", key.Column+1))...)
	default:
		starts, indent, err := d.itemStarts(node)
		if err != nil {
			return nil, err
		}
		block := indented(lines, strings.Repeat(" ", indent))
		if len(starts) > 1 {
			last := starts[len(starts)-1]
			for last > 0 && isComment(d.lines[last-1]) {
				last--
			}
			if last > 0 && isBlank(d.lines[last-1]) {
				block = append([]string{d.eol}, block...)
			}
		}
		d.lines = slices.Insert(d.lines, d.endOf(d.after(key), indent), block...)
		want = append(slices.Clone(node.Content), added)
	}
	return d.text(list, want)
}

// RemoveItem removes an entry of the list under a key at the top level of a
// document. item is its position among the entries that are mappings, as for
// Index. A comment inside the entry goes with it, and an entry behind it that
// is commented out does not. A comment above the entry stays, since it can be
// about more than this one; commentAbove is the line of the new document it
// ends in, 0 without one. A list that loses its last entry is written as [],
// which is an empty list and not a missing one.
func RemoveItem(data []byte, list string, item int) (changed []byte, commentAbove int, err error) {
	d, key, node, at, err := openItem(data, list, item)
	if err != nil {
		return nil, 0, err
	}
	starts, indent, err := d.itemStarts(node)
	if err != nil {
		return nil, 0, err
	}
	from, to := starts[at], d.itemEnd(key, starts, at, indent)
	if from > 0 && isComment(d.lines[from-1]) && indentOf(d.lines[from-1]) <= indent {
		commentAbove = from
	}
	// Of the blank lines around the entry, one set is enough.
	if (from == 0 || isBlank(d.lines[from-1])) && to < len(d.lines) && isBlank(d.lines[to]) {
		to++
	}
	d.lines = slices.Delete(d.lines, from, to)
	if len(node.Content) == 1 {
		if err := d.insertAfterKey(key, " []"); err != nil {
			return nil, 0, err
		}
	}
	changed, err = d.text(list, slices.Delete(slices.Clone(node.Content), at, at+1))
	return changed, commentAbove, err
}

// SetText sets a key of an entry to a text, in double quotes. item is the
// position of the entry, as for RemoveItem. A key the entry does not have is
// added at its end.
func SetText(data []byte, list string, item int, key, text string) ([]byte, error) {
	d, listKey, node, at, err := openItem(data, list, item)
	if err != nil {
		return nil, err
	}
	entry := node.Content[at]
	if entry.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("line %d: the entry refers to another one (*); write it out and run the command again", entry.Line)
	}
	scalar := &yaml.Node{Kind: yaml.ScalarNode, Tag: tagText, Value: text, Style: yaml.DoubleQuotedStyle}
	rendered, err := render(scalar)
	if err != nil {
		return nil, err
	}
	quoted := strings.TrimRight(rendered, "\n")

	want := *entry
	want.Content = slices.Clone(entry.Content)
	pos := slices.IndexFunc(entryKeys(entry), func(n *yaml.Node) bool { return n.Value == key })
	switch {
	case pos >= 0:
		old := entry.Content[2*pos+1]
		if old.Kind == yaml.ScalarNode && old.ShortTag() == tagNull && old.Value == "" {
			err = d.insertAfterKey(entry.Content[2*pos], " "+quoted)
		} else {
			err = d.replaceScalar(old, quoted)
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", key, err)
		}
		want.Content[2*pos+1] = scalar
	case entry.Style&yaml.FlowStyle != 0:
		return nil, fmt.Errorf("line %d: the entry is written in braces and has no %s; add it there and run the command again", entry.Line, key)
	default:
		starts, indent, err := d.itemStarts(node)
		if err != nil {
			return nil, err
		}
		d.endLastLine()
		line := strings.Repeat(" ", entry.Column-1) + key + ": " + quoted + d.eol
		d.lines = slices.Insert(d.lines, d.itemEnd(listKey, starts, at, indent), line)
		want.Content = append(want.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: tagText, Value: key}, scalar)
	}
	items := slices.Clone(node.Content)
	items[at] = &want
	return d.text(list, items)
}

// document is a YAML file taken apart for one edit.
type document struct {
	bom   bool
	lines []string // with their ends
	eol   string
	root  *yaml.Node // nil when there is nothing but comments
}

const utf8BOM = "\ufeff"

func parseDocument(data []byte) (*document, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("the file is not UTF-8 text")
	}
	text, bom := strings.CutPrefix(string(data), utf8BOM)
	d := &document{bom: bom, lines: splitLines(text), eol: "\n"}
	if len(d.lines) > 0 && strings.HasSuffix(d.lines[0], "\r\n") {
		d.eol = "\r\n"
	}
	root, err := rootOf(text)
	if err != nil {
		p := Explain(err)[0]
		return nil, fmt.Errorf("line %d: %w", p.Line, p.Err)
	}
	if line := SecondDocument([]byte(text)); line > 0 {
		return nil, fmt.Errorf("line %d: a second YAML document begins here, which ToolMesh does not read; remove it and run the command again", line)
	}
	if root != nil && root.ShortTag() == tagNull {
		root = nil
	}
	if root != nil && (root.Kind != yaml.MappingNode || root.Style&yaml.FlowStyle != 0) {
		return nil, fmt.Errorf("line %d: the file is not written as keys, one per line", root.Line)
	}
	d.root = root
	return d, nil
}

// rootOf returns the outermost value of a text, nil without one.
func rootOf(text string) (*yaml.Node, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return nil, err
	}
	if len(doc.Content) == 0 {
		return nil, nil
	}
	return doc.Content[0], nil
}

// splitLines takes a text apart where the YAML package counts its lines.
func splitLines(text string) []string {
	var lines []string
	for text != "" {
		end := strings.IndexAny(text, "\n\r\u0085\u2028\u2029")
		if end < 0 {
			return append(lines, text)
		}
		_, size := utf8.DecodeRuneInString(text[end:])
		if strings.HasPrefix(text[end:], "\r\n") {
			size = 2
		}
		lines = append(lines, text[:end+size])
		text = text[end+size:]
	}
	return lines
}

// list returns the key of a list and the list, which are nil when the
// document does not have the key.
func (d *document) list(name string) (key, node *yaml.Node, err error) {
	if d.root == nil {
		return nil, nil, nil
	}
	for i := 0; i+1 < len(d.root.Content); i += 2 {
		if k := d.root.Content[i]; k.Value != name {
			continue
		}
		if key != nil {
			return nil, nil, fmt.Errorf("line %d: the key %q is already set in line %d", d.root.Content[i].Line, name, key.Line)
		}
		key, node = d.root.Content[i], d.root.Content[i+1]
	}
	switch {
	case key == nil:
		return nil, nil, nil
	case node.Kind == yaml.ScalarNode && node.ShortTag() == tagNull && node.Anchor == "":
		return key, node, nil
	case node.Kind != yaml.SequenceNode:
		return nil, nil, fmt.Errorf("line %d: %s is no list", key.Line, name)
	case len(node.Content) > 0 && node.Style&yaml.FlowStyle != 0:
		return nil, nil, fmt.Errorf("line %d: the list %s is written in brackets; write each entry on lines of its own, starting with \"- \", and run the command again", key.Line, name)
	}
	return key, node, nil
}

// openItem takes a document apart for an edit of an entry it has: at is the
// position of the entry in the list.
func openItem(data []byte, list string, position int) (d *document, key, node *yaml.Node, at int, err error) {
	if d, err = parseDocument(data); err != nil {
		return nil, nil, nil, 0, err
	}
	if key, node, err = d.list(list); err != nil {
		return nil, nil, nil, 0, err
	}
	if node != nil {
		if found, _ := item(node, position, yaml.MappingNode); found != nil {
			return d, key, node, slices.Index(node.Content, found), nil
		}
	}
	return nil, nil, nil, 0, fmt.Errorf("the list %s has no entry %d", list, position+1)
}

// itemStarts returns the positions of the lines the entries of a list begin
// at, with their dash, and how far the dashes are indented.
func (d *document) itemStarts(node *yaml.Node) (starts []int, indent int, err error) {
	starts = make([]int, len(node.Content))
	for i, n := range node.Content {
		at := min(n.Line, len(d.lines)) - 1
		for at >= 0 && !strings.HasPrefix(strings.TrimLeft(d.lines[at], " "), "-") {
			at--
		}
		if i == 0 && at >= 0 {
			indent = indentOf(d.lines[at])
		}
		if at < 0 || indentOf(d.lines[at]) != indent || i > 0 && at <= starts[i-1] {
			return nil, 0, fmt.Errorf("line %d: the entry does not begin on a line of its own", n.Line)
		}
		starts[i] = at
	}
	return starts, indent, nil
}

// itemEnd returns the position after the last line of an entry.
func (d *document) itemEnd(key *yaml.Node, starts []int, at, indent int) int {
	limit := d.after(key)
	if at+1 < len(starts) {
		limit = starts[at+1]
	}
	end := d.endOf(limit, indent)
	if last := d.aboveComments(limit); slices.ContainsFunc(d.lines[last:end], isEntryInComment) {
		return last
	}
	return end
}

// after returns the position of the line at which the key behind key begins,
// or the end of the document.
func (d *document) after(key *yaml.Node) int {
	for i := 0; i+3 < len(d.root.Content); i += 2 {
		if d.root.Content[i] == key {
			return d.root.Content[i+2].Line - 1
		}
	}
	return len(d.lines)
}

// endOf returns the position after the last line of the block in front of
// limit. Blank lines and comments behind it are not part of it, except for
// comments right behind it that are indented further than the block.
func (d *document) endOf(limit, indent int) int {
	end := d.aboveComments(limit)
	for end < limit && isComment(d.lines[end]) && indentOf(d.lines[end]) > indent {
		end++
	}
	return end
}

// aboveComments goes back from a position over blank lines, comments and the
// end mark of the document.
func (d *document) aboveComments(at int) int {
	for at > 0 && (isBlank(d.lines[at-1]) || isComment(d.lines[at-1]) || strings.HasPrefix(d.lines[at-1], "...")) {
		at--
	}
	return at
}

func isBlank(line string) bool   { return strings.TrimSpace(line) == "" }
func isComment(line string) bool { return strings.HasPrefix(strings.TrimLeft(line, " \t"), "#") }
func isEntryInComment(line string) bool {
	text, ok := strings.CutPrefix(strings.TrimSpace(line), "#")
	text = strings.TrimLeft(text, "# \t")
	return ok && (text == "-" || strings.HasPrefix(text, "- "))
}
func indentOf(line string) int { return len(line) - len(strings.TrimLeft(line, " ")) }

// endLastLine gives the last line an end if it has none.
func (d *document) endLastLine() {
	if n := len(d.lines); n > 0 && d.lines[n-1] == strings.TrimRight(d.lines[n-1], "\r\n\u0085\u2028\u2029") {
		d.lines[n-1] += d.eol
	}
}

// cutEmptyList removes what stands for an empty list behind its key: [], null
// or nothing.
func (d *document) cutEmptyList(node *yaml.Node) error {
	if node.Kind == yaml.ScalarNode && node.Value == "" {
		return nil
	}
	line, at, err := d.locate(node)
	if err != nil {
		return err
	}
	rest := d.lines[line][at:]
	size := 0
	if node.Kind == yaml.ScalarNode && strings.HasPrefix(rest, node.Value) {
		size = len(node.Value)
	} else if inner, ok := strings.CutPrefix(rest, "["); ok && strings.HasPrefix(strings.TrimLeft(inner, " \t"), "]") {
		size = strings.IndexByte(rest, ']') + 1
	}
	if size == 0 {
		return fmt.Errorf("line %d: the empty list is not written as []; write it so and run the command again", node.Line)
	}
	before, behind := d.lines[line][:at], rest[size:]
	if isBlank(behind) || strings.HasPrefix(behind, " ") {
		before = strings.TrimRight(before, " \t")
	}
	d.lines[line] = before + behind
	return nil
}

// insertAfterKey puts a text behind the colon of a key.
func (d *document) insertAfterKey(key *yaml.Node, text string) error {
	line, at, err := d.locate(key)
	if err != nil {
		return err
	}
	size, err := scalarSize(d.lines[line][at:], key)
	if err != nil {
		return err
	}
	at += size
	rest := d.lines[line][at:]
	colon := len(rest) - len(strings.TrimLeft(rest, " \t"))
	if !strings.HasPrefix(rest[colon:], ":") {
		return fmt.Errorf("line %d: the colon of the key %q is not on its line", key.Line, key.Value)
	}
	at += colon + 1
	d.lines[line] = d.lines[line][:at] + text + d.lines[line][at:]
	return nil
}

// replaceScalar puts a text in the place of a value.
func (d *document) replaceScalar(node *yaml.Node, text string) error {
	if node.Kind != yaml.ScalarNode || node.Anchor != "" {
		return fmt.Errorf("line %d: the value is no plain text, or other places refer to it; write it out and run the command again", node.Line)
	}
	line, at, err := d.locate(node)
	if err != nil {
		return err
	}
	size, err := scalarSize(d.lines[line][at:], node)
	if err != nil {
		return err
	}
	d.lines[line] = d.lines[line][:at] + text + d.lines[line][at+size:]
	return nil
}

// locate returns the position of the line a node begins on and the offset in
// it. The YAML package counts columns in characters.
func (d *document) locate(node *yaml.Node) (line, offset int, err error) {
	line = node.Line - 1
	if line < 0 || line >= len(d.lines) {
		return 0, 0, fmt.Errorf("line %d: not found", node.Line)
	}
	column := 1
	for offset = range d.lines[line] {
		if column == node.Column {
			return line, offset, nil
		}
		column++
	}
	return 0, 0, fmt.Errorf("line %d: column %d not found", node.Line, node.Column)
}

// scalarSize returns how many bytes at the beginning of a text the scalar
// takes that is written there.
func scalarSize(text string, node *yaml.Node) (int, error) {
	size := 0
	switch {
	case node.Style&yaml.DoubleQuotedStyle != 0 && strings.HasPrefix(text, `"`):
		for i := 1; i < len(text) && size == 0; i++ {
			switch text[i] {
			case '\\':
				i++
			case '"':
				size = i + 1
			}
		}
	case node.Style&yaml.SingleQuotedStyle != 0 && strings.HasPrefix(text, "'"):
		for i := 1; i < len(text) && size == 0; i++ {
			if text[i] != '\'' {
				continue
			}
			if strings.HasPrefix(text[i:], "''") {
				i++
				continue
			}
			size = i + 1
		}
	case node.Style&(yaml.LiteralStyle|yaml.FoldedStyle|yaml.DoubleQuotedStyle|yaml.SingleQuotedStyle) == 0 && strings.HasPrefix(text, node.Value):
		size = len(node.Value)
	}
	if size == 0 {
		return 0, fmt.Errorf("line %d: the value is not written on one line; write it so and run the command again", node.Line)
	}
	return size, nil
}

// text returns the changed document. want are the entries the list has to
// have now; everything else has to be as it was.
func (d *document) text(list string, want []*yaml.Node) ([]byte, error) {
	text := strings.Join(d.lines, "")
	expected := &yaml.Node{Kind: yaml.MappingNode, Tag: tagMapping}
	if d.root != nil {
		*expected = *d.root
		expected.Content = slices.Clone(d.root.Content)
	}
	entries := &yaml.Node{Kind: yaml.SequenceNode, Tag: tagList, Content: want}
	pos := slices.IndexFunc(entryKeys(expected), func(n *yaml.Node) bool { return n.Value == list })
	if pos >= 0 {
		entries.Anchor = expected.Content[2*pos+1].Anchor
		expected.Content[2*pos+1] = entries
	} else {
		expected.Content = append(expected.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: tagText, Value: list}, entries)
	}
	root, err := rootOf(text)
	if err != nil || root == nil || !sameValue(root, expected) {
		return nil, fmt.Errorf("the list %s is written in a way this command cannot change without touching something else; edit the file by hand", list)
	}
	if d.bom {
		text = utf8BOM + text
	}
	return []byte(text), nil
}

// sameValue reports whether two nodes stand for the same value, wherever and
// however they are written.
func sameValue(a, b *yaml.Node) bool {
	return a.Kind == b.Kind && a.ShortTag() == b.ShortTag() && a.Value == b.Value && a.Anchor == b.Anchor &&
		slices.EqualFunc(a.Content, b.Content, sameValue)
}

// entryKeys returns the keys of a mapping, in the order of the document.
func entryKeys(node *yaml.Node) []*yaml.Node {
	keys := make([]*yaml.Node, 0, len(node.Content)/2)
	for i := 0; i+1 < len(node.Content); i += 2 {
		keys = append(keys, node.Content[i])
	}
	return keys
}

// renderItem returns an entry as a value and as the lines of a list with only
// this entry.
func renderItem(fields []Field, eol string) (*yaml.Node, []string, error) {
	entry := &yaml.Node{Kind: yaml.MappingNode, Tag: tagMapping}
	for _, f := range fields {
		var value *yaml.Node
		switch v := f.Value.(type) {
		case string:
			value = textNode(v)
		case Quoted:
			value = &yaml.Node{Kind: yaml.ScalarNode, Tag: tagText, Value: string(v), Style: yaml.DoubleQuotedStyle}
		case []string:
			value = &yaml.Node{Kind: yaml.SequenceNode, Tag: tagList, Style: yaml.FlowStyle}
			for _, s := range v {
				value.Content = append(value.Content, textNode(s))
			}
		default:
			return nil, nil, fmt.Errorf("%s: a value of type %T cannot be written", f.Key, f.Value)
		}
		entry.Content = append(entry.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: tagText, Value: f.Key}, value)
	}
	text, err := render(&yaml.Node{Kind: yaml.SequenceNode, Tag: tagList, Content: []*yaml.Node{entry}})
	if err != nil {
		return nil, nil, err
	}
	lines := strings.Split(strings.TrimSuffix(text, "\n"), "\n")
	for i := range lines {
		lines[i] += eol
	}
	return entry, lines, nil
}

// otherInYAML11 matches the texts that are no texts to programs that read
// YAML 1.1, when they are not in quotes: truth values, numbers to the base
// 60, and the key that merges.
var otherInYAML11 = regexp.MustCompile(`^(?:(?i:y|n|yes|no|on|off)|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+(?:\.[0-9_]*)?|<<)$`)

// textNode returns a text, which the encoder quotes where YAML needs it.
func textNode(text string) *yaml.Node {
	node := &yaml.Node{}
	node.SetString(text)
	if otherInYAML11.MatchString(text) {
		node.Style = yaml.DoubleQuotedStyle
	}
	return node
}

func render(node *yaml.Node) (string, error) {
	var b bytes.Buffer
	enc := yaml.NewEncoder(&b)
	enc.SetIndent(2)
	if err := enc.Encode(node); err != nil {
		return "", fmt.Errorf("encode the entry: %w", err)
	}
	return b.String(), nil
}

func indented(lines []string, indent string) []string {
	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = indent + l
	}
	return out
}
