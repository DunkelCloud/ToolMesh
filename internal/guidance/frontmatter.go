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

package guidance

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	keyName        = "name"
	keyDescription = "description"

	// fence is the line before and after the frontmatter.
	fence = "---"
)

// Values every YAML parser reads the same way without quotes. YAML 1.1 and
// 1.2 disagree about the others that look like a number: 0755, 1_000, 0x1F,
// 1e3.
var (
	plainInt   = regexp.MustCompile(`^-?(?:0|[1-9]\d{0,14})$`)
	plainFloat = regexp.MustCompile(`^-?(?:0|[1-9]\d{0,14})\.\d{1,15}$`)
	// retyped are what yaml.v3 takes for a text and a YAML 1.1 parser for a
	// truth value, for a time or, like 12:30, for a number to the base of 60.
	retyped = regexp.MustCompile(`^(?:(?i:y|n|yes|no|on|off)|=|[-+]?\d[\d_]*(?::[0-5]?\d)+(?:\.[\d_]*)?|\d{4}-\d\d?-\d\d?(?:(?:[Tt]|\s+)\d.*)?)$`)
	// controls are characters that some parsers take for the end of a line or
	// do not take at all.
	controls = regexp.MustCompile(`[\x00-\x1f\x7f-\x{9f}\x{2028}\x{2029}\x{feff}]`)
	// anchorLike is an "&" that opens a word. Clients take it for an anchor,
	// also where it is none.
	anchorLike = regexp.MustCompile(`(?:^|[^\pL\pN])&[^\s&]`)

	yamlErrorLine = regexp.MustCompile(`^yaml: (?:line (\d+): )?`)
)

// parseFrontmatter returns the frontmatter of a SKILL.md. Clients parse the
// file themselves, each with a parser of its own, and do not load a skill
// when the result differs from what the server says. So a value that parsers
// read in different ways is an error here, where the operator learns of it.
//
// The line it returns with an error is that of the file, 0 when the error is
// about no single line.
func parseFrontmatter(data []byte, dir string) (front map[string]any, line int, err error) {
	text := string(data)
	if strings.HasPrefix(text, byteOrderMark) {
		return nil, 1, errors.New("the file begins with a byte order mark; save it as UTF-8 without one")
	}
	lines := strings.Split(text, "\n")
	end := 0
	for i, l := range lines {
		if strings.TrimSuffix(l, "\r") == fence {
			if i > 0 {
				end = i
				break
			}
		} else if i == 0 {
			break
		}
	}
	if end == 0 {
		return nil, 1, errors.New(`the file has to begin with its frontmatter: a line "---", the fields name and description, and another line "---"`)
	}
	for i, l := range lines[1:end] {
		switch l = strings.TrimSuffix(l, "\r"); {
		case controls.MatchString(l):
			return nil, i + 2, errors.New("the frontmatter has a tab or another control character, which YAML parsers do not read alike; use spaces")
		case strings.HasPrefix(l, "..."):
			return nil, i + 2, errors.New(`the frontmatter has a line "...", which ends it for some clients`)
		case strings.Contains(l, `\'`):
			return nil, i + 2, errors.New(`the frontmatter has \', which most YAML parsers refuse in double quotes; write ' without the backslash`)
		case strings.Contains(l, fence):
			return nil, i + 2, errors.New(`the frontmatter has "---" inside a line, which some clients take for its end`)
		case anchorLike.MatchString(l):
			return nil, i + 2, errors.New(`the frontmatter has "&" before a word, which some clients take for a YAML anchor; put a space after it`)
		}
	}

	// The fence stays in front, so that the lines of the parser are those of
	// the file, and the last line keeps its end, which is part of a block
	// ("|" or ">") there.
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(strings.Join(lines[:end], "\n")+"\n"), &doc); err != nil {
		line, text := yamlError(err)
		return nil, line, errors.New("the frontmatter is not valid YAML: " + text)
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, 1, errors.New("the frontmatter has no fields; name and description are required")
	}
	if line, err := checkNode(doc.Content[0]); err != nil {
		return nil, line, err
	}
	if err := doc.Content[0].Decode(&front); err != nil {
		line, text := yamlError(err)
		return nil, line, errors.New("the frontmatter is not valid YAML: " + text)
	}

	name, _ := front[keyName].(string)
	description, isText := front[keyDescription].(string)
	switch {
	case name != dir:
		return nil, lineOf(doc.Content[0], keyName), fmt.Errorf("the frontmatter needs the name of the directory, as a text: name: %q", dir)
	case !isText || strings.TrimSpace(description) == "":
		return nil, lineOf(doc.Content[0], keyDescription), errors.New("the frontmatter needs a description, as a text; a model decides by it when to load the skill")
	case utf8.RuneCountInString(description) > maxDescription:
		return nil, lineOf(doc.Content[0], keyDescription), fmt.Errorf("the description has more than %d characters", maxDescription)
	}
	if encoded, err := json.Marshal(front); err != nil {
		return nil, 0, errors.New("the frontmatter cannot be written as JSON")
	} else if len(encoded) > maxFrontmatter {
		return nil, 0, fmt.Errorf("the frontmatter has more than %d KiB", maxFrontmatter>>10)
	}
	return front, 0, nil
}

// checkNode refuses what parsers read in different ways.
func checkNode(n *yaml.Node) (line int, err error) {
	if n.Kind == yaml.AliasNode || n.Anchor != "" {
		return n.Line, errors.New("the frontmatter has a YAML anchor, which clients do not take")
	}
	if n.Style&yaml.TaggedStyle != 0 {
		return n.Line, errors.New("the frontmatter has a YAML tag, which clients do not take")
	}
	if n.Kind == yaml.ScalarNode && n.Style == 0 {
		if n.Value == "-" || strings.HasSuffix(n.Value, ":") {
			return n.Line, errors.New(`the frontmatter has a "-" or ":" where parsers read different things; put the value in quotes or a space after it`)
		}
		if err := checkPlain(n.Value, n.Tag); err != nil {
			return n.Line, err
		}
	}
	for i, child := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 && child.Tag != "!!str" {
			return child.Line, errors.New("the frontmatter has a field whose name is no text; put it in quotes")
		}
		if line, err := checkNode(child); err != nil {
			return line, err
		}
	}
	return 0, nil
}

// checkPlain checks a value without quotes. The value is not repeated in the
// error: the line says where it is.
func checkPlain(value, tag string) error {
	switch tag {
	case "!!int":
		if plainInt.MatchString(value) {
			return nil
		}
	case "!!float":
		if plainFloat.MatchString(value) {
			return nil
		}
	case "!!bool", "!!null":
		if value == "true" || value == "false" || value == "null" || value == "" {
			return nil
		}
	case "!!str":
		if !retyped.MatchString(value) {
			return nil
		}
	}
	return errors.New("the frontmatter has a value that some clients read as a text and others as a number, a time or a truth value; put it in quotes")
}

// lineOf returns the line of a field, or that of the frontmatter when the
// field is not there.
func lineOf(mapping *yaml.Node, key string) int {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i].Line
		}
	}
	return 1
}

// yamlError returns the line and the text of an error of the YAML parser.
func yamlError(err error) (line int, text string) {
	var typeErr *yaml.TypeError
	if errors.As(err, &typeErr) && len(typeErr.Errors) > 0 {
		err = errors.New("yaml: " + typeErr.Errors[0])
	}
	text = err.Error()
	if m := yamlErrorLine.FindStringSubmatch(text); m != nil {
		line, _ = strconv.Atoi(m[1])
		text = text[len(m[0]):]
	}
	return line, text
}
