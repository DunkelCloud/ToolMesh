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
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Length limits for generated text. A tool description is what a model
// reads to pick a tool; a parameter description documents the file.
const (
	maxToolDescription  = 400
	maxParamDescription = 160
	maxEnumValues       = 12
)

var (
	markdownLink  = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
	markdownMarks = strings.NewReplacer("**", "", "__", "", "`", "")
	htmlTag       = regexp.MustCompile(`</?[A-Za-z][^<>]{0,200}>`)
)

// maxEnumHints bounds the part of a tool description that lists the
// values of required parameters.
const maxEnumHints = 300

// withEnumHints appends the allowed values of required parameters to a tool
// description. ToolMesh shows a model only the type of a parameter, so the
// description is the one place where the values reach it.
func withEnumHints(desc string, params []param) string {
	var hints []string
	for _, p := range params {
		if !p.Required || len(p.Enum) == 0 {
			continue
		}
		vals := make([]string, 0, len(p.Enum))
		for i, e := range p.Enum {
			if i == maxEnumValues {
				vals = append(vals, "…")
				break
			}
			vals = append(vals, cleanText(fmt.Sprint(e)))
		}
		hints = append(hints, p.Name+": "+strings.Join(vals, ", "))
	}
	if len(hints) == 0 {
		return desc
	}
	extra := truncate("Values of "+strings.Join(hints, "; ")+".", maxEnumHints)
	return strings.TrimRight(desc, " ") + " " + extra
}

// toolDescription builds a tool description from the operation's summary
// and the first paragraph of its description.
func toolDescription(o sourceOp) string {
	summary := cleanText(o.Op.Summary)
	para := cleanText(firstParagraph(o.Op.Description))
	var text string
	switch {
	case summary == "" && para == "":
		text = o.Method + " " + o.Path
	case summary == "":
		text = para
	case para == "" || strings.EqualFold(strings.TrimRight(para, "."), strings.TrimRight(summary, ".")):
		text = summary
	case hasPrefixFold(para, strings.TrimRight(summary, ".")):
		// The paragraph repeats the summary as its first sentence.
		text = para
	default:
		text = strings.TrimRight(summary, ".") + ". " + para
	}
	return truncate(text, maxToolDescription)
}

// paramDescription builds a parameter description: the first sentence of
// the description and, for an enumeration, its values.
func paramDescription(desc string, enum []any) string {
	text := firstSentence(cleanText(firstParagraph(desc)))
	if len(enum) > 0 {
		vals := make([]string, 0, len(enum))
		for i, e := range enum {
			if i == maxEnumValues {
				vals = append(vals, "…")
				break
			}
			vals = append(vals, cleanText(fmt.Sprint(e)))
		}
		one := "One of: " + strings.Join(vals, ", ")
		if text == "" {
			text = one
		} else {
			text = strings.TrimRight(text, ".") + ". " + one
		}
	}
	return truncate(text, maxParamDescription)
}

// hasPrefixFold reports whether s begins with prefix, ignoring case.
func hasPrefixFold(s, prefix string) bool {
	return prefix != "" && len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// firstParagraph returns the text up to the first blank line.
func firstParagraph(s string) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\r\n", "\n")
	if i := strings.Index(s, "\n\n"); i >= 0 {
		return s[:i]
	}
	return s
}

// firstSentence returns the text up to and including the first ". ".
func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i >= 0 {
		return s[:i+1]
	}
	return s
}

// cleanText removes Markdown link and emphasis syntax and control
// characters and collapses white space.
func cleanText(s string) string {
	s = markdownLink.ReplaceAllString(s, "$1")
	s = htmlTag.ReplaceAllString(s, " ")
	s = markdownMarks.Replace(s)
	s = strings.Map(func(r rune) rune {
		if r == utf8.RuneError || (unicode.IsControl(r) && !unicode.IsSpace(r)) {
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// truncate shortens s to at most limit bytes at a word boundary and marks
// the cut with an ellipsis.
func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	cut := limit - len("…")
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	if i := strings.LastIndexByte(s[:cut], ' '); i > limit/2 {
		cut = i
	}
	return strings.TrimRight(s[:cut], " ,;:") + "…"
}
