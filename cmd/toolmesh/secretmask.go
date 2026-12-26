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

package main

import (
	"context"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"gopkg.in/yaml.v3"
)

// secretMask takes texts out of the messages of a check. The messages are
// written to hold no secret; the mask is there for the texts of loaders and
// libraries, which quote the configuration.
//
// Fill it first and apply it after that.
type secretMask struct {
	// hidden are the texts to take out, with how to find them.
	hidden map[string]hiding
	// known are names that stay in, also with such a text in them.
	known map[string]bool
	// sorted are the keys of hidden, the longest first.
	sorted []string
}

// hiding says where a text is taken out.
type hiding int

const (
	// hideQuoted: where it stands in quotes or brackets. As part of other
	// words a short text would only damage the message.
	hideQuoted hiding = iota + 1
	// hideWord: where it stands as a word of its own.
	hideWord
	// hideAnywhere: wherever it stands.
	hideAnywhere
	// hideInPaths: wherever it stands, in the path of a file too.
	hideInPaths
)

const (
	hiddenSecret = "(hidden)"
	// minHiddenAnywhere is the length from which a text is taken out
	// wherever it stands.
	minHiddenAnywhere = 8
	// minMisplaced is the length from which a text can be a secret in the
	// wrong place. Below it, too many names look like one.
	minMisplaced = 6
	// maxWord is the length up to which words written as one read as such.
	maxWord = 30
)

func (m *secretMask) add(text string, how hiding) {
	if text = strings.TrimSpace(text); text == "" {
		return
	}
	if m.hidden == nil {
		m.hidden = map[string]hiding{}
	}
	if len(text) >= minHiddenAnywhere {
		how = max(how, hideAnywhere)
	}
	quoted := strconv.Quote(text) // as %q writes it
	for _, form := range []string{text, quoted[1 : len(quoted)-1]} {
		m.hidden[form] = max(m.hidden[form], how)
	}
	m.sorted = nil
}

// hide adds a secret, and each of its lines when it has several.
func (m *secretMask) hide(value string) {
	m.add(value, hideQuoted)
	for line := range strings.Lines(value) {
		how := hideQuoted
		if len(strings.TrimSpace(line)) >= minMisplaced {
			how = hideWord
			if strings.ContainsFunc(line, func(r rune) bool { return !unicode.IsLetter(r) }) {
				m.addForms(strings.TrimSpace(line)) // a word can be one of ToolMesh's own
			}
		}
		m.add(line, how)
	}
}

// addForms adds how messages write a text that stands where a name belongs:
// as it is, in lower case, in upper case and in the variables they propose.
// The unit of a size is what stands behind the number.
func (m *secretMask) addForms(text string) {
	upper := strings.ToUpper(text)
	for _, form := range []string{text, strings.ToLower(text), upper} {
		m.add(form, hideWord)
	}
	if unit := strings.TrimLeft(upper, "0123456789."); len(unit) >= minMisplaced {
		m.add(unit, hideWord)
	}
	m.add("_"+upper, hideAnywhere)
	m.add("_"+strings.ReplaceAll(upper, "-", "_"), hideAnywhere)
}

// hideAddress adds the parts of an address that can hold a secret: the user
// with the password in front of the host, the query and the fragment. It
// leaves out what is no address, and takes a key or a certificate for what
// it is.
func (m *secretMask) hideAddress(value string) {
	if strings.Contains(value, pemStart) {
		m.add(value, hideInPaths)
		return
	}
	rest := value
	if _, after, ok := strings.Cut(value, "://"); ok {
		rest = after
	}
	if at := strings.LastIndex(rest, "@"); at > 0 {
		if _, password, ok := strings.Cut(rest[:at], ":"); ok {
			m.add(rest[:at], hideInPaths)
			m.hidePart(password)
		}
	}
	i := strings.IndexAny(rest, "?#")
	if i > 0 && strings.ContainsAny(rest[:i], "./") && !strings.ContainsFunc(rest, unicode.IsSpace) {
		m.add(rest[i:], hideInPaths)
		m.hidePart(rest[i+1:])
	}
}

// hidePart adds a part of an address for the messages that quote it alone. A
// word is left out: the manual at "https://example.com/#authorization" does
// not make a secret of it.
func (m *secretMask) hidePart(part string) {
	if !readsLikeName(part) {
		m.hide(part)
	}
}

// hideSettings adds the secrets in the environment and the values of the
// credential store.
func (m *secretMask) hideSettings(cfg *config.Config, store credentials.CredentialStore) {
	for _, v := range []string{cfg.AuthPassword, cfg.APIKey, cfg.UserCredentialsKey, cfg.UserCredentialsKeyNext} {
		m.hide(v)
	}
	for _, variable := range os.Environ() {
		_, value, _ := strings.Cut(variable, "=")
		m.hideAddress(value)
	}
	m.hideAddress(cfg.RedisURL) // which can come from the credential store
	if l, ok := store.(credentials.PrefixLister); ok {
		values, _ := l.ListByPrefix(context.Background(), "", credentials.TenantInfo{})
		delete(values, "STORE") // CREDENTIAL_STORE is a setting, which says the kind of store
		for _, v := range values {
			m.hide(v)
		}
	}
}

// hideMisplaced adds what in a text may be a secret in the wrong place: every
// part of it that does not read like a name and is not known as one.
func (m *secretMask) hideMisplaced(text string) {
	hide := func(part string) (hidden bool) {
		if len(part) < minMisplaced || readsLikeName(part) || m.known[part] {
			return false
		}
		m.addForms(part)
		return true
	}
	hidden := false
	for _, part := range strings.FieldsFunc(text, func(r rune) bool { return !inName(r) }) {
		if hide(strings.Trim(part, "-.")) {
			hidden = true
		}
	}
	if !hidden && !strings.ContainsFunc(text, unicode.IsSpace) {
		hide(text) // which has other characters between short parts
	}
}

// inName reports whether r can stand in a name.
func inName(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("_-.", r)
}

// readsLikeName reports whether a text is made of words and numbers, as
// names, host names and paths are, and generated keys and most passwords are
// not.
func readsLikeName(text string) bool {
	parts := strings.FieldsFunc(text, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
	for _, part := range parts {
		if len(part) > maxWord || !plainWord.MatchString(part) && (len(parts) == 1 || !numberedWord.MatchString(part)) {
			return false
		}
	}
	return len(parts) > 0
}

var (
	// plainWord matches a word, two or more written as one as in "baseUrl"
	// and "userId", a number with or without a unit, and what is called by a
	// name with a number, "k8s" for example.
	plainWord = regexp.MustCompile(`^(?:\p{Lu}?\p{Ll}{0,20}|\p{Lu}{1,20}|` +
		`\p{Lu}{0,5}\p{Ll}{2,20}(?:\p{Lu}{1,5}\p{Ll}{2,20}|As|At|By|Id|In|Is|Of|On|Or|To){0,5}\p{Lu}{0,5}|` +
		`v?\d{1,6}\p{L}{0,2}|(?i:\p{L}\d{1,2}\p{L}|oauth2|base64|bech32|sha\d{3}))$`)
	// numberedWord matches a word with a number at one end. On its own it can
	// be a password; next to other words, as in "web1.example.com", it is a
	// name.
	numberedWord = regexp.MustCompile(`^(?:(?:\p{Lu}?\p{Ll}{1,20}|\p{Lu}{1,20})\d{1,5}|\d{1,2}\p{Ll}{3,20})$`)
)

// walkScalars calls fn for every key and every value of a document that is a
// text, also behind aliases, each once.
func walkScalars(root *yaml.Node, fn func(text string)) {
	seen := map[*yaml.Node]bool{}
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		if n.Kind == yaml.ScalarNode {
			fn(n.Value)
		}
		walk(n.Alias)
		for _, child := range n.Content {
			walk(child)
		}
	}
	walk(root)
}

// pemStart opens a key or a certificate.
const pemStart = "-----BEGIN"

var (
	// pemBlock matches a key or a certificate up to its end.
	pemBlock = regexp.MustCompile(`(?s)-{5}BEGIN.*?(?:-{5}END[^-]*-{5}|$)`)
	// urlUser matches the user and password of an address, up to the last
	// "@" before a quote or the end of the line.
	urlUser = regexp.MustCompile(`://(?:[^"\n\\]|\\.)*@`)
	// urlPart matches what net/url quotes of an address it cannot parse,
	// which can be a part of the password.
	urlPart = regexp.MustCompile(`(invalid port|invalid URL escape|invalid character) "(?:[^"\\]|\\.)*"`)
)

// apply returns the message on one line and without what may be a secret.
func (m *secretMask) apply(msg string) string {
	msg = pemBlock.ReplaceAllString(msg, hiddenSecret)
	msg = urlUser.ReplaceAllString(msg, "://"+hiddenSecret+"@")
	msg = urlPart.ReplaceAllString(msg, "$1")
	for _, text := range m.order() {
		msg = m.takeOut(msg, text, m.hidden[text])
	}
	return oneLine(msg)
}

// applyToPath is apply for the path of a file. A path is only touched where
// it holds a part of an address or a key: words in it are what the operator
// finds the file by.
func (m *secretMask) applyToPath(path string) string {
	if strings.Contains(path, pemStart) {
		return hiddenSecret
	}
	for _, text := range m.order() {
		if m.hidden[text] == hideInPaths {
			path = strings.ReplaceAll(path, text, hiddenSecret)
		}
	}
	return path
}

// order returns the texts to take out, the longest first: one can be a part
// of another.
func (m *secretMask) order() []string {
	if m.sorted == nil {
		for text := range m.hidden {
			m.sorted = append(m.sorted, text)
		}
		slices.SortFunc(m.sorted, func(a, b string) int {
			if len(a) != len(b) {
				return len(b) - len(a)
			}
			return strings.Compare(a, b)
		})
	}
	return m.sorted
}

// takeOut replaces text in msg where how says so, but not where it is, or is
// a part of, a known name.
func (m *secretMask) takeOut(msg, text string, how hiding) string {
	var b strings.Builder
	for {
		i := strings.Index(msg, text)
		if i < 0 {
			b.WriteString(msg)
			return b.String()
		}
		before, after := msg[:i], msg[i+len(text):]
		b.WriteString(before)
		if how == hideQuoted && !quoted(before, after) || how == hideWord && !separate(before, after) || m.inKnownName(before, text, after) {
			b.WriteString(text)
		} else {
			b.WriteString(hiddenSecret)
		}
		msg = after
	}
}

// quoted reports whether what stands between two texts is in quotes or
// brackets.
func quoted(before, after string) bool {
	if before == "" || after == "" {
		return false
	}
	switch around := before[len(before)-1:] + after[:1]; around {
	case `""`, `''`, "``", "[]":
		return true
	}
	return false
}

// separate reports whether what stands between two texts is a word of its own.
func separate(before, after string) bool {
	last, _ := utf8.DecodeLastRuneInString(before)
	first, _ := utf8.DecodeRuneInString(after)
	return (last == '.' || !inName(last)) && (first == '.' || !inName(first))
}

// inKnownName reports whether text, between before and after, is a known name
// or a part of one.
func (m *secretMask) inKnownName(before, text, after string) bool {
	notInName := func(r rune) bool { return !inName(r) }
	start := strings.LastIndexFunc(before, notInName) + 1
	end := strings.IndexFunc(after, notInName)
	if end < 0 {
		end = len(after)
	}
	return m.known[strings.TrimRight(before[start:]+text+after[:end], ".")]
}

// oneLine returns text without line breaks, control characters and repeated
// spaces.
func oneLine(text string) string {
	return strings.Join(strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " ")
}
