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

	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"gopkg.in/yaml.v3"
)

// secretMask takes out of the report of a check what may be a secret. The
// messages are written to hold none; the mask is there for the texts of
// loaders and libraries, which quote the configuration.
//
// Fill it first and apply it after that.
type secretMask struct {
	// hidden are the texts to take out, with how to find them.
	hidden map[string]hiding
	// known are the names the configuration gives to backends, tools and
	// callers. The report names them anyway, so that a credential called or
	// valued like one of them does not make its messages unreadable.
	known map[string]bool
	// sorted are the keys of hidden, the longest first.
	sorted []string
}

// hiding says where a text is taken out.
type hiding int

const (
	// hideQuoted: where it stands in quotes. As part of other words it would
	// only damage the message.
	hideQuoted hiding = iota + 1
	// hideWord: where no letter or digit adjoins it.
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

// hide adds a value to take out.
func (m *secretMask) hide(value string) { m.add(value, hideQuoted) }

// hideName adds what stands where a name belongs and may be a secret.
func (m *secretMask) hideName(name string) { m.add(name, hideWord) }

// hideAddress adds the parts of an address that can hold a secret: the user
// with the password in front of the host, and the query. It leaves out what
// is no address, and takes a key or a certificate for what it is.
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
			m.hide(password)
		}
	}
	if front, query, ok := strings.Cut(rest, "?"); ok && strings.Contains(front, "/") && strings.Contains(query, "=") {
		m.add(query, hideInPaths)
	}
}

// hideInDocument adds what of a document can be a secret whatever the keys
// mean: the parts of addresses, and a value that became a part of its key
// because the space after the colon is missing.
func (m *secretMask) hideInDocument(root *yaml.Node) {
	walkNodes(root, func(node *yaml.Node) bool {
		if node.Kind == yaml.ScalarNode {
			m.hideAddress(node.Value)
		}
		for i := 0; node.Kind == yaml.MappingNode && i+1 < len(node.Content); i += 2 {
			if node.Content[i+1].Tag == "!!null" {
				_, value, _ := strings.Cut(node.Content[i].Value, ":")
				m.hideName(value)
			}
		}
		return true
	})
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
		for _, v := range values {
			m.hide(v)
		}
	}
}

// hideUnsetNames adds the names of credentials in a document that have no
// value in the store. Writing the credential itself where its name belongs is
// a common reason for one that is not set. A name that reads like one stays.
func (m *secretMask) hideUnsetNames(root *yaml.Node, store credentials.CredentialStore) {
	walkCredentialNames(root, false, func(name string) {
		key := credentials.CanonicalEnvKey(name)
		value, _ := store.Get(context.Background(), name, credentials.TenantInfo{})
		for _, variable := range []string{name, key} { // backends.yaml names variables too
			if value == "" {
				value, _ = credentials.LookupKey(store, variable)
			}
		}
		if value != "" {
			m.hide(value)
			return
		}
		if readsLikeName(name) {
			return
		}
		m.hideName(name)
		m.hideName(strings.ToLower(name))
		m.hideName(key)
	})
}

// readsLikeName reports whether a text is the name of a credential and no
// credential: words, the last of which says what it is the name of, such as
// "github_token" or "CREDENTIAL_MAIL_PASSWORD".
func readsLikeName(text string) bool {
	return credentialName.MatchString(text) && (text == strings.ToLower(text) || text == strings.ToUpper(text))
}

var credentialName = regexp.MustCompile(`(?i)^(?:[a-z]{1,20}[0-9]?_)*(?:token|key|secret|password|passphrase|user|username|login|email|id|account|pat|pin|cookie|auth|credential|credentials)$`)

// credentialRefPrefix marks a text that names a credential in a DADL.
const credentialRefPrefix = "credential:" //nolint:gosec // reference marker, not a credential

// walkNodes calls fn for node and everything below it, also behind aliases,
// each node once. It does not go below a node for which fn returns false.
func walkNodes(node *yaml.Node, fn func(*yaml.Node) bool) {
	seen := map[*yaml.Node]bool{}
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		if !fn(n) {
			return
		}
		walk(n.Alias)
		for _, child := range n.Content {
			walk(child)
		}
	}
	walk(node)
}

// walkCredentialNames calls fn with every text below node that stands where a
// configuration file names a credential or the variable of one, and with an
// auth type that is none. named says that node is such a place.
func walkCredentialNames(node *yaml.Node, named bool, fn func(name string)) {
	type place struct {
		node  *yaml.Node
		named bool
	}
	seen := map[place]bool{} // an alias can lead back to where it stands
	var walk func(*yaml.Node, bool)
	walk = func(node *yaml.Node, named bool) {
		if node == nil || seen[place{node, named}] {
			return
		}
		seen[place{node, named}] = true
		switch node.Kind {
		case yaml.AliasNode:
			walk(node.Alias, named)
		case yaml.ScalarNode:
			if name, ref := strings.CutPrefix(node.Value, credentialRefPrefix); ref {
				fn(name)
			} else if named {
				fn(node.Value)
			}
		case yaml.MappingNode:
			for i := 0; i+1 < len(node.Content); i += 2 {
				key, value := node.Content[i].Value, node.Content[i+1]
				inside := value
				if inside.Kind == yaml.AliasNode {
					inside = inside.Alias
				}
				switch {
				case (key == "env" || key == "credential_env") && inside.Kind == yaml.MappingNode:
					for j := 1; j < len(inside.Content); j += 2 {
						walk(inside.Content[j], true)
					}
				case key == "credential", key == "credentials", key == "user_credentials", key == "api_key_env", strings.HasSuffix(key, "_credential"):
					walk(value, true)
				case key == "auth" && inside.Kind == yaml.MappingNode:
					for j := 0; j+1 < len(inside.Content); j += 2 {
						if kind := inside.Content[j+1]; inside.Content[j].Value == "type" && !authTypeWord.MatchString(kind.Value) {
							fn(kind.Value)
						}
					}
					walk(value, false)
				default:
					// An item of user_credentials has its name next to texts
					// for the credentials page.
					walk(value, named && key == keyName)
				}
			}
		default:
			for _, child := range node.Content {
				walk(child, named)
			}
		}
	}
	walk(node, named)
}

// authTypeWord matches what can be an auth type, also a misspelled one.
var authTypeWord = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,9}$`)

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
	for from := 0; ; {
		i := strings.Index(msg[from:], text)
		if i < 0 {
			b.WriteString(msg[from:])
			return b.String()
		}
		start, end := from+i, from+i+len(text)
		if m.stays(msg, from, start, end, how) {
			b.WriteString(msg[from:end])
			from = end
			continue
		}
		if how == hideQuoted {
			start, end = start-1, end+1 // the quotes go too
		}
		b.WriteString(msg[from:start])
		b.WriteString(hiddenSecret)
		from = end
	}
}

// stays reports whether msg[start:end], a text to take out, is left in. What
// stands before from is done.
func (m *secretMask) stays(msg string, from, start, end int, how hiding) bool {
	before, after := byte(' '), byte(' ')
	if start > 0 {
		before = msg[start-1]
	}
	if end < len(msg) {
		after = msg[end]
	}
	switch how {
	case hideQuoted:
		if start == from || before != after || !strings.ContainsRune("\"'`", rune(before)) {
			return true
		}
	case hideWord:
		if isWordByte(before) || isWordByte(after) {
			return true
		}
	case hideAnywhere, hideInPaths:
	}
	for start > 0 && isNameByte(msg[start-1]) {
		start--
	}
	for end < len(msg) && isNameByte(msg[end]) {
		end++
	}
	return m.known[strings.TrimRight(msg[start:end], ".")]
}

// isWordByte reports whether c is a part of a letter or a digit.
func isWordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

// isNameByte reports whether c can be in the middle of a name.
func isNameByte(c byte) bool { return isWordByte(c) || c == '_' || c == '-' || c == '.' }

// oneLine returns text without line breaks, control characters and repeated
// spaces.
func oneLine(text string) string {
	return strings.Join(strings.FieldsFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " ")
}
