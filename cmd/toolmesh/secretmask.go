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
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"gopkg.in/yaml.v3"
)

// secretMask takes out of the messages of a check what may be a secret. The
// messages are written to hold none; the mask is there for the texts of
// loaders and libraries, which quote the configuration.
type secretMask struct {
	hidden map[string]bool
}

const (
	hiddenSecret = "(hidden)"
	// minHiddenAnywhere is the length from which a value is taken out
	// wherever it stands. A shorter one is taken out where it stands in
	// quotes: as part of other words it would only damage the message.
	minHiddenAnywhere = 8
)

// hide adds a value to take out.
func (m *secretMask) hide(value string) {
	if value = strings.TrimSpace(value); value == "" {
		return
	}
	if m.hidden == nil {
		m.hidden = map[string]bool{}
	}
	m.hidden[value] = true
	// As %q writes it.
	quoted := strconv.Quote(value)
	m.hidden[quoted[1:len(quoted)-1]] = true
}

// hideSettings adds ToolMesh's own secrets and the values of the credential
// store.
func (m *secretMask) hideSettings(cfg *config.Config, store credentials.CredentialStore) {
	for _, v := range []string{cfg.AuthPassword, cfg.APIKey, cfg.UserCredentialsKey, cfg.UserCredentialsKeyNext, cfg.RedisURL} {
		m.hide(v)
	}
	if l, ok := store.(credentials.PrefixLister); ok {
		values, _ := l.ListByPrefix(context.Background(), "", credentials.TenantInfo{})
		for _, v := range values {
			m.hide(v)
		}
	}
}

// hideUnsetNames adds the names of credentials in a document that have no
// value in the store. Writing the credential itself where its name belongs is
// a common reason for one that is not set, and nothing tells a password from
// a name.
func (m *secretMask) hideUnsetNames(root *yaml.Node, store credentials.CredentialStore) {
	walkCredentialNames(root, false, func(name string) {
		key := credentials.CanonicalEnvKey(name)
		for _, variable := range []string{name, key, credentials.EnvKeyPrefix + key} {
			if v, _ := credentials.LookupKey(store, variable); v != "" {
				m.hide(v)
				return
			}
		}
		m.hide(name)
		m.hide(strings.ToLower(name))
		m.hide(key)
	})
}

// credentialRefPrefix marks a text that names a credential in a DADL.
const credentialRefPrefix = "credential:" //nolint:gosec // reference marker, not a credential

// walkCredentialNames calls fn with every text below node that stands where a
// configuration file names a credential or the variable of one. named says
// that node is such a place.
func walkCredentialNames(node *yaml.Node, named bool, fn func(name string)) {
	if node == nil {
		return
	}
	switch node.Kind {
	case yaml.ScalarNode:
		if name, ref := strings.CutPrefix(node.Value, credentialRefPrefix); ref {
			fn(name)
		} else if named {
			fn(node.Value)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			key, value := node.Content[i].Value, node.Content[i+1]
			switch {
			case (key == "env" || key == "credential_env") && value.Kind == yaml.MappingNode:
				for j := 1; j < len(value.Content); j += 2 {
					walkCredentialNames(value.Content[j], true, fn)
				}
			case key == "credential", key == "credentials", key == "user_credentials", key == "api_key_env", strings.HasSuffix(key, "_credential"):
				walkCredentialNames(value, true, fn)
			default:
				// An item of user_credentials has its name next to texts
				// for the credentials page.
				walkCredentialNames(value, named && key == keyName, fn)
			}
		}
	default:
		for _, child := range node.Content {
			walkCredentialNames(child, named, fn)
		}
	}
}

var (
	// urlUser matches the user and password of an address, up to the last
	// "@" before a quote or the end of the line.
	urlUser = regexp.MustCompile(`://[^"\n]*@`)
	// urlPart matches what net/url quotes of an address it cannot parse,
	// which can be a part of the password.
	urlPart = regexp.MustCompile(`(invalid port|invalid URL escape|invalid character) "(?:[^"\\]|\\.)*"`)
)

// apply returns the message on one line and without what may be a secret.
func (m *secretMask) apply(msg string) string {
	msg = urlUser.ReplaceAllString(msg, "://"+hiddenSecret+"@")
	msg = urlPart.ReplaceAllString(msg, "$1")
	values := make([]string, 0, len(m.hidden))
	for v := range m.hidden {
		values = append(values, v)
	}
	// The longest first: a value can be a part of another.
	slices.SortFunc(values, func(a, b string) int {
		if len(a) != len(b) {
			return len(b) - len(a)
		}
		return strings.Compare(a, b)
	})
	for _, v := range values {
		if len(v) >= minHiddenAnywhere {
			msg = strings.ReplaceAll(msg, v, hiddenSecret)
			continue
		}
		for _, quote := range []string{`"`, "'", "`"} {
			msg = strings.ReplaceAll(msg, quote+v+quote, hiddenSecret)
		}
	}
	return strings.Join(strings.FieldsFunc(msg, func(r rune) bool {
		return unicode.IsSpace(r) || !unicode.IsPrint(r)
	}), " ")
}
