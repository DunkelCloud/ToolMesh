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
	"slices"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
)

func TestSecretMask_Apply(t *testing.T) {
	var m secretMask
	for _, v := range []string{"", "  ", "abc", "long-secret", "long-secret-value", "with\ttab and more"} {
		m.hide(v)
	}
	for _, tc := range []struct{ name, msg, want string }{
		{"long values anywhere", "x=long-secret; y=(long-secret-value)", "x=(hidden); y=((hidden))"},
		{"short values in quotes only", `abc "abc" 'abc' ` + "`abc` xabcx", "abc (hidden) (hidden) (hidden) xabcx"},
		{"values as %q writes them", `"with\ttab and more"`, `"(hidden)"`},
		{"passwords in addresses", `parse "http://user:p/w@x@example.com/mcp": bad`, `parse "http://(hidden)@example.com/mcp": bad`},
		{"parts of addresses", `invalid port ":p\"w" after host`, "invalid port after host"},
		{"keys", "open -----BEGIN KEY-----\nabc\n-----END KEY-----: no such file", "open (hidden): no such file"},
		{"addresses without a password", "https://example.com/a", "https://example.com/a"},
		{"one line", "first\n\tsecond\x1b[31m  third", "first second [31m third"},
	} {
		if got := m.apply(tc.msg); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
	var none secretMask
	if got := none.apply(`a "b" c`); got != `a "b" c` {
		t.Errorf("without values: %q", got)
	}
}

// Names of credentials are found wherever a configuration file has one, and
// nothing else is taken for one.
func TestWalkCredentialNames(t *testing.T) {
	const doc = `
backends:
  - name: not-this
    api_key_env: N1
    credentials: [N2, N3]
    env: {CREDENTIAL_A: N4}
    credential_env:
      TOKEN: N5
    user_credentials:
      - N6
      - {name: N7, label: not this, hint: nor this}
    ssh: {user: nor-this, key_credential: N8, passphrase_credential: N9}
    options: {timeout: 10s}
backend:
  auth:
    credential: N10
    login: {body: {password: "credential:N11", grant: password}}
  tools:
    get_env: {params: {env: {type: string}}}
`
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(doc), &node); err != nil {
		t.Fatal(err)
	}
	var got []string
	walkCredentialNames(&node, false, func(name string) { got = append(got, name) })
	// A parameter with the name env has its type taken for a name. A name
	// too many only hides a word of a message.
	want := []string{"N1", "N2", "N3", "N4", "N5", "N6", "N7", "N8", "N9", "N10", "N11", "string"}
	if !slices.Equal(got, want) {
		t.Errorf("names = %q, want %q", got, want)
	}
}

// The name of a credential that is set is a name; one that is not set can be
// the credential itself.
func TestSecretMask_HideUnsetNames(t *testing.T) {
	t.Setenv("CREDENTIAL_KNOWN_TOKEN", "its value")
	t.Setenv("KNOWN_VARIABLE", "another value")
	var node yaml.Node
	if err := yaml.Unmarshal([]byte("credentials: [known_token, KNOWN_VARIABLE, sk_live_1234]"), &node); err != nil {
		t.Fatal(err)
	}
	var m secretMask
	m.hideUnsetNames(&node, credentials.NewEmbeddedStore())
	const msg = "known_token KNOWN_VARIABLE sk_live_1234 SK_LIVE_1234 CREDENTIAL_SK_LIVE_1234"
	if got, want := m.apply(msg), "known_token KNOWN_VARIABLE (hidden) (hidden) CREDENTIAL_(hidden)"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
	if got := m.apply("its value"); got != hiddenSecret {
		t.Errorf("the value of a credential shows: %q", got)
	}
}
