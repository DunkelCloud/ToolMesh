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
	"strings"
	"testing"
)

func TestSecretMask_Apply(t *testing.T) {
	var m secretMask
	for _, v := range []string{"", "  ", "abc", "long-secret", "long-secret-value", "with\ttab and more"} {
		m.hide(v)
	}
	for _, tc := range []struct{ name, msg, want string }{
		{"long values anywhere", "x=long-secret; y=(long-secret-value)", "x=(hidden); y=((hidden))"},
		{"short values in quotes only", `abc "abc" 'abc' ` + "`abc` xabcx", "abc \"(hidden)\" '(hidden)' `(hidden)` xabcx"},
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

// What does not read like a name can be a secret in the wrong place.
func TestReadsLikeName(t *testing.T) {
	for _, name := range []string{
		"github_token", "MORE_KEY", "list_items_v2", "get_ipv4", "key_sha256", "apiKeyEnv", "baseURL", "userID", "OPNsense", "navigationTimeout", "getMaintenanceWindowDetails", "userId", "orderBy", "networkIdByName", "S3_SECRET_KEY", "k8s_token", "n8n.dadl", "1password.dadl",
		"web1.example.com", "https://api.example.com:8443/v1", "carrier pigeon", "10s", "32", "Grüße", "oauth2", "SHA256", "kd10003-wiki", "2026-01-31",
	} {
		if !readsLikeName(name) {
			t.Errorf("%q reads like a name", name)
		}
	}
	for _, secret := range []string{
		"", "---", "hunter2", "Tr0ub4dor3", "sk-live-Zq8vN3", "QwertzuiopAsdfghjklYxcvbnmQwertz", "wJalrXUtnFEMIbPxRfiCYEXAMPLEKEY", "qwertzuiopasdfghjklyxcvbnm",
		"tok_" + strings.Repeat("a1B2", 9), "a1b2c3d4e5f6a7b8c9d", "AbCdEfGhIj", "550e8400-e29b-41d4-a716-446655440000", "12345678901",
	} {
		if readsLikeName(secret) {
			t.Errorf("%q can be a secret", secret)
		}
	}
}

func TestSecretMask_HideMisplaced(t *testing.T) {
	var m secretMask
	m.known = map[string]bool{"kd-Ab12Cd34": true, "wiki22": true}
	m.hideMisplaced("hunter2 or Zq8vN3-abc; see {id-9x8y7z6w}, kd-Ab12Cd34 and wiki22")
	m.hideMisplaced("p4$$w0rd!")
	for _, tc := range []struct{ msg, want string }{
		{`credential "hunter2": CREDENTIAL_HUNTER2: CREDENTIAL_ITEMS_HUNTER2, [hunter2]`, `credential "(hidden)": CREDENTIAL(hidden): CREDENTIAL_ITEMS(hidden), [(hidden)]`},
		{"path /Zq8vN3-abc/zq8vn3-abc", "path /(hidden)/(hidden)"},
		{`placeholder "id-9x8y7z6w"`, `placeholder "(hidden)"`},
		{`value "p4$$w0rd!"`, `value "(hidden)"`},
		{`backend "kd-Ab12Cd34" and "wiki22" see hunter2s`, `backend "kd-Ab12Cd34" and "wiki22" see hunter2s`},
		{"set CREDENTIAL_WIKI22", "set CREDENTIAL_WIKI22"},
		{"(hunter2, in x) HUNTER2: hunter2.", "((hidden), in x) (hidden): (hidden)."},
		{`unit "ZQ8VN3-ABC"`, `unit "(hidden)"`},
	} {
		if got := m.apply(tc.msg); got != tc.want {
			t.Errorf("%q, want %q", got, tc.want)
		}
	}
}

// The parts of an address that can be a secret are taken out also where they
// stand alone, but not where they are words.
func TestSecretMask_HideAddress(t *testing.T) {
	for _, tc := range []struct{ address, msg, want string }{
		{"https://api.example.com/v1?key=pa55-w0rd", `query "key=pa55-w0rd" of /v1?key=pa55-w0rd`, `query "(hidden)" of /v1(hidden)`},
		{"user:pa55-w0rd@api.example.com", "user:pa55-w0rd@api.example.com, pa55-w0rd", "(hidden)@api.example.com, (hidden)"},
		{"https://docs.example.com/api#authorization", "authorization at /api#authorization", "authorization at /api(hidden)"},
		{"postgres://user:password@db.example.com", "auth.password_credential of user:password@db", "auth.password_credential of (hidden)@db"},
		{"What is /this?and that", "?and that", "?and that"},
		{"no address?key", "address?key", "address?key"},
	} {
		var m secretMask
		m.hideAddress(tc.address)
		if got := m.apply(tc.msg); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.address, got, tc.want)
		}
	}
}

// A configured secret is taken out as a word, a very short one in quotes.
func TestSecretMask_Hide(t *testing.T) {
	var m secretMask
	m.hide("hunter2\nab1\n")
	m.hide("my-key")
	m.hide("toolmesh\n") // a word stays in the names of settings
	m.hide("qwertz")
	for _, tc := range []struct{ msg, want string }{
		{`(hunter2, "ab1", ab1, hunter22)`, `((hidden), "(hidden)", ab1, hunter22)`},
		{"CREDENTIAL_MY-KEY, CREDENTIAL_ITEMS_MY_KEY.", "CREDENTIAL(hidden), CREDENTIAL_ITEMS(hidden)."},
		{"no qwertz, qwertzu", "no (hidden), qwertzu"},
		{"MY-KEY or HUNTER2 in TOOLMESH_API_KEY", "(hidden) or (hidden) in TOOLMESH_API_KEY"},
	} {
		if got := m.apply(tc.msg); got != tc.want {
			t.Errorf("%q, want %q", got, tc.want)
		}
	}
}
