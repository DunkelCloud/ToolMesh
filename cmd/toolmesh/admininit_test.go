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
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/auth"
)

// newEmptyInstallation is what a fresh clone has: DADL files and no
// configuration.
func newEmptyInstallation(t *testing.T) docInstallation {
	t.Helper()
	d := newDocInstallation(t)
	if err := os.Remove(filepath.Join(d.dir, fileBackends)); err != nil {
		t.Fatal(err)
	}
	d.write(t, fileItems, checkItemsDADL)
	data, err := os.ReadFile(filepath.Join("..", "..", "dadl", "hackernews.dadl"))
	if err != nil {
		t.Fatal(err)
	}
	d.write(t, "dadl/hackernews.dadl", string(data))
	return d
}

// Each way through the questions, or past them with flags, ends with a login
// that works and a backend that loads.
func TestInit(t *testing.T) {
	const hackerNews = "backends:\n  - name: hackernews\n    transport: rest\n    dadl: hackernews.dadl\n"
	tests := []struct {
		name     string
		answers  []string // nil without a terminal
		stdin    string
		args     []string
		backends string
		user     string // who signs in with the password, a key otherwise
	}{
		{"flags, key", nil, "", []string{argLogin, loginAPIKey, argBackend, adminHackerNs}, hackerNews, ""},
		{"flags, password", nil, adminPassword + "\n", []string{argLogin, loginPassword, argPassStdin, "--user", adminAlice, argBackend, adminItems, argURL, "https://items.example.com"},
			"backends:\n  - name: items\n    transport: rest\n    dadl: items.dadl\n    url: \"https://items.example.com\"\n", adminAlice},
		{"answers, both suggested", []string{"", ""}, "", nil, hackerNews, ""},
		{"answers, password", []string{adminItems, "2", adminPassword, adminPassword}, "", nil, "backends:\n  - name: items\n    transport: rest\n    dadl: items.dadl\n", "owner"},
		{"one question left", []string{"1"}, "", []string{argBackend, adminHackerNs}, hackerNews, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newEmptyInstallation(t)
			var who terminal
			p := &person{answers: tt.answers}
			if tt.answers != nil {
				who = p
			}
			r := command(t, tt.stdin, who, append([]string{cmdInit}, tt.args...)...)
			r.want(t, adminOK, "docker compose up -d", "claude mcp add")
			if len(p.asked) != len(tt.answers) {
				t.Errorf("asked %q", p.asked)
			}
			if got := d.read(t, fileBackends); got != tt.backends {
				t.Errorf("backends.yaml is\n%s", got)
			}
			if tt.user != "" {
				users, err := auth.NewUserStore(filepath.Join(d.dir, fileUsers), nil)
				if err != nil {
					t.Fatal(err)
				}
				if u, err := users.Authenticate(context.Background(), tt.user, adminPassword); err != nil || u == nil || !slices.Equal(u.Roles, []string{adminRole}) {
					t.Errorf("login: %+v, %v", u, err)
				}
				if d.has(fileAPIKeys) || r.out != "" {
					t.Error("there is a key nobody asked for")
				}
			} else {
				keys, err := auth.NewAPIKeyStore(filepath.Join(d.dir, fileAPIKeys), nil)
				if err != nil {
					t.Fatal(err)
				}
				if k := keys.Find(strings.TrimSpace(r.out)); k == nil || k.UserID != "owner" {
					t.Errorf("the key belongs to %+v", k)
				}
				if d.has(fileUsers) {
					t.Error("there is a user nobody asked for")
				}
			}

			// Once more changes nothing.
			before := d.files(t)
			command(t, tt.stdin, nil, append([]string{cmdInit}, tt.args...)...).want(t, adminOK, "already")
			if !slices.Equal(before, d.files(t)) {
				t.Error("the second run changed something")
			}
		})
	}
}

func TestInit_Refused(t *testing.T) {
	password := []string{argLogin, loginPassword, argBackend, adminHackerNs}
	tests := []struct {
		name    string
		answers []string
		args    []string
		code    int
		say     string
	}{
		{"nobody to ask for the password", nil, password, adminUsage, argPassStdin},
		{"no password on stdin", nil, append(slices.Clone(password), argPassStdin), adminFailed, "the password is empty"},
		{"different passwords", []string{adminPassword, adminMistyped}, password, adminFailed, "the two passwords differ"},
		{"a long password", []string{strings.Repeat("x", 73), strings.Repeat("x", 73)}, password, adminFailed, "longer than 72 bytes"},
		{"an address that is none", nil, []string{argLogin, loginAPIKey, argBackend, adminHackerNs, argURL, "example"}, adminUsage, adminNoURL},
		{"nobody to ask", nil, nil, adminUsage, "--backend hackernews"},
		{"nobody to ask for the login", nil, []string{argBackend, adminHackerNs}, adminUsage, "--login api-key or --login password"},
		{"an argument", nil, []string{adminItems}, adminUsage, "it takes flags only"},
		{"another login", nil, []string{argLogin, "saml"}, adminUsage, "--login is api-key or password"},
		{"a password for a key", nil, []string{argLogin, loginAPIKey, argPassStdin}, adminUsage, "goes with --login password"},
		{"a file for no backend", nil, []string{argDADL, "items.dadl"}, adminUsage, "go with --backend"},
		{"a user nobody means", nil, []string{"--user", ""}, adminUsage, "the --user is empty"},
		{"another API", []string{testBackendGitHub}, nil, adminFailed, `no DADL file for "github"`},
		{"another answer", []string{"", "3"}, nil, adminFailed, `"3" is none of the answers`},
		{"no answer", []string{""}, nil, adminFailed, "read the answer: EOF"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newEmptyInstallation(t)
			before := d.files(t)
			var who terminal
			if tt.answers != nil {
				who = &person{answers: tt.answers}
			}
			command(t, "", who, append([]string{cmdInit}, tt.args...)...).want(t, tt.code, tt.say)
			if !slices.Equal(before, d.files(t)) {
				t.Error("something was written")
			}
		})
	}
}

func TestInit_NoDADL(t *testing.T) {
	newDocInstallation(t)
	command(t, "", &person{answers: []string{""}}, cmdInit).want(t, adminFailed, "there is no DADL file in")
}
