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

package dadl

import (
	"fmt"
	"os"
	"regexp"
	"strings"
	"testing"
)

// rotationDADL is a file with an oauth2 auth block; requires goes to the
// top level and auth into the auth block.
func rotationDADL(requires, auth string) string {
	return fmt.Sprintf(`spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
%s
backend:
  name: test-api
  type: rest
  base_url: https://api.example.com
  auth:
    type: oauth2
    token_url: https://api.example.com/oauth/token
    client_id_credential: test_client_id
%s
  tools:
    get_item:
      method: GET
      path: /items
`, requires, auth)
}

// TestParseBytes_RotatesRefreshToken pins how a file declares a refresh
// token that the API replaces: with a flow that sends one, and with the
// feature in requires.features, so that a runtime without it refuses the
// file instead of losing the credential. The feature without the
// declaration loads, as the spec allows, with a warning.
func TestParseBytes_RotatesRefreshToken(t *testing.T) {
	const (
		listed      = "requires:\n  features: [refresh_token_rotation]"
		refreshFlow = "    flow: refresh_token\n    refresh_token_credential: test_refresh_token\n"
		rotates     = "    rotates_refresh_token: true\n"
		notDeclared = "but auth does not declare rotates_refresh_token: true"
	)
	tests := []struct {
		name     string
		requires string
		auth     string
		wantErr  string
		rotating string
		// wantWarns are texts the warnings of the loaded file contain, one
		// warning each, in order.
		wantWarns []string
	}{
		{
			name:     "declared and listed",
			requires: listed,
			auth:     refreshFlow + rotates,
			rotating: "test_refresh_token",
		},
		{
			name:     "authorization_code flow",
			requires: listed,
			auth:     "    flow: authorization_code\n    authorize_url: https://api.example.com/oauth/authorize\n    refresh_token_credential: test_refresh_token\n" + rotates,
			rotating: "test_refresh_token",
		},
		{
			name: "not declared",
			auth: refreshFlow,
		},
		{
			name: "declared as false",
			auth: refreshFlow + "    rotates_refresh_token: false\n",
		},
		{
			// The spec allows a file to list a feature it does not use, so
			// such a file loads. Its author most likely meant an API that
			// replaces the refresh token, so it loads with a warning.
			name:      "listed without the declaration",
			requires:  listed,
			auth:      refreshFlow,
			wantWarns: []string{notDeclared},
		},
		{
			name:      "listed, declared as false",
			requires:  listed,
			auth:      refreshFlow + "    rotates_refresh_token: false\n",
			wantWarns: []string{notDeclared},
		},
		{
			name:      "listed, declared without a value",
			requires:  listed,
			auth:      refreshFlow + "    rotates_refresh_token:\n",
			wantWarns: []string{notDeclared},
		},
		{
			name:      "listed, key misspelled",
			requires:  listed,
			auth:      refreshFlow + "    rotates_refresh_tokens: true\n",
			wantWarns: []string{`unknown key "rotates_refresh_tokens"`, notDeclared},
		},
		{
			name:    "declared, feature not listed",
			auth:    refreshFlow + rotates,
			wantErr: `requires.features must list "refresh_token_rotation"`,
		},
		{
			name:     "declared, another feature listed",
			requires: "requires:\n  features: [refresh_token]",
			auth:     refreshFlow + rotates,
			wantErr:  `requires.features must list "refresh_token_rotation"`,
		},
		{
			name:     "declared for a flow without a refresh token",
			requires: listed,
			auth:     "    client_secret_credential: test_client_secret\n" + rotates,
			wantErr:  "auth.rotates_refresh_token needs auth.type oauth2 with flow",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := ParseBytes([]byte(rotationDADL(tt.requires, tt.auth)))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(spec.Warnings) != len(tt.wantWarns) {
				t.Fatalf("warnings = %v, want %d", spec.Warnings, len(tt.wantWarns))
			}
			for i, want := range tt.wantWarns {
				if !strings.Contains(spec.Warnings[i], want) {
					t.Errorf("warning %d = %q, want it to contain %q", i, spec.Warnings[i], want)
				}
			}
			if got := spec.Backend.Auth.RotatingRefreshToken(); got != tt.rotating {
				t.Errorf("RotatingRefreshToken() = %q, want %q", got, tt.rotating)
			}
		})
	}
}

// specFeatureRowRe matches a row of the feature table in section 15.3 of
// the spec: an identifier in backticks and the section that defines it.
var specFeatureRowRe = regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\| [0-9.]+ \\|$")

// TestImplementedFeatures_SpecV02 pins that this build implements every
// feature identifier DADL spec v0.2 defines. The identifiers are read from
// the table in section 15.3 of the spec text in this repository.
func TestImplementedFeatures_SpecV02(t *testing.T) {
	text, err := os.ReadFile("../../docs/dadl-spec-v0.2.md")
	if err != nil {
		t.Fatal(err)
	}
	// The table follows its header line and ends at the first empty line.
	_, table, found := strings.Cut(strings.ReplaceAll(string(text), "\r\n", "\n"), "| Feature identifier | Section |\n")
	if !found {
		t.Fatal("the spec has no feature table (section 15.3)")
	}
	table, _, _ = strings.Cut(table, "\n\n")
	rows := specFeatureRowRe.FindAllStringSubmatch(table, -1)
	if len(rows) < 12 {
		t.Fatalf("found %d feature identifiers in the table, want 12 or more", len(rows))
	}
	for _, row := range rows {
		if feature := row[1]; !implementedFeatures[feature] {
			t.Errorf("feature %q of spec v0.2 is not implemented", feature)
		}
	}
}
