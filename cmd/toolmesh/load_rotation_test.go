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
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
)

// testRotationDADL is an OAuth2 API whose token endpoint replaces the
// refresh token with every request.
const testRotationDADL = `spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [refresh_token_rotation]
backend:
  name: books
  type: rest
  base_url: "http://127.0.0.1:1"
  description: "A bookkeeping API"
  auth:
    type: oauth2
    flow: refresh_token
    token_url: "http://127.0.0.1:1/oauth/token"
    client_id_credential: books_client_id
    refresh_token_credential: books_refresh_token
    rotates_refresh_token: true
  tools:
    list_invoices:
      method: GET
      path: /invoices
`

// testRotationBackends has one entry whose users store the refresh token
// and one that leaves it with the instance.
const testRotationBackends = `
backends:
  - name: books
    transport: rest
    dadl: books.dadl
    user_credentials:
      - books_refresh_token
  - name: ledger
    transport: rest
    dadl: books.dadl
    credentials: [books_client_id, books_refresh_token]
`

// TestLoadRESTBackends_RotatingRefreshToken pins what the loader does with
// a DADL that declares rotates_refresh_token: the entry whose users store
// the refresh token loads, and the entry that reads it from the instance's
// credential store, which cannot be written, is left out with a log line
// that says why and what to change.
func TestLoadRESTBackends_RotatingRefreshToken(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "books.dadl"), []byte(testRotationDADL), 0o600); err != nil {
		t.Fatal(err)
	}
	backendsPath := filepath.Join(dir, "backends.yaml")
	if err := os.WriteFile(backendsPath, []byte(testRotationBackends), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(testUserKeyEnv, testUserKey())
	t.Setenv("TOOLMESH_DATA_DIR", t.TempDir())
	t.Setenv("CREDENTIAL_BOOKS_CLIENT_ID", "")
	cfg, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	users, err := newUserCredentialSetup(cfg, quietLogger())
	if err != nil || users == nil {
		t.Fatalf("newUserCredentialSetup = %v, %v", users, err)
	}

	buf := &capturedWriter{}
	named := make(map[string]backend.ToolBackend)
	backendsCfg := readBackendsFile(t, backendsPath)
	loadRESTBackendsInto(named, backendsCfg, dir, nil, credentials.NewEmbeddedStore(), nil, nil, slog.New(slog.NewTextHandler(buf, nil)), nil, nil, nil, users)
	if _, loaded := named["books"]; !loaded || len(named) != 1 {
		t.Fatalf("loaded %d backends, want only the one whose users store the refresh token:\n%s", len(named), buf.data)
	}

	var refusal string
	for _, line := range strings.Split(string(buf.data), "\n") {
		if strings.Contains(line, "backend refused") {
			refusal = line
		}
	}
	for _, want := range []string{"level=ERROR", "name=ledger", "credential=books_refresh_token", "rotates_refresh_token", "List books_refresh_token under user_credentials"} {
		if !strings.Contains(refusal, want) {
			t.Errorf("the refusal does not contain %q:\n%s", want, refusal)
		}
	}
	if got := notLoadedEntries(backendsCfg, named, nil); len(got) != 1 || got[0] != "ledger" {
		t.Errorf("entries not loaded = %v, want the refused one", got)
	}

	// The client id stays with the instance and is not set: the load says
	// so, and that the calls are refused. The refresh token is for the
	// users to store and not reported.
	var unset []string
	for _, line := range strings.Split(string(buf.data), "\n") {
		if strings.Contains(line, diagWarnMsg) {
			unset = append(unset, line)
		}
	}
	if len(unset) != 1 {
		t.Fatalf("got %d %q lines, want one for the client id:\n%s", len(unset), diagWarnMsg, strings.Join(unset, "\n"))
	}
	for _, want := range []string{"level=WARN", "name=books", "sends no call without it", "credential=books_client_id", "variable=CREDENTIAL_BOOKS_CLIENT_ID"} {
		if !strings.Contains(unset[0], want) {
			t.Errorf("the warning does not contain %q:\n%s", want, unset[0])
		}
	}
}
