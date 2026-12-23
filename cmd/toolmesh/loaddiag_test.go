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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

const (
	diagNetbox   = "netbox"
	diagShell    = "shell"
	diagRemote   = "remote"
	diagToken    = "testapi_token"
	diagTokenVar = "CREDENTIAL_TESTAPI_TOKEN" //nolint:gosec // the name of a variable, not a credential
	diagWarnMsg  = "credential not set"
	diagGoesOut  = "calls of this backend go out without it"
	diagError    = "ERROR"

	// diagAuthDADL is testDADLContent with bearer auth on testapi_token.
	diagAuthDADL = `spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
backend:
  name: testapi
  type: rest
  base_url: "https://example.com"
  auth:
    type: bearer
    credential: testapi_token
  tools:
    get_ping:
      method: GET
      path: /ping
`
)

// diagSessionDADL is a DADL whose session login reads testapi_token.
const diagSessionDADL = `spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
backend:
  name: testapi
  type: rest
  base_url: "https://example.com"
  auth:
    type: session
    login:
      method: POST
      path: /login
      body:
        token: "credential:testapi_token"
    inject: []
  tools:
    get_ping:
      method: GET
      path: /ping
`

// logLine is one record of a JSON log.
type logLine map[string]any

// jsonLogger returns a logger that writes JSON records to buf.
func jsonLogger(buf *bytes.Buffer) *slog.Logger {
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

// logLines decodes the JSON records of buf.
func logLines(t *testing.T, buf *bytes.Buffer) []logLine {
	t.Helper()
	var lines []logLine
	for _, raw := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if raw == "" {
			continue
		}
		var l logLine
		if err := json.Unmarshal([]byte(raw), &l); err != nil {
			t.Fatalf("log line %q: %v", raw, err)
		}
		lines = append(lines, l)
	}
	return lines
}

// linesWith returns the records whose message starts with prefix.
func linesWith(lines []logLine, prefix string) []logLine {
	var out []logLine
	for _, l := range lines {
		if msg, _ := l["msg"].(string); strings.HasPrefix(msg, prefix) {
			out = append(out, l)
		}
	}
	return out
}

// stringsOf returns the strings of a JSON array attribute.
func stringsOf(v any) []string {
	items, _ := v.([]any)
	out := make([]string, 0, len(items))
	for _, it := range items {
		s, _ := it.(string)
		out = append(out, s)
	}
	return out
}

// A build names every entry of backends.yaml it left out, whatever the
// transport and the reason; an MCP backend that is registered but does not
// answer is not among them. At startup one ERROR line sums them up.
func TestBuildBackends_NotLoaded(t *testing.T) {
	dir := t.TempDir()
	writeReloadFiles(t, dir, map[string]string{
		reloadDADL: testDADLContent,
		reloadConfig: `
backends:
  - name: alpha
    transport: rest
    dadl: api.dadl
  - name: netbox
    transport: rest
    dadl: netbox.yaml
  - name: shell
    transport: ssh
  - name: remote
    transport: stdio
    command: toolmesh-notloaded-test-no-such-command
  - transport: rest
    dadl: api.dadl
  - name: capital
    transport: Rest
    dadl: api.dadl
  - name: bare
    dadl: api.dadl
`,
	})
	bc := &buildBackendsConfig{
		cfg: &config.Config{
			BackendsConfigPath: filepath.Join(dir, reloadConfig),
			DADLDir:            dir,
		},
		credStore: credentials.NewEmbeddedStore(),
		logger:    quietLogger(),
		owners:    dadl.NewCredentialOwners(),
	}
	res, err := buildBackends(context.Background(), bc)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(res.mcpAdapter.Close)

	want := []string{diagNetbox, diagShell, "(entry 5, no name)", "capital", "bare"}
	if !slices.Equal(res.notLoaded, want) {
		t.Errorf("notLoaded = %v, want %v", res.notLoaded, want)
	}

	var buf bytes.Buffer
	logBackendsNotLoaded(jsonLogger(&buf), res.notLoaded)
	lines := logLines(t, &buf)
	if len(lines) != 1 || lines[0]["level"] != diagError {
		t.Fatalf("startup summary = %v, want one ERROR line", lines)
	}
	if got := stringsOf(lines[0]["backends"]); !slices.Equal(got, want) || lines[0]["not_loaded"] != float64(len(want)) {
		t.Errorf("startup summary names %v (%v), want %v", got, lines[0]["not_loaded"], want)
	}

	buf.Reset()
	logBackendsNotLoaded(jsonLogger(&buf), nil)
	if buf.Len() != 0 {
		t.Errorf("startup summary without entries not loaded: %s", buf.String())
	}
}

// The line that ends a reload says what the reload did: failed and changed
// nothing, applied without some entries, or applied in full. Only the last
// says "successfully".
func TestLogBackendsReload(t *testing.T) {
	cases := []struct {
		name      string
		notLoaded []string
		err       error
		wantLevel string
		wantMsg   string
	}{
		{"applied in full", nil, nil, "INFO", "backends hot-reloaded successfully"},
		{"applied without an entry", []string{diagNetbox}, nil, diagError, "backends hot-reloaded with errors"},
		{"failed", nil, errors.New("parse backends config: boom"), diagError, "hot-reload failed, keeping current backends"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var buf bytes.Buffer
			logBackendsReload(jsonLogger(&buf), c.notLoaded, 2, c.err)
			lines := logLines(t, &buf)
			if len(lines) != 1 {
				t.Fatalf("got %d lines, want 1: %s", len(lines), buf.String())
			}
			l := lines[0]
			msg, _ := l["msg"].(string)
			if l["level"] != c.wantLevel || !strings.HasPrefix(msg, c.wantMsg) {
				t.Errorf("line = %s %q, want %s %q", l["level"], msg, c.wantLevel, c.wantMsg)
			}
			if len(c.notLoaded) > 0 {
				if strings.Contains(msg, "successfully") {
					t.Errorf("a reload without %v says %q", c.notLoaded, msg)
				}
				if got := stringsOf(l["backends"]); !slices.Equal(got, c.notLoaded) || l["not_loaded"] != float64(len(c.notLoaded)) {
					t.Errorf("line names %v (%v), want %v", got, l["not_loaded"], c.notLoaded)
				}
			}
			if c.err == nil && l["units"] != float64(2) {
				t.Errorf("units = %v, want 2", l["units"])
			}
		})
	}
}

// A REST backend whose credential is not set is loaded, with one WARN that
// names the credential and the variable to set: the one env: remaps it to,
// if any. A credential that is set gives no warning. The line says what the
// calls do without it: they go out unauthenticated, or, with a session
// login, fail.
func TestLoadRESTBackends_WarnsMissingCredential(t *testing.T) {
	cases := []struct {
		name    string
		dadl    string
		entry   string
		setVar  string
		wantVar string
		wantMsg string
	}{
		{name: "not set", dadl: diagAuthDADL, wantVar: diagTokenVar, wantMsg: diagGoesOut},
		{name: "set", dadl: diagAuthDADL, setVar: diagTokenVar},
		{name: "remapped and not set", dadl: diagAuthDADL, entry: "    env:\n      CREDENTIAL_TESTAPI_TOKEN: TESTAPI_STAGING_TOKEN\n", wantVar: "TESTAPI_STAGING_TOKEN", wantMsg: diagGoesOut},
		{name: "remapped to nothing", dadl: diagAuthDADL, setVar: diagTokenVar, entry: "    env:\n      CREDENTIAL_TESTAPI_TOKEN: \"\"\n", wantVar: "(none: the env: line CREDENTIAL_TESTAPI_TOKEN of the entry has no value)", wantMsg: diagGoesOut},
		{name: "session login", dadl: diagSessionDADL, wantVar: diagTokenVar, wantMsg: "the login of this backend fails without it"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv(diagTokenVar, "")
			t.Setenv("TESTAPI_STAGING_TOKEN", "")
			if c.setVar != "" {
				t.Setenv(c.setVar, "secret")
			}
			dir := t.TempDir()
			writeReloadFiles(t, dir, map[string]string{
				reloadDADL: c.dadl,
				reloadConfig: `
backends:
  - name: testapi
    transport: rest
    dadl: api.dadl
` + c.entry,
			})
			var buf bytes.Buffer
			named := make(map[string]backend.ToolBackend)
			loadRESTBackendsInto(named, readBackendsFile(t, filepath.Join(dir, reloadConfig)), dir, nil, credentials.NewEmbeddedStore(), nil, nil, jsonLogger(&buf), nil, nil, nil, nil)
			if _, ok := named["testapi"]; !ok {
				t.Fatalf("backend not loaded:\n%s", buf.String())
			}
			warns := linesWith(logLines(t, &buf), diagWarnMsg)
			if c.wantVar == "" {
				if len(warns) != 0 {
					t.Errorf("warned for a credential that is set: %v", warns)
				}
				return
			}
			if len(warns) != 1 {
				t.Fatalf("got %d %q lines, want 1:\n%s", len(warns), diagWarnMsg, buf.String())
			}
			w := warns[0]
			if w["level"] != "WARN" || w["name"] != "testapi" || w["credential"] != diagToken || w["variable"] != c.wantVar {
				t.Errorf("warning = %v, want WARN for testapi, %s, %s", w, diagToken, c.wantVar)
			}
			if msg, _ := w["msg"].(string); !strings.Contains(msg, c.wantMsg) {
				t.Errorf("msg = %q, want it to say %q", msg, c.wantMsg)
			}
		})
	}
}

func TestCredentialVariable(t *testing.T) {
	if got := credentialVariable("netbox_token", nil); got != "CREDENTIAL_NETBOX_TOKEN" {
		t.Errorf("without env: %q", got)
	}
	if got := credentialVariable("netbox_token", map[string]string{"credential_netbox_token": "NB_PROD"}); got != "NB_PROD" {
		t.Errorf("remapped in another case: %q", got)
	}
	if got := credentialVariable("netbox_token", map[string]string{"CREDENTIAL_OTHER": "X"}); got != "CREDENTIAL_NETBOX_TOKEN" {
		t.Errorf("another name remapped: %q", got)
	}
}
