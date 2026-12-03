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

package backend

import (
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
)

// Regression: "tools_filter" was never a ToolMesh field. Lenient parsing
// dropped it without a word, so a backend an operator believed to be
// restricted quietly exposed its full tool surface.
func TestUnmarshalBackendConfig_RejectsUnknownKey(t *testing.T) {
	data := []byte(`backends:
  - name: fetch_url
    transport: http
    url: "http://127.0.0.1:3000/mcp"
    tools_filter: ["fetch_url", "fetch_urls"]
`)

	var cfg BackendConfig
	err := UnmarshalBackendConfig(data, &cfg)
	if err == nil {
		t.Fatal("expected error for unknown key, got nil")
	}
	if !strings.Contains(err.Error(), "tools_filter") {
		t.Errorf("error should name the offending key, got: %v", err)
	}
}

// Every documented key must still parse — a strict decoder that rejects valid
// config would be worse than the lenient one it replaces.
func TestUnmarshalBackendConfig_AcceptsKnownKeys(t *testing.T) {
	data := []byte(`backends:
  - name: fetch_url
    transport: http
    url: "http://127.0.0.1:3000/mcp"
    api_key_env: "FETCH_URL_KEY"
    hint: "renders JS-heavy pages"
    tls_skip_verify: false
    include_tools: ["fetch_url", "fetch_urls"]
    expose_tools: ["fetch_url"]
    options:
      blob_ttl: "1h"
    env:
      TOKEN: "OTHER_TOKEN"
  - name: local-tools
    transport: stdio
    command: "./my-mcp-server"
    args: ["--port", "0"]
  - name: hackernews
    transport: rest
    dadl: hackernews.dadl
    allow_private_url: true
    allow_private_file_url: false
    file_url_allowed_hosts: ["blobstore.internal"]
`)

	var cfg BackendConfig
	if err := UnmarshalBackendConfig(data, &cfg); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.Backends) != 3 {
		t.Fatalf("expected 3 backends, got %d", len(cfg.Backends))
	}
	if got := cfg.Backends[0].IncludeTools; len(got) != 2 {
		t.Errorf("expected include_tools to survive the round trip, got %v", got)
	}
}

// An empty or fully commented-out file means "no backends", not a boot failure.
func TestUnmarshalBackendConfig_AcceptsEmptyDocument(t *testing.T) {
	for name, data := range map[string][]byte{
		"empty":     {},
		"commented": []byte("# nothing configured yet\n"),
	} {
		t.Run(name, func(t *testing.T) {
			var cfg BackendConfig
			if err := UnmarshalBackendConfig(data, &cfg); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if len(cfg.Backends) != 0 {
				t.Errorf("expected no backends, got %d", len(cfg.Backends))
			}
		})
	}
}

// Two entries with one name are refused with the lines of both, whatever
// their transports. Until now the later entry replaced the earlier one
// without a word, so a restriction written in the earlier one read as in
// force while it was not. Names that differ in case or in "-" and "_" are
// distinct backends and still load.
func TestUnmarshalBackendConfig_DuplicateNames(t *testing.T) {
	tests := []struct {
		name string
		data string
		// want is part of the error; empty when the document loads.
		want string
	}{
		{
			name: "two REST entries",
			data: `backends:
  - name: files
    transport: rest
    dadl: files.dadl
    allowed_hosts: [api.example.com]
  - name: other
    transport: rest
    dadl: other.dadl
  - name: files
    transport: rest
    dadl: files.dadl
`,
			want: `"files" in lines 2 and 9`,
		},
		{
			name: "REST and MCP entry",
			data: `backends:
  - name: wiki
    transport: rest
    dadl: wiki.dadl
  - name: wiki
    transport: http
    url: "https://wiki.example.com/mcp"
`,
			want: `"wiki" in lines 2 and 5`,
		},
		{
			name: "MCP and SSH entry",
			data: `backends:
  - name: hosts
    transport: stdio
    command: ./hosts-mcp
  - name: hosts
    transport: ssh
    commands: hosts.yaml
`,
			want: `"hosts" in lines 2 and 5`,
		},
		{
			name: "name after other keys",
			data: `backends:
  - transport: rest
    dadl: a.dadl
    name: api
  - transport: rest
    dadl: b.dadl
    name: api
`,
			want: `"api" in lines 4 and 7`,
		},
		{
			name: "three entries",
			data: `backends:
  - name: api
    transport: rest
    dadl: a.dadl
  - name: api
    transport: rest
    dadl: b.dadl
  - name: api
    transport: rest
    dadl: c.dadl
`,
			want: `"api" in lines 2, 5 and 8`,
		},
		{
			name: "two names shared",
			data: `backends:
  - name: api
    transport: rest
    dadl: a.dadl
  - name: wiki
    transport: rest
    dadl: wiki.dadl
  - name: wiki
    transport: rest
    dadl: wiki.dadl
  - name: api
    transport: rest
    dadl: b.dadl
`,
			want: `"api" in lines 2 and 11, "wiki" in lines 5 and 8`,
		},
		{
			name: "entry repeated by an alias",
			data: `backends:
  - &api {name: api, transport: rest, dadl: a.dadl}
  - *api
`,
			want: `"api" in lines 2 and 3`,
		},
		{
			name: "name taken from a merge key",
			data: `backends:
  - &api
    name: api
    transport: rest
    dadl: a.dadl
  - <<: *api
    dadl: b.dadl
`,
			want: `"api" in lines 3 and 6`,
		},
		{
			name: "names that differ in case",
			data: `backends:
  - name: GitHub
    transport: rest
    dadl: github.dadl
  - name: github
    transport: rest
    dadl: github.dadl
`,
		},
		{
			name: "names that differ in - and _",
			data: `backends:
  - name: my-api
    transport: rest
    dadl: a.dadl
  - name: my_api
    transport: rest
    dadl: b.dadl
`,
		},
		{
			name: "one name starts another",
			data: `backends:
  - name: notes
    transport: rest
    dadl: notes.dadl
  - name: notes-app
    transport: http
    url: "https://notes.example.com/mcp"
`,
		},
		{
			// Refused by their loaders, not here.
			name: "entries without a name",
			data: `backends:
  - transport: rest
    dadl: a.dadl
  - transport: rest
    dadl: b.dadl
`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg BackendConfig
			err := UnmarshalBackendConfig([]byte(tt.data), &cfg)
			if tt.want == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrDuplicateBackendName) {
				t.Fatalf("error = %v, want %v", err, ErrDuplicateBackendName)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

// An MCP adapter is not built from a file whose entries share a name, so
// neither entry is connected.
func TestNewMCPAdapter_RejectsDuplicateName(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "backends.yaml")
	data := []byte(`backends:
  - name: fetch_url
    transport: http
    url: "http://127.0.0.1:3000/mcp"
  - name: fetch_url
    transport: http
    url: "http://127.0.0.1:3001/mcp"
    include_tools: ["fetch_url"]
`)
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	a, err := NewMCPAdapter(configPath, credentials.NewEmbeddedStore(), slog.Default())
	if !errors.Is(err, ErrDuplicateBackendName) {
		t.Fatalf("error = %v, want %v", err, ErrDuplicateBackendName)
	}
	if a != nil {
		t.Errorf("an adapter was built: %d backends", a.BackendCount())
	}
	if !strings.Contains(err.Error(), "lines 2 and 5") {
		t.Errorf("error does not name both lines: %v", err)
	}
}

// The adapter refuses to start on a config it cannot fully honor, rather than
// coming up with a surface the operator did not ask for.
func TestNewMCPAdapter_RejectsUnknownKey(t *testing.T) {
	configPath := filepath.Join(t.TempDir(), "backends.yaml")
	data := []byte(`backends:
  - name: fetch_url
    transport: http
    url: "http://127.0.0.1:3000/mcp"
    tools_filter: ["fetch_url"]
`)
	if err := os.WriteFile(configPath, data, 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	_, err := NewMCPAdapter(configPath, credentials.NewEmbeddedStore(), slog.Default())
	if err == nil {
		t.Fatal("expected error for unknown key, got nil")
	}
}
