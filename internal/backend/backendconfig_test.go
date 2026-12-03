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
			// On one line the lines alone do not tell the entries apart.
			name: "flow style on one line",
			data: `backends: [{name: api, transport: rest, dadl: a.dadl}, {name: api, transport: rest, dadl: b.dadl}]
`,
			want: `"api" in lines 1 (column 13) and 1 (column 57)`,
		},
		{
			name: "list in a merge key",
			data: `<<: {backends: [{name: api, transport: rest, dadl: a.dadl}, {name: api, transport: rest, dadl: b.dadl}]}
`,
			want: `"api" in lines 1 (column 18) and 1 (column 62)`,
		},
		{
			name: "two of three entries on one line",
			data: `backends: [{name: api, transport: rest, dadl: a.dadl}, {name: api, transport: rest, dadl: b.dadl},
  {name: api, transport: rest, dadl: c.dadl}]
`,
			want: `"api" in lines 1 (column 13), 1 (column 57) and 2 (column 4)`,
		},
		{
			name: "number and quoted string",
			data: `backends:
  - name: 123
    transport: rest
    dadl: a.dadl
  - name: "123"
    transport: rest
    dadl: b.dadl
`,
			want: `"123" in lines 2 and 5`,
		},
		{
			name: "tagged and folded",
			data: `backends:
  - name: !!str api
    transport: rest
    dadl: a.dadl
  - name: >-
      api
    transport: rest
    dadl: b.dadl
`,
			want: `"api" in lines 2 and 5`,
		},
		{
			name: "byte order mark and CRLF",
			data: "\xef\xbb\xbfbackends:\r\n  - name: api\r\n    transport: rest\r\n    dadl: a.dadl\r\n" +
				"  - name: 'api'\r\n    transport: rest\r\n    dadl: b.dadl\r\n",
			want: `"api" in lines 2 and 5`,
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

// A name with white space around it is refused with its line. The
// credential namespaces ignore that white space (dadl.CredentialOwners), so
// "checked" and "checked " were two backends that both owned the
// credentials of "checked": the restriction in the first entry read as in
// force while the second, without it, could read the same credentials.
func TestUnmarshalBackendConfig_NameWithSpaces(t *testing.T) {
	tests := []struct {
		name string
		data string
		want string
	}{
		{
			name: "trailing space next to the plain name",
			data: `backends:
  - name: checked
    transport: rest
    dadl: checked.dadl
    include_tools: [nothing]
  - name: "checked "
    transport: rest
    dadl: checked.dadl
`,
			want: `line 6: name has spaces around it: "checked "`,
		},
		{
			name: "leading tab",
			data: `backends:
  - name: "\tapi"
    transport: rest
    dadl: a.dadl
  - name: api
    transport: rest
    dadl: a.dadl
`,
			want: `line 2: name has spaces around it: "\tapi"`,
		},
		{
			name: "no-break space, alone in the file",
			data: "backends:\n  - name: \"api\u00a0\"\n    transport: http\n    url: \"https://api.example.com/mcp\"\n",
			want: `line 2: name has spaces around it: "api\u00a0"`,
		},
		{
			name: "only spaces",
			data: `backends:
  - transport: rest
    dadl: a.dadl
    name: "  "
`,
			want: `line 4: name has spaces around it: "  "`,
		},
		{
			name: "line break from a literal block",
			data: `backends:
  - name: |
      api
    transport: rest
    dadl: a.dadl
`,
			want: `line 2: name has spaces around it: "api\n"`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg BackendConfig
			err := UnmarshalBackendConfig([]byte(tt.data), &cfg)
			if !errors.Is(err, ErrBackendNameSpaces) {
				t.Fatalf("error = %v, want %v", err, ErrBackendNameSpaces)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

// Whatever form the YAML takes, a document that loads has no two entries
// whose names are equal, as written or with the white space around them
// removed, the form the credential namespaces compare. The documents use
// the constructs by which one name can be written in two ways.
func TestUnmarshalBackendConfig_LoadedNamesAreDistinct(t *testing.T) {
	const a = "transport: rest, dadl: a.dadl"
	docs := map[string]string{
		"alias of an entry":            "backends:\n  - &e {name: api, " + a + "}\n  - *e\n",
		"alias of the name":            "backends:\n  - {name: &n api, " + a + "}\n  - {name: *n, " + a + "}\n",
		"merge list":                   "backends:\n  - &x {name: api, " + a + "}\n  - &y {" + a + "}\n  - <<: [*y, *x]\n",
		"merge with another name":      "backends:\n  - &x {name: api, " + a + "}\n  - <<: *x\n    name: other\n",
		"merge with the same name":     "backends:\n  - &x {name: api, " + a + "}\n  - <<: *x\n    name: api\n",
		"merge of the list":            "<<: {backends: [{name: api, " + a + "}, {name: api, " + a + "}]}\n",
		"merge of the list, distinct":  "<<: {backends: [{name: api, " + a + "}, {name: wiki, " + a + "}]}\n",
		"tagged":                       "backends:\n  - {name: !!str api, " + a + "}\n  - {name: api, " + a + "}\n",
		"folded":                       "backends:\n  - name: >-\n      api\n    " + strings.ReplaceAll(a, ", ", "\n    ") + "\n  - {name: api, " + a + "}\n",
		"literal":                      "backends:\n  - name: |-\n      api\n    " + strings.ReplaceAll(a, ", ", "\n    ") + "\n  - {name: api, " + a + "}\n",
		"number and string":            "backends:\n  - {name: 123, " + a + "}\n  - {name: '123', " + a + "}\n",
		"null items":                   "backends:\n  - ~\n  - {name: api, " + a + "}\n  -\n",
		"byte order mark":              "\ufeffbackends:\n  - {name: api, " + a + "}\n  - {name: \"api\", " + a + "}\n",
		"CRLF":                         "backends:\r\n  - {name: api, " + a + "}\r\n  - {name: api, " + a + "}\r\n",
		"flow style":                   "backends: [{name: api, " + a + "}, {name: api, " + a + "}]\n",
		"trailing space":               "backends:\n  - {name: api, " + a + "}\n  - {name: \"api \", " + a + "}\n",
		"leading tab":                  "backends:\n  - {name: \"\\tapi\", " + a + "}\n  - {name: api, " + a + "}\n",
		"no-break space":               "backends:\n  - {name: \"api\\u00a0\", " + a + "}\n  - {name: api, " + a + "}\n",
		"names that differ in case":    "backends:\n  - {name: api, " + a + "}\n  - {name: API, " + a + "}\n",
		"names that differ in - and _": "backends:\n  - {name: my-api, " + a + "}\n  - {name: my_api, " + a + "}\n",
	}
	loaded := 0
	for name, data := range docs {
		var cfg BackendConfig
		if err := UnmarshalBackendConfig([]byte(data), &cfg); err != nil {
			continue
		}
		loaded++
		seen := map[string]bool{}
		for _, e := range cfg.Backends {
			if e.Name == "" {
				continue
			}
			if k := strings.TrimSpace(e.Name); seen[k] || k != e.Name {
				t.Errorf("%s: loads with the name %q, which is taken or has spaces around it", name, e.Name)
			} else {
				seen[k] = true
			}
		}
	}
	// The documents that must load do: the check refuses names, not forms.
	if want := 5; loaded != want {
		t.Errorf("%d documents load, want %d", loaded, want)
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
