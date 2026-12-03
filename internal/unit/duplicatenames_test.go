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

package unit_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/unit"
)

// TestLoadUnit_RefusesDuplicateSubBackendNames pins that a unit whose
// unit.yaml has two backends with one name is not loaded, whatever their
// transports and also where the list comes from an alias or a merge key,
// and neither is one with a backend name or a unit name with spaces around
// it. Until now the later entry replaced the earlier one without a word, so
// a restriction written in the earlier one (include_tools, allowed_hosts)
// read as in force while it was not, the same gap backends.yaml closes; and
// a unit "items " was registered beside a backend "items".
func TestLoadUnit_RefusesDuplicateSubBackendNames(t *testing.T) {
	const dadlSrc = `spec: "https://dadl.ai/spec/dadl-spec-v0.1.md"
backend:
  name: itemsapi
  type: rest
  base_url: "https://api.example.com"
  tools:
    list_items:
      method: GET
      path: /items
    delete_item:
      method: DELETE
      path: /items/{id}
      params:
        id:
          type: string
          in: path
          required: true
`
	const js = `function describe() { return { tools: [{ name: "fetch", description: "Fetch", params: {} }] }; }
async function fetch() { return await api.itemsapi.list_items({}); }
`
	const head = "unit: items\nimplementation: ./items.js\n"
	tests := []struct {
		name     string
		unitYAML string
		wantIs   error
		want     string
	}{
		{
			name: "two REST backends",
			unitYAML: head + `backends:
  - name: itemsapi
    transport: rest
    dadl: ./items.dadl
    include_tools: [list_items]
  - name: itemsapi
    transport: rest
    dadl: ./items.dadl
`,
			wantIs: backend.ErrDuplicateBackendName,
			want:   `"itemsapi" in lines 4 and 8`,
		},
		{
			name: "REST and MCP backend",
			unitYAML: head + `backends:
  - name: itemsapi
    transport: rest
    dadl: ./items.dadl
  - name: itemsapi
    transport: stdio
    command: toolmesh-unit-duplicate-test-no-such-command
`,
			wantIs: backend.ErrDuplicateBackendName,
			want:   `"itemsapi" in lines 4 and 7`,
		},
		{
			// unit.yaml is read without the strict decoder of backends.yaml,
			// so a spare top-level key can hold the list for an alias.
			name: "list from an alias",
			unitYAML: `spare: &list
  - name: itemsapi
    transport: rest
    dadl: ./items.dadl
    include_tools: [list_items]
  - name: itemsapi
    transport: rest
    dadl: ./items.dadl
` + head + "backends: *list\n",
			wantIs: backend.ErrDuplicateBackendName,
			want:   `"itemsapi" in lines 2 and 6`,
		},
		{
			name: "list from a merge key",
			unitYAML: head + `<<:
  backends:
    - name: itemsapi
      transport: rest
      dadl: ./items.dadl
      include_tools: [list_items]
    - name: itemsapi
      transport: rest
      dadl: ./items.dadl
`,
			wantIs: backend.ErrDuplicateBackendName,
			want:   `"itemsapi" in lines 5 and 9`,
		},
		{
			name: "backend name with a space around it",
			unitYAML: head + `backends:
  - name: "itemsapi "
    transport: rest
    dadl: ./items.dadl
`,
			wantIs: backend.ErrBackendNameSpaces,
			want:   `line 4: name has spaces around it: "itemsapi "`,
		},
		{
			name: "unit name with a space around it",
			unitYAML: `implementation: ./items.js
unit: "items "
backends:
  - name: itemsapi
    transport: rest
    dadl: ./items.dadl
`,
			wantIs: backend.ErrBackendNameSpaces,
			want:   `line 2: unit name has spaces around it: "items "`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			files := map[string]string{
				"items.dadl": dadlSrc,
				"items.js":   js,
				"unit.yaml":  tt.unitYAML,
			}
			for file, content := range files {
				if err := os.WriteFile(filepath.Join(dir, file), []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			logger := slog.New(slog.NewTextHandler(io.Discard, nil))
			res, err := unit.LoadUnit(context.Background(), dir, "", credentials.NewEmbeddedStore(), dadl.NewCredentialOwners(unit.EntryNames(dir)...), nil, logger)
			if res != nil {
				t.Cleanup(res.Adapter.Close)
				t.Fatal("the unit was loaded")
			}
			if !errors.Is(err, tt.wantIs) {
				t.Fatalf("error = %v, want %v", err, tt.wantIs)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %q, want it to contain %q", err, tt.want)
			}
			if !strings.Contains(err.Error(), "unit.yaml") {
				t.Errorf("error = %q, want it to name the file", err)
			}
		})
	}
}
