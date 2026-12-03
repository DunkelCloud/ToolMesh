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
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/unit"
)

// A backends.yaml with two entries of one name does not start: buildBackends
// fails, and main ends with the error, which names the lines of both
// entries. Until now both entries were loaded, the later one replaced the
// earlier one, and a REST backend with a health check was monitored twice.
//
// A name with spaces around it does not start either: the credential
// namespaces ignore those spaces, so "checked" and "checked " both owned
// the credentials of "checked", and the second entry read them without the
// restriction written in the first.
func TestBuildBackends_RefusesDuplicateNames(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		wantIs  error // nil: backend.ErrDuplicateBackendName
		wantErr string
	}{
		{
			name: "names that differ in a space around them",
			config: `
backends:
  - name: checked
    transport: rest
    dadl: checked.dadl
    include_tools: [nothing]
  - name: "checked "
    transport: rest
    dadl: checked.dadl
`,
			wantIs:  backend.ErrBackendNameSpaces,
			wantErr: `line 7: name has spaces around it: "checked "`,
		},
		{
			name: "two REST entries",
			config: `
backends:
  - name: checked
    transport: rest
    dadl: checked.dadl
    allowed_hosts: [api.example.com]
  - name: checked
    transport: rest
    dadl: checked.dadl
`,
			wantErr: `"checked" in lines 3 and 7`,
		},
		{
			name: "REST and MCP entry",
			config: `
backends:
  - name: checked
    transport: rest
    dadl: checked.dadl
  - name: other
    transport: rest
    dadl: checked.dadl
  - name: checked
    transport: stdio
    command: toolmesh-duplicate-test-no-such-command
`,
			wantErr: `"checked" in lines 3 and 9`,
		},
		{
			name: "REST and SSH entry",
			config: `
backends:
  - name: checked
    transport: ssh
    commands: checked-commands.yaml
  - name: checked
    transport: rest
    dadl: checked.dadl
`,
			wantErr: `"checked" in lines 3 and 6`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			writeReloadFiles(t, dir, map[string]string{reloadConfig: tt.config, "checked.dadl": testHealthDADL})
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
			if res != nil {
				t.Cleanup(res.mcpAdapter.Close)
				t.Fatalf("backends were built: %d named, health targets %v", len(res.named), res.healthTargets)
			}
			wantIs := tt.wantIs
			if wantIs == nil {
				wantIs = backend.ErrDuplicateBackendName
			}
			if !errors.Is(err, wantIs) {
				t.Fatalf("error = %v, want %v", err, wantIs)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to name the lines: %q", err, tt.wantErr)
			}
		})
	}
}

// TestCredentialOwners_SameNameInUnitShares pins what the documentation
// states for one name in two files: a backend of a unit.yaml with the name
// of a backends.yaml entry is not refused, and both read the credentials of
// that name, each with the restrictions of its own entry. A unit backend
// with a name of its own does not read them.
func TestCredentialOwners_SameNameInUnitShares(t *testing.T) {
	dir := t.TempDir()
	dadlSrc := strings.Replace(scopeDADL, "credential: other_token", "credential: api_token", 1)
	dadlSrc = strings.Replace(dadlSrc, "path: https://uploads.elsewhere.example/v1/files", "path: /files", 1)
	writeReloadFiles(t, dir, map[string]string{
		"api.dadl": dadlSrc,
		reloadConfig: `
backends:
  - name: api
    transport: rest
    dadl: api.dadl
    include_tools: [get_ping]
`,
	})
	backendsPath := filepath.Join(dir, reloadConfig)
	unitsDir := filepath.Join(dir, "units")
	js := `function describe() { return { tools: [{ name: "ping", description: "Ping", params: {} }] }; }
async function ping() { return null; }
`
	unitDirs := map[string]string{}
	for unitName, subName := range map[string]string{"shared": "api", "own": "api-unit"} {
		unitDir := filepath.Join(unitsDir, unitName)
		if err := os.MkdirAll(unitDir, 0o750); err != nil {
			t.Fatal(err)
		}
		writeReloadFiles(t, unitDir, map[string]string{
			"impl.js":   js,
			"unit.yaml": "unit: " + unitName + "\nimplementation: ./impl.js\nbackends:\n  - name: " + subName + "\n    transport: rest\n    dadl: api.dadl\n",
		})
		unitDirs[unitName] = unitDir
	}
	owners := dadl.NewCredentialOwners(credentialOwnerNames(readBackendsFile(t, backendsPath), unitsDir)...)
	creds := credentials.NewEmbeddedStore()

	named := make(map[string]backend.ToolBackend)
	_, refused := loadRESTBackendsInto(named, readBackendsFile(t, backendsPath), dir, nil, creds, owners, nil, quietLogger(), nil, nil, nil, nil)
	if _, ok := named["api"]; !ok || len(refused) > 0 {
		t.Fatalf("backends.yaml entry api not loaded beside a unit backend api; refused = %v", refused)
	}

	res, err := unit.LoadUnit(context.Background(), unitDirs["shared"], dir, creds, owners, nil, quietLogger())
	if err != nil {
		t.Fatalf("unit with a backend named like a backends.yaml entry: %v", err)
	}
	res.Adapter.Close()

	res, err = unit.LoadUnit(context.Background(), unitDirs["own"], dir, creds, owners, nil, quietLogger())
	if err == nil {
		res.Adapter.Close()
		t.Fatal("a unit backend with a name of its own read the credentials of the entry api")
	}
	if !strings.Contains(err.Error(), "api_token") {
		t.Errorf("error = %q, want it to name the credential api_token", err)
	}
}
