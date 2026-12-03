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
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// A backends.yaml with two entries of one name does not start: buildBackends
// fails, and main ends with the error, which names the lines of both
// entries. Until now both entries were loaded, the later one replaced the
// earlier one, and a REST backend with a health check was monitored twice.
func TestBuildBackends_RefusesDuplicateNames(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		wantErr string
	}{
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
			if !errors.Is(err, backend.ErrDuplicateBackendName) {
				t.Fatalf("error = %v, want %v", err, backend.ErrDuplicateBackendName)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error = %q, want it to name both lines: %q", err, tt.wantErr)
			}
		})
	}
}
