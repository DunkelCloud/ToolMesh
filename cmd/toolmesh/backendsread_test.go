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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"
)

// readBackendsFile reads the backends.yaml at path as buildBackends does,
// for the tests that hand its entries to a loader themselves.
func readBackendsFile(t *testing.T, path string) *backend.BackendConfig {
	t.Helper()
	cfg, err := backend.ReadBackendConfig(path, quietLogger())
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return cfg
}

// An edit of backends.yaml saved while a build of the backends connects the
// MCP backends, which can take seconds, does not reach that build: every
// backend, and the division of the credential names, comes from the file as
// the build read it at its start. The next build reads the edit. Until now
// the owner table and the REST and SSH loaders each read the file again
// after the connects. An edit that did not load, such as a copied entry not
// yet renamed, then gave a build without its REST and SSH backends whose
// owner table held only the names of the units, so the unit backend "api"
// read the credentials of the entry "api_admin"; the next reload, refused
// because of the edit, kept that build.
func TestBuildBackends_EditDuringMCPConnect(t *testing.T) {
	const restEntry = "  - name: api_admin\n    transport: rest\n    dadl: api.dadl\n"
	tests := []struct {
		name string
		// edit is appended to backends.yaml while the MCP backend connects.
		edit string
		// wantErr is part of the error of the build after the edit.
		wantErr string
	}{
		{name: "copied entry not yet renamed", edit: restEntry, wantErr: `"api_admin" in lines`},
		{name: "unknown key", edit: "unknown_key: true\n", wantErr: "unknown_key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, reloadConfig)
			var once sync.Once
			var edited atomic.Bool
			server := mcpsdk.NewServer(&mcpsdk.Implementation{Name: "slow", Version: "1"}, nil)
			server.AddTool(&mcpsdk.Tool{Name: "noop", Description: "Does nothing", InputSchema: map[string]any{reloadKeyType: reloadTypeObj}},
				func(context.Context, *mcpsdk.CallToolRequest) (*mcpsdk.CallToolResult, error) {
					return &mcpsdk.CallToolResult{}, nil
				})
			inner := mcpsdk.NewStreamableHTTPHandler(func(*http.Request) *mcpsdk.Server { return server }, nil)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// The operator saves the edit while the build connects.
				once.Do(func() {
					f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0) //nolint:gosec // path from t.TempDir()
					if err == nil {
						_, err = f.WriteString(tt.edit)
						if closeErr := f.Close(); err == nil {
							err = closeErr
						}
					}
					if err != nil {
						t.Errorf("edit backends.yaml: %v", err)
						return
					}
					edited.Store(true)
				})
				inner.ServeHTTP(w, r)
			}))
			t.Cleanup(srv.Close)

			unitDir := filepath.Join(dir, "units", "u")
			for _, d := range []string{filepath.Join(dir, "ssh"), unitDir} {
				if err := os.MkdirAll(d, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			writeReloadFiles(t, filepath.Join(dir, "ssh"), map[string]string{"host.yaml": testSSHCommands})
			unitYAML := "unit: u\nimplementation: ./impl.js\nbackends:\n  - name: api\n    transport: rest\n    dadl: api.dadl\n"
			if err := os.WriteFile(filepath.Join(unitDir, "unit.yaml"), []byte(unitYAML), 0o600); err != nil {
				t.Fatal(err)
			}
			writeReloadFiles(t, dir, map[string]string{
				reloadDADL: testDADLContent,
				reloadConfig: "backends:\n  - name: slow\n    transport: http\n    url: \"" + srv.URL + "\"\n" +
					restEntry + sshEntry("box"),
			})

			owners := dadl.NewCredentialOwners()
			bc := &buildBackendsConfig{
				cfg: &config.Config{
					BackendsConfigPath: path,
					DADLDir:            dir,
					UnitsDir:           filepath.Join(dir, "units"),
				},
				credStore: credentials.NewEmbeddedStore(),
				logger:    quietLogger(),
				owners:    owners,
			}
			allows := func(entry string) bool {
				t.Helper()
				scope, err := dadl.NewCredentialScope(entry, nil, nil, owners)
				if err != nil {
					t.Fatal(err)
				}
				return scope.Allows("api_admin_token")
			}
			assertOwners := func(when string) {
				t.Helper()
				if !allows("api_admin") {
					t.Errorf("%s: the entry api_admin does not own its credentials", when)
				}
				if allows("api") {
					t.Errorf("%s: the unit backend api reads the credentials of the entry api_admin", when)
				}
			}

			res, err := buildBackends(context.Background(), bc)
			if err != nil {
				t.Fatalf("build during the edit: %v", err)
			}
			t.Cleanup(res.mcpAdapter.Close)
			if !edited.Load() {
				t.Fatal("the build connected no MCP backend, so nothing was edited during it")
			}
			named := make([]string, 0, len(res.named))
			for name := range res.named {
				named = append(named, name)
			}
			slices.Sort(named)
			if !slices.Equal(named, []string{"api_admin", "box"}) {
				t.Errorf("REST and SSH backends of the build = %v, want those of the file it read: [api_admin box]", named)
			}
			if n := res.mcpAdapter.BackendCount(); n != 1 {
				t.Errorf("MCP backends of the build = %d, want 1", n)
			}
			assertOwners("after the build")

			// The next build, as the watcher starts it after the edit, is
			// refused as a whole and leaves the owner table as it was.
			res, err = buildBackends(context.Background(), bc)
			if res != nil {
				t.Cleanup(res.mcpAdapter.Close)
				t.Fatalf("a build of the edited file succeeded: %v", res.named)
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("build after the edit: error = %v, want one containing %q", err, tt.wantErr)
			}
			assertOwners("after the refused build")
		})
	}
}
