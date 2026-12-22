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
	"log/slog"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// backendsFile is what a report calls the file of the backends, wherever the
// operator keeps it.
const backendsFile = "backends.yaml"

// backendState is one entry of backends.yaml as inspectBackends finds it.
type backendState struct {
	Name      string
	Transport string
	// DADL is the file name of the backend's DADL, without its directory.
	DADL string
	// Loaded reports whether the server serves the backend with this entry.
	Loaded bool
	// Problems are the messages the loader logs for the entry at level
	// error, without their details, which can quote the configuration.
	Problems []string
	// Credentials are the credentials the backend reads.
	Credentials []credentialUse
	// Reached is nil when nobody tried to reach the target.
	Reached *reachState
}

// credentialUse is a credential of a backend: the variable it is read from,
// or the setting for a key file, the file its setting stands in, and whether
// it has a value.
type credentialUse struct {
	Variable string
	File     string // with a word on env when that names the variable
	dadl.CredentialState
}

// reachState is the outcome of an attempt to reach a backend's target.
type reachState struct {
	// Program says that the target is a program ToolMesh starts, and OK
	// whether it is there; otherwise the target is a host.
	Program bool
	OK      bool
	Class   toolerr.Class // why the host was not reached
}

// inspectBackends looks at the entries of backends.yaml the way the server
// loads them, with the same loaders, and connects to no MCP server and logs
// in nowhere. With reach set it tries whether the targets answer, without
// sending them a credential.
//
// It is the one place that knows how to examine a configuration outside a
// running server.
func inspectBackends(ctx context.Context, cfg *config.Config, store credentials.CredentialStore, users *userCredentialSetup, reach bool) ([]backendState, error) {
	problems := &problemLog{byName: map[string][]string{}}
	logger := slog.New(problems)

	entries, err := backend.ReadBackendConfig(cfg.BackendsConfigPath, logger)
	if err != nil {
		return nil, err
	}
	named := make(map[string]backend.ToolBackend)
	owners := dadl.NewCredentialOwners(credentialOwnerNames(entries, cfg.UnitsDir)...)
	loadRESTBackendsInto(named, entries, cfg.DADLDir, nil, store, owners, nil, logger, problems, nil, nil, users)
	loadSSHBackendsInto(named, entries, filepath.Dir(cfg.BackendsConfigPath), store, logger, problems, nil, nil)
	mcpAdapter := backend.NewMCPAdapterFromEntries(entries.Backends, store, logger)
	defer mcpAdapter.Close()
	left := notLoadedEntries(entries, named, mcpAdapter)

	states := make([]backendState, len(entries.Backends))
	var wg sync.WaitGroup
	for i, entry := range entries.Backends {
		state := &states[i]
		*state = backendState{
			Name:      entry.Name,
			Transport: entry.Transport,
			Loaded:    entry.Name != "" && !slices.Contains(left, entry.Name),
			Problems:  problems.of(entry.Name),
		}
		if !backend.KnownTransport(entry.Transport) {
			// The server registers such an entry and never connects it.
			state.Transport, state.Loaded = "unknown transport", false
			state.Problems = append(state.Problems, "the transport is not one of rest, http, stdio and ssh")
		}
		if entry.DADL != "" {
			state.DADL = filepath.Base(entry.DADL)
		}
		if !state.Loaded {
			continue
		}
		wg.Go(func() {
			state.Credentials = credentialUses(ctx, entry, named[entry.Name], store)
			if reach {
				state.Reached = reachBackend(ctx, entry, named[entry.Name])
			}
		})
	}
	wg.Wait()
	return states, nil
}

// credentialUses lists the credentials of a loaded backend. be is nil for an
// MCP server, whose credentials its entry names.
func credentialUses(ctx context.Context, entry backend.BackendEntry, be backend.ToolBackend, store credentials.CredentialStore) []credentialUse {
	var uses []credentialUse
	if b, ok := be.(backend.Inspectable); ok {
		for _, c := range b.CredentialStates(ctx) {
			variable, file := c.Name, backendsFile
			if variable != backend.SSHKeyFileSetting {
				variable = credentialVariable(c.Name, entry.Env)
			}
			if entry.Transport == backend.TransportREST {
				file = filepath.Base(entry.DADL)
				if variable != credentialVariable(c.Name, nil) {
					file += " (env in " + backendsFile + ")"
				}
			}
			uses = append(uses, credentialUse{Variable: variable, File: file, CredentialState: c})
		}
		return uses
	}
	if entry.APIKeyEnv != "" {
		uses = append(uses, credentialUse{
			Variable:        credentialVariable(entry.APIKeyEnv, nil),
			File:            backendsFile,
			CredentialState: dadl.StateOfCredential(ctx, store, "api_key_env", entry.APIKeyEnv),
		})
	}
	for _, key := range entry.CredentialEnv {
		value, _ := credentials.LookupKey(store, key)
		uses = append(uses, credentialUse{Variable: key, File: backendsFile, CredentialState: dadl.CredentialState{
			Name: key, Field: "credential_env", Set: value != "", Missing: value == "",
		}})
	}
	slices.SortFunc(uses, func(a, b credentialUse) int { return strings.Compare(a.Variable, b.Variable) })
	return uses
}

// reachBackend tries whether the target of a backend answers.
func reachBackend(ctx context.Context, entry backend.BackendEntry, be backend.ToolBackend) *reachState {
	var err error
	switch b := be.(type) {
	case backend.Inspectable:
		err = b.Reach(ctx)
	default:
		if entry.URL == "" {
			_, err := exec.LookPath(entry.Command)
			return &reachState{Program: true, OK: err == nil}
		}
		err = backend.ReachMCP(ctx, entry)
	}
	return &reachState{OK: err == nil, Class: backend.ErrorClass(err)}
}

// problemLog is the log handler the loaders write to during an inspection. It
// keeps the messages at level error by the entry they are about, and nothing
// else: attributes can hold paths, addresses and parts of the configuration.
type problemLog struct {
	mu     sync.Mutex
	byName map[string][]string
}

// of returns the messages about the entry name.
func (p *problemLog) of(name string) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.byName[name])
}

// Enabled implements slog.Handler.
func (p *problemLog) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelError
}

// Handle implements slog.Handler.
func (p *problemLog) Handle(_ context.Context, rec slog.Record) error {
	name := ""
	rec.Attrs(func(a slog.Attr) bool {
		if a.Key == "name" || a.Key == "backend" {
			name = a.Value.String()
			return false
		}
		return true
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	p.byName[name] = append(p.byName[name], rec.Message)
	return nil
}

// WithAttrs implements slog.Handler. The loaders attach nothing ahead.
func (p *problemLog) WithAttrs([]slog.Attr) slog.Handler { return p }

// WithGroup implements slog.Handler.
func (p *problemLog) WithGroup(string) slog.Handler { return p }
