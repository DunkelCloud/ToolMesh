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
	"maps"
	"os"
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
	// DADL is the file name of the backend's DADL, without its directory, or
	// noDADLFile when there is no such file.
	DADL string
	// Loaded reports whether the server serves the backend with this entry.
	Loaded bool
	// Messages are what the loaders log about the entry.
	Messages []loaderMessage
	// Credentials are the credentials the backend reads.
	Credentials []credentialUse
	// Reached is nil when nobody tried to reach the target.
	Reached *reachState
}

// noDADLFile stands for the DADL of an entry that names no existing file. What
// the entry says instead may be anything, so the report does not repeat it.
const noDADLFile = "DADL file not found"

// problems returns the messages at level error, without their details, which
// can quote the configuration.
func (s backendState) problems() []string {
	var out []string
	for _, m := range s.Messages {
		if m.Level >= slog.LevelError {
			out = append(out, m.Text)
		}
	}
	return out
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
// Together with inspectEntries it is the one place that knows how to examine
// a configuration outside a running server.
func inspectBackends(ctx context.Context, cfg *config.Config, store credentials.CredentialStore, users *userCredentialSetup, reach bool) ([]backendState, error) {
	entries, err := backend.ReadBackendConfig(cfg.BackendsConfigPath, slog.New(slog.DiscardHandler))
	if err != nil {
		return nil, err
	}
	states, _, _ := inspectEntries(ctx, cfg, entries, store, users, reach)
	return states, nil
}

// inspectEntries is inspectBackends for entries that are read already. It
// also returns the REST and SSH backends, by name; the tools of an MCP server
// are not known without connecting to it. unnamed are the messages of the
// loaders that do not say which entry they are about.
func inspectEntries(ctx context.Context, cfg *config.Config, entries *backend.BackendConfig, store credentials.CredentialStore, users *userCredentialSetup, reach bool) (states []backendState, named map[string]backend.ToolBackend, unnamed []loaderMessage) {
	messages := &loaderLog{byName: map[string][]loaderMessage{}}
	logger := slog.New(messages)

	named = make(map[string]backend.ToolBackend)
	owners := dadl.NewCredentialOwners(credentialOwnerNames(entries, cfg.UnitsDir)...)
	loadRESTEntriesInto(named, entries, cfg.DADLDir, nil, nil, store, owners, nil, logger, messages, nil, nil, users)
	loadSSHBackendsInto(named, entries, filepath.Dir(cfg.BackendsConfigPath), store, logger, messages, nil, nil)
	mcpAdapter := backend.NewMCPAdapterFromEntries(entries.Backends, store, logger)
	defer mcpAdapter.Close()
	left := notLoadedEntries(entries, named, mcpAdapter)

	states = make([]backendState, len(entries.Backends))
	var wg sync.WaitGroup
	for i, entry := range entries.Backends {
		state := &states[i]
		*state = backendState{
			Name:      entry.Name,
			Transport: entry.Transport,
			Loaded:    entry.Name != "" && !slices.Contains(left, entry.Name),
			Messages:  messages.of(entry.Name),
		}
		if !backend.KnownTransport(entry.Transport) {
			// The loader refuses such an entry and says so. What stands
			// there may be anything, so the report does not repeat it.
			state.Transport = "unknown transport"
		}
		if entry.DADL != "" {
			state.DADL = noDADLFile
			if info, err := os.Stat(dadlFilePath(cfg.DADLDir, entry.DADL)); err == nil && !info.IsDir() {
				state.DADL = filepath.Base(entry.DADL)
			}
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
	return states, named, messages.of("")
}

// dadlFilePath returns the path of a DADL file that backends.yaml names. A
// relative one is below TOOLMESH_DADL_DIR.
func dadlFilePath(dadlDir, file string) string {
	if filepath.IsAbs(file) {
		return file
	}
	return filepath.Join(dadlDir, file)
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
		if entry.Transport == backend.TransportSTDIO {
			return &reachState{Program: true, OK: programFound(entry)}
		}
		err = backend.ReachMCP(ctx, entry)
	}
	return &reachState{OK: err == nil, Class: backend.ErrorClass(err)}
}

// programFound reports whether the program of a stdio backend is there. It
// does not start it.
func programFound(entry backend.BackendEntry) bool {
	_, err := exec.LookPath(entry.Command)
	return err == nil
}

// Keys the loaders log with: the entry a message is about, its reason, and
// the part of a DADL it is about.
const (
	logKeyName  = "name"
	logKeyError = "error"
	logKeyScope = "scope"
)

// loaderMessage is what a loader logs about an entry, at level warn or error.
type loaderMessage struct {
	Level slog.Level
	// Text is the message, in ToolMesh's own words.
	Text string
	// Err, File and Details are logged with it. They can hold paths,
	// addresses and parts of the configuration.
	Err     error
	File    string
	Details []slog.Attr
}

// loaderLog is the log handler the loaders write to during an inspection. It
// keeps the messages by the entry they are about.
type loaderLog struct {
	mu     sync.Mutex
	byName map[string][]loaderMessage
}

// of returns the messages about the entry name.
func (l *loaderLog) of(name string) []loaderMessage {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Clone(l.byName[name])
}

// names returns the entries there are messages about, sorted.
func (l *loaderLog) names() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return slices.Sorted(maps.Keys(l.byName))
}

// Enabled implements slog.Handler.
func (l *loaderLog) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelWarn
}

// Handle implements slog.Handler.
func (l *loaderLog) Handle(_ context.Context, rec slog.Record) error {
	name := ""
	msg := loaderMessage{Level: rec.Level, Text: rec.Message}
	rec.Attrs(func(a slog.Attr) bool {
		switch a.Key {
		case logKeyName, "backend":
			name = a.Value.String()
		case "path":
			msg.File = a.Value.String()
		case logKeyError:
			if err, ok := a.Value.Any().(error); ok {
				msg.Err = err
				return true
			}
			msg.Details = append(msg.Details, a)
		default:
			msg.Details = append(msg.Details, a)
		}
		return true
	})
	l.mu.Lock()
	defer l.mu.Unlock()
	l.byName[name] = append(l.byName[name], msg)
	return nil
}

// WithAttrs implements slog.Handler. The loaders attach nothing ahead.
func (l *loaderLog) WithAttrs([]slog.Attr) slog.Handler { return l }

// WithGroup implements slog.Handler.
func (l *loaderLog) WithGroup(string) slog.Handler { return l }
