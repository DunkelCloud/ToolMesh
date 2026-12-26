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
	"fmt"
	"log/slog"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
)

// missingCredentialsTimeout bounds the lookups with which the loader checks
// the credentials of one backend.
const missingCredentialsTimeout = 5 * time.Second

// notLoadedEntries returns, in the order of backends.yaml, the entries of
// cfg a build left out: a REST or SSH entry whose backend is not in named,
// an MCP entry the adapter mcp did not register. Each was logged with its
// reason where it was left out. An MCP backend that is registered but does
// not answer is not among them: the adapter keeps connecting it in the
// background. An entry without a name is listed by its position.
func notLoadedEntries(cfg *backend.BackendConfig, named map[string]backend.ToolBackend, mcp backend.BackendSummarizer) []string {
	registered := make(map[string]bool)
	if mcp != nil {
		for _, info := range mcp.BackendSummaries() {
			registered[info.Name] = true
		}
	}
	var out []string
	for i, entry := range cfg.Backends {
		if entry.Name == "" {
			out = append(out, fmt.Sprintf("(entry %d, no name)", i+1))
			continue
		}
		loaded := registered[entry.Name]
		if entry.Transport == backend.TransportREST || entry.Transport == backend.TransportSSH {
			_, loaded = named[entry.Name]
		}
		if !loaded {
			out = append(out, entry.Name)
		}
	}
	return out
}

// logBackendsNotLoaded writes, at startup, the line that sums up the
// entries of backends.yaml that did not load. Nothing is logged when all
// of them loaded.
func logBackendsNotLoaded(logger *slog.Logger, notLoaded []string) {
	if len(notLoaded) == 0 {
		return
	}
	logger.Error("entries of backends.yaml did not load and their tools are not served; the lines above give the reason",
		"not_loaded", len(notLoaded),
		"backends", notLoaded)
}

// The warnings of warnMissingCredentials. Without its credential a call goes
// out unauthenticated, while a session login cannot be sent at all and a
// backend that authenticates as the calling user refuses the call.
const (
	unsetWarning      = "credential not set: calls of this backend go out without it, and an API that requires it answers 401 or 403; set the variable, or ignore this if the API is used without it on purpose"
	unsetLoginWarning = "credential not set: the login of this backend fails without it, and so does every call; set the variable"
	unsetUserWarning  = "credential not set: this backend authenticates as the calling user and sends no call without it; set the variable"
)

// warnMissingCredentials logs a warning for each credential of the
// instance that the REST backend of entry reads and the credential store
// has no value for. The log would otherwise say so only per call, at INFO
// or as the error of the login.
func warnMissingCredentials(logger *slog.Logger, entry backend.BackendEntry, adapter *backend.RESTAdapter) {
	ctx, cancel := context.WithTimeout(context.Background(), missingCredentialsTimeout)
	defer cancel()
	msg := unsetCredentialWarning(adapter)
	for _, name := range adapter.MissingCredentials(ctx) {
		logger.Warn(msg,
			"name", entry.Name,
			"credential", name,
			"variable", credentialVariable(name, entry.Env))
	}
}

// unsetCredentialWarning returns the warning about a credential of a REST
// backend that is not set.
func unsetCredentialWarning(adapter *backend.RESTAdapter) string {
	switch {
	case adapter.HasSessionLogin():
		return unsetLoginWarning
	case adapter.AuthenticatesAsUser():
		return unsetUserWarning
	}
	return unsetWarning
}

// credentialVariable returns the variable the credential name is read
// from: the one the entry's env: remaps it to, CREDENTIAL_<NAME> otherwise.
// An env: line without a value leaves none to set, and the text returned
// then names that line.
func credentialVariable(name string, env map[string]string) string {
	key := credentials.CanonicalEnvKey(credentials.EnvKeyPrefix + name)
	for k, v := range env {
		if credentials.CanonicalEnvKey(k) != key {
			continue
		}
		if v == "" {
			return fmt.Sprintf("(none: the env: line %s of the entry has no value)", k)
		}
		return v
	}
	return key
}
