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

package unit

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"gopkg.in/yaml.v3"
)

// transport identifiers accepted in unit.yaml backends entries. Kept as
// constants so the dispatch switch in LoadUnit stays grep-friendly.
const (
	transportMCPStdio = "stdio"
	transportMCPHTTP  = "http"
	transportREST     = "rest"
)

// LoadResult bundles a fully-initialized unit Backend with the MCPAdapter
// that holds its private sub-backend sessions. The caller is responsible
// for invoking adapter.Close() during shutdown. The blob store and other
// resources owned by REST sub-backends are not tracked here — they are
// reclaimed by the garbage collector when the unit Backend is dropped.
type LoadResult struct {
	Backend *Backend
	Adapter *backend.MCPAdapter
}

// ScanDir returns the absolute paths of every unit directory that is a
// direct child of unitsDir and contains a unit.yaml. The scan is
// deliberately NOT recursive: a unit must be present at
// <unitsDir>/<name>/unit.yaml to be activated. Anything deeper — for
// example shipped examples in <unitsDir>/examples/<name>/ — is ignored,
// so users opt in to running a unit by copying or linking it into the
// top level. This mirrors the project's policy of never auto-enabling
// security-relevant defaults.
//
// Returns (nil, nil) when unitsDir does not exist so an absent units
// directory is not a hard error at startup.
func ScanDir(unitsDir string) ([]string, error) {
	entries, err := os.ReadDir(unitsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("scan units dir %s: %w", unitsDir, err)
	}
	var out []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dir := filepath.Join(unitsDir, entry.Name())
		if _, err := os.Stat(filepath.Join(dir, configFileName)); err != nil {
			continue
		}
		out = append(out, dir)
	}
	return out, nil
}

// EntryNames returns the names of the unit in dir and of its sub-backend
// entries: the unit's part in the division of the credential names among
// all configured entries (dadl.CredentialOwners). A unit.yaml that cannot
// be read contributes no names.
func EntryNames(dir string) []string {
	data, err := os.ReadFile(filepath.Join(dir, configFileName)) //nolint:gosec // path from trusted config
	if err != nil {
		return nil
	}
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil
	}
	names := []string{cfg.Unit}
	for _, e := range cfg.Backends {
		names = append(names, e.Name)
	}
	return names
}

// LoadUnit parses one unit directory and returns a ready-to-register
// Backend along with the MCPAdapter that owns its private MCP sessions.
// REST sub-backends are wired in-place against blobStore; pass nil for
// units that do not declare any REST sub-backend (an absent blob store
// downgrades REST entries to a logged error rather than a panic).
//
// MCP sub-backend sessions are connected synchronously so describe() can
// observe fully-discovered tool lists. Failures on individual sub-backends
// do not abort the unit — the MCPAdapter logs and skips them, matching the
// global startup semantics — but a hard parse or wiring failure on a REST
// entry aborts the unit so a half-wired sandbox is never exposed.
//
// owners divides the credential names among all configured entries; the
// REST sub-backends are bound with it (nil: they own no names).
//
// dadlDir is the global DADL directory (TOOLMESH_DADL_DIR). A REST
// sub-backend whose dadl path is not bundled next to unit.yaml is resolved
// against it, matching config/backends.yaml. Pass "" to disable that fallback
// (e.g. in tests with only bundled DADLs).
func LoadUnit(ctx context.Context, dir, dadlDir string, creds credentials.CredentialStore, owners *dadl.CredentialOwners, blobStore *blob.Store, logger *slog.Logger) (*LoadResult, error) {
	if logger == nil {
		logger = slog.Default()
	}
	cfg, implPath, source, err := readUnit(dir)
	if err != nil {
		return nil, err
	}

	// Build the MCPAdapter for this unit. We connect synchronously here so
	// describe() can read the discovered tool lists. NewMCPAdapterFromEntries
	// already filters non-MCP transports, so passing the full backend list
	// is safe — REST entries fall through to the dedicated branch below.
	adapter := backend.NewMCPAdapterFromEntries(cfg.Backends, creds, logger)
	if err := adapter.Connect(ctx); err != nil {
		return nil, fmt.Errorf("connect sub-backends for %s: %w", cfg.Unit, err)
	}

	subBackends := make(map[string]backend.ToolBackend, len(cfg.Backends))
	for _, e := range cfg.Backends {
		if e.Name == "" {
			continue
		}
		switch e.Transport {
		case transportMCPStdio, transportMCPHTTP:
			subBackends[e.Name] = &mcpSubBackend{adapter: adapter, subName: e.Name, blobs: blobStore}
		case transportREST:
			rest, err := loadRESTSubBackend(dir, dadlDir, e, creds, owners, blobStore, logger)
			if err != nil {
				adapter.Close()
				return nil, fmt.Errorf("unit %s: sub-backend %q: %w", cfg.Unit, e.Name, err)
			}
			subBackends[e.Name] = rest
		default:
			adapter.Close()
			return nil, fmt.Errorf("unit %s: sub-backend %q: unknown transport %q", cfg.Unit, e.Name, e.Transport)
		}
	}

	b := New(cfg.Unit, source, implPath, subBackends, cfg.Expose, logger)
	b.blobs = blobStore
	if err := b.Init(ctx); err != nil {
		adapter.Close()
		return nil, err
	}
	return &LoadResult{Backend: b, Adapter: adapter}, nil
}

// ConfigFile returns the path of the unit.yaml of the unit in dir.
func ConfigFile(dir string) string { return filepath.Join(dir, configFileName) }

// ReadConfig reads the unit in dir as LoadUnit does and stops where LoadUnit
// connects the unit's backends and runs its script. The error is the one for
// which LoadUnit refuses the unit.
func ReadConfig(dir string) (*Config, error) {
	cfg, _, _, err := readUnit(dir)
	return cfg, err
}

// readUnit reads and checks the unit.yaml in dir and reads the script it
// names. It connects nothing and runs nothing.
func readUnit(dir string) (_ *Config, implPath, script string, err error) {
	refuse := func(format string, args ...any) (*Config, string, string, error) {
		return nil, "", "", fmt.Errorf(format, args...)
	}
	cfgPath := ConfigFile(dir)
	data, err := os.ReadFile(cfgPath) //nolint:gosec // path from trusted config
	if err != nil {
		return refuse("read %s: %w", cfgPath, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return refuse("parse %s: %w", cfgPath, err)
	}
	// A user_credentials key without a name under it decodes to nothing;
	// refuse it here, so that it is not mistaken for no key at all.
	if err := backend.CheckUserCredentialsYAML(data); err != nil {
		return refuse("%s: %w", cfgPath, err)
	}
	// Two backends with one name would replace each other below without a
	// trace, and a restriction written in the earlier one would read as in
	// force while it is not; refused before any of them is connected, as
	// in backends.yaml.
	if err := backend.CheckBackendNames(data); err != nil {
		return refuse("%s: %w", cfgPath, err)
	}
	if cfg.Unit == "" {
		return refuse("%s: unit name is required", cfgPath)
	}
	// The unit name is the prefix of the unit's tool names, and the
	// collision checks against the other backends compare it as written:
	// "items " would be registered beside a backend "items". Refused, as a
	// backend name with white space around it is.
	if strings.TrimSpace(cfg.Unit) != cfg.Unit {
		return refuse("%s: line %d: unit %w: %q; remove them (tool names should not contain them)",
			cfgPath, unitNameLine(data), backend.ErrBackendNameSpaces, cfg.Unit)
	}
	if cfg.Implementation == "" {
		return refuse("%s: implementation path is required", cfgPath)
	}

	implPath = cfg.Implementation
	if !filepath.IsAbs(implPath) {
		implPath = filepath.Join(dir, implPath)
	}
	source, err := os.ReadFile(implPath) //nolint:gosec // path under unit directory
	if err != nil {
		return refuse("read %s: %w", implPath, err)
	}
	return &cfg, implPath, string(source), nil
}

// unitNameLine returns the line of the unit name in the unit.yaml data, for
// messages, or 0 when the data cannot be read.
func unitNameLine(data []byte) int {
	var doc struct {
		Unit yaml.Node `yaml:"unit"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return 0
	}
	return doc.Unit.Line
}

// loadRESTSubBackend parses the DADL file referenced by the unit entry
// and constructs a RESTAdapter ready for use as a sub-backend. The DADL
// path is resolved by resolveSubBackendDADL: a unit may bundle its DADL
// self-contained next to unit.yaml, or reference a shared one in the global
// DADL directory by bare name, the same way config/backends.yaml entries do.
//
// SSRF (allow_private_url) and TLS (tls_skip_verify) options carry the
// same defaults as global REST backends; per-tenant credential aliasing
// via env: works the same way.
func loadRESTSubBackend(
	unitDir, dadlDir string,
	entry backend.BackendEntry,
	creds credentials.CredentialStore,
	owners *dadl.CredentialOwners,
	blobStore *blob.Store,
	logger *slog.Logger,
) (backend.ToolBackend, error) {
	if entry.DADL == "" {
		return nil, fmt.Errorf("transport=rest requires a dadl path")
	}
	// Refused, not ignored: the backend would otherwise run with one
	// credential for all callers where the unit asks for one per user.
	if len(entry.UserCredentials) > 0 {
		return nil, fmt.Errorf("user_credentials is not supported for the backends of a unit")
	}
	dadlPath := resolveSubBackendDADL(unitDir, dadlDir, entry.DADL)
	spec, err := dadl.Parse(dadlPath)
	if err != nil {
		return nil, fmt.Errorf("parse %s: %w", dadlPath, err)
	}
	// Surface keys the runtime ignored (DADL spec §15.3 warn-and-ignore)
	for _, w := range spec.Warnings {
		logger.Warn(w, "dadl", dadlPath)
	}
	backend.WarnPlainHTTPBase(logger, entry, spec)
	if entry.URL != "" {
		spec.Backend.BaseURL = entry.URL
	}
	if err := dadl.SetSigV4Region(spec, entry.Options[dadl.OptionSigV4Region]); err != nil {
		return nil, fmt.Errorf("backend %s: %w", entry.Name, err)
	}
	// Force the in-spec backend name to match the unit-local entry name so
	// the RESTAdapter's tool descriptors line up with what the sandbox
	// binds under api.<entry.Name>.
	if entry.Name != "" && entry.Name != spec.Backend.Name {
		spec.Backend.Name = entry.Name
	}

	backendCreds := creds
	if len(entry.Env) > 0 {
		backendCreds = credentials.NewRemappingStore(creds, entry.Env)
	}

	allowPrivate := true
	if entry.AllowPrivateURL != nil {
		allowPrivate = *entry.AllowPrivateURL
	}
	// Caller file_url fetches fail closed by default, independent of the
	// admin-trusted base_url policy above.
	allowPrivateFile := false
	if entry.AllowPrivateFileURL != nil {
		allowPrivateFile = *entry.AllowPrivateFileURL
	}

	rest, err := backend.NewRESTAdapter(spec, backendCreds, logger, backend.RESTAdapterOptions{
		AllowPrivateURL:     allowPrivate,
		AllowPrivateFileURL: allowPrivateFile,
		FileURLAllowedHosts: entry.FileURLAllowedHosts,
		TLSSkipVerify:       entry.TLSSkipVerify,
		ExposeTools:         entry.ExposeTools,
		Hint:                entry.Hint,
		HintRequiredFor:     entry.HintRequiredFor,
		// The sub-backend is bound like a backends.yaml entry: its
		// unit.yaml entry name sets the credential namespace.
		Scope: &backend.BackendScope{
			EntryName:    entry.Name,
			Credentials:  entry.Credentials,
			Env:          entry.Env,
			AllowedHosts: entry.AllowedHosts,
			Owners:       owners,
		},
	})
	if err != nil {
		return nil, fmt.Errorf("build REST adapter: %w", err)
	}
	// A sub-backend is a private dependency of the unit: the unit call itself
	// is authorized and gated, and the unit script may call every tool of
	// this sub-backend directly. Composites of the sub-backend reach no tool
	// beyond that set, so their child calls need no separate check. The
	// adapter refuses child calls without a guard, hence the explicit one.
	rest.SetChildGuard(backend.AllowAllChildGuard{})
	if blobStore != nil {
		rest.SetBlobStore(blobStore)
	}
	if ttlStr, ok := entry.Options["blob_ttl"]; ok {
		if d, perr := time.ParseDuration(ttlStr); perr == nil {
			rest.SetBlobTTL(d)
		} else {
			logger.Warn("unit REST sub-backend: invalid blob_ttl, using default", "backend", entry.Name, "value", ttlStr)
		}
	}
	if timeoutStr, ok := entry.Options["timeout"]; ok {
		if d, perr := time.ParseDuration(timeoutStr); perr == nil {
			rest.SetHTTPTimeout(d)
		} else {
			logger.Warn("unit REST sub-backend: invalid timeout, using default", "backend", entry.Name, "value", timeoutStr)
		}
	}
	if timeoutStr, ok := entry.Options["streaming_timeout"]; ok {
		if d, perr := time.ParseDuration(timeoutStr); perr == nil {
			rest.SetStreamingHTTPTimeout(d)
		} else {
			logger.Warn("unit REST sub-backend: invalid streaming_timeout, using default", "backend", entry.Name, "value", timeoutStr)
		}
	}
	if sizeStr, ok := entry.Options[backend.OptionMaxResponseSize]; ok {
		if limit, perr := rest.SetMaxResponseSize(sizeStr); perr != nil {
			logger.Warn("unit REST sub-backend: invalid max_response_size, using default", "backend", entry.Name, "value", sizeStr, "default", dadl.FormatByteSize(limit), "error", perr)
		}
	}
	return rest, nil
}

// resolveSubBackendDADL locates a unit sub-backend's DADL file. An absolute
// path is used verbatim. A relative path is resolved first against the unit's
// own directory, so a unit that bundles its DADL next to unit.yaml keeps
// working; if no such file exists there it falls back to the global DADL
// directory, matching the config/backends.yaml convention where a bare
// filename refers to TOOLMESH_DADL_DIR. When neither a bundled file nor a
// global directory is available the unit-local path is returned, so the
// subsequent parse error names the location the author most likely intended.
func resolveSubBackendDADL(unitDir, dadlDir, dadlRef string) string {
	if filepath.IsAbs(dadlRef) {
		return dadlRef
	}
	local := filepath.Join(unitDir, dadlRef)
	if _, err := os.Stat(local); err == nil {
		return local
	}
	if dadlDir != "" {
		return filepath.Join(dadlDir, dadlRef)
	}
	return local
}
