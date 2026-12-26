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
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/redis/go-redis/v9"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/tsdef"
	"github.com/DunkelCloud/ToolMesh/internal/unit"
	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
)

// configCheck collects what is wrong with a configuration. It reads the
// files with the functions the server loads them with and goes on after an
// error, where the server stops. It writes nothing, connects to no backend
// and starts no MCP server; a credential command runs, as at a start.
type configCheck struct {
	cfg      *config.Config
	mask     secretMask
	files    []string
	findings []finding
	// secretsUnknown reports that the credential store cannot be used, and
	// with it that ToolMesh's own secrets can be missing in cfg.
	secretsUnknown bool
}

// checkConfiguration checks the configuration the environment describes.
func checkConfiguration(ctx context.Context) checkReport {
	cfg, errs, warnings := config.Check()
	c := &configCheck{cfg: cfg}
	for _, err := range errs {
		c.setting(severityError, codeSettingInvalid, err.Error())
	}
	for _, w := range warnings {
		c.setting(severityWarning, codeSettingIgnored, w)
	}

	store := c.checkCredentialStore()
	users := c.checkUserCredentials()
	tools := c.checkBackends(ctx, store, users)
	c.checkUnits(store, tools)
	ids := c.checkIdentities()
	c.checkSettings(ids)
	c.checkAuthz(tools, ids)
	c.checkCallerClasses()
	c.checkPolicies(tools)
	if v := os.Getenv(softMemoryLimitEnv); v != "" {
		if _, ok := parseSoftMemoryLimit(v); !ok {
			c.setting(severityWarning, codeSettingIgnored, softMemoryLimitEnv+" is ignored: it is no positive number of bytes")
		}
	}

	for i := range c.findings {
		c.findings[i].Message = c.mask.apply(c.findings[i].Message)
	}
	return newCheckReport(c.files, c.findings)
}

func (c *configCheck) add(s severity, file string, line int, code, msg string) {
	c.findings = append(c.findings, finding{Severity: s, File: file, Line: line, Code: code, Message: msg})
}

// setting adds a finding about the environment.
func (c *configCheck) setting(s severity, code, msg string) { c.add(s, "", 0, code, msg) }

// read reads a configuration file. A file that is not there is no error: all
// of them can be left out.
func (c *configCheck) read(path string) (data []byte, ok bool) {
	data, err := os.ReadFile(path) //nolint:gosec // operator-configured path
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, false
	case err != nil:
		c.add(severityError, path, 0, codeFileUnreadable, "the file cannot be read: "+reasonOf(err))
		return nil, false
	}
	c.files = append(c.files, path)
	return data, true
}

// reasonOf returns the reason of a file error without the path, which the
// finding has.
func reasonOf(err error) string {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return err.Error()
}

// keyName is the key of an entry that holds its name.
const keyName = "name"

// loaderContext opens the texts of loader errors and says again what the
// file and the line of a finding say.
var loaderContext = regexp.MustCompile(`^(?:(?:authz config|users config|apikeys config|parse dadl|validate dadl|parse command file|line \d+): )+`)

// problem adds an error of a loader about a file: a finding for each value
// the YAML decoder refused, or one for a broken rule.
func (c *configCheck) problem(file string, line int, code string, err error) {
	if yamlfile.FromDecoder(err) {
		for _, p := range yamlfile.Explain(err) {
			code := codeYAMLInvalid
			var unknown *yamlfile.UnknownKeyError
			if errors.As(p.Err, &unknown) {
				code = codeKeyUnknown
			}
			c.add(severityError, file, p.Line, code, p.Err.Error())
		}
		return
	}
	if line == 0 {
		line = yamlfile.LineOf(err)
	}
	c.add(severityError, file, line, code, loaderContext.ReplaceAllString(err.Error(), ""))
}

// checkCredentialStore opens the credential store as the server does. It
// returns nil when the store cannot be used.
func (c *configCheck) checkCredentialStore() credentials.CredentialStore {
	store, _, err := openCredentialStore(c.cfg)
	if err != nil {
		c.setting(severityError, codeCredentialStore, "the credential store cannot be used, and ToolMesh does not start without it: "+err.Error())
		c.secretsUnknown = true
		c.mask.hideSettings(c.cfg, nil)
		return nil
	}
	c.mask.hideSettings(c.cfg, store)
	return store
}

// checkUserCredentials opens the store for credentials of users, for reading
// only. It returns nil when the store is off or cannot be used.
func (c *configCheck) checkUserCredentials() *userCredentialSetup {
	users, err := inspectUserCredentials(c.cfg)
	if err != nil {
		c.setting(severityError, codeCredentialStore, "the store for credentials of users cannot be used: "+err.Error())
		return nil
	}
	return users
}

// checkSettings checks what the server only finds out about its settings
// while it starts.
func (c *configCheck) checkSettings(ids *identities) {
	cfg := c.cfg
	if cfg.RedisURL != "none" {
		if _, err := redis.ParseURL(cfg.RedisURL); err != nil {
			c.setting(severityWarning, codeSettingIgnored, "REDIS_URL: "+redisURLUnusable+": "+redisURLError(err).Error())
		}
	}
	for _, listener := range []struct{ what, cert, key string }{
		{certOfMainListener, cfg.TLSCert, cfg.TLSKey},
		{certOfCredentialsPage, cfg.CredentialsTLSCert, cfg.CredentialsTLSKey},
	} {
		if listener.cert == "" || listener.key == "" {
			continue
		}
		if _, err := newCertReloader(listener.what, listener.cert, listener.key, slog.New(slog.DiscardHandler)); err != nil {
			c.setting(severityError, codeSettingInvalid, err.Error())
		}
	}
	if ids.none {
		c.setting(severityWarning, codeLoginNotSet, noLoginSummary+"; "+noLoginRemedy)
	} else if cfg.IssuerIsPlaceholder() {
		c.setting(severityWarning, codeSettingDoubtful, issuerPlaceholder)
	}
}

// checkBackends checks backends.yaml, the DADL and command files it names and
// whether the credentials are set, and returns the tools it finds.
func (c *configCheck) checkBackends(ctx context.Context, store credentials.CredentialStore, users *userCredentialSetup) *knownTools {
	tools := newKnownTools()
	defs, err := tsdef.LoadDir(c.cfg.ToolsDir)
	if err != nil {
		c.add(severityError, c.cfg.ToolsDir, 0, codeSpecInvalid, err.Error())
	}
	named := map[string]backend.ToolBackend{}
	index := yamlfile.NewIndex(nil)
	var entries backend.BackendConfig

	path := c.cfg.BackendsConfigPath
	if data, ok := c.read(path); ok {
		index = yamlfile.NewIndex(data)
		problems := backend.CheckBackendConfig(data, &entries)
		for _, p := range problems {
			code := codeEntryInvalid
			if errors.Is(p.Err, backend.ErrDuplicateBackendName) {
				code = codeNameDuplicate
			}
			c.problem(path, p.Line, code, p.Err)
		}
		if len(problems) > 0 && len(entries.Backends) == 0 {
			tools.incomplete = path + unreadableFile
		}
		named = c.checkEntries(ctx, index, entries.Backends, store, users, tools)
	} else if !c.has(path) {
		c.add(severityWarning, path, 0, codeFileMissing, "the file does not exist, ToolMesh starts without backends")
	} else {
		tools.incomplete = path + unreadableFile
	}

	messages := &loaderLog{byName: map[string][]loaderMessage{}}
	comp := backend.NewCompositeBackend(named)
	comp.SetLogger(slog.New(messages))
	comp.AddNamed(echoBackendName, newEchoBackend(defs))
	tools.backends[echoBackendName] = ""
	list, err := comp.ListTools(ctx)
	if err != nil {
		tools.incomplete = "the tools of the backends cannot be listed"
	}
	tools.add(list)
	for i, entry := range entries.Backends {
		for _, m := range messages.of(entry.Name) {
			c.add(severityWarning, path, index.Line("backends", i, keyName), codeEntryDoubtful, fmt.Sprintf("backend %q: %s", entry.Name, messageText(m)))
		}
	}
	return tools
}

// has reports whether there is a finding about the file.
func (c *configCheck) has(file string) bool {
	return slices.ContainsFunc(c.findings, func(f finding) bool { return f.File == file })
}

// checkEntries checks the entries of backends.yaml with the server's loaders
// and returns the REST and SSH backends that load. Of entries with one name
// only the first is looked at; the name is an error already.
func (c *configCheck) checkEntries(ctx context.Context, index *yamlfile.Index, all []backend.BackendEntry, store credentials.CredentialStore, users *userCredentialSetup, tools *knownTools) map[string]backend.ToolBackend {
	storeUsable := store != nil
	if !storeUsable {
		store = credentials.NewEmbeddedStore()
	}
	c.mask.hideUnsetNames(index.Root(), store)

	var entries backend.BackendConfig
	positions := make([]int, 0, len(all)) // of the entries in all
	for i, entry := range all {
		switch {
		case entry.Name == "":
			c.add(severityError, c.cfg.BackendsConfigPath, index.Line("backends", i), codeBackendRefused,
				fmt.Sprintf("entry %d has no name and is not loaded; add name:", i+1))
			continue
		case entry.Name == echoBackendName:
			c.add(severityError, c.cfg.BackendsConfigPath, index.Line("backends", i, keyName), codeNameDuplicate,
				fmt.Sprintf("%q is the name of ToolMesh's own backend, which takes the place of this entry; choose another name", entry.Name))
			continue
		case slices.ContainsFunc(entries.Backends, func(e backend.BackendEntry) bool { return e.Name == entry.Name }):
			continue
		}
		entries.Backends = append(entries.Backends, entry)
		positions = append(positions, i)
	}
	states, named := inspectEntries(ctx, c.cfg, &entries, store, users, false)
	for i, state := range states {
		e := &entryCheck{
			configCheck: c,
			file:        c.cfg.BackendsConfigPath,
			index:       index,
			path:        []any{"backends", positions[i]},
			entry:       entries.Backends[i],
			state:       state,
		}
		e.recordFile()
		e.checkMessages()
		e.checkTarget()
		if storeUsable {
			e.checkCredentials(named[state.Name], store)
		}
		tools.backends[state.Name] = e.toolsUnknown()
		tools.openAccess = tools.openAccess || !state.Loaded
	}
	return named
}

// entryCheck turns what the inspection says about an entry of backends.yaml
// into findings.
type entryCheck struct {
	*configCheck
	file  string // backends.yaml
	index *yamlfile.Index
	path  []any // the entry in the index
	entry backend.BackendEntry
	state backendState

	dadl      *yamlfile.Index
	dadlFile  string
	dadlTried bool
}

// recordFile adds the DADL or the command file of the entry to the files that
// were read.
func (e *entryCheck) recordFile() {
	path := ""
	switch e.entry.Transport {
	case backend.TransportREST:
		_, path = e.dadlIndex()
	case backend.TransportSSH:
		if e.entry.Commands != "" {
			path = resolvePath(filepath.Dir(e.file), e.entry.Commands)
		}
	}
	if _, err := os.Stat(path); err == nil && !slices.Contains(e.files, path) {
		e.files = append(e.files, path)
	}
}

// line returns the line of the entry, or of a key in it.
func (e *entryCheck) line(keys ...any) int {
	return e.index.Line(append(slices.Clone(e.path), keys...)...)
}

// add adds a finding about the entry.
func (e *entryCheck) add(s severity, line int, code, msg string) {
	e.configCheck.add(s, e.file, line, code, fmt.Sprintf("backend %q: %s", e.entry.Name, msg))
}

// toolsUnknown says why the tools of the backend are not known, "" when they
// are.
func (e *entryCheck) toolsUnknown() string {
	switch {
	case !e.state.Loaded:
		return "the backend does not load"
	case e.entry.Transport != backend.TransportREST && e.entry.Transport != backend.TransportSSH:
		return "the tools of an MCP server are known only once ToolMesh is connected to it"
	}
	return ""
}

// checkMessages turns what the loaders logged into findings.
func (e *entryCheck) checkMessages() {
	for _, m := range e.state.Messages {
		switch m.Text {
		case unsetWarning, unsetLoginWarning, unsetUserWarning:
			continue // see checkCredentials, which knows where the name stands
		case baseURLNotValidated:
			continue // the default, not a setting of the entry
		}
		if m.Level < slog.LevelError {
			if line := yamlfile.LineOf(errors.New(m.Text)); line > 0 {
				// Only the notes about a DADL name a line of it.
				_, file := e.dadlIndex()
				code := codeEntryDoubtful
				if dadl.IsUnknownKeyWarning(m.Text) {
					code = codeKeyUnknown
				}
				e.configCheck.add(severityWarning, file, line, code, m.Text)
				continue
			}
			code := codeEntryDoubtful
			if strings.Contains(m.Text, "does not match any tool") {
				code = codeToolUnknown // in include_tools or expose_tools
			}
			e.add(severityWarning, e.lineOf(m), code, messageText(m))
			continue
		}
		e.checkRefusal(m)
	}
}

// checkRefusal adds what a loader logs as an error: the backend is not
// loaded, or a part of it does not work.
func (e *entryCheck) checkRefusal(m loaderMessage) {
	var scope *dadl.ScopeError
	var command *commandFileError
	switch {
	case m.File != "":
		index, _ := e.dadlIndex()
		e.specProblem(m.File, index, m.Err)
	case errors.As(m.Err, &command):
		data, _ := os.ReadFile(command.path) //nolint:gosec // path from the operator's backends.yaml; an error is in command.err
		e.specProblem(command.path, yamlfile.NewIndex(data), command.err)
	case errors.As(m.Err, &scope):
		for _, v := range scope.Violations {
			one := &dadl.ScopeError{Backend: scope.Backend, Violations: []dadl.ScopeViolation{v}}
			e.add(severityError, e.line("dadl"), codeBackendRefused,
				"not loaded: it "+strings.TrimPrefix(one.Error(), fmt.Sprintf("backend %q ", scope.Backend)))
		}
	case !backend.KnownTransport(e.entry.Transport):
		// What stands there may be anything, so it is not repeated.
		e.add(severityError, e.line("transport"), codeBackendRefused, m.Text+"; set transport: to rest, http, stdio or ssh")
	case e.state.Loaded:
		e.add(severityError, e.lineOf(m), codeEntryInvalid, messageText(m))
	default:
		e.add(severityError, e.lineOf(m), codeBackendRefused, messageText(m))
	}
}

// specProblem adds the reason a DADL or a command file cannot be used, at
// the line of the tool it names when it names no line.
func (e *entryCheck) specProblem(file string, index *yamlfile.Index, err error) {
	if errors.Is(err, os.ErrNotExist) {
		key := "dadl"
		if e.entry.Transport == backend.TransportSSH {
			key = "commands"
		}
		e.add(severityError, e.line(key), codeBackendRefused, "not loaded: the file "+file+" does not exist")
		return
	}
	line := yamlfile.LineOf(err)
	if m := toolInText.FindStringSubmatch(err.Error()); m != nil && line == 0 {
		line = index.Line("backend", "tools", m[1])
	}
	e.problem(file, line, codeSpecInvalid, err)
}

// toolInText finds the tool an error about a DADL or a command file names.
var toolInText = regexp.MustCompile(`\b(?:tool|command) "([^"]+)"`)

// dadlIndex returns the index of the entry's DADL and its path.
func (e *entryCheck) dadlIndex() (index *yamlfile.Index, file string) {
	if !e.dadlTried {
		e.dadlTried = true
		e.dadlFile = e.entry.DADL
		if e.dadlFile != "" && !filepath.IsAbs(e.dadlFile) {
			e.dadlFile = filepath.Join(e.cfg.DADLDir, e.dadlFile)
		}
		data, err := os.ReadFile(e.dadlFile) //nolint:gosec // path from the operator's backends.yaml
		if err != nil {
			data = nil // the loader says so
		}
		e.dadl = yamlfile.NewIndex(data)
	}
	return e.dadl, e.dadlFile
}

// lineOf returns the line of the setting a message is about: the key of the
// entry it names first, and the tool in it when it is about one.
func (e *entryCheck) lineOf(m loaderMessage) int {
	text := messageText(m)
	first, found := len(text), []any(nil)
	look := func(keys []string, path ...any) {
		for _, key := range keys {
			if key == keyName {
				continue // in every message
			}
			at := regexp.MustCompile(`\b` + regexp.QuoteMeta(key) + `\b`).FindStringIndex(text)
			if len(at) > 0 && at[0] < first {
				first, found = at[0], append(slices.Clone(path), key)
			}
		}
	}
	look(e.index.Keys(e.path...))
	look(e.index.Keys(append(slices.Clone(e.path), "options")...), "options")
	if found == nil {
		return e.line()
	}
	for _, d := range m.Details {
		if d.Key != "tool" {
			continue
		}
		named := func(v string) bool { return v == d.Value.String() }
		if line := e.index.LineOfValue(named, append(slices.Clone(e.path), found...)...); line > 0 {
			return line
		}
	}
	return e.line(found...)
}

// messageText returns a message with what was logged next to it.
func messageText(m loaderMessage) string {
	var b strings.Builder
	b.WriteString(m.Text)
	for i, d := range m.Details {
		b.WriteString(map[bool]string{true: " (", false: ", "}[i == 0])
		fmt.Fprintf(&b, "%s %q", d.Key, d.Value.String())
	}
	if len(m.Details) > 0 {
		b.WriteByte(')')
	}
	if m.Err != nil {
		b.WriteString(": " + m.Err.Error())
	}
	return b.String()
}

// checkTarget checks that the entry of an MCP server says what to connect to
// and what of it is left open here.
func (e *entryCheck) checkTarget() {
	if !e.state.Loaded || e.entry.Transport == backend.TransportREST || e.entry.Transport == backend.TransportSSH {
		return
	}
	if err := backend.CheckMCPTarget(e.entry); err != nil {
		e.add(severityError, e.line("transport"), codeEntryInvalid, err.Error())
	}
	for key, names := range map[string][]string{"include_tools": e.entry.IncludeTools, "expose_tools": e.entry.ExposeTools} {
		if len(names) > 0 {
			e.add(severityInfo, e.line(key), codeNotChecked, "the names under "+key+" are not checked: "+e.toolsUnknown())
		}
	}
}

// checkCredentials reports the credentials that are not set. The name is not
// repeated, see hideUnsetNames; the finding has its place.
func (e *entryCheck) checkCredentials(be backend.ToolBackend, store credentials.CredentialStore) {
	spec, specFile := (*yamlfile.Index)(nil), ""
	if e.entry.Transport == backend.TransportREST {
		spec, specFile = e.dadlIndex()
		e.mask.hideUnsetNames(spec.Root(), e.storeOf(store))
	}
	for _, use := range e.state.Credentials {
		if use.PerUser || use.Set || use.Missing && use.Optional {
			continue
		}
		names := func(v string) bool {
			return strings.EqualFold(strings.TrimPrefix(v, credentialRefPrefix), use.Name)
		}
		file, line := e.file, e.index.LineOfValue(names, e.path...)
		if line == 0 {
			line = e.line()
		}
		if at := 0; spec != nil {
			if at = spec.LineOfValue(names, "backend", "auth"); at > 0 {
				file, line = specFile, at
			}
		}
		code, text := codeCredentialNotSet, "credential not set: calls of this backend fail without it"
		rest, isREST := be.(*backend.RESTAdapter)
		switch {
		case !use.Missing:
			code, text = codeCredentialStore, "the credential store does not say whether the credential is set"
		case use.Name == backend.SSHKeyFileSetting:
			text = "the key file cannot be read, and calls of this backend fail without it"
		case isREST:
			text = unsetCredentialWarning(rest)
		case be == nil:
			text = "credential not set: ToolMesh does not connect to this MCP server without it"
		}
		e.configCheck.add(severityWarning, file, line, code, fmt.Sprintf("backend %q: %s (%s)", e.entry.Name, text, shownCredential(use)))
	}
}

// storeOf returns the store as the entry sees it.
func (e *entryCheck) storeOf(store credentials.CredentialStore) credentials.CredentialStore {
	if len(e.entry.Env) == 0 {
		return store
	}
	return credentials.NewRemappingStore(store, e.entry.Env)
}

// checkUnits checks the unit.yaml of every unit. The script and the backends
// of a unit are left out: ToolMesh knows its tools only after it connected
// the backends and ran the script.
func (c *configCheck) checkUnits(store credentials.CredentialStore, tools *knownTools) {
	dirs, err := unit.ScanDir(c.cfg.UnitsDir)
	if err != nil {
		c.add(severityError, c.cfg.UnitsDir, 0, codeFileUnreadable, "the units cannot be listed: "+reasonOf(err))
		return
	}
	for _, dir := range dirs {
		tools.openAccess = true
		file := unit.ConfigFile(dir)
		data, ok := c.read(file)
		if !ok {
			continue
		}
		index := yamlfile.NewIndex(data)
		c.mask.hideUnsetNames(index.Root(), store)
		name := filepath.Base(dir)
		if names := unit.EntryNames(dir); len(names) > 0 && names[0] != "" {
			name = names[0]
		}
		def, err := unit.ReadConfig(dir)
		switch _, taken := tools.backends[name]; {
		case err != nil:
			c.problem(file, 0, codeBackendRefused, withoutPath(err, file))
		case taken:
			c.add(severityError, file, index.Line("unit"), codeNameDuplicate, fmt.Sprintf("the unit is not loaded: another backend or unit has the name %q", name))
			continue
		default:
			c.ignoredKeys(file, data, def)
			c.add(severityInfo, file, 0, codeNotChecked, fmt.Sprintf("the backends and the script of the unit %q are not checked: loading them connects the backends and runs the script", name))
		}
		tools.backends[name] = "the tools of a unit are known only once its script has run"
	}
}

// withoutPath returns err without the path of the file it is about in front.
func withoutPath(err error, file string) error {
	text := err.Error()
	for _, prefix := range []string{"parse " + file + ": ", file + ": "} {
		if rest, ok := strings.CutPrefix(text, prefix); ok && !yamlfile.FromDecoder(err) {
			return errors.New(rest)
		}
	}
	return err
}
