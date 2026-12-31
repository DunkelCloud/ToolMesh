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
	"cmp"
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"maps"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/redis/go-redis/v9"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/mcp"
	"github.com/DunkelCloud/ToolMesh/internal/tsdef"
	"github.com/DunkelCloud/ToolMesh/internal/unit"
	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
	"gopkg.in/yaml.v3"
)

// configCheck collects what is wrong with a configuration. It reads the
// files with the functions the server loads them with and goes on after an
// error, where the server stops. It writes nothing, connects to no backend
// and starts no MCP server; a credential command runs, as at a start.
type configCheck struct {
	cfg *config.Config
	checkInput
	// secrets are the secrets ToolMesh knows and the parts of addresses that
	// can hold one, for all of the report.
	secrets secretMask
	// misplaced is what in the files may be a secret in the wrong place, for
	// the messages that quote a file. Those about a name that does not exist
	// have to say it.
	misplaced secretMask
	files     []string
	findings  []finding
	store     credentials.CredentialStore
	// secretsUnknown reports that the credential store cannot be used, and
	// with it that ToolMesh's own secrets can be missing in cfg.
	secretsUnknown bool
	// usersUnknown reports that the store for credentials of users cannot be
	// used.
	usersUnknown bool
	// entries are the entries of backends.yaml that were looked at.
	entries []*entryCheck
	// notReloaded holds the files a running server refuses to put in force,
	// although it starts with them.
	notReloaded map[string]bool
}

// checkInput is what a check can use other than the server does.
type checkInput struct {
	// instead holds contents that are checked in the place of files, by path.
	// The files do not have to exist.
	instead map[string][]byte
	// openStore opens the credential store, openCredentialStore when it is
	// nil.
	openStore func(*config.Config) (credentials.CredentialStore, error)
}

// checkConfiguration checks the configuration the environment describes.
func checkConfiguration(ctx context.Context) checkReport {
	_, rep := checkConfigurationWith(ctx, checkInput{})
	return rep
}

// checkConfigurationWith is checkConfiguration with another input. It also
// returns what the report was made from.
func checkConfigurationWith(ctx context.Context, in checkInput) (*configCheck, checkReport) {
	cfg, errs, warnings := config.Check()
	c := &configCheck{
		cfg: cfg, checkInput: in, notReloaded: map[string]bool{},
		secrets: secretMask{known: map[string]bool{}}, misplaced: secretMask{known: map[string]bool{}},
	}
	for _, err := range errs {
		c.setting(severityError, codeSettingInvalid, err.Error())
	}
	for _, w := range warnings {
		c.setting(severityWarning, codeSettingIgnored, w)
	}

	c.checkCredentialStore()
	users := c.checkUserCredentials()
	tools, named, defs := c.checkBackends(ctx, users)
	c.checkUnits(tools)
	c.checkTools(ctx, tools, named, defs)
	ids := c.checkIdentities()
	c.checkSettings(ids, users)
	c.checkAuthz(tools, ids)
	c.checkCallerClasses()
	c.checkPolicies(tools)
	c.checkGuidance()
	if v := os.Getenv(softMemoryLimitEnv); v != "" {
		if _, ok := parseSoftMemoryLimit(v); !ok {
			c.setting(severityWarning, codeSettingIgnored, softMemoryLimitEnv+" is ignored: it is no positive number of bytes")
		}
	}

	c.hideSecrets(tools, ids)
	return c, newCheckReport(c.files, c.findings)
}

// hideSecrets takes out of the findings and the paths what may be a secret.
func (c *configCheck) hideSecrets(tools *knownTools, ids *identities) {
	for _, list := range []iter.Seq[string]{
		maps.Keys(tools.backends), maps.Keys(tools.access),
		maps.Keys(ids.users), maps.Keys(ids.roles), maps.Keys(ids.plans), maps.Keys(ids.companies),
	} {
		for name := range list {
			c.keepName(name)
		}
	}
	for i := range c.findings {
		f := &c.findings[i]
		f.Message = c.secrets.apply(f.Message)
		if f.File == "" {
			// The values of the settings it names.
			values := secretMask{known: c.secrets.known}
			for _, setting := range settingInMessage.FindAllString(f.Message, -1) {
				values.hideMisplaced(os.Getenv(setting))
			}
			f.Message = values.apply(f.Message)
		} else if !f.named {
			f.Message = c.misplaced.apply(f.Message)
		}
		f.File = c.secrets.applyToPath(f.File)
	}
	for i := range c.files {
		c.files[i] = c.secrets.applyToPath(c.files[i])
	}
}

// settingInMessage finds the names of settings in the environment.
var settingInMessage = regexp.MustCompile(`\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b`)

// keepName keeps a name in the messages that a secret can be a part of. The
// report names it anyway.
func (c *configCheck) keepName(name string) {
	c.secrets.known[name] = true
	c.misplaced.known[name] = true
}

func (c *configCheck) add(s severity, file string, line int, code, msg string) {
	c.findings = append(c.findings, finding{Severity: s, File: file, Line: line, Code: code, Message: msg})
}

// addNamed adds a finding about a name in a file.
func (c *configCheck) addNamed(s severity, file string, line int, code, msg string) {
	c.findings = append(c.findings, finding{Severity: s, File: file, Line: line, Code: code, Message: msg, named: true})
}

// setting adds a finding about the environment.
func (c *configCheck) setting(s severity, code, msg string) { c.add(s, "", 0, code, msg) }

// read reads a configuration file. A file that is not there is no error: all
// of them can be left out.
func (c *configCheck) read(path string) (data []byte, ok bool) {
	if data, ok := c.instead[path]; ok {
		c.addDocument(path, data)
		return data, true
	}
	data, err := os.ReadFile(path) //nolint:gosec // operator-configured path
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, false
	case err != nil:
		c.add(severityError, path, 0, codeFileUnreadable, "the file cannot be read: "+reasonOf(err))
		return nil, false
	}
	c.addDocument(path, data)
	return data, true
}

// addDocument adds a YAML file that was read to the report. What in it may
// be a secret goes into the masks.
func (c *configCheck) addDocument(path string, data []byte) {
	if slices.Contains(c.files, path) {
		return
	}
	c.files = append(c.files, path)
	index := yamlfile.NewIndex(data)
	for _, keys := range [][]any{{keyBackend, "tools"}, {keyBackend, "composites"}, {"commands"}, {"kits"}} {
		for _, name := range index.Keys(keys...) {
			c.keepName(name)
		}
	}
	walkScalars(index.Root(), func(text string) {
		name := strings.TrimPrefix(text, "credential:")
		if v, _ := credentials.LookupKey(c.store, credentials.EnvKeyPrefix+credentials.CanonicalEnvKey(name)); v != "" {
			c.keepName(name) // of a credential that is set
		}
		c.secrets.hideAddress(text)
		c.misplaced.hideMisplaced(text)
		if m := hostOrFile.FindStringSubmatch(text); m != nil {
			c.misplaced.known[cmp.Or(m[1], m[2])] = true
		}
	})
	// The variables that take the place of a CREDENTIAL_ one.
	var file struct {
		Backends []struct{ Env map[string]string }
	}
	_ = yaml.Unmarshal(data, &file) // what is wrong with it is a finding of the loader
	for _, entry := range file.Backends {
		for _, variable := range entry.Env {
			value, _ := credentials.LookupKey(c.store, variable)
			c.secrets.hide(value)
		}
	}
	if line := yamlfile.SecondDocument(data); line > 0 {
		c.add(severityWarning, path, line, codeEntryDoubtful, "a second YAML document begins here; ToolMesh reads the first one and ignores the rest of the file")
	}
}

// hostOrFile finds the host of an address and the name of a DADL or a command
// file, which stay in the messages however they read.
var hostOrFile = regexp.MustCompile(`^https?://(?:[^/?#]*@)?([\w-]+(?:\.[\w-]+)+)|([^/\\\s]+\.(?:dadl|ya?ml))$`)

// reasonOf returns the reason of a file error without the path, which the
// finding has.
func reasonOf(err error) string {
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return err.Error()
}

const (
	// keyName is the key of an entry that holds its name.
	keyName = "name"
	// keyBackend is the key of a DADL that holds the backend.
	keyBackend = "backend"
)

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

// checkCredentialStore opens the credential store as the server does. When
// that fails, the environment takes its place for the rest of the check.
func (c *configCheck) checkCredentialStore() {
	open := c.openStore
	if open == nil {
		open = func(cfg *config.Config) (credentials.CredentialStore, error) {
			store, _, err := openCredentialStore(cfg)
			return store, err
		}
	}
	store, err := open(c.cfg)
	if err != nil {
		c.setting(severityError, codeCredentialStore, "the credential store cannot be used, and ToolMesh does not start without it (CREDENTIAL_STORE, TOOLMESH_CREDENTIAL_COMMAND): "+err.Error())
		c.secretsUnknown = true
		c.store = credentials.NewEmbeddedStore()
	} else {
		c.store = store
	}
	c.secrets.hideSettings(c.cfg, c.store)
}

// checkUserCredentials opens the store for credentials of users, for reading
// only. It returns nil when the store is off or cannot be used.
func (c *configCheck) checkUserCredentials() *userCredentialSetup {
	users, err := inspectUserCredentials(c.cfg)
	if err != nil {
		c.setting(severityError, codeCredentialStore, "the store for credentials of users cannot be used: "+err.Error())
		c.usersUnknown = true
		return nil
	}
	if users != nil && c.cfg.UserCredentialsKeyNext == "" {
		messages := &loaderLog{byName: map[string][]loaderMessage{}}
		warnUnreadableValues(users.store.KeyState(), slog.New(messages))
		for _, m := range messages.of("") {
			c.setting(severityWarning, codeSettingDoubtful, messageText(m))
		}
	}
	return users
}

// quotedText matches a text in quotes.
var quotedText = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// portNumber reports whether a listener can have the port.
func portNumber(port string) bool {
	_, err := strconv.ParseUint(port, 10, 16)
	return err == nil
}

// checkCertificate loads the certificate of a listener as the server does.
// setting is what the names of its two settings begin with. A path is not
// repeated: the key itself may stand there.
func (c *configCheck) checkCertificate(what, setting, cert, key string) {
	if cert == "" || key == "" {
		return
	}
	_, err := newCertReloader(what, cert, key, slog.New(slog.DiscardHandler))
	var pathErr *os.PathError
	switch {
	case err == nil:
	case errors.As(err, &pathErr):
		setting += map[bool]string{true: "_CERT", false: "_KEY"}[pathErr.Path == cert]
		c.setting(severityError, codeSettingInvalid, setting+": the file cannot be read: "+reasonOf(err))
	default:
		c.setting(severityError, codeSettingInvalid, setting+"_CERT, "+setting+"_KEY: "+err.Error())
	}
}

// checkSettings checks what the server only finds out about its settings
// while it starts.
func (c *configCheck) checkSettings(ids *identities, users *userCredentialSetup) {
	cfg := c.cfg
	if cfg.RedisURL != "none" {
		if _, err := redis.ParseURL(cfg.RedisURL); err != nil {
			// The reason can quote a part of the address.
			reason := quotedText.ReplaceAllString(redisURLError(err).Error(), hiddenSecret)
			c.setting(severityWarning, codeSettingIgnored, "REDIS_URL: "+redisURLUnusable+": "+reason)
		}
	}
	c.checkCertificate(certOfMainListener, "TOOLMESH_TLS", cfg.TLSCert, cfg.TLSKey)
	if users == nil {
		if cfg.CredentialsBind != "" && !c.usersUnknown {
			c.setting(severityWarning, codeSettingIgnored, credentialsBindUnused)
		}
	} else {
		c.checkCertificate(certOfCredentialsPage, "TOOLMESH_CREDENTIALS_TLS", cfg.CredentialsTLSCert, cfg.CredentialsTLSKey)
		if credentialsPageSharesHost(cfg) {
			c.setting(severityWarning, codeSettingDoubtful, credentialsPageShared)
		}
	}
	if info, err := os.Stat(cfg.DataDir); err == nil && !info.IsDir() || err != nil && !errors.Is(err, os.ErrNotExist) {
		c.setting(severityError, codeSettingInvalid, "TOOLMESH_DATA_DIR is no directory that can be opened")
	}
	if limit := int64(cfg.CodeMemoryLimit); limit<<20>>20 != limit {
		c.setting(severityError, codeSettingInvalid, "TOOLMESH_CODE_MEMORY_LIMIT: more bytes than ToolMesh can count, the value is in MB")
	}
	if cfg.MetricsEnabled {
		if _, port, err := net.SplitHostPort(cfg.MetricsBind); err != nil || !portNumber(port) {
			c.setting(severityWarning, codeSettingIgnored, "TOOLMESH_METRICS_BIND is no address with a port, such as :9090; ToolMesh starts without the metrics endpoint")
		}
	}
	if len(cfg.DebugBackendsList()) > 0 && cfg.DebugFile != "" {
		if info, err := os.Stat(filepath.Dir(cfg.DebugFile)); err != nil || !info.IsDir() {
			c.setting(severityWarning, codeSettingIgnored, "DEBUG_FILE: its directory does not exist; ToolMesh starts without the debug file")
		}
	}
	if ids.none {
		c.setting(severityWarning, codeLoginNotSet, noLoginSummary+"; "+noLoginRemedy)
	} else if cfg.IssuerIsPlaceholder() {
		c.setting(severityWarning, codeSettingDoubtful, issuerPlaceholder)
	}
}

// checkBackends checks backends.yaml, the DADL and command files it names,
// the tool definitions and whether the credentials are set. It returns what
// is known about the backends, those that load, by name, and the tool
// definitions.
func (c *configCheck) checkBackends(ctx context.Context, users *userCredentialSetup) (tools *knownTools, named map[string]backend.ToolBackend, defs []tsdef.ToolDef) {
	tools = newKnownTools()
	tools.loaded[echoBackendName] = true
	tools.backends[echoBackendName] = ""
	defs, err := tsdef.LoadDir(c.cfg.ToolsDir)
	if err != nil {
		c.add(severityError, c.cfg.ToolsDir, 0, codeSpecInvalid, err.Error())
	}

	path := c.cfg.BackendsConfigPath
	data, ok := c.read(path)
	if !ok {
		if c.has(path) {
			tools.incomplete = path + unreadableFile
		} else {
			c.add(severityWarning, path, 0, codeFileMissing, "the file does not exist, ToolMesh starts without backends")
		}
		return tools, map[string]backend.ToolBackend{}, defs
	}
	var entries backend.BackendConfig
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
	return tools, c.checkEntries(ctx, yamlfile.NewIndex(data), entries.Backends, users, tools), defs
}

// checkTools puts the backends that load together as the server does, which
// says which of their tools cannot be called and which settings are about no
// tool, and adds the tools to what is known.
func (c *configCheck) checkTools(ctx context.Context, tools *knownTools, named map[string]backend.ToolBackend, defs []tsdef.ToolDef) {
	messages := &loaderLog{byName: map[string][]loaderMessage{}}
	logger := slog.New(messages)
	comp := backend.NewCompositeBackend(named)
	comp.SetLogger(logger)
	comp.AddNamed(echoBackendName, newEchoBackend(defs))
	for name, loaded := range tools.loaded {
		if _, ok := named[name]; !ok && loaded && name != echoBackendName {
			// Its tools are not known, but calls are routed by its name.
			comp.AddNamed(name, backend.NewCompositeBackend(nil))
		}
	}
	list, err := comp.ListTools(ctx)
	if err != nil {
		tools.incomplete = "the tools of the backends cannot be listed"
	}
	tools.add(list)

	handler := mcp.NewHandler(nil, comp, nil, "", nil, logger, false)
	if err := handler.SetAccessAnnotations(c.cfg.AccessAnnotations); err != nil {
		c.setting(severityError, codeSettingInvalid, "TOOLMESH_ACCESS_ANNOTATIONS: "+err.Error())
	}
	for _, e := range c.entries {
		for _, m := range messages.of(e.entry.Name) {
			code := codeEntryDoubtful
			if strings.HasPrefix(m.Text, "hint_required_for entry covers no tool") {
				code = codeToolUnknown
			}
			e.addMessage(severityWarning, code, m)
		}
	}
	for _, m := range messages.of("") {
		switch {
		case !strings.HasPrefix(m.Text, "TOOLMESH_ACCESS_ANNOTATIONS"):
			c.add(severityWarning, c.cfg.BackendsConfigPath, 0, codeEntryDoubtful, messageText(m))
		case tools.openPromoted:
			c.setting(severityInfo, codeNotChecked, "TOOLMESH_ACCESS_ANNOTATIONS: whether a tool under expose_tools has the access class is not checked: there are backends or units whose tools are not known here"+detailsText(m))
		default:
			c.setting(severityWarning, codeSettingIgnored, messageText(m))
		}
	}
}

// has reports whether there is a finding about the file.
func (c *configCheck) has(file string) bool {
	return slices.ContainsFunc(c.findings, func(f finding) bool { return f.File == file })
}

// checkEntries checks the entries of backends.yaml with the server's loaders
// and returns the REST and SSH backends that load. Of entries with one name
// only the first is looked at; the name is an error already.
func (c *configCheck) checkEntries(ctx context.Context, index *yamlfile.Index, all []backend.BackendEntry, users *userCredentialSetup, tools *knownTools) map[string]backend.ToolBackend {
	var entries backend.BackendConfig
	positions := make([]int, 0, len(all)) // of the entries in all
	for i, entry := range all {
		switch {
		case entry.Name == "":
			if index.LineOfValue(func(v string) bool { return v != "" }, "backends", i, keyName) > 0 {
				continue // a name of the wrong kind, which is an error already
			}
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
	states, named, unnamed := inspectEntries(ctx, c.cfg, &entries, c.store, users, false)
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
		if !c.secretsUnknown {
			e.checkCredentials(ctx, named[state.Name])
		}
		tools.backends[state.Name] = e.toolsUnknown()
		tools.loaded[state.Name] = state.Loaded
		tools.openAccess = tools.openAccess || !state.Loaded
		if len(e.entry.ExposeTools) > 0 && tools.backends[state.Name] != "" {
			tools.openPromoted = true
		}
		c.entries = append(c.entries, e)
	}
	for _, m := range unnamed {
		c.unnamedMessage(m, &entries)
	}
	return named
}

// unnamedMessage adds what a loader logs without the name of the entry. The
// DADL it is about is the one with the scoping strategy the message names.
func (c *configCheck) unnamedMessage(m loaderMessage, entries *backend.BackendConfig) {
	found := false
	for _, entry := range entries.Backends {
		if entry.Transport != backend.TransportREST || m.Text != scopingNotImplemented {
			continue
		}
		e := &entryCheck{configCheck: c, entry: entry}
		spec, file := e.dadlIndex()
		is := func(v string) bool {
			return slices.ContainsFunc(m.Details, func(d slog.Attr) bool { return d.Value.String() == v })
		}
		if line := spec.LineOfValue(is, keyBackend, "scoping"); line > 0 {
			c.add(severityWarning, file, line, codeEntryDoubtful, messageText(m))
			found = true
		}
	}
	if !found {
		c.add(severityWarning, c.cfg.BackendsConfigPath, 0, codeEntryDoubtful, messageText(m))
	}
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
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // path from the operator's backends.yaml
		e.addDocument(path, data)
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
			if strings.Contains(m.Text, "entry does not match any ") {
				code = codeToolUnknown // in include_tools or expose_tools
			}
			e.addMessage(severityWarning, code, m)
			continue
		}
		e.checkRefusal(m)
	}
}

// addMessage adds a message at the setting it is about.
func (e *entryCheck) addMessage(s severity, code string, m loaderMessage) {
	file, line := e.placeOf(m)
	e.configCheck.add(s, file, line, code, fmt.Sprintf("backend %q: %s", e.entry.Name, messageText(m)))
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
	case e.state.Loaded && slices.ContainsFunc(m.Details, func(d slog.Attr) bool { return d.Key == logKeyScope }):
		// A tool of the DADL that fails at every call.
		e.addMessage(severityError, codeSpecInvalid, m)
	case e.state.Loaded:
		// ToolMesh goes on with a default.
		e.addMessage(severityWarning, codeEntryDoubtful, m)
	default:
		e.addMessage(severityError, codeBackendRefused, m)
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
	var pathErr *os.PathError
	if errors.As(err, &pathErr) {
		e.configCheck.add(severityError, file, 0, codeFileUnreadable, "the file cannot be read: "+reasonOf(err))
		return
	}
	line := yamlfile.LineOf(err)
	if line == 0 {
		line = lineInSpec(index, err.Error())
	}
	e.problem(file, line, codeSpecInvalid, err)
}

// lineInSpec returns the line of the tool or the setting of a DADL that a
// text names, 0 when it names none that is there.
func lineInSpec(index *yamlfile.Index, text string) int {
	if m := toolInText.FindStringSubmatch(text); m != nil {
		if tool := cmp.Or(m[1], m[2]); slices.Contains(index.Keys(keyBackend, "tools"), tool) {
			return index.Line(keyBackend, "tools", tool)
		}
		return 0
	}
	if m := settingInText.FindStringSubmatch(text); m != nil {
		path := []any{keyBackend}
		for _, key := range strings.Split(m[1], ".") {
			path = append(path, key)
		}
		return index.Line(path...)
	}
	return 0
}

var (
	// toolInText finds the tool a text about a DADL or a command file names:
	// tool "x", or "tool x" as a scope.
	toolInText = regexp.MustCompile(`\b(?:tool|command) "([^"]+)"|"tool ([^"]+)"`)
	// settingInText finds the setting of a DADL a text names.
	settingInText = regexp.MustCompile(`\b(auth(?:\.[a-z_]+)+|base_url)\b`)
)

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

// placeOf returns the place of the setting a message is about: the key of the
// entry it names first, and the tool in it when it is about one. When it
// names no key of the entry, it can be about the DADL.
func (e *entryCheck) placeOf(m loaderMessage) (file string, line int) {
	text := messageText(m)
	if e.entry.URL != "" && strings.Contains(text, "base_url") {
		return e.file, e.line("url") // which takes the place of the DADL's
	}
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
		if e.entry.Transport == backend.TransportREST && m.Level >= slog.LevelError {
			index, file := e.dadlIndex()
			if line := lineInSpec(index, text); line > 0 {
				return file, line
			}
		}
		return e.file, e.line()
	}
	for _, d := range m.Details {
		if d.Key != "tool" && d.Key != "entry" {
			continue
		}
		named := func(v string) bool { return v == d.Value.String() }
		if line := e.index.LineOfValue(named, append(slices.Clone(e.path), found...)...); line > 0 {
			return e.file, line
		}
	}
	return e.file, e.line(found...)
}

// messageText returns a message with what was logged next to it.
func messageText(m loaderMessage) string {
	text := m.Text + detailsText(m)
	if m.Err != nil {
		text += ": " + m.Err.Error()
	}
	return text
}

// detailsText returns what was logged next to a message, in parentheses. A
// value that could not be used is left out: the finding has its place, and
// what stands there may be anything.
func detailsText(m loaderMessage) string {
	var parts []string
	for _, d := range m.Details {
		if d.Key != "value" {
			parts = append(parts, fmt.Sprintf("%s %q", d.Key, d.Value.String()))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

// checkTarget checks that the entry of an MCP server says what to connect to
// or to start, and names what of it is left open here.
func (e *entryCheck) checkTarget() {
	if !e.state.Loaded || e.entry.Transport == backend.TransportREST || e.entry.Transport == backend.TransportSSH {
		return
	}
	if err := backend.CheckMCPTarget(e.entry); err != nil {
		e.add(severityError, e.line("transport"), codeEntryInvalid, err.Error())
	} else if e.entry.Transport == backend.TransportSTDIO && !programFound(e.entry) {
		e.add(severityWarning, e.line("command"), codeEntryDoubtful, "the program under command is not found, and ToolMesh does not get the tools of this backend without it")
	}
	for _, list := range []struct {
		key   string
		names []string
	}{{"include_tools", e.entry.IncludeTools}, {"expose_tools", e.entry.ExposeTools}, {"hint_required_for", e.entry.HintRequiredFor}} {
		if len(list.names) > 0 {
			e.add(severityInfo, e.line(list.key), codeNotChecked, "the names under "+list.key+" are not checked: "+e.toolsUnknown())
		}
	}
}

// checkCredentials reports the credentials that are not set, at the setting
// that names them.
func (e *entryCheck) checkCredentials(ctx context.Context, be backend.ToolBackend) {
	spec, specFile := (*yamlfile.Index)(nil), ""
	if e.entry.Transport == backend.TransportREST {
		spec, specFile = e.dadlIndex()
	}
	set := true
	for _, use := range e.state.Credentials {
		if use.PerUser || use.Set || use.Missing && use.Optional {
			continue
		}
		set = false
		names := func(v string) bool {
			return strings.EqualFold(strings.TrimPrefix(v, "credential:"), use.Name)
		}
		file, line := e.file, e.index.LineOfValue(names, e.path...)
		if line == 0 {
			line = e.line()
		}
		if at := 0; spec != nil {
			if at = spec.LineOfValue(names, keyBackend, "auth"); at > 0 {
				file, line = specFile, at
			}
		}
		if use.Name == backend.SSHKeyFileSetting {
			line = e.line("ssh", "key_file")
		}
		// An env: line names the variable to set.
		for key := range e.entry.Env {
			if credentials.CanonicalEnvKey(key) == credentials.CanonicalEnvKey(credentials.EnvKeyPrefix+use.Name) {
				file, line = e.file, e.line("env", key)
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
		shown := shownCredential(use)
		if use.Name != backend.SSHKeyFileSetting {
			shown = use.Variable + ", " + shown
		}
		e.configCheck.add(severityWarning, file, line, code, fmt.Sprintf("backend %q: %s (%s)", e.entry.Name, text, shown))
	}
	if host, ok := be.(*backend.SSHAdapter); ok {
		knownHostsErr, keyErr := host.CheckLogin(ctx)
		if knownHostsErr != nil {
			e.add(severityWarning, e.line("ssh", "known_hosts"), codeEntryDoubtful, "ssh.known_hosts cannot be read as a file of host keys, and calls of this backend fail without it")
		}
		if keyErr != nil && set {
			e.add(severityWarning, e.line("ssh"), codeEntryDoubtful, "the private key cannot be used, and calls of this backend fail with it: it is none in a format ToolMesh reads, or the passphrase is missing or does not fit")
		}
	}
}

// checkUnits checks the unit.yaml of every unit. The script and the backends
// of a unit are left out: ToolMesh knows its tools only after it connected
// the backends and ran the script.
func (c *configCheck) checkUnits(tools *knownTools) {
	dirs, err := unit.ScanDir(c.cfg.UnitsDir)
	if err != nil {
		c.add(severityError, c.cfg.UnitsDir, 0, codeFileUnreadable, "the units cannot be listed: "+reasonOf(err))
		return
	}
	for _, dir := range dirs {
		tools.openAccess, tools.openPromoted = true, true
		file := unit.ConfigFile(dir)
		data, ok := c.read(file)
		if !ok {
			continue
		}
		name := filepath.Base(dir)
		if names := unit.EntryNames(dir); len(names) > 0 && names[0] != "" {
			name = names[0]
		}
		def, err := unit.ReadConfig(dir)
		switch {
		case err != nil:
			code, line := codeBackendRefused, 0
			if errors.Is(err, backend.ErrDuplicateBackendName) {
				code = codeNameDuplicate
				if at := linesInText.FindStringSubmatch(err.Error()); at != nil {
					line, _ = strconv.Atoi(at[1])
				}
			}
			c.problem(file, line, code, withoutPath(err, file))
			if _, exists := tools.backends[name]; !exists {
				tools.backends[name] = "the unit does not load"
			}
		case tools.loaded[name]:
			c.add(severityError, file, yamlfile.NewIndex(data).Line("unit"), codeNameDuplicate, fmt.Sprintf("the unit is not loaded: another backend or unit has the name %q", name))
		default:
			c.ignoredKeys(file, data, def)
			c.add(severityInfo, file, 0, codeNotChecked, fmt.Sprintf("the backends and the script of the unit %q are not checked: loading them connects the backends and runs the script", name))
			tools.backends[name], tools.loaded[name] = "the tools of a unit are known only once its script has run", true
		}
	}
}

// linesInText finds the last line of the first name that entries share.
var linesInText = regexp.MustCompile(`in lines \d.*? and (\d+)`)

// withoutPath returns err without the path of the file it is about in front.
func withoutPath(err error, file string) error {
	if yamlfile.FromDecoder(err) {
		return err // which yamlfile.Explain puts in other words
	}
	for _, prefix := range []string{"parse " + file + ": ", file + ": "} {
		if rest, ok := strings.CutPrefix(err.Error(), prefix); ok {
			return errors.New(rest)
		}
	}
	return err
}
