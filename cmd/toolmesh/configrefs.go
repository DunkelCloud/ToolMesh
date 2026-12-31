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
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/auth"
	"github.com/DunkelCloud/ToolMesh/internal/authz"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
	"github.com/DunkelCloud/ToolMesh/internal/mcp"
	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
)

// knownTools is what the check knows about the backends and their tools
// without connecting to any.
type knownTools struct {
	// access maps the full name of every known tool to its access
	// classification.
	access map[string]string
	// backends maps every backend and unit to the reason its tools are not
	// known, empty when they are.
	backends map[string]string
	// incomplete is the reason backends can be missing here, empty when
	// there are none.
	incomplete string
	// openAccess reports that tools not known can have an access
	// classification that no known one has.
	openAccess bool
	// openPromoted reports that there are tools under expose_tools that are
	// not known.
	openPromoted bool
	// loaded are the backends and units that load, as far as it is known.
	loaded map[string]bool
}

func newKnownTools() *knownTools {
	k := &knownTools{access: map[string]string{}, backends: map[string]string{}, loaded: map[string]bool{}}
	for _, name := range mcp.FileToolNames() {
		k.access[name] = mcp.AccessFileTools
	}
	return k
}

func (k *knownTools) add(tools []backend.ToolDescriptor) {
	for _, t := range tools {
		k.access[t.Name] = t.Access
	}
}

// names returns the full names of the known tools.
func (k *knownTools) names() []string { return slices.Sorted(maps.Keys(k.access)) }

// unknown says whether nothing has the tool, and if that cannot be told, why.
func (k *knownTools) unknown(tool string) (missing bool, notChecked string) {
	if _, ok := k.access[tool]; ok {
		return false, ""
	}
	// Calls are routed to the backend with the longest name in front.
	route := ""
	for name := range k.backends {
		if strings.HasPrefix(tool, name+"_") && len(name) > len(route) {
			route = name
		}
	}
	if reason := cmp.Or(k.backends[route], k.incomplete); reason != "" {
		return false, reason
	}
	return true, ""
}

// accessCarried says whether a tool of the backend, or of any when backend is
// empty, has the access classification, and if that cannot be told, why.
func (k *knownTools) accessCarried(access, inBackend string) (carried bool, notChecked string) {
	for tool, has := range k.access {
		if has == access && (inBackend == "" || strings.HasPrefix(tool, inBackend+"_")) {
			return true, ""
		}
	}
	switch {
	case inBackend != "":
		return false, k.backends[inBackend]
	case k.incomplete != "":
		return false, k.incomplete
	case k.openAccess:
		return false, "there are backends or units whose tools are not known here"
	}
	return false, ""
}

// identities are the callers the configuration defines.
type identities struct {
	users, roles, plans, companies map[string]bool
	// keySums maps the SHA-256 of each API key to what it is.
	keySums map[string]string
	// none reports that nobody can sign in.
	none bool
	// incomplete is the reason callers can be missing here, empty when there
	// are none.
	incomplete string
}

func (ids *identities) add(user, company, plan string, roles []string) {
	ids.users[user] = true
	ids.companies[company] = true
	ids.plans[plan] = true
	for _, r := range roles {
		ids.roles[r] = true
	}
	for _, names := range []map[string]bool{ids.users, ids.companies, ids.plans, ids.roles} {
		delete(names, "") // not set
	}
}

// nobodyCovered reports whether no grant of a policy covers one of the
// callers.
func (ids *identities) nobodyCovered(in authz.PolicyInput) bool {
	policy, err := authz.ResolvePolicy(in)
	return err == nil && ids.incomplete == "" && !slices.ContainsFunc(policy.Grants, func(g authz.Grant) bool {
		return g.Everyone || ids.users[g.User] || ids.roles[g.Role] || ids.plans[g.Plan] || ids.companies[g.Company]
	})
}

// checkIdentities checks users.yaml and apikeys.yaml and returns the callers
// they define, with the one of TOOLMESH_AUTH_PASSWORD and TOOLMESH_API_KEY.
func (c *configCheck) checkIdentities() *identities {
	ids := &identities{
		users: map[string]bool{}, roles: map[string]bool{}, plans: map[string]bool{}, companies: map[string]bool{},
	}
	usersExist := c.checkUsers(ids)
	keysExist := c.checkAPIKeys(ids)
	if (!usersExist && c.cfg.AuthPassword != "") || (!keysExist && c.cfg.APIKey != "") {
		ids.add(c.cfg.AuthUser, mcp.OwnerCompany, c.cfg.AuthPlan, c.cfg.AuthRolesList())
	}
	if c.secretsUnknown {
		ids.incomplete = cmp.Or(ids.incomplete, "the credential store cannot be used")
	}
	ids.none = !usersExist && !keysExist && c.cfg.AuthPassword == "" && c.cfg.APIKey == "" && !c.secretsUnknown
	if ids.none {
		// A finding of its own. The rules are fine once a login is set.
		ids.add(c.cfg.AuthUser, mcp.OwnerCompany, c.cfg.AuthPlan, c.cfg.AuthRolesList())
	}
	return ids
}

// checkUsers checks users.yaml. exists says whether there is one.
func (c *configCheck) checkUsers(ids *identities) (exists bool) {
	path := c.cfg.UsersConfigPath
	data, ok := c.read(path)
	if !ok {
		if exists = c.has(path); exists {
			ids.incomplete = path + unreadableFile
		}
		return exists
	}
	store, err := auth.ParseUserStore(data, nil)
	if err != nil {
		c.problem(path, 0, codeEntryInvalid, err)
		ids.incomplete = path + unreadableFile
		return true
	}
	c.ignoredKeys(path, data, &auth.UsersConfig{})

	index := yamlfile.NewIndex(data)
	for _, p := range store.EntryProblems() {
		line := 0
		if p.Index >= 0 {
			line = index.Line("users", p.Index)
		}
		c.doubt(path, line, p.Text+" ("+usersFileDoubtful+")")
		c.notReloaded[path] = true
	}
	var file auth.UsersConfig
	_ = yaml.Unmarshal(data, &file) // the store was built from the same data
	at := make(map[string]int, len(file.Users))
	for i, u := range file.Users {
		at[u.Username] = i // the last entry of a name is the one in force
		ids.add(u.Username, u.Company, u.Plan, u.Roles)
	}
	unusable, costs := store.HashProblems()
	for _, name := range unusable {
		c.doubt(path, index.Line("users", at[name], "password_hash"), fmt.Sprintf("%s (user %q)", usersHashUnusable, name))
	}
	if len(costs) > 0 {
		c.doubt(path, 0, fmt.Sprintf("%s (costs %v)", usersCostsDiffer, costs))
	}
	if store.Count() == 0 {
		c.doubt(path, 0, usersFileEmpty)
	}
	return true
}

// checkAPIKeys checks apikeys.yaml. exists says whether there is one.
func (c *configCheck) checkAPIKeys(ids *identities) (exists bool) {
	path := c.cfg.APIKeysConfigPath
	data, ok := c.read(path)
	if !ok {
		if exists = c.has(path); exists {
			ids.incomplete = path + unreadableFile
		}
		return exists
	}
	store, refused, err := auth.CheckAPIKeys(data, nil)
	if err != nil {
		c.problem(path, 0, codeEntryInvalid, err)
		ids.incomplete = path + unreadableFile
		return true
	}
	c.ignoredKeys(path, data, &auth.APIKeysConfig{})

	index := yamlfile.NewIndex(data)
	for _, p := range refused {
		c.problem(path, index.Line("keys", p.Index, "key_sha256"), codeEntryInvalid, errors.New(p.Text))
	}
	for _, p := range store.EntryProblems() {
		c.doubt(path, 0, p.Text+" ("+apiKeysFileDoubtful+")")
		c.notReloaded[path] = true
	}
	var file auth.APIKeysConfig
	_ = yaml.Unmarshal(data, &file) // the store was built from the same data
	for _, k := range file.Keys {
		ids.add(k.UserID, k.CompanyID, k.Plan, k.Roles)
	}
	summary := store.Summary()
	for i, at := range summary.UnusableAt {
		c.doubt(path, index.Line("keys", at), fmt.Sprintf("%s (key %d, user_id %q)", apiKeysUnusable, at+1, summary.Unusable[i]))
	}
	if summary.BcryptOnly > 0 {
		c.doubt(path, 0, fmt.Sprintf("%s (%d)", apiKeysBcryptOnly, summary.BcryptOnly))
	}
	ids.keySums = store.SHA256Sums()
	return true
}

// unreadableFile goes behind a path in the reason for something not checked.
const unreadableFile = " cannot be read"

// doubt adds a finding about something that loads with a warning.
func (c *configCheck) doubt(file string, line int, msg string) {
	c.add(severityWarning, file, line, codeEntryDoubtful, loaderContext.ReplaceAllString(msg, ""))
}

// ignoredKeys reports the keys of a file that ToolMesh reads leniently and
// ignores. into is an empty value of the type the file is read into.
func (c *configCheck) ignoredKeys(file string, data []byte, into any) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	err := dec.Decode(into)
	if !yamlfile.FromDecoder(err) {
		return
	}
	for _, p := range yamlfile.Explain(err) {
		var unknown *yamlfile.UnknownKeyError
		if errors.As(p.Err, &unknown) {
			c.add(severityWarning, file, p.Line, codeKeyUnknown, unknown.Error()+", ToolMesh ignores it")
		}
	}
}

// checkCallerClasses checks caller-classes.yaml.
func (c *configCheck) checkCallerClasses() {
	path := c.cfg.CallerClassesConfigPath
	data, ok := c.read(path)
	if !ok {
		return
	}
	_, problems, err := config.CheckCallerClasses(data)
	if err != nil {
		c.problem(path, 0, codeEntryInvalid, err)
		return
	}
	for _, p := range problems {
		c.problem(path, p.Line, codeEntryInvalid, p.Err)
	}
	c.ignoredKeys(path, data, &config.CallerClasses{})
}

// checkAuthz checks the settings of the authorization and authz.yaml, and
// whether what its rules name exists.
func (c *configCheck) checkAuthz(tools *knownTools, ids *identities) {
	cfg := c.cfg
	if msg := legacyModeWarning(cfg); msg != "" {
		c.setting(severityWarning, codeSettingDeprecated, msg)
	}
	path := cfg.AuthzConfigPath
	switch cfg.AuthzMode {
	case config.AuthzModeExternal, config.AuthzModeDisabled:
		if cfg.AuthzMode == config.AuthzModeExternal {
			if _, err := authz.NewExternal(cfg.OpenFGAAPIURL, cfg.OpenFGAStoreID, slog.New(slog.DiscardHandler)); err != nil {
				c.setting(severityError, codeSettingInvalid, "OPENFGA_API_URL, OPENFGA_STORE_ID: "+err.Error())
			}
		}
		if _, err := os.Stat(path); err == nil {
			c.add(severityWarning, path, 0, codeSettingIgnored,
				"the file is not read and its rules are not in effect: TOOLMESH_AUTHZ_MODE is "+strconv.Quote(cfg.AuthzMode))
		}
		return
	}
	if err := checkAuthzPreset(cfg); err != nil {
		c.setting(severityError, codeSettingInvalid, err.Error())
	}
	data, ok := c.read(path)
	if !ok {
		if cfg.AuthzPreset != "" && !c.has(path) && ids.nobodyCovered(authz.PolicyInput{EnvPreset: cfg.AuthzPreset, Owner: cfg.AuthUser}) {
			c.setting(severityWarning, codeSettingDoubtful, "TOOLMESH_AUTHZ_PRESET: "+presetForNobody)
		}
		return
	}
	if cfg.AuthzPreset != "" {
		c.setting(severityWarning, codeSettingIgnored, "TOOLMESH_AUTHZ_PRESET is ignored because "+path+" exists; name the preset in the file instead")
	}
	file, problems := authz.CheckFile(data)
	for _, p := range append(problems, file.CheckNames(data)...) {
		c.problem(path, p.Line, codeEntryInvalid, p.Err)
	}
	index := yamlfile.NewIndex(data)
	for i, a := range file.Approvers {
		for _, kit := range a.Kits {
			c.misplaced.known[kit] = true // as in every other rule
		}
		for _, sums := range []map[string]string{envKeySums(cfg), ids.keySums} {
			if err := authz.CheckApproverKeys([]authz.Approver{a}, sums); err != nil {
				c.problem(path, index.Line("approvers", i, "key_sha256"), codeEntryInvalid, err)
			}
		}
	}
	if len(file.Kits) > 0 && len(file.Approvers) == 0 {
		c.doubt(path, index.Line("kits"), kitsWithoutApprovers)
	}
	for _, ref := range file.References(data) {
		c.checkReference(path, ref, tools, ids)
	}
	if len(problems) == 0 && len(file.Grants) == 0 && len(file.Kits) == 0 && ids.nobodyCovered(authz.PolicyInput{File: file, Owner: cfg.AuthUser}) {
		c.doubt(path, index.Line("preset"), presetForNobody)
	}
}

// presetForNobody is the warning about a preset, or none, without a grant
// next to it.
const presetForNobody = "no configured caller can call a tool: there are no grants, and no preset that covers one of them"

// checkReference checks that what a rule of authz.yaml names exists.
func (c *configCheck) checkReference(file string, ref authz.Reference, tools *knownTools, ids *identities) {
	groups := map[authz.ReferenceKind]map[string]bool{
		authz.ReferenceUser: ids.users, authz.ReferenceRole: ids.roles, authz.ReferencePlan: ids.plans, authz.ReferenceCompany: ids.companies,
	}
	var (
		code       string
		missing    bool
		notChecked string
		known      []string
		what       = fmt.Sprintf("there is no %s %q", ref.Kind, ref.Name)
		level      = severityError
		kind       = string(ref.Kind)
	)
	switch ref.Kind {
	case authz.ReferenceBackend:
		code, known = codeBackendUnknown, slices.Sorted(maps.Keys(tools.backends))
		_, exists := tools.backends[ref.Name]
		missing, notChecked = !exists, tools.incomplete
	case authz.ReferenceTool:
		if !c.cfg.FileBrokerEnabled && slices.Contains(mcp.FileToolNames(), ref.Name) {
			c.addNamed(severityWarning, file, ref.Line, codeSettingIgnored, fmt.Sprintf("%s: the tool %q is off (TOOLMESH_FILE_BROKER_ENABLED)", ref.Rule, ref.Name))
			return
		}
		code, known = codeToolUnknown, tools.names()
		missing, notChecked = tools.unknown(ref.Name)
		missing = missing || notChecked != ""
	case authz.ReferenceAccess:
		if _, exists := tools.backends[ref.Backend]; ref.Backend != "" && !exists {
			return // the backend is a finding of its own
		}
		code, level, kind = codeAccessUnknown, severityWarning, "access classification"
		what = fmt.Sprintf("no tool has the access classification %q", ref.Name)
		if ref.Backend != "" {
			what = fmt.Sprintf("no tool of the backend %q has the access classification %q", ref.Backend, ref.Name)
		}
		var carried bool
		carried, notChecked = tools.accessCarried(ref.Name, ref.Backend)
		// A rule about a classification every DADL can use says something
		// also when none does yet.
		missing = !carried && (ref.Backend != "" || !slices.Contains(config.AccessHintsValues(), ref.Name))
	case authz.ReferenceUser:
		code, known = codeUserUnknown, slices.Sorted(maps.Keys(ids.users))
		missing, notChecked = !ids.users[ref.Name], ids.incomplete
	default:
		code, level, known = codeGroupUnknown, severityWarning, slices.Sorted(maps.Keys(groups[ref.Kind]))
		what = fmt.Sprintf("no configured caller has the %s %q", ref.Kind, ref.Name)
		missing, notChecked = !groups[ref.Kind][ref.Name], ids.incomplete
	}
	switch {
	case !missing:
	case notChecked != "":
		c.addNamed(severityInfo, file, ref.Line, codeNotChecked, fmt.Sprintf("%s: the %s %q is not checked: %s", ref.Rule, kind, ref.Name, notChecked))
	default:
		c.addNamed(level, file, ref.Line, code, ref.Rule+": "+what+similarNames(ref.Name, known))
	}
}

// similarNames returns the part of a message that names what is written almost
// like name.
func similarNames(name string, known []string) string {
	matches := gate.CloseMatches(name, known)
	if len(matches) == 0 {
		return ""
	}
	return " (similar: " + strings.Join(matches, ", ") + ")"
}

// checkPolicies loads the policies as the server does, which compiles them
// and runs none, and checks the tool names in them.
func (c *configCheck) checkPolicies(tools *knownTools) {
	for name := range strings.SplitSeq(c.cfg.GateEvaluators, ",") {
		switch name = strings.TrimSpace(name); {
		case name == "":
		case name == gate.PolicyEvaluator:
			c.checkPolicyFiles(tools)
		case slices.Contains(gate.EvaluatorNames(), name):
			c.setting(severityInfo, codeNotChecked, fmt.Sprintf("GATE_EVALUATORS: what the evaluator %q reads is not checked", name))
		default:
			c.setting(severityError, codeSettingInvalid, fmt.Sprintf("GATE_EVALUATORS: there is no evaluator %q", name))
		}
	}
}

func (c *configCheck) checkPolicyFiles(tools *knownTools) {
	dir := c.cfg.PoliciesDir
	messages := &loaderLog{byName: map[string][]loaderMessage{}}
	policies, err := gate.New(dir, slog.New(messages))
	if err != nil {
		c.add(severityError, dir, 0, codeFileUnreadable, "the policies cannot be read: "+reasonOf(err))
		return
	}
	for _, name := range policies.PolicyFiles() {
		c.files = append(c.files, filepath.Join(dir, name))
	}
	for _, name := range messages.names() {
		for _, m := range messages.of(name) {
			switch {
			case name == "": // about the directory
				c.add(severityWarning, dir, 0, codeFileMissing, m.Text)
			case m.Level >= slog.LevelError:
				line := 0
				if at := scriptLine.FindStringSubmatch(m.Err.Error()); at != nil {
					line, _ = strconv.Atoi(cmp.Or(at[1], at[2]))
				}
				path := filepath.Join(dir, name)
				source, _ := os.ReadFile(path) //nolint:gosec // a policy that was read before
				quoted := secretMask{}
				quoted.hideMisplaced(string(source))
				c.add(severityError, path, line, codePolicyInvalid, quoted.apply(messageText(m)))
			default:
				c.doubt(filepath.Join(dir, name), 0, messageText(m))
			}
		}
	}
	for _, ref := range policies.UnknownToolRefs(tools.names()) {
		file := filepath.Join(dir, ref.Policy)
		if _, notChecked := tools.unknown(ref.Literal); notChecked != "" {
			c.addNamed(severityInfo, file, ref.Line, codeNotChecked, fmt.Sprintf("the tool %q is not checked: %s", ref.Literal, notChecked))
			continue
		}
		c.addNamed(severityWarning, file, ref.Line, codeToolUnknown,
			fmt.Sprintf("the policy names a tool %q, which does not exist%s", ref.Literal, similarNames(ref.Literal, tools.names())))
	}
}

// scriptLine finds the line an error of the script compiler names: the parser
// writes "Line 3:5", the compiler "at 3:5".
var scriptLine = regexp.MustCompile(`\bLine (\d+):|\bat (?:[^ ]*:)?(\d+):\d+`)
