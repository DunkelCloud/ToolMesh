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
	"fmt"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/auth"
	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
)

// The lists of users.yaml and apikeys.yaml and the keys of their entries.
const (
	listUsers       = "users"
	listKeys        = "keys"
	keyUsername     = "username"
	keyPasswordHash = "password_hash"
	keyKeySHA256    = "key_sha256"
	keyUserID       = "user_id"
	keyCompany      = "company"
	keyCompanyID    = "company_id"
	keyPlan         = "plan"
	keyRoles        = "roles"
	keyCallerID     = "caller_id"
)

const flagPasswordStdin = "password-stdin"

// readUsers and readKeys return the entries of a file as the server reads
// them.
func readUsers(data []byte) ([]auth.UserEntry, error) {
	var file auth.UsersConfig
	err := yaml.Unmarshal(data, &file)
	return file.Users, err
}

func readKeys(data []byte) ([]auth.APIKeyEntry, error) {
	var file auth.APIKeysConfig
	err := yaml.Unmarshal(data, &file)
	return file.Keys, err
}

// openEntries opens a file and reads its entries.
func openEntries[T any](path string, read func([]byte) ([]T, error)) (*configFile, []T, error) {
	f, err := openConfigFile(path)
	if err != nil {
		return nil, nil, err
	}
	entries, err := read(f.data)
	if err != nil {
		p := yamlfile.Explain(err)[0]
		return nil, nil, fmt.Errorf("%s has an error that needs to be corrected first, in line %d: %w", path, p.Line, p.Err)
	}
	return f, entries, nil
}

func (a *admin) openUsers() (*configFile, []auth.UserEntry, error) {
	return openEntries(a.cfg.UsersConfigPath, readUsers)
}

func (a *admin) openKeys() (*configFile, []auth.APIKeyEntry, error) {
	return openEntries(a.cfg.APIKeysConfigPath, readKeys)
}

// fields returns what a user and an API key have in common, those fields that
// are set.
func (c *caller) fields(company string) []yamlfile.Field {
	var fields []yamlfile.Field
	if c.company != "" {
		fields = append(fields, yamlfile.Field{Key: company, Value: c.company})
	}
	if c.plan != "" {
		fields = append(fields, yamlfile.Field{Key: keyPlan, Value: c.plan})
	}
	if len(c.roles) > 0 {
		fields = append(fields, yamlfile.Field{Key: keyRoles, Value: []string(c.roles)})
	}
	return fields
}

// userAdd runs "toolmesh user add".
func (a *admin) userAdd(args []string) (err error) {
	var who caller
	fs := a.flags()
	who.flags(fs)
	fromStdin := fs.Bool(flagPasswordStdin, false, "")
	if who.id, err = a.parseOne(fs, args, "username"); err != nil {
		return err
	}
	if err := who.check(); err != nil {
		return err
	}
	e, err := a.newUser(who, *fromStdin)
	if err != nil {
		return err
	}
	return a.apply(e)
}

// newUser prepares the entry of a new user, whose password it reads.
func (a *admin) newUser(who caller, fromStdin bool) (*edit, error) {
	f, users, err := a.openUsers()
	if err != nil {
		return nil, err
	}
	if slices.ContainsFunc(users, func(u auth.UserEntry) bool { return u.Username == who.id }) {
		return nil, fmt.Errorf("the user %q is in %s already; toolmesh user set-password gives it a new password", who.id, f.path)
	}
	password, err := a.password(fromStdin, who.id)
	if err != nil {
		return nil, err
	}
	hash, err := auth.HashPassword(password, users)
	if err != nil {
		return nil, err
	}
	data, err := yamlfile.AppendItem(f.data, listUsers, append([]yamlfile.Field{
		{Key: keyUsername, Value: who.id},
		{Key: keyPasswordHash, Value: yamlfile.Quoted(hash)},
	}, who.fields(keyCompany)...))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.path, err)
	}
	added := auth.UserEntry{Username: who.id, PasswordHash: hash, Company: who.company, Plan: who.plan, Roles: who.roles}
	if err := sameEntries(f, data, readUsers, append(slices.Clone(users), added)); err != nil {
		return nil, err
	}
	return &edit{
		file: f, data: data, mode: modeSecretFile, done: fmt.Sprintf("The user %q is in %s.", who.id, f.path), inForce: inForce,
		after: func(checkedChange) error {
			if f.info == nil && !a.dryRun {
				a.sayf("%s is new, and with it only its users sign in with a password: TOOLMESH_AUTH_PASSWORD no longer does.", f.path)
			}
			a.noteUncovered(who)
			return nil
		},
	}, nil
}

// userSetPassword runs "toolmesh user set-password".
func (a *admin) userSetPassword(args []string) error {
	fs := a.flags()
	fromStdin := fs.Bool(flagPasswordStdin, false, "")
	name, err := a.parseOne(fs, args, "username")
	if err != nil {
		return err
	}
	f, users, err := a.openUsers()
	if err != nil {
		return err
	}
	at, err := findUser(f, users, name)
	if err != nil {
		return err
	}
	password, err := a.password(*fromStdin, name)
	if err != nil {
		return err
	}
	hash, err := auth.HashPassword(password, slices.Delete(slices.Clone(users), at, at+1))
	if err != nil {
		return err
	}
	data, err := yamlfile.SetText(f.data, listUsers, at, keyPasswordHash, hash)
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	want := slices.Clone(users)
	want[at].PasswordHash = hash
	if err := sameEntries(f, data, readUsers, want); err != nil {
		return err
	}
	return a.apply(&edit{
		file: f, data: data, mode: modeSecretFile, done: fmt.Sprintf("The user %q has a new password in %s.", name, f.path),
		inForce: inForce + " It ends the sessions signed in with the old one.",
	})
}

// userRemove runs "toolmesh user remove".
func (a *admin) userRemove(args []string) error {
	name, err := a.parseOne(a.flags(), args, "username")
	if err != nil {
		return err
	}
	f, users, err := a.openUsers()
	if err != nil {
		return err
	}
	at, err := findUser(f, users, name)
	if err != nil {
		return err
	}
	data, comment, err := yamlfile.RemoveItem(f.data, listUsers, at)
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	if err := sameEntries(f, data, readUsers, slices.Delete(slices.Clone(users), at, at+1)); err != nil {
		return err
	}
	return a.apply(&edit{
		file: f, data: data, mode: modeSecretFile, done: fmt.Sprintf("The user %q is no longer in %s.", name, f.path), inForce: inForce,
		after: func(checkedChange) error {
			a.noteComment(f, comment)
			if _, keys, err := a.openKeys(); err != nil {
				a.sayf("Whether %q still has API keys is not known: %v", name, err)
			} else if n := len(keysOf(keys, name, "", "")); n > 0 {
				a.sayf("%s still has %s of %q, which go on working: toolmesh apikey remove takes them out.", a.cfg.APIKeysConfigPath, counted(n, "API key"), name)
			}
			return nil
		},
	})
}

// findUser returns the position of a user. Of several entries with one name
// the last is in force, and which of them is meant only a person can tell.
func findUser(f *configFile, users []auth.UserEntry, name string) (int, error) {
	at := -1
	for i, u := range users {
		if u.Username != name {
			continue
		}
		if at >= 0 {
			return 0, fmt.Errorf("%s has more than one entry for the user %q; remove all but one by hand first", f.path, name)
		}
		at = i
	}
	if at < 0 {
		return 0, fmt.Errorf("%s has no user %q", f.path, name)
	}
	return at, nil
}

// noteComment points to a comment that stood above an entry that is gone.
func (a *admin) noteComment(f *configFile, line int) {
	if line > 0 && !a.dryRun {
		a.sayf("The comment above the entry is still there, in line %d of %s.", line, f.path)
	}
}

// apikeyAdd runs "toolmesh apikey add".
func (a *admin) apikeyAdd(args []string) (err error) {
	var who caller
	fs := a.flags()
	who.flags(fs)
	callerID := fs.String("caller-id", "", "")
	if who.id, err = a.parseOne(fs, args, "user_id"); err != nil {
		return err
	}
	if err := who.check(); err != nil {
		return err
	}
	if *callerID != "" {
		if err := checkName("--caller-id", *callerID); err != nil {
			return err
		}
	}
	e, err := a.newKey(who, *callerID)
	if err != nil {
		return err
	}
	return a.apply(e)
}

// newKey prepares the entry of a new API key, which is printed once the entry
// is written.
func (a *admin) newKey(who caller, callerID string) (*edit, error) {
	f, keys, err := a.openKeys()
	if err != nil {
		return nil, err
	}
	key, sum, err := auth.NewAPIKey()
	if err != nil {
		return nil, err
	}
	fields := append([]yamlfile.Field{
		{Key: keyKeySHA256, Value: yamlfile.Quoted(sum)},
		{Key: keyUserID, Value: who.id},
	}, who.fields(keyCompanyID)...)
	if callerID != "" {
		fields = append(fields, yamlfile.Field{Key: keyCallerID, Value: callerID})
	}
	data, err := yamlfile.AppendItem(f.data, listKeys, fields)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", f.path, err)
	}
	added := auth.APIKeyEntry{KeySHA256: sum, UserID: who.id, CompanyID: who.company, Plan: who.plan, Roles: who.roles, CallerID: callerID}
	if err := sameEntries(f, data, readKeys, append(slices.Clone(keys), added)); err != nil {
		return nil, err
	}
	return &edit{
		file: f, data: data, mode: modeSecretFile, done: fmt.Sprintf("A new API key of %q is in %s.", who.id, f.path), inForce: inForce,
		after: func(checkedChange) error {
			if f.info == nil && !a.dryRun {
				a.sayf("%s is new, and with it only its keys are accepted: TOOLMESH_API_KEY no longer is.", f.path)
			}
			a.noteUncovered(who)
			if a.dryRun {
				a.sayf("The key of this run was thrown away: the new entry above fits none.")
				return nil
			}
			a.sayf("This is the key. It is shown this once, the file has only its SHA-256:")
			if _, err := fmt.Fprintln(a.stdout, key); err != nil {
				return fmt.Errorf("the key was not printed (%w), and nobody knows it: remove its entry with toolmesh apikey remove %s --sha256 %s", err, strconv.Quote(who.id), sum[:sumPrefix])
			}
			return nil
		},
	}, nil
}

// sumPrefix is how much of a key_sha256 a message shows: enough to tell the
// keys of a file apart.
const sumPrefix = 12

// apikeyRemove runs "toolmesh apikey remove".
func (a *admin) apikeyRemove(args []string) error {
	fs := a.flags()
	sum := fs.String("sha256", "", "")
	callerID := fs.String("caller-id", "", "")
	user, err := a.parseOne(fs, args, "user_id")
	if err != nil {
		return err
	}
	f, keys, err := a.openKeys()
	if err != nil {
		return err
	}
	found := keysOf(keys, user, *sum, *callerID)
	switch {
	case len(found) == 0 && *sum == "" && *callerID == "":
		return fmt.Errorf("%s has no key of the user_id %q", f.path, user)
	case len(found) == 0:
		return fmt.Errorf("%s has no such key of the user_id %q", f.path, user)
	case len(found) > 1:
		lines := make([]string, len(found))
		for i, at := range found {
			lines[i] = "  " + describeKey(keys, at)
		}
		return fmt.Errorf("%s has %d such keys of the user_id %q; say which one with --sha256 or --caller-id:\n%s", f.path, len(found), user, strings.Join(lines, "\n"))
	}
	data, comment, err := yamlfile.RemoveItem(f.data, listKeys, found[0])
	if err != nil {
		return fmt.Errorf("%s: %w", f.path, err)
	}
	if err := sameEntries(f, data, readKeys, slices.Delete(slices.Clone(keys), found[0], found[0]+1)); err != nil {
		return err
	}
	return a.apply(&edit{
		file: f, data: data, mode: modeSecretFile, inForce: inForce,
		done: fmt.Sprintf("The API key of %q is no longer in %s (it was %s).", user, f.path, describeKey(keys, found[0])),
		after: func(checkedChange) error {
			a.noteComment(f, comment)
			return nil
		},
	})
}

// keysOf returns the positions of the keys of a user, those of them whose
// key_sha256 begins with sum and that have the caller_id, when these are
// given.
func keysOf(keys []auth.APIKeyEntry, user, sum, callerID string) []int {
	var found []int
	for i, k := range keys {
		if k.UserID == user && strings.HasPrefix(strings.ToLower(strings.TrimSpace(k.KeySHA256)), strings.ToLower(sum)) &&
			(callerID == "" || k.CallerID == callerID) {
			found = append(found, i)
		}
	}
	return found
}

// describeKey says which key an entry is, without anything that would help to
// guess it.
func describeKey(keys []auth.APIKeyEntry, at int) string {
	k := keys[at]
	text := fmt.Sprintf("key %d of the file", at+1)
	if sum := strings.TrimSpace(k.KeySHA256); sum != "" {
		text += ", key_sha256 " + sum[:min(sumPrefix, len(sum))] + "..."
	} else {
		text += ", with a key_hash only"
	}
	if k.CallerID != "" {
		text += fmt.Sprintf(", caller_id %q", k.CallerID)
	}
	return text
}
