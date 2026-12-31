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
	"strings"

	"github.com/DunkelCloud/ToolMesh/internal/auth"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
)

const cmdInit = "init"

const initUsageText = `Usage: toolmesh init [flags]

Sets up a new installation, up to the first tool call: a login and a first
API. At a terminal it asks for what the flags leave open; without one, --login
and --backend are needed. It does the same as toolmesh apikey add or user add
and toolmesh backend add, and leaves alone what is there already.

  --login KIND      api-key or password: how the first client signs in. An API
                    key suits Claude Code and scripts, a password the clients
                    that open a browser, such as Claude Desktop.
  --user NAME       the first user, owner without this flag. The user gets the
                    role admin and the plan pro.
  --password-stdin  read the password from stdin instead of asking for it
  --backend NAME    the name of the first API
  --dadl FILE       its DADL file, <NAME>.dadl without this flag
  --url URL         its address, when it is another than in the DADL file or
                    that names none

With Compose:
  docker compose run --rm toolmesh-admin init

Exit codes: 0 done, 1 not done or only in part, 2 wrong usage.
`

// The kinds of login "toolmesh init" sets up.
const (
	loginAPIKey   = "api-key"
	loginPassword = "password"
)

// firstBackend is the API "toolmesh init" suggests: its DADL ships with
// ToolMesh, and it needs no credential.
const firstBackend = "hackernews"

// initRun is one run of "toolmesh init".
type initRun struct {
	*admin
	login     string
	user      caller
	fromStdin bool
	backend   newBackend
}

// runInit runs "toolmesh init".
func runInit(args []string, streams commandIO) int {
	return newAdmin(initUsageText, streams).report("toolmesh init", func(a *admin) error { return a.initialize(args) })
}

func (a *admin) initialize(args []string) error {
	r := &initRun{admin: a}
	fs := newFlagSet()
	fs.StringVar(&r.login, "login", "", "")
	fs.StringVar(&r.user.id, "user", "owner", "")
	fs.BoolVar(&r.fromStdin, flagPasswordStdin, false, "")
	fs.StringVar(&r.backend.name, "backend", "", "")
	fs.StringVar(&r.backend.dadl, "dadl", "", "")
	fs.StringVar(&r.backend.url, "url", "", "")
	rest, err := a.parse(fs, args)
	switch {
	case err != nil:
		return err
	case len(rest) > 0:
		return usagef("it takes flags only")
	case r.login != "" && r.login != loginAPIKey && r.login != loginPassword:
		return usagef("--login is %s or %s", loginAPIKey, loginPassword)
	case r.fromStdin && r.login != loginPassword:
		return usagef("--%s goes with --login %s", flagPasswordStdin, loginPassword)
	case r.backend.name == "" && r.backend.dadl+r.backend.url != "":
		return usagef("--dadl and --url go with --backend")
	}
	if err := checkName("--user", r.user.id); err != nil {
		return err
	}
	r.user.roles, r.user.plan = nameList{"admin"}, "pro"

	// All questions come first, and what can be wrong with the answers, so
	// that nothing is written when one of them does not do.
	var edits []*edit
	switch add, err := r.chooseBackend(); {
	case err != nil:
		return err
	case add:
		e, err := a.newEntry(r.backend)
		if err != nil {
			return err
		}
		edits = append(edits, e)
	}
	addLogin, err := r.chooseLogin()
	if err != nil {
		return err
	}
	if addLogin {
		var e *edit
		if r.login == loginPassword {
			e, err = a.newUser(r.user, r.fromStdin)
		} else {
			e, err = a.newKey(r.user, "")
		}
		if err != nil {
			return err
		}
		edits = append(edits, e)
	}
	for i, e := range edits {
		if err := a.apply(e); err != nil {
			if i > 0 {
				err = fmt.Errorf("%w\nThe backend %q is there. Run toolmesh init again for the login", err, r.backend.name)
			}
			return err
		}
	}
	a.sayf("%s", r.nextSteps(addLogin))
	return nil
}

// chooseBackend settles which backend to add. It returns false when there is
// nothing to add.
func (r *initRun) chooseBackend() (bool, error) {
	f, err := openConfigFile(r.cfg.BackendsConfigPath)
	if err != nil {
		return false, err
	}
	var entries backend.BackendConfig
	backend.CheckBackendConfig(f.data, &entries) // newEntry reports what is wrong
	wanted := func(e backend.BackendEntry) bool { return r.backend.name == "" || e.Name == r.backend.name }
	if i := slices.IndexFunc(entries.Backends, wanted); i >= 0 {
		r.sayf("%s has the backend %q already.", f.path, entries.Backends[i].Name)
		r.backend = newBackend{name: entries.Backends[i].Name}
		return false, nil
	}
	if r.backend.name != "" {
		return true, nil
	}
	if r.terminal == nil {
		return false, usagef("without a terminal to ask at, name the first API with --backend, for example --backend %s", firstBackend)
	}
	var names []string
	for _, file := range r.dadlFiles() {
		names = append(names, strings.TrimSuffix(file, dadlSuffix))
	}
	if len(names) == 0 {
		return false, fmt.Errorf("there is no DADL file in %s, which a first API needs; there are files for many APIs at https://dadl.ai/browse", r.cfg.DADLDir)
	}
	suggested := names[0]
	if slices.Contains(names, firstBackend) {
		suggested = firstBackend
	}
	r.sayf("Which API comes first? There are DADL files for: %s", commaList(names))
	answer, err := r.terminal.ask("API [" + suggested + "]: ")
	if err != nil {
		return false, fmt.Errorf("read the answer: %w", err)
	}
	if answer == "" {
		answer = suggested
	}
	if !slices.Contains(names, answer) {
		return false, fmt.Errorf("there is no DADL file for %q in %s; nothing was written", answer, r.cfg.DADLDir)
	}
	r.backend.name = answer
	return true, nil
}

// chooseLogin settles which login to add. It returns false when there is one
// already.
func (r *initRun) chooseLogin() (bool, error) {
	_, users, err := r.openUsers()
	if err != nil {
		return false, err
	}
	_, keys, err := r.openKeys()
	if err != nil {
		return false, err
	}
	hasUser := slices.ContainsFunc(users, func(u auth.UserEntry) bool { return u.Username == r.user.id })
	hasKey := len(keysOf(keys, r.user.id, "", "")) > 0
	switch {
	case r.login == loginAPIKey && hasKey, r.login == "" && len(keys) > 0:
		r.sayf("%s has an API key already; toolmesh apikey add makes another one.", r.cfg.APIKeysConfigPath)
		r.login = loginAPIKey
		return false, nil
	case r.login == loginPassword && hasUser, r.login == "" && len(users) > 0:
		r.sayf("%s has a user already; toolmesh user add adds another one.", r.cfg.UsersConfigPath)
		r.login = loginPassword
		return false, nil
	case r.login != "":
		return true, nil
	case r.terminal == nil:
		return false, usagef("without a terminal to ask at, choose the login with --login %s or --login %s", loginAPIKey, loginPassword)
	}
	r.sayf(`How does the first client sign in?
  1  with an API key: Claude Code, scripts
  2  with a password: clients that open a browser, such as Claude Desktop and claude.ai`)
	answer, err := r.terminal.ask("Login [1]: ")
	if err != nil {
		return false, fmt.Errorf("read the answer: %w", err)
	}
	switch answer {
	case "", "1", loginAPIKey:
		r.login = loginAPIKey
	case "2", loginPassword:
		r.login = loginPassword
	default:
		return false, fmt.Errorf("%q is none of the answers; nothing was written", answer)
	}
	return true, nil
}

// nextSteps says how to get from the configuration to the first tool call.
func (r *initRun) nextSteps(newLogin bool) string {
	const url = "http://localhost:8123/mcp"
	connect := `claude mcp add -t http -s user toolmesh ` + url + `
     and sign in from /mcp in Claude Code as ` + r.user.id + `. Claude Desktop and claude.ai need
     an https address: see "Connecting clients" in README.md.`
	if r.login == loginAPIKey {
		key := "<YOUR_API_KEY>"
		if newLogin {
			key = "<the key>"
		}
		connect = `claude mcp add -t http -H "Authorization: Bearer ` + key + `" -s user toolmesh ` + url
	}
	question := `for something that needs ` + r.backend.name
	if r.backend.name == firstBackend {
		question = `"What are the top stories on Hacker News right now?"`
	}
	return `
Next:
  1. Start ToolMesh, unless it runs already. It needs a file .env, which can be
     a copy of .env.example:
     docker compose up -d
  2. Connect a client, for example Claude Code:
     ` + connect + `
  3. Ask it ` + question
}
