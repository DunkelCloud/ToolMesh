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
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/authz"
	"github.com/DunkelCloud/ToolMesh/internal/config"
)

// Exit codes of the commands that change the configuration.
const (
	adminOK     = 0
	adminFailed = 1 // nothing was written
	adminUsage  = 2 // wrong arguments, or one is missing and nobody can be asked
)

const (
	userUsageText = `Usage:
  toolmesh user add <name> [--role R]... [--plan P] [--company C] [--password-stdin] [--dry-run]
  toolmesh user set-password <name> [--password-stdin] [--dry-run]
  toolmesh user remove <name> [--dry-run]

Changes the users in users.yaml, who sign in with a password.

  --role R          a role of the user; more than one with --role a,b or by
                    repeating it. The role admin may call every tool.
  --plan P          the plan of the user. With the default authorization, pro
                    may call every tool and free those that only read.
  --company C       the company of the user
  --password-stdin  read the password from stdin, as scripts need it. At a
                    terminal it is asked for all the same, and not shown.
                    There is no argument for the password: other users of the
                    machine could read it in the list of processes.
` + dryRunUsage

	apikeyUsageText = `Usage:
  toolmesh apikey add <user_id> [--role R]... [--plan P] [--company C] [--caller-id ID] [--dry-run]
  toolmesh apikey remove <user_id> [--sha256 PREFIX] [--caller-id ID] [--dry-run]

Changes the API keys in apikeys.yaml. add makes a new key and prints it on
stdout, once: the file keeps only its SHA-256.

  --role R          a role of the key; more than one with --role a,b or by
                    repeating it. The role admin may call every tool.
  --plan P          the plan of the key. With the default authorization, pro
                    may call every tool and free those that only read.
  --company C       the company of the key
  --caller-id ID    the name of the client that uses the key; with remove, the
                    key to remove when the user_id has more than one
  --sha256 PREFIX   the key to remove, by the beginning of its key_sha256
` + dryRunUsage

	backendUsageText = `Usage:
  toolmesh backend add <name> [--dadl FILE] [--url URL] [--dry-run]

Adds a REST API to backends.yaml. Its DADL file has to be in the DADL
directory. The command names the credentials the API needs, and neither asks
for their values nor writes them anywhere.

  --dadl FILE       the DADL file, <name>.dadl without this flag
  --url URL         the address of the API, when it is another than in the
                    DADL file or that names none
` + dryRunUsage

	dryRunUsage = `  --dry-run         print the new file on stdout and write nothing

The file keeps its comments, the order of its entries, its owner and its
mode, and a running ToolMesh puts the change in force without a restart. With
Compose:
  docker compose run --rm toolmesh-admin <the command without "toolmesh">

Exit codes: 0 done, 1 not done, 2 wrong usage.
`
)

// The commands that change the configuration, and their verbs.
const (
	cmdUser     = "user"
	cmdAPIKey   = "apikey"
	cmdBackend  = "backend"
	verbAdd     = "add"
	verbRemove  = "remove"
	verbSetPass = "set-password"
)

// adminCommand is a word behind "toolmesh" with the verbs it knows.
type adminCommand struct {
	usage string
	verbs map[string]func(a *admin, args []string) error
}

var adminCommands = map[string]adminCommand{
	cmdUser: {userUsageText, map[string]func(*admin, []string) error{
		verbAdd: (*admin).userAdd, verbSetPass: (*admin).userSetPassword, verbRemove: (*admin).userRemove,
	}},
	cmdAPIKey: {apikeyUsageText, map[string]func(*admin, []string) error{
		verbAdd: (*admin).apikeyAdd, verbRemove: (*admin).apikeyRemove,
	}},
	cmdBackend: {backendUsageText, map[string]func(*admin, []string) error{
		verbAdd: (*admin).backendAdd,
	}},
}

// admin runs one command that changes the configuration.
type admin struct {
	commandIO
	ctx    context.Context //nolint:containedctx // lives as long as the one command
	cfg    *config.Config
	usage  string
	dryRun bool
	store  onceStore
	held   chan os.Signal // signals that wait for the end of the command
}

// usageError is a mistake in the arguments.
type usageError struct{ text string }

// Error implements error.
func (e usageError) Error() string { return e.text }

func usagef(format string, args ...any) error { return usageError{fmt.Sprintf(format, args...)} }

// runAdmin runs "toolmesh user", "apikey" and "backend".
func runAdmin(name string, args []string, streams commandIO) int {
	command := adminCommands[name]
	if len(args) == 0 {
		_, _ = fmt.Fprint(streams.stderr, command.usage)
		return adminUsage
	}
	run, ok := command.verbs[args[0]]
	if !ok {
		_, _ = fmt.Fprint(streams.stderr, command.usage)
		if isHelp(args[0]) {
			return adminOK
		}
		return adminUsage
	}
	return newAdmin(command.usage, streams).report("toolmesh "+name+" "+args[0], func(a *admin) error { return run(a, args[1:]) })
}

// newAdmin returns the runner of one command. What is wrong with the settings
// is for "toolmesh check" to say: the command needs the paths only.
func newAdmin(usage string, streams commandIO) *admin {
	cfg, _, _ := config.Check()
	return &admin{commandIO: streams, ctx: context.Background(), cfg: cfg, usage: usage, held: make(chan os.Signal, 1)}
}

// report runs a command and says what went wrong.
func (a *admin) report(name string, run func(*admin) error) int {
	defer signal.Stop(a.held)
	err := run(a)
	var usage usageError
	switch {
	case err == nil:
		return adminOK
	case errors.Is(err, flag.ErrHelp):
		return adminOK
	case errors.As(err, &usage):
		a.sayf("%s: %s\nSee %s --help", name, usage.text, name)
		return adminUsage
	}
	a.sayf("%s: %v", name, err)
	return adminFailed
}

func isHelp(arg string) bool {
	return arg == "help" || arg == "-h" || arg == "-help" || arg == "--help"
}

// sayf prints a line for the person who runs the command. It goes to stderr:
// stdout is for what a script reads.
func (a *admin) sayf(format string, args ...any) {
	_, _ = fmt.Fprintf(a.stderr, format+"\n", args...)
}

// newFlagSet returns a set of flags that prints nothing: report says what is
// wrong.
func newFlagSet() *flag.FlagSet {
	fs := flag.NewFlagSet("", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// flags returns the flags every command has that changes one file.
func (a *admin) flags() *flag.FlagSet {
	fs := newFlagSet()
	fs.BoolVar(&a.dryRun, "dry-run", false, "")
	return fs
}

// parse reads the flags, which may stand in front of the other arguments and
// behind them, and returns these.
func (a *admin) parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var rest []string
	for {
		if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprint(a.stderr, a.usage)
			return nil, err
		} else if err != nil {
			return nil, usageError{err.Error()}
		}
		read := args[:len(args)-fs.NArg()]
		args = fs.Args()
		if len(read) > 0 && read[len(read)-1] == "--" {
			return append(rest, args...), nil
		}
		if len(args) == 0 {
			return rest, nil
		}
		rest, args = append(rest, args[0]), args[1:]
	}
}

// parseOne is parse for a command about one thing, whose name it returns.
func (a *admin) parseOne(fs *flag.FlagSet, args []string, what string) (string, error) {
	rest, err := a.parse(fs, args)
	if err != nil {
		return "", err
	}
	// The arguments are not repeated: a password can be among them.
	if len(rest) != 1 {
		return "", usagef("it takes one %s, and there are %d arguments", what, len(rest))
	}
	return rest[0], checkName(what, rest[0])
}

// nameList is a flag that can be repeated and takes several names separated
// by commas.
type nameList []string

// String implements flag.Value.
func (l *nameList) String() string { return strings.Join(*l, ",") }

// Set implements flag.Value.
func (l *nameList) Set(v string) error {
	for name := range strings.SplitSeq(v, ",") {
		name = strings.TrimSpace(name)
		if err := checkName("name", name); err != nil {
			return err
		}
		if !slices.Contains(*l, name) {
			*l = append(*l, name)
		}
	}
	return nil
}

// caller is who a user or an API key is to the authorization.
type caller struct {
	id, company, plan string
	roles             nameList
}

func (c *caller) flags(fs *flag.FlagSet) {
	fs.Var(&c.roles, "role", "")
	fs.StringVar(&c.plan, "plan", "", "")
	fs.StringVar(&c.company, "company", "", "")
}

// check checks the plan and the company, which may be missing.
func (c *caller) check() error {
	for what, v := range map[string]string{"--plan": c.plan, "--company": c.company} {
		if v != "" {
			if err := checkName(what, v); err != nil {
				return err
			}
		}
	}
	return nil
}

// maxNameBytes bounds a name. Longer ones cannot store credentials of their
// own.
const maxNameBytes = 256

// checkName refuses a name nobody means to give: a login with it would fail,
// or look like another one in a log.
func checkName(what, name string) error {
	switch {
	case name == "":
		return usagef("the %s is empty", what)
	case len(name) > maxNameBytes:
		return usagef("the %s is longer than %d bytes", what, maxNameBytes)
	case !utf8.ValidString(name) || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }):
		return usagef("the %s has characters that cannot be printed", what)
	case strings.TrimSpace(name) != name:
		return usagef("the %s has spaces around it", what)
	}
	return nil
}

// apply checks the configuration with an edit and puts the new file in place,
// or prints it with --dry-run.
func (a *admin) apply(e *edit) error {
	change := a.checkChange(e)
	if len(change.refused) > 0 {
		return fmt.Errorf("nothing was written to %s, the change would bring %s:\n%s",
			e.file.path, counted(len(change.refused), "error"), findingLines(change.refused))
	}
	if a.dryRun {
		if _, err := a.stdout.Write(e.data); err != nil {
			return fmt.Errorf("print the new file: %w", err)
		}
		a.sayf("Nothing was written (--dry-run).")
	} else {
		// From here on the command ends by itself in a moment. Interrupted, it
		// could leave a half-written file behind, or a key nobody has seen.
		signal.Notify(a.held, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
		if err := e.file.replace(e.data, e.mode); err != nil {
			return err
		}
		if change.errors == 0 && !change.notReloaded && e.inForce != "" {
			a.sayf("%s %s", e.done, e.inForce)
		} else {
			a.sayf("%s", e.done)
		}
	}
	switch {
	case change.errors > 0:
		a.sayf("With the change, %s has %s from before, and ToolMesh may not load it until they are gone: see toolmesh check.", e.file.path, counted(change.errors, "error"))
	case change.notReloaded:
		a.sayf("The change is NOT in force in a ToolMesh that runs: it refuses the file because of a mistake that was there before, and goes on with what it loaded last. Correct what toolmesh check says about %s.", e.file.path)
	}
	if len(change.noticed) > 0 {
		a.sayf("With the change, toolmesh check also reports:\n%s", findingLines(change.noticed))
	}
	if e.after == nil {
		return nil
	}
	return e.after(change)
}

// findingLines returns the findings as lines, indented.
func findingLines(findings []finding) string {
	lines := make([]string, len(findings))
	for i, f := range findings {
		lines[i] = "  " + f.line()
	}
	return strings.Join(lines, "\n")
}

// noteUncovered says so when no grant that is known here covers a caller: the
// login works then, and every call is refused.
func (a *admin) noteUncovered(c caller) {
	if a.cfg.AuthzMode != config.AuthzModeEmbedded {
		return // the grants are somewhere else, or there are none
	}
	file, err := authz.LoadFile(a.cfg.AuthzConfigPath)
	if err != nil {
		return // toolmesh check says what is wrong with it
	}
	policy, err := authz.ResolvePolicy(authz.PolicyInput{File: file, EnvPreset: a.cfg.AuthzPreset, DefaultPreset: authz.PresetTeam, Owner: a.cfg.AuthUser})
	if err != nil || slices.ContainsFunc(policy.Grants, func(g authz.Grant) bool {
		return g.Everyone || g.User != "" && g.User == c.id || g.Plan != "" && g.Plan == c.plan ||
			g.Company != "" && g.Company == c.company || g.Role != "" && slices.Contains(c.roles, g.Role)
	}) {
		return
	}
	if file != nil {
		a.sayf("%s may call no tool yet: no grant in %s is for this caller, its roles, its plan or its company.", c.id, a.cfg.AuthzConfigPath)
		return
	}
	a.sayf("%s may call no tool yet. With the default authorization, the role admin and the plan pro allow every tool and the plan free those that only read; %s can grant single backends and tools.", c.id, filepath.Base(a.cfg.AuthzConfigPath))
}

// maxPasswordInput bounds what is read from stdin as a password. bcrypt takes
// far less.
const maxPasswordInput = 4096

// password returns the new password of a user, from stdin or typed twice.
func (a *admin) password(fromStdin bool, user string) (string, error) {
	var password string
	switch {
	case fromStdin && a.terminal == nil && a.typed:
		return "", usagef("stdin is a terminal, which would show the password; pass it through a pipe, or leave stderr at the terminal to be asked for it")
	case fromStdin && a.terminal == nil:
		data, err := io.ReadAll(io.LimitReader(a.stdin, maxPasswordInput+1))
		if err != nil {
			return "", fmt.Errorf("read the password from stdin: %w", err)
		}
		if len(data) > maxPasswordInput {
			return "", errors.New("the password on stdin is too long")
		}
		// The end of the line that echo and most programs add.
		password = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if strings.ContainsAny(password, "\r\n") {
			return "", errors.New("there is more than one line on stdin; the password is one line")
		}
	case a.terminal == nil:
		return "", usagef("there is no terminal to ask for the password at; pass it on stdin with --password-stdin")
	default:
		first, err := a.terminal.askSecret("Password for " + user + ": ")
		if err != nil {
			return "", fmt.Errorf("read the password: %w", err)
		}
		second, err := a.terminal.askSecret("The same again: ")
		if err != nil {
			return "", fmt.Errorf("read the password: %w", err)
		}
		if first != second {
			return "", errors.New("the two passwords differ")
		}
		password = first
	}
	switch {
	case password == "":
		return "", errors.New("the password is empty")
	case !utf8.ValidString(password) || strings.ContainsFunc(password, unicode.IsControl):
		return "", errors.New("the password has characters that no login page can send")
	}
	return password, nil
}

// inForce says when a running ToolMesh takes up a change of users.yaml or
// apikeys.yaml.
const inForce = "A running ToolMesh puts it in force within 10 seconds."

// commaList joins names for a message.
func commaList(names []string) string { return strings.Join(names, ", ") }
