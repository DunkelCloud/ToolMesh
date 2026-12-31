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
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/auth"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
)

const (
	adminAlice    = "alice"
	adminBob      = "bob"
	adminPassword = "correct horse battery" //nolint:gosec // test fixture, not a credential
	adminHackerNs = "hackernews"
	adminItems    = "items"
	adminRole     = "admin"
	adminOther    = "carol"
	adminMistyped = "correct horse batery"
	adminNoURL    = "is no address"
	adminDADL     = "other.dadl"
	onWindows     = "windows"

	argPassStdin = "--password-stdin"
	argDryRun    = "--dry-run"
	argRole      = "--role"
	argPlan      = "--plan"
	argDADL      = "--dadl"
	argURL       = "--url"
	argSHA256    = "--sha256"
	argCallerID  = "--caller-id"
	argLogin     = "--login"
	argBackend   = "--backend"
	argHelp      = "--help"

	// adminUsers is a users.yaml as people write it. The hash is one of
	// "secret" with the lowest cost.
	adminUsers = `# Users of the example team
users:
  # The boss
  - username: 'alice'   # since 2024
    password_hash: "$2a$04$.KsxSRpTChwHFrW2qfCPju52JjBxx05mLUWA1y14r0ehXeKhZj6Hu"
    roles: [ admin,  ops ]

  # Everybody else
  - username: carol
    password_hash: "!"
    plan: free

# end of the list
`
	adminKeys = `keys:
  # The agent
  - key_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    user_id: alice
    roles: [admin]
    caller_id: laptop
  - key_sha256: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
    user_id: alice
    roles: [admin]
  - key_sha256: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
    user_id: bob
    plan: pro
`
)

// commandResult is what a command printed and returned.
type commandResult struct {
	code        int
	out, errOut string
}

// command runs a command as main does.
func command(t *testing.T, stdin string, person terminal, args ...string) commandResult {
	t.Helper()
	logger := slog.Default()
	defer slog.SetDefault(logger)
	var out, errOut bytes.Buffer
	code := runCommand(args[0], args[1:], commandIO{stdin: strings.NewReader(stdin), stdout: &out, stderr: &errOut, terminal: person})
	return commandResult{code: code, out: out.String(), errOut: errOut.String()}
}

// person answers the questions of a command.
type person struct {
	answers []string
	asked   []string
}

func (p *person) ask(question string) (string, error) {
	p.asked = append(p.asked, question)
	if len(p.asked) > len(p.answers) {
		return "", io.EOF
	}
	return p.answers[len(p.asked)-1], nil
}

func (p *person) askSecret(question string) (string, error) { return p.ask(question) }

// read returns a file of the installation.
func (d docInstallation) read(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(d.dir, name)) //nolint:gosec // a file below t.TempDir()
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func (d docInstallation) has(name string) bool {
	_, err := os.Stat(filepath.Join(d.dir, name))
	return err == nil
}

// newAdminInstallation is an installation with users, keys and two DADLs.
func newAdminInstallation(t *testing.T) docInstallation {
	t.Helper()
	d := newDocInstallation(t)
	d.write(t, fileUsers, adminUsers)
	d.write(t, fileAPIKeys, adminKeys)
	d.write(t, fileItems, checkItemsDADL)
	return d
}

// want fails unless a command ended with the code and said the texts.
func (r commandResult) want(t *testing.T, code int, texts ...string) {
	t.Helper()
	if r.code != code {
		t.Errorf("exit code %d, want %d", r.code, code)
	}
	for _, text := range texts {
		if !strings.Contains(r.errOut, text) {
			t.Errorf("%q is not in the messages", text)
		}
	}
	if t.Failed() {
		t.Fatalf("stdout:\n%s\nstderr:\n%s", r.out, r.errOut)
	}
}

// Whoever the command adds can sign in, and what was in the file stays as it
// was. The password is nowhere but in the head of the user.
func TestUserAdd(t *testing.T) {
	d := newAdminInstallation(t)
	r := command(t, adminPassword+"\r\n", nil, cmdUser, verbAdd, argRole, "ops,support", adminBob, argPlan, "pro", argRole, "ops", "--company", "Example & Co", argPassStdin)
	r.want(t, adminOK, `The user "bob" is in`)

	after := d.read(t, fileUsers)
	kept, added, _ := strings.Cut(after, "  - username: bob\n")
	rest := regexp.MustCompile(`^    password_hash: "\$2a\$10\$[^"]+"\n    company: Example & Co\n    plan: pro\n    roles: \[ops, support\]\n`)
	if got := strings.TrimSuffix(kept, "\n") + rest.ReplaceAllString(added, ""); got != adminUsers {
		t.Errorf("the file is now\n%s", after)
	}
	for where, text := range map[string]string{"file": after, "stdout": r.out, "stderr": r.errOut} {
		if strings.Contains(text, adminPassword) {
			t.Errorf("the password is in the %s", where)
		}
	}

	users, err := auth.NewUserStore(filepath.Join(d.dir, fileUsers), nil)
	if err != nil || len(users.Problems()) > 0 {
		t.Fatalf("the file does not load: %v, %v", err, users.Problems())
	}
	for _, login := range []struct {
		name, password string
		ok             bool
	}{{adminBob, adminPassword, true}, {adminBob, adminPassword + "\r\n", false}, {adminAlice, "secret", true}} {
		if u, err := users.Authenticate(context.Background(), login.name, login.password); err != nil || (u != nil) != login.ok {
			t.Errorf("login of %s: %v, %v, want success %v", login.name, u, err, login.ok)
		}
	}
}

func TestUserAdd_NewFile(t *testing.T) {
	d := newDocInstallation(t)
	p := &person{answers: []string{adminPassword, adminPassword}}
	r := command(t, "", p, cmdUser, verbAdd, adminBob)
	r.want(t, adminOK, "TOOLMESH_AUTH_PASSWORD no longer does", "bob may call no tool yet")
	if len(p.asked) != 2 {
		t.Errorf("asked %q", p.asked)
	}
	info, err := os.Stat(filepath.Join(d.dir, fileUsers))
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != onWindows && info.Mode().Perm() != modeSecretFile {
		t.Errorf("mode %v", info.Mode())
	}
	if !strings.HasPrefix(d.read(t, fileUsers), "users:\n  - username: bob\n") {
		t.Errorf("the file is\n%s", d.read(t, fileUsers))
	}
}

func TestUserSetPassword(t *testing.T) {
	d := newAdminInstallation(t)
	r := command(t, adminPassword, nil, cmdUser, verbSetPass, adminOther, argPassStdin)
	r.want(t, adminOK, `The user "carol" has a new password`)
	want := regexp.MustCompile(`"!"`).ReplaceAllString(adminUsers, `"HASH"`)
	if got := regexp.MustCompile(`"\$2a\$10\$[^"]+"`).ReplaceAllString(d.read(t, fileUsers), `"HASH"`); got != want {
		t.Errorf("the file is now\n%s", got)
	}
	users, err := auth.NewUserStore(filepath.Join(d.dir, fileUsers), nil)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := users.Authenticate(context.Background(), adminOther, adminPassword); err != nil || u == nil || u.Plan != "free" {
		t.Errorf("login: %+v, %v", u, err)
	}
}

func TestUserRemove(t *testing.T) {
	d := newAdminInstallation(t)
	d.write(t, fileAuthz, "preset: team\ngrants:\n  - user: alice\n    all_tools: true\n")
	d.write(t, fileAPIKeys, "keys: []\n")
	r := command(t, "", nil, cmdUser, verbRemove, adminAlice)
	// The grant is not the command's to change, but it says that it is there.
	r.want(t, adminOK, `The user "alice" is no longer in`, "The comment above the entry is still there, in line 3", codeUserUnknown)
	if got := d.read(t, fileUsers); strings.Contains(got, adminAlice) || !strings.Contains(got, "  # The boss\n\n  # Everybody else\n  - username: carol\n") {
		t.Errorf("the file is now\n%s", got)
	}

	d = newAdminInstallation(t)
	command(t, "", nil, cmdUser, verbRemove, adminAlice).want(t, adminOK, "still has 2 API keys of \"alice\"")

	command(t, "", nil, cmdUser, verbRemove, adminOther).want(t, adminOK, "lists no users")
	if got := d.read(t, fileUsers); !strings.Contains(got, "users: []\n") {
		t.Errorf("the file is now\n%s", got)
	}
}

// The new key is accepted, is printed once and is not in the file.
func TestAPIKeyAdd(t *testing.T) {
	d := newAdminInstallation(t)
	r := command(t, "", nil, cmdAPIKey, verbAdd, "ci", argRole, adminRole, "--company", "example", argCallerID, "runner")
	r.want(t, adminOK, `A new API key of "ci" is in`)
	key := strings.TrimSuffix(r.out, "\n")
	if !regexp.MustCompile(`^tm_[0-9a-f]{64}$`).MatchString(key) {
		t.Fatalf("stdout %q", r.out)
	}
	after := d.read(t, fileAPIKeys)
	if !strings.HasPrefix(after, adminKeys) || strings.Contains(after, key) || strings.Contains(r.errOut, key) {
		t.Errorf("stderr:\n%s\nfile:\n%s", r.errOut, after)
	}
	keys, err := auth.NewAPIKeyStore(filepath.Join(d.dir, fileAPIKeys), nil)
	if err != nil {
		t.Fatal(err)
	}
	entry := keys.Find(key)
	if entry == nil || entry.UserID != "ci" || entry.CompanyID != "example" || entry.CallerID != "runner" || !slices.Equal(entry.Roles, []string{adminRole}) {
		t.Errorf("the key belongs to %+v", entry)
	}
}

func TestAPIKeyAdd_NotPrinted(t *testing.T) {
	d := newDocInstallation(t)
	var errOut bytes.Buffer
	code := runAdmin(cmdAPIKey, []string{verbAdd, "ci"}, commandIO{stdin: strings.NewReader(""), stdout: failingWriter{}, stderr: &errOut})
	m := regexp.MustCompile(`toolmesh apikey remove "ci" --sha256 ([0-9a-f]{12})`).FindStringSubmatch(errOut.String())
	if code != adminFailed || m == nil {
		t.Fatalf("exit code %d, %s", code, &errOut)
	}
	command(t, "", nil, cmdAPIKey, verbRemove, "ci", argSHA256, m[1]).want(t, adminOK)
	if got := d.read(t, fileAPIKeys); got != "keys: []\n" {
		t.Errorf("the file is now %q", got)
	}
}

func TestAPIKeyRemove(t *testing.T) {
	first, second, third := "a", "b", "c"
	tests := []struct {
		name string
		args []string
		gone string // the character its key_sha256 consists of
		say  string
	}{
		{"the only one", []string{adminBob}, third, `The API key of "bob" is no longer in`},
		{"by its sum", []string{adminAlice, argSHA256, "BBBB"}, second, "key 2 of the file, key_sha256 bbbbbbbbbbbb..."},
		{"by its caller_id", []string{argCallerID, "laptop", adminAlice}, first, "The comment above the entry"},
		{"several", []string{adminAlice}, "", "has 2 such keys"},
		{"no key", []string{"dave"}, "", `has no key of the user_id "dave"`},
		{"none with this sum", []string{adminAlice, argSHA256, third}, "", "has no such key"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newAdminInstallation(t)
			code := adminOK
			if tt.gone == "" {
				code = adminFailed
			}
			command(t, "", nil, append([]string{cmdAPIKey, verbRemove}, tt.args...)...).want(t, code, tt.say)
			after := d.read(t, fileAPIKeys)
			for _, c := range []string{first, second, third} {
				if there := strings.Contains(after, strings.Repeat(c, 64)); there != (c != tt.gone) {
					t.Errorf("key %s is there: %v", c, there)
				}
			}
		})
	}
}

func TestBackendAdd(t *testing.T) {
	const noAddress = `spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
backend:
  name: own
  type: rest
  base_url: "{INSTANCE_URL}"
  tools:
    list: {method: GET, path: /items, access: read}
`
	const address = "https://own.example.com/api"
	tests := []struct {
		name   string
		args   []string
		person *person
		want   string
		say    []string
	}{
		{"credential", []string{adminItems}, nil, "  - name: items\n    transport: rest\n    dadl: items.dadl\n",
			[]string{"It needs the credential CREDENTIAL_ITEMS_TOKEN", "Unless .env has it already"}},
		{"no credential, with an address", []string{"mine", argDADL, "own.dadl", argURL, address}, nil, "  - name: mine\n    transport: rest\n    dadl: own.dadl\n    url: \"" + address + "\"\n",
			[]string{"A running ToolMesh loads the backend within 5 seconds"}},
		{"asks for the address", []string{"own"}, &person{answers: []string{address}}, "    url: \"" + address + "\"\n", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newAdminInstallation(t)
			d.write(t, "dadl/own.dadl", noAddress)
			d.write(t, fileBackends, "# APIs\nbackends: [] # none yet\n")
			var who terminal
			if tt.person != nil {
				who = tt.person
			}
			command(t, "", who, append([]string{cmdBackend, verbAdd}, tt.args...)...).want(t, adminOK, tt.say...)
			got := d.read(t, fileBackends)
			if !strings.HasPrefix(got, "# APIs\nbackends: # none yet\n") || !strings.HasSuffix(got, tt.want) {
				t.Errorf("the file is now\n%s", got)
			}
			var entries backend.BackendConfig
			if problems := backend.CheckBackendConfig([]byte(got), &entries); len(problems) > 0 || len(entries.Backends) != 1 {
				t.Errorf("read as %+v, %v", entries, problems)
			}
		})
	}
}

// A shell completes the path of the file, and the entry needs its name.
func TestBackendAdd_PathOfTheFile(t *testing.T) {
	d := newAdminInstallation(t)
	t.Chdir(d.dir)
	command(t, "", nil, cmdBackend, verbAdd, adminItems, argDADL, "dadl/items.dadl").want(t, adminOK)
	if got := d.read(t, fileBackends); !strings.Contains(got, "dadl: items.dadl\n") {
		t.Errorf("the file is now\n%s", got)
	}
}

// What a command refuses leaves every file as it is.
func TestAdmin_Refused(t *testing.T) {
	const other = "dadl/other.dadl"
	tests := []struct {
		name  string
		files map[string]string
		stdin string
		who   *person
		args  []string
		code  int
		say   string
	}{
		{name: "no verb", args: []string{cmdUser}, code: adminUsage, say: "Usage:"},
		{name: "unknown verb", args: []string{cmdUser, "delete", adminBob}, code: adminUsage, say: "Usage:"},
		{name: "unknown flag", args: []string{cmdUser, verbAdd, adminBob, "--password=" + adminPassword}, code: adminUsage, say: "not defined: -password\n"},
		{name: "password as an argument", args: []string{cmdUser, verbAdd, adminBob, adminPassword}, code: adminUsage, say: "takes one username, and there are 2 arguments"},
		{name: "no name", args: []string{cmdAPIKey, verbAdd}, code: adminUsage, say: "takes one user_id"},
		{name: "empty name", args: []string{cmdAPIKey, verbAdd, ""}, code: adminUsage, say: "the user_id is empty"},
		{name: "spaces around the name", args: []string{cmdUser, verbAdd, " bob"}, code: adminUsage, say: "spaces around it"},
		{name: "control characters", args: []string{cmdUser, verbAdd, "bob\nroles: [admin]"}, code: adminUsage, say: "cannot be printed"},
		{name: "long name", args: []string{cmdUser, verbAdd, strings.Repeat("b", 257)}, code: adminUsage, say: "longer than 256 bytes"},
		{name: "empty role", args: []string{cmdUser, verbAdd, adminBob, argRole, "admin,"}, code: adminUsage, say: "the name is empty"},
		{name: "plan with spaces around it", args: []string{cmdUser, verbAdd, adminBob, argPlan, "pro "}, code: adminUsage, say: "the --plan has spaces"},
		{name: "caller_id with spaces around it", args: []string{cmdAPIKey, verbAdd, adminBob, argCallerID, " x"}, code: adminUsage, say: "the --caller-id has spaces"},
		{name: "nobody to ask for the password", args: []string{cmdUser, verbAdd, adminBob}, code: adminUsage, say: argPassStdin},
		{name: "empty password", args: []string{cmdUser, verbAdd, adminBob, argPassStdin}, stdin: "\n", code: adminFailed, say: "the password is empty"},
		{name: "two lines", args: []string{cmdUser, verbAdd, adminBob, argPassStdin}, stdin: "one\ntwo\n", code: adminFailed, say: "more than one line"},
		{name: "long password", args: []string{cmdUser, verbAdd, adminBob, argPassStdin}, stdin: strings.Repeat("x", 73), code: adminFailed, say: "longer than 72 bytes"},
		{name: "endless password", args: []string{cmdUser, verbAdd, adminBob, argPassStdin}, stdin: strings.Repeat("x", maxPasswordInput+1), code: adminFailed, say: "too long"},
		{name: "password no login page can send", args: []string{cmdUser, verbAdd, adminBob, argPassStdin}, stdin: "x\x00y", code: adminFailed, say: "no login page can send"},
		{name: "different passwords", args: []string{cmdUser, verbAdd, adminBob}, who: &person{answers: []string{adminPassword, adminMistyped}}, code: adminFailed, say: "the two passwords differ"},
		{name: "no answer", args: []string{cmdUser, verbAdd, adminBob}, who: &person{answers: []string{"one"}}, code: adminFailed, say: "read the password: EOF"},
		{name: "user there already", args: []string{cmdUser, verbAdd, adminAlice}, code: adminFailed, say: "toolmesh user set-password"},
		{name: "no such user", args: []string{cmdUser, verbSetPass, adminBob}, code: adminFailed, say: `has no user "bob"`},
		{name: "no users at all", files: map[string]string{fileUsers: "users:\n"}, args: []string{cmdUser, verbRemove, adminBob}, code: adminFailed, say: `has no user "bob"`},
		{name: "the user twice", files: map[string]string{fileUsers: "users:\n  - username: bob\n  - username: bob\n"}, args: []string{cmdUser, verbRemove, adminBob}, code: adminFailed, say: "more than one entry"},
		{name: "users merged in", files: map[string]string{fileUsers: "team: &team\n  users:\n    - username: alice\n<<: *team\n"}, args: []string{cmdUser, verbAdd, adminBob, argPassStdin}, stdin: "x", code: adminFailed, say: "takes over other keys"},
		{name: "broken file", files: map[string]string{fileUsers: "users:\n  - username: [\n"}, args: []string{cmdUser, verbAdd, adminBob, argPassStdin}, stdin: "x", code: adminFailed, say: "needs to be corrected first"},
		{name: "file in another form", files: map[string]string{fileUsers: "users: [{username: alice}]\n"}, args: []string{cmdUser, verbAdd, adminBob, argPassStdin}, stdin: "x", code: adminFailed, say: "written in brackets"},
		{name: "backend name", args: []string{cmdBackend, verbAdd, "my api"}, code: adminUsage, say: "letters, digits"},
		{name: "backend echo", args: []string{cmdBackend, verbAdd, "echo"}, code: adminUsage, say: "ToolMesh's own backend"},
		{name: "backend there already", files: map[string]string{fileBackends: "backends:\n  - name: items\n    transport: http\n    url: https://a.example.com\n"}, args: []string{cmdBackend, verbAdd, adminItems}, code: adminFailed, say: `has a backend "items" already`},
		{name: "broken backends", files: map[string]string{fileBackends: "backends: {\n"}, args: []string{cmdBackend, verbAdd, adminItems}, code: adminFailed, say: "needs to be corrected first"},
		{name: "no DADL", args: []string{cmdBackend, verbAdd, testBackendGitHub}, code: adminFailed, say: "there are items.dadl; name one with --dadl"},
		{name: "no address", files: map[string]string{other: strings.Replace(checkItemsDADL, "  base_url: https://api.example.com\n", "", 1)}, args: []string{cmdBackend, verbAdd, adminItems, argDADL, adminDADL}, code: adminUsage, say: "give it with --url"},
		{name: "address with a password", args: []string{cmdBackend, verbAdd, adminItems, argURL, "https://u:hunter2@api.example.com"}, code: adminUsage, say: "leave them out"},
		{name: "address with a query", args: []string{cmdBackend, verbAdd, adminItems, argURL, "https://api.example.com/?key=hunter2"}, code: adminUsage, say: "has a ? or a #"},
		{name: "DADL another backend does not load with", files: map[string]string{fileBackends: "backends:\n  - name: one\n    transport: rest\n    dadl: other.dadl\n    url: https://api.example.com\n", other: "backend: {\n"}, args: []string{cmdBackend, verbAdd, adminItems, argDADL, adminDADL, argURL, "https://api.example.com"}, code: adminFailed, say: "other.dadl:1: error: the file is not valid YAML"},
		{name: "address with a space", args: []string{cmdBackend, verbAdd, adminItems, argURL, "https://api.example.com/v1 "}, code: adminUsage, say: adminNoURL},
		{name: "DADL somewhere else", files: map[string]string{"other.dadl": checkItemsDADL}, args: []string{cmdBackend, verbAdd, adminItems, argDADL, "../other.dadl"}, code: adminFailed, say: "where ToolMesh reads them; put it there first"},
		{name: "no address at all", args: []string{cmdBackend, verbAdd, adminItems, argURL, "api.example.com"}, code: adminUsage, say: adminNoURL},
		{name: "DADL that does not parse", files: map[string]string{other: "backend: [\n"}, args: []string{cmdBackend, verbAdd, "other"}, code: adminFailed, say: "the change would bring 1 error"},
		{name: "DADL with credentials of another backend", args: []string{cmdBackend, verbAdd, "mine", argDADL, "items.dadl"}, code: adminFailed, say: codeBackendRefused},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := newAdminInstallation(t)
			for name, content := range tt.files {
				d.write(t, name, content)
			}
			before := d.files(t)
			var who terminal
			if tt.who != nil {
				who = tt.who
			}
			r := command(t, tt.stdin, who, tt.args...)
			r.want(t, tt.code, tt.say)
			for _, secret := range []string{adminPassword, "hunter2"} {
				if strings.Contains(r.out+r.errOut, secret) {
					t.Errorf("the message repeats a secret: %s", r.errOut)
				}
			}
			if after := d.files(t); !slices.Equal(before, after) {
				t.Errorf("files before\n%s\nafter\n%s", strings.Join(before, "\n"), strings.Join(after, "\n"))
			}
		})
	}
}

// With --dry-run the new file is on stdout, complete, and nothing is written.
func TestAdmin_DryRun(t *testing.T) {
	for _, args := range [][]string{
		{cmdUser, verbAdd, adminBob, argPassStdin},
		{cmdUser, verbSetPass, adminAlice, argPassStdin},
		{cmdUser, verbRemove, adminAlice},
		{cmdAPIKey, verbAdd, adminBob},
		{cmdAPIKey, verbRemove, adminBob},
		{cmdBackend, verbAdd, adminItems},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			d := newAdminInstallation(t)
			before := d.files(t)
			r := command(t, adminPassword, nil, append(args, argDryRun)...)
			r.want(t, adminOK, "Nothing was written (--dry-run).")
			if strings.Contains(r.errOut, "A running ToolMesh") || strings.Contains(r.errOut, "is new") {
				t.Errorf("it says what is not so: %s", r.errOut)
			}
			if !slices.Equal(before, d.files(t)) {
				t.Error("a file was changed")
			}
			var file map[string][]map[string]any
			if err := yaml.Unmarshal([]byte(r.out), &file); err != nil || len(file) != 1 {
				t.Errorf("stdout is no complete file: %v\n%s", err, r.out)
			}
			if strings.Contains(r.out+r.errOut, "tm_") {
				t.Error("a key that nothing accepts is printed")
			}
		})
	}
}

// Without a file there is one after the command, but not with --dry-run.
func TestAdmin_DryRunWithoutFile(t *testing.T) {
	for _, args := range [][]string{
		{cmdUser, verbAdd, adminBob, argPassStdin},
		{cmdAPIKey, verbAdd, adminBob},
	} {
		d := newAdminInstallation(t)
		if err := errors.Join(os.Remove(filepath.Join(d.dir, fileUsers)), os.Remove(filepath.Join(d.dir, fileAPIKeys))); err != nil {
			t.Fatal(err)
		}
		r := command(t, adminPassword, nil, append(args, argDryRun)...)
		r.want(t, adminOK, "Nothing was written (--dry-run).")
		if strings.Contains(r.errOut, "is new") {
			t.Errorf("%q says what is not so: %s", args, r.errOut)
		}
	}
}

// The last look at a change: what the server reads from the new content is
// what the command was asked for.
func TestSameEntries(t *testing.T) {
	f := &configFile{path: fileUsers}
	alice := auth.UserEntry{Username: adminAlice}
	for _, tt := range []struct {
		name, data string
		want       []auth.UserEntry
		ok         bool
	}{
		{"the same", "users:\n  - username: alice\n", []auth.UserEntry{alice}, true},
		{"no user", "users: []\n", nil, true},
		{"one more", "users:\n  - username: alice\n  - username: bob\n", []auth.UserEntry{alice}, false},
		{"another role", "users:\n  - username: alice\n    roles: [admin]\n", []auth.UserEntry{alice}, false},
		{"unreadable", "users: {\n", nil, false},
	} {
		if err := sameEntries(f, []byte(tt.data), readUsers, tt.want); (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}

// Errors that were there before do not stop a change, and do not hide that
// they are there.
func TestAdmin_ErrorsFromBefore(t *testing.T) {
	d := newAdminInstallation(t)
	d.write(t, fileBackends, "backends:\n  - name: wiki\n    transport: rest\n    dadl: gone.dadl\n")
	command(t, "", nil, cmdBackend, verbAdd, adminItems).want(t, adminOK, "has 1 error from before", "may not load it")
}

// A running ToolMesh refuses a file it would start with. A user who is removed
// from it goes on working then, which the command must not hide.
func TestAdmin_NotReloaded(t *testing.T) {
	d := newAdminInstallation(t)
	d.write(t, fileUsers, adminUsers+"  - username: carol\n    password_hash: \"!\"\n")
	r := command(t, "", nil, cmdUser, verbRemove, adminAlice)
	r.want(t, adminOK, "is no longer in", "NOT in force in a ToolMesh that runs")
	if strings.Contains(r.errOut, inForce) {
		t.Errorf("it says both: %s", r.errOut)
	}
	if strings.Contains(d.read(t, fileUsers), adminAlice) {
		t.Error("the user is still in the file")
	}
}

// Of three entries with the same key, one can go although the other two are
// still wrong.
func TestAdmin_FewerErrors(t *testing.T) {
	d := newAdminInstallation(t)
	entry := "  - key_sha256: " + strings.Repeat("a", 64) + "\n    user_id: "
	d.write(t, fileAPIKeys, "keys:\n"+entry+"one\n"+entry+"two\n"+entry+"three\n")
	r := command(t, "", nil, cmdAPIKey, verbRemove, "one")
	r.want(t, adminOK, "is no longer in", "has 1 error from before")
	if strings.Contains(r.errOut, inForce) || strings.Contains(r.errOut, "also reports") {
		t.Errorf("it says that a file with an error is in force, or the old error is new: %s", r.errOut)
	}
	if got, want := d.read(t, fileAPIKeys), "keys:\n"+entry+"two\n"+entry+"three\n"; got != want {
		t.Errorf("the file is now\n%s", got)
	}
}

// At a terminal, --password-stdin must not show what is typed.
func TestAdmin_PasswordStdinAtTerminal(t *testing.T) {
	newAdminInstallation(t)
	p := &person{answers: []string{adminPassword, adminPassword}}
	command(t, "", p, cmdUser, verbAdd, adminBob, argPassStdin, argRole, adminRole).want(t, adminOK)
	if len(p.asked) != 2 {
		t.Errorf("asked %q", p.asked)
	}
}

// Without a place for the question, nothing hides what is typed.
func TestAdmin_PasswordStdinWouldShow(t *testing.T) {
	newAdminInstallation(t)
	var errOut strings.Builder
	streams := commandIO{stdin: strings.NewReader(adminPassword), stdout: io.Discard, stderr: &errOut, typed: true}
	if code := runCommand(cmdUser, []string{verbAdd, adminBob, argPassStdin}, streams); code != adminUsage || !strings.Contains(errOut.String(), "would show the password") {
		t.Errorf("code %d: %s", code, errOut.String())
	}
}

// The credential store can run a program, which must not run at every check.
func TestOnceStore(t *testing.T) {
	t.Setenv("CREDENTIAL_STORE", "command")
	t.Setenv("TOOLMESH_CREDENTIAL_COMMAND", "toolmesh-no-such-program")
	cfg, _, _ := config.Check()
	var s onceStore
	_, first := s.open(cfg)
	if _, second := s.open(cfg); first == nil || second != first { //nolint:errorlint // the same error, not an equal one
		t.Errorf("opened again: %v, %v", first, second)
	}
}

// Of commands that run at the same time, each one that reports success has
// its change in the file.
func TestConfigFile_AtTheSameTime(t *testing.T) {
	if runtime.GOOS == onWindows {
		t.Skip("a directory cannot be locked here")
	}
	path := filepath.Join(t.TempDir(), fileUsers)
	var done atomic.Int32
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 10 {
				f, err := openConfigFile(path)
				if err != nil {
					t.Error(err)
					return
				}
				if err := f.replace(append(slices.Clone(f.data), 'x'), modeSecretFile); err == nil {
					done.Add(1)
				} else if !errors.Is(err, errChangedMeanwhile) {
					t.Error(err)
				}
			}
		})
	}
	wg.Wait()
	if data, err := os.ReadFile(path); err != nil || len(data) != int(done.Load()) { //nolint:gosec // a file below t.TempDir()
		t.Errorf("%d changes succeeded and %d are in the file, %v", done.Load(), len(data), err)
	}
}

// Whoever saves the file at the same time does not lose the change.
func TestConfigFile_ChangedMeanwhile(t *testing.T) {
	d := newAdminInstallation(t)
	path := filepath.Join(d.dir, fileUsers)
	for _, tt := range []struct {
		name          string
		before, after func()
	}{
		{"changed", func() { d.write(t, fileUsers, adminUsers) }, func() { d.write(t, fileUsers, adminUsers+"# mine\n") }},
		{"created", func() { _ = os.Remove(path) }, func() { d.write(t, fileUsers, "# mine\n") }},
	} {
		tt.before()
		f, err := openConfigFile(path)
		if err != nil {
			t.Fatal(err)
		}
		tt.after()
		files := d.files(t)
		if err := f.replace([]byte("users: []\n"), modeSecretFile); !errors.Is(err, errChangedMeanwhile) {
			t.Errorf("%s: %v", tt.name, err)
		}
		if !slices.Equal(files, d.files(t)) || !strings.HasSuffix(d.read(t, fileUsers), "# mine\n") {
			t.Errorf("%s: the file is now\n%s", tt.name, d.read(t, fileUsers))
		}
	}
}

func TestConfigFile_KeepsModeAndLink(t *testing.T) {
	d := newAdminInstallation(t)
	path, link := filepath.Join(d.dir, fileUsers), filepath.Join(d.dir, "link.yaml")
	if err := os.Chmod(path, 0o640); err != nil { //nolint:gosec // G302: the mode under test
		t.Fatal(err)
	}
	if err := os.Symlink(path, link); err != nil {
		t.Skipf("no links here: %v", err)
	}
	t.Setenv("TOOLMESH_USERS_CONFIG", link)
	command(t, adminPassword, nil, cmdUser, verbAdd, adminBob, argPassStdin).want(t, adminOK)
	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced: %v, %v", info, err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != onWindows && info.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", info.Mode())
	}
	if !strings.Contains(d.read(t, fileUsers), "username: bob") {
		t.Error("the file behind the link was not changed")
	}
	elsewhere := filepath.Join(t.TempDir(), fileUsers)
	if err := errors.Join(os.WriteFile(elsewhere, []byte(adminUsers), 0o600), os.Remove(link), os.Symlink(elsewhere, link)); err != nil {
		t.Fatal(err)
	}
	command(t, "", nil, cmdUser, verbRemove, adminAlice).want(t, adminFailed, "a link into another directory")
	if err := os.Remove(elsewhere); err != nil {
		t.Fatal(err)
	}
	if _, err := openConfigFile(link); err == nil || !strings.Contains(err.Error(), "leads to no file") {
		t.Errorf("a link to nothing: %v", err)
	}
}

func TestConfigFile_NoDirectory(t *testing.T) {
	d := newDocInstallation(t)
	t.Setenv("TOOLMESH_APIKEYS_CONFIG", filepath.Join(d.dir, "gone", fileAPIKeys))
	command(t, "", nil, cmdAPIKey, verbAdd, "ci").want(t, adminFailed, "cannot be written", "create the directory")
}

func TestRunCommand(t *testing.T) {
	newDocInstallation(t)
	tests := []struct {
		args []string
		code int
		out  string
		err  string
	}{
		{[]string{argHelp}, 0, "Usage: toolmesh [command]", ""},
		{[]string{"help"}, 0, "Usage: toolmesh [command]", ""},
		{[]string{"serve"}, commandUnknown, "", `there is no command "serve"`},
		{[]string{cmdUser, argHelp}, adminOK, "", "toolmesh user add <name>"},
		{[]string{cmdAPIKey, verbAdd, argHelp}, adminOK, "", "toolmesh apikey add <user_id>"},
		{[]string{cmdInit, "-h"}, adminOK, "", "Usage: toolmesh init"},
		{[]string{"check"}, checkOK, "Read: ", ""},
		{[]string{"check", "-h"}, checkOK, "", "Usage: toolmesh check"},
		{[]string{"doctor", "-h"}, doctorOK, "", "Usage: toolmesh doctor"},
		{[]string{"proof"}, proofUsage, "", "Usage"},
	}
	for _, tt := range tests {
		r := command(t, "", nil, tt.args...)
		if r.code != tt.code || !strings.Contains(r.out, tt.out) || !strings.Contains(r.errOut, tt.err) {
			t.Errorf("toolmesh %s: exit code %d, stdout %q, stderr %q", strings.Join(tt.args, " "), r.code, r.out, r.errOut)
		}
	}
}

// Flags may stand in front of the name and behind it, and "--" ends them.
func TestAdmin_Arguments(t *testing.T) {
	for _, args := range [][]string{
		{argPlan, "pro", "-x", argDryRun},
		{argDryRun, "--", "-x"},
	} {
		a := &admin{commandIO: commandIO{stderr: io.Discard}}
		fs := a.flags()
		var who caller
		who.flags(fs)
		name, err := a.parseOne(fs, args, "username")
		if slices.Contains(args, "--") {
			if err != nil || name != "-x" || !a.dryRun {
				t.Errorf("%q: %q, %v", args, name, err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%q: %q is taken for a name", args, name)
		}
	}
}

func TestReadLine(t *testing.T) {
	r := strings.NewReader("one\r\n\ntwo")
	for _, want := range []string{"one\r", "", "two"} {
		if got, err := readLine(r); err != nil || got != want {
			t.Errorf("%q, %v, want %q", got, err, want)
		}
	}
	if _, err := readLine(r); !errors.Is(err, io.EOF) {
		t.Errorf("at the end: %v", err)
	}
}
