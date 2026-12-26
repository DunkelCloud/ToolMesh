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
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/ssh"
)

// The files of an installation in the tests of the check.
const (
	fileBackends = "backends.yaml"
	fileAuthz    = "authz.yaml"
	fileUsers    = authFileUsers
	fileAPIKeys  = authFileAPIKeys
	fileClasses  = "classes.yaml"
	fileItems    = "dadl/items.dadl"
	filePolicy   = "policies/gate.js"
	fileUnit     = "units/dice/unit.yaml"

	// Parts of the messages about these tools and this access class.
	aboutDeleteItem = `tool "items_delete_item"`
	aboutListItems  = `tool "items_list_items"`
	aboutDangerous  = `access classification "dangerous"`

	argJSON = "--json"

	// Parts of messages.
	fileNotRead = "the file cannot be read: "
	yamlBroken  = "did not find expected"
	moreNotSet  = `backend "more": credential not set`
)

const (
	checkItemsDADL = `spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
backend:
  name: items
  type: rest
  base_url: https://api.example.com
  auth:
    type: bearer
    credential: items_token
  tools:
    list_items:
      method: GET
      path: /items
      access: read
    delete_item:
      method: DELETE
      path: /items/{id}
      access: dangerous
      params:
        id: {type: string, in: path, required: true}
`
	checkBackends = `backends:
  - name: items
    transport: rest
    dadl: items.dadl
  - name: wiki
    transport: http
    url: https://wiki.example.com/mcp
  - name: hosts
    transport: ssh
    commands: ssh/host.yaml
    ssh:
      user: ops
      hosts: [web1.example.com]
      known_hosts: ssh/known_hosts
      key_credential: hosts_ssh_key
`
	checkAuthzFile = `preset: single-user
grants:
  - user: alice
    backends: [items, wiki, echo]
  - role: support
    tools: [items_list_items, hosts_uptime, upload_file]
  - plan: free
    access: [read, admin]
denies:
  - company: example
    tools: [items_delete_item]
  - everyone: true
    tools: [hosts_service_restart]
kits:
  cleanup:
    description: Delete items for a while
    grants: ["items:dangerous", "*:write", "hosts"]
    tools: [items_delete_item]
approvers:
  - name: bob
    key_sha256: "` + "00000000000000000000000000000000000000000000000000000000000000aa" + `"
    kits: [cleanup]
`
	//nolint:gosec // G101: a file made up for these tests
	checkAPIKeysFile = `keys:
  - user_id: agent
    key_sha256: "00000000000000000000000000000000000000000000000000000000000000bb"
    plan: free
`
)

// checkSSHKey returns a private key made for the test.
func checkSSHKey(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block))
}

// checkUsersFile returns a users.yaml whose user can sign in.
func checkUsersFile(t *testing.T) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("a password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("users:\n  - username: alice\n    password_hash: %q\n    company: example\n    plan: pro\n    roles: [support]\n", hash)
}

// newCheckInstallation is an installation with every kind of configuration
// file and nothing wrong in it.
func newCheckInstallation(t *testing.T) docInstallation {
	t.Helper()
	d := newDocInstallation(t)
	t.Setenv("TOOLMESH_ISSUER", "https://toolmesh.example.com/")
	t.Setenv("CREDENTIAL_ITEMS_TOKEN", "a value")
	t.Setenv("CREDENTIAL_HOSTS_SSH_KEY", checkSSHKey(t))
	d.write(t, fileBackends, checkBackends)
	d.write(t, fileItems, checkItemsDADL)
	d.write(t, "ssh/host.yaml", testSSHCommands)
	d.write(t, "ssh/known_hosts", "")
	d.write(t, fileUsers, checkUsersFile(t))
	d.write(t, fileAPIKeys, checkAPIKeysFile)
	d.write(t, fileAuthz, checkAuthzFile)
	d.write(t, fileClasses, "classes:\n  trusted: [\"desktop\", \"cli-*\"]\n")
	d.write(t, filePolicy, "if (ctx.tool === \"items_delete_item\") {\n  throw new Error(\"no\");\n}\n")
	return d
}

// check runs the command and returns the report and the exit code.
func check(t *testing.T) (checkReport, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runCheck([]string{argJSON}, &out, &errOut)
	if errOut.Len() != 0 {
		t.Fatalf("stderr: %s", &errOut)
	}
	var rep checkReport
	dec := json.NewDecoder(&out)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		t.Fatalf("the report is no JSON: %v", err)
	}
	return rep, code
}

// want is a finding a test expects.
type want struct {
	severity severity
	file     string // of the installation, "" for the environment
	line     int
	code     string
	text     string // part of the message
}

// checkFindings compares the findings of a report with the expected ones, in
// any order: nothing else may be reported.
func checkFindings(t *testing.T, d docInstallation, rep checkReport, wants []want) {
	t.Helper()
	left := slices.Clone(rep.Findings)
	for _, w := range wants {
		file := ""
		if w.file != "" {
			file = filepath.Join(d.dir, filepath.FromSlash(w.file))
		}
		at := slices.IndexFunc(left, func(f finding) bool {
			return f.Severity == w.severity && f.File == file && f.Line == w.line && f.Code == w.code && strings.Contains(f.Message, w.text)
		})
		if at < 0 {
			t.Errorf("missing: %s:%d: %s [%s] ...%s...", w.file, w.line, w.severity, w.code, w.text)
			continue
		}
		left = slices.Delete(left, at, at+1)
	}
	for _, f := range left {
		t.Errorf("not expected: %+v", f)
	}
}

// A configuration without a mistake ends with 0 and has nothing to report but
// what cannot be known without a connection.
func TestCheck_ValidConfiguration(t *testing.T) {
	d := newCheckInstallation(t)
	rep, code := check(t)
	if code != checkOK {
		t.Errorf("exit code %d, want %d", code, checkOK)
	}
	checkFindings(t, d, rep, nil)
	for _, name := range []string{fileBackends, fileItems, "ssh/host.yaml", fileUsers, fileAPIKeys, fileAuthz, fileClasses, filePolicy} {
		if !slices.Contains(rep.Files, filepath.Join(d.dir, filepath.FromSlash(name))) {
			t.Errorf("%s is not among the files read: %q", name, rep.Files)
		}
	}
}

func TestCheck_Findings(t *testing.T) {
	set := func(name, value string) func(*testing.T, docInstallation) {
		return func(t *testing.T, _ docInstallation) { t.Helper(); t.Setenv(name, value) }
	}
	file := func(name, content string) func(*testing.T, docInstallation) {
		return func(t *testing.T, d docInstallation) { t.Helper(); d.write(t, name, content) }
	}
	backends := func(entries string) func(*testing.T, docInstallation) {
		return file(fileBackends, checkBackends+entries)
	}
	const (
		tools  = "the tools of an MCP server are known only"
		nobody = "no configured caller can call a tool"
	)

	tests := []struct {
		name  string
		setup func(t *testing.T, d docInstallation)
		want  []want
	}{
		// backends.yaml, DADL and command files.
		{"no YAML", file(fileBackends, "backends:\n  - name: a\n   transport: rest\n"), []want{
			{severityError, fileBackends, 1, codeYAMLInvalid, "the file is not valid YAML, on this line or after it: did not find expected '-' indicator"},
			{severityInfo, fileAuthz, 4, codeNotChecked, `backend "items"`},
			{severityInfo, fileAuthz, 4, codeNotChecked, `backend "wiki"`},
			{severityInfo, fileAuthz, 6, codeNotChecked, aboutListItems},
			{severityInfo, fileAuthz, 6, codeNotChecked, `tool "hosts_uptime"`},
			{severityInfo, fileAuthz, 11, codeNotChecked, aboutDeleteItem},
			{severityInfo, fileAuthz, 13, codeNotChecked, `tool "hosts_service_restart"`},
			{severityInfo, fileAuthz, 17, codeNotChecked, `backend "items"`},
			{severityInfo, fileAuthz, 17, codeNotChecked, `backend "hosts"`},
			{severityInfo, fileAuthz, 18, codeNotChecked, aboutDeleteItem},
			{severityInfo, filePolicy, 1, codeNotChecked, aboutDeleteItem},
		}},
		{"a directory in the place of a file", func(t *testing.T, d docInstallation) {
			t.Helper()
			for _, name := range []string{fileBackends, fileUsers, fileAPIKeys, fileAuthz, fileClasses} {
				path := filepath.Join(d.dir, name)
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Mkdir(path, 0o750); err != nil {
					t.Fatal(err)
				}
			}
			d.write(t, filePolicy, "")
		}, []want{
			{severityError, fileBackends, 0, codeFileUnreadable, fileNotRead},
			{severityError, fileUsers, 0, codeFileUnreadable, fileNotRead},
			{severityError, fileAPIKeys, 0, codeFileUnreadable, fileNotRead},
			{severityError, fileAuthz, 0, codeFileUnreadable, fileNotRead},
			{severityError, fileClasses, 0, codeFileUnreadable, fileNotRead},
		}},
		{"unknown keys and wrong values", backends("  - name: more\n    transport: http\n    url: https://more.example.com/mcp\n    tls_skip_verfy: true\n    args: true\n"), []want{
			{severityError, fileBackends, 19, codeKeyUnknown, `unknown key "tls_skip_verfy"`},
			{severityError, fileBackends, 20, codeYAMLInvalid, "the value is true or false, expected is a list"},
		}},
		{"names", backends("  - name: items\n    transport: carrier pigeon\n    url: https://more.example.com/mcp\n  - transport: http\n  - name: echo\n    transport: http\n"), []want{
			{severityError, fileBackends, 16, codeNameDuplicate, `"items" in lines 2 and 16`},
			{severityError, fileBackends, 19, codeBackendRefused, "entry 5 has no name"},
			{severityError, fileBackends, 20, codeNameDuplicate, `"echo" is the name of ToolMesh's own backend`},
		}},
		{"entries behind an empty one", backends("  -\n  - name: odd\n    transport: rset\n  - transport: http\n"), []want{
			{severityError, fileBackends, 18, codeBackendRefused, "transport is missing or unknown"},
			{severityError, fileBackends, 19, codeBackendRefused, "has no name"},
		}},
		{"a name of the wrong kind", backends("  - name: [odd]\n    transport: rest\n    dadl: items.dadl\n"), []want{
			{severityError, fileBackends, 16, codeYAMLInvalid, "the value is a list"},
		}},
		{"entries that do not load", backends("  - name: lost\n    transport: rest\n    dadl: lost.dadl\n  - name: odd\n    transport: rset\n  - name: nowhere\n    transport: http\n  - name: idle\n    transport: stdio\n"), []want{
			{severityError, fileBackends, 18, codeBackendRefused, `backend "lost": not loaded: the file`},
			{severityError, fileBackends, 20, codeBackendRefused, "transport is missing or unknown"},
			{severityError, fileBackends, 22, codeEntryInvalid, "transport http needs url"},
			{severityError, fileBackends, 24, codeEntryInvalid, "transport stdio needs command"},
		}},
		{"a program that is not there", backends("  - name: more\n    transport: stdio\n    command: toolmesh-no-such-program\n"), []want{
			{severityWarning, fileBackends, 18, codeEntryDoubtful, `backend "more": the program under command is not found`},
		}},
		{"a program that is not there, next to an address", backends("  - name: more\n    transport: stdio\n    command: toolmesh-no-such-program\n    url: https://more.example.com/mcp\n"), []want{
			{severityWarning, fileBackends, 18, codeEntryDoubtful, `backend "more": the program under command is not found`},
		}},
		{"a second document", file(fileBackends, checkBackends+"---\nbackends:\n  - name: more\n    transport: rset\n"), []want{
			{severityWarning, fileBackends, 16, codeEntryDoubtful, "a second YAML document begins here"},
		}},
		{"settings of an entry ToolMesh goes on without", backends("  - name: more\n    transport: rest\n    dadl: items.dadl\n    credentials: [items_token]\n    health_check:\n      interval: often\n"), []want{
			{severityWarning, fileBackends, 20, codeEntryDoubtful, "invalid health_check settings, using defaults for them: interval"},
			{severityWarning, fileBackends, 20, codeEntryDoubtful, "health_check is configured but the DADL declares no health check"},
		}},
		{"an address without a host", backends("  - name: more\n    transport: rest\n    dadl: items.dadl\n    credentials: [items_token]\n    url: api.example.com\n"), []want{
			{severityError, fileBackends, 20, codeBackendRefused, `base_url "api.example.com" has no host`},
		}},
		{"a hint for a tool that does not exist", backends("  - name: more\n    transport: rest\n    dadl: items.dadl\n    credentials: [items_token]\n    hint: Ask first\n    hint_required_for:\n      - delete_item\n      - delete_itm\n"), []want{
			{severityWarning, fileBackends, 23, codeToolUnknown, "hint_required_for entry covers no tool"},
		}},
		{"the login of an SSH backend", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("CREDENTIAL_HOSTS_SSH_KEY", "no key")
			if err := os.Remove(filepath.Join(d.dir, "ssh", "known_hosts")); err != nil {
				t.Fatal(err)
			}
		}, []want{
			{severityWarning, fileBackends, 14, codeEntryDoubtful, "ssh.known_hosts cannot be read"},
			{severityWarning, fileBackends, 11, codeEntryDoubtful, "the private key cannot be used"},
		}},
		{"options and tool lists", backends("  - name: more\n    transport: rest\n    dadl: items.dadl\n    credentials: [items_token]\n    options:\n      timeout: soon\n    expose_tools:\n      - list_items\n      - list_itms\n  - name: docs\n    transport: http\n    url: https://docs.example.com/mcp\n    include_tools: [search]\n    hint: Ask first\n    hint_required_for: [search]\n"), []want{
			{severityWarning, fileBackends, 21, codeEntryDoubtful, "invalid timeout option"},
			{severityWarning, fileBackends, 24, codeToolUnknown, `"list_itms"`},
			{severityInfo, fileBackends, 28, codeNotChecked, "the names under include_tools are not checked: " + tools},
			{severityInfo, fileBackends, 30, codeNotChecked, "the names under hint_required_for are not checked: " + tools},
		}},
		{"commands an SSH backend does not have", file(fileBackends, strings.Replace(checkBackends, "    ssh:\n", "    include_tools: [uptime, restart]\n    ssh:\n", 1)), []want{
			{severityWarning, fileBackends, 11, codeToolUnknown, `(tool "restart")`},
			{severityError, fileAuthz, 13, codeToolUnknown, `"hosts_service_restart"`},
		}},
		{"a key file that is not there", file(fileBackends, strings.Replace(checkBackends, "key_credential: hosts_ssh_key", "key_file: ssh/key", 1)), []want{
			{severityWarning, fileBackends, 15, codeCredentialNotSet, "the key file cannot be read"},
		}},
		{"a DADL outside its credentials", backends("  - name: more\n    transport: rest\n    dadl: items.dadl\n"), []want{
			{severityError, fileBackends, 18, codeBackendRefused, `backend "more": not loaded`},
		}},
		{"a directory in the place of a DADL", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, "dadl/more.dadl/items.dadl", checkItemsDADL)
			d.write(t, fileBackends, checkBackends+"  - name: more\n    transport: rest\n    dadl: more.dadl\n")
		}, []want{
			{severityError, "dadl/more.dadl", 0, codeFileUnreadable, fileNotRead},
		}},
		{"a DADL that is no YAML", file(fileItems, "backend:\n  tools: [\n"), []want{
			{severityError, fileItems, 2, codeYAMLInvalid, yamlBroken},
			{severityInfo, fileAuthz, 6, codeNotChecked, `tool "items_list_items" is not checked: the backend does not load`},
			{severityInfo, fileAuthz, 11, codeNotChecked, aboutDeleteItem},
			{severityInfo, fileAuthz, 17, codeNotChecked, aboutDangerous},
			{severityInfo, fileAuthz, 18, codeNotChecked, aboutDeleteItem},
			{severityInfo, filePolicy, 1, codeNotChecked, aboutDeleteItem},
		}},
		{"a DADL with an invalid tool and one with an unknown key", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, fileItems, checkItemsDADL+"  color: red\n")
			d.write(t, "dadl/bad.dadl", strings.Replace(checkItemsDADL, "method: DELETE", "method: ERASE", 1))
			d.write(t, fileBackends, checkBackends+"  - name: bad\n    transport: rest\n    dadl: bad.dadl\n")
		}, []want{
			{severityWarning, fileItems, 20, codeKeyUnknown, `unknown key "color"`},
			{severityError, "dadl/bad.dadl", 14, codeSpecInvalid, `tool "delete_item"`},
		}},
		{"a DADL with an address without a host", file(fileItems, strings.Replace(checkItemsDADL, "https://api", "api", 1)), []want{
			{severityError, fileItems, 5, codeBackendRefused, `base_url "api.example.com" has no host`},
			{severityInfo, fileAuthz, 6, codeNotChecked, aboutListItems},
			{severityInfo, fileAuthz, 11, codeNotChecked, aboutDeleteItem},
			{severityInfo, fileAuthz, 17, codeNotChecked, aboutDangerous},
			{severityInfo, fileAuthz, 18, codeNotChecked, aboutDeleteItem},
			{severityInfo, filePolicy, 1, codeNotChecked, aboutDeleteItem},
		}},
		{"a DADL with settings that do not work", file(fileItems, strings.Replace(checkItemsDADL, "      access: read\n", "      access: read\n      response:\n        result_path: \"$..[\"\n", 1)+"  scoping:\n    strategy: dynamic\n"), []want{
			{severityError, fileItems, 10, codeSpecInvalid, `invalid response expression in DADL; calls of the tools it applies to will fail until it is fixed (scope "tool list_items")`},
			{severityWarning, fileItems, 23, codeEntryDoubtful, `scoping strategy not yet implemented, exposing all tools (strategy "dynamic")`},
		}},
		{"a DADL with an auth setting that is none", file(fileItems, strings.Replace(checkItemsDADL, "credential: items_token", "credential: items token", 1)), []want{
			{severityError, fileItems, 8, codeSpecInvalid, "is not a credential name"},
			{severityInfo, fileAuthz, 6, codeNotChecked, aboutListItems},
			{severityInfo, fileAuthz, 11, codeNotChecked, aboutDeleteItem},
			{severityInfo, fileAuthz, 17, codeNotChecked, aboutDangerous},
			{severityInfo, fileAuthz, 18, codeNotChecked, aboutDeleteItem},
			{severityInfo, filePolicy, 1, codeNotChecked, aboutDeleteItem},
		}},
		{"a command file", file("ssh/host.yaml", testSSHCommands+"    reboot:\n      description: Restart the host\n      argv: [reboot]\n"), []want{
			{severityError, "ssh/host.yaml", 15, codeSpecInvalid, "access"},
			{severityInfo, fileAuthz, 6, codeNotChecked, `tool "hosts_uptime"`},
			{severityInfo, fileAuthz, 13, codeNotChecked, `tool "hosts_service_restart"`},
		}},
		{"credentials that are not set", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("CREDENTIAL_ITEMS_TOKEN", "")
			t.Setenv("CREDENTIAL_HOSTS_SSH_KEY", "")
			d.write(t, fileBackends, checkBackends+"  - name: more\n    transport: http\n    url: https://more.example.com/mcp\n    api_key_env: MORE_KEY\n  - name: child\n    transport: stdio\n    command: go\n    credential_env:\n      TOKEN: CHILD_TOKEN\n")
		}, []want{
			{severityWarning, fileItems, 8, codeCredentialNotSet, "(CREDENTIAL_ITEMS_TOKEN, auth.credential in items.dadl)"},
			{severityWarning, fileBackends, 15, codeCredentialNotSet, `backend "hosts": credential not set`},
			{severityWarning, fileBackends, 19, codeCredentialNotSet, moreNotSet},
			{severityWarning, fileBackends, 24, codeCredentialNotSet, `backend "child": credential not set`},
		}},
		{"a credential from another variable that is not set", backends("  - name: more\n    transport: rest\n    dadl: items.dadl\n    env:\n      CREDENTIAL_ITEMS_TOKEN: CREDENTIAL_MORE_TOKEN\n"), []want{
			{severityWarning, fileBackends, 20, codeCredentialNotSet, moreNotSet},
		}},
		{"tools behind the name of an MCP server", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, fileBackends, checkBackends+"  - name: items_delete\n    transport: http\n    url: https://more.example.com/mcp\n")
			d.write(t, fileAuthz, "grants:\n  - user: alice\n    tools: [items_list_items, items_delete_item, items_delete_all, items_no]\n")
			d.write(t, filePolicy, "")
		}, []want{
			{severityWarning, fileBackends, 2, codeEntryDoubtful, `backend "items": tool is not reachable`},
			{severityInfo, fileAuthz, 3, codeNotChecked, `the tool "items_delete_item" is not checked: ` + tools},
			{severityInfo, fileAuthz, 3, codeNotChecked, `the tool "items_delete_all" is not checked: ` + tools},
			{severityError, fileAuthz, 3, codeToolUnknown, `there is no tool "items_no"`},
		}},
		{"a tool that calls do not reach", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, "dadl/other.dadl", strings.ReplaceAll(checkItemsDADL, "items_token", "items_list_token"))
			d.write(t, fileBackends, checkBackends+"  - name: items_list\n    transport: rest\n    dadl: other.dadl\n")
			t.Setenv("CREDENTIAL_ITEMS_LIST_TOKEN", "a value")
		}, []want{
			{severityWarning, fileBackends, 2, codeEntryDoubtful, `backend "items": tool is not reachable`},
			{severityError, fileAuthz, 6, codeToolUnknown, `"items_list_items"`},
		}},
		{"no backends.yaml", func(t *testing.T, d docInstallation) {
			t.Helper()
			for _, name := range []string{fileBackends, fileAuthz, filePolicy} {
				if err := os.Remove(filepath.Join(d.dir, filepath.FromSlash(name))); err != nil {
					t.Fatal(err)
				}
			}
		}, []want{{severityWarning, fileBackends, 0, codeFileMissing, "does not exist"}}},

		// Units.
		{"units", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, fileUnit, "unit: dice\nimplementation: ./dice.js\n")
			d.write(t, "units/dice/dice.js", minimalUnitJS)
			d.write(t, "units/lost/unit.yaml", "unit: lost\nimplementation: ./lost.js\n")
			d.write(t, "units/twin/unit.yaml", "implementation: ./twin.js\nunit: items\n")
			d.write(t, "units/twin/twin.js", minimalUnitJS)
			d.write(t, fileAuthz, "grants:\n  - user: alice\n    backends: [dice, lost]\n    tools: [dice_roll]\n")
		}, []want{
			{severityInfo, fileUnit, 0, codeNotChecked, `the backends and the script of the unit "dice" are not checked`},
			{severityError, "units/lost/unit.yaml", 0, codeBackendRefused, "lost.js"},
			{severityError, "units/twin/unit.yaml", 2, codeNameDuplicate, `the name "items"`},
			{severityInfo, fileAuthz, 4, codeNotChecked, `tool "dice_roll" is not checked: the tools of a unit`},
		}},
		{"a unit with two backends of one name", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, fileUnit, "unit: dice\nimplementation: ./dice.js\nbackends:\n  - {name: a, transport: http, url: https://a.example.com/mcp}\n  - {name: a, transport: http, url: https://b.example.com/mcp}\n")
			d.write(t, "units/dice/dice.js", minimalUnitJS)
		}, []want{
			{severityError, fileUnit, 5, codeNameDuplicate, "entries share a name"},
		}},
		{"units that do not load", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, "units/a/unit.yaml", "unit: items\n")
			d.write(t, "units/b/unit.yaml", "unit: rolls\nbackends: 5\n")
			d.write(t, "units/c/unit.yaml", "unit: rolls\nimplementation: ./c.js\n")
			d.write(t, "units/c/c.js", minimalUnitJS)
			d.write(t, fileAuthz, "grants:\n  - user: alice\n    tools: [items_list_items, items_no]\n")
		}, []want{
			{severityError, "units/a/unit.yaml", 0, codeBackendRefused, "implementation path is required"},
			{severityError, "units/b/unit.yaml", 2, codeYAMLInvalid, "the value is a number, expected is a list"},
			{severityInfo, "units/c/unit.yaml", 0, codeNotChecked, `the unit "rolls" are not checked`},
			{severityError, fileAuthz, 3, codeToolUnknown, `there is no tool "items_no"`},
		}},

		// Callers.
		{"users.yaml", file(fileUsers, "users:\n  - username: alice\n    password_hash: changeme\n    company: example\n    role: support\n  - password_hash: \"\"\n"), []want{
			{severityWarning, fileUsers, 3, codeEntryDoubtful, `these users cannot log in (user "alice")`},
			{severityWarning, fileUsers, 5, codeKeyUnknown, `unknown key "role", ToolMesh ignores it`},
			{severityWarning, fileUsers, 6, codeEntryDoubtful, "user 2 has no username"},
			{severityWarning, fileUsers, 6, codeEntryDoubtful, `these users cannot log in (user "")`},
			{severityWarning, fileAuthz, 5, codeGroupUnknown, `no configured caller has the role "support"`},
		}},
		{"users.yaml that is no YAML", file(fileUsers, "users: [\n"), []want{
			{severityError, fileUsers, 1, codeYAMLInvalid, yamlBroken},
			{severityInfo, fileAuthz, 3, codeNotChecked, `user "alice"`},
			{severityInfo, fileAuthz, 5, codeNotChecked, `role "support"`},
			{severityInfo, fileAuthz, 10, codeNotChecked, `company "example"`},
		}},
		{"apikeys.yaml that is no YAML", file(fileAPIKeys, "keys: [\n"), []want{
			{severityError, fileAPIKeys, 1, codeYAMLInvalid, yamlBroken},
			{severityInfo, fileAuthz, 7, codeNotChecked, `plan "free" is not checked`},
		}},
		{"users and keys behind an empty entry", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, fileUsers, strings.Replace(checkUsersFile(t), "users:\n", "users:\n  -\n", 1)+"  - username: bob\n    password_hash: changeme\n")
			d.write(t, fileAPIKeys, "keys:\n  - null\n  - user_id: a\n    key_sha256: abc\n    plan: free\n")
		}, []want{
			{severityWarning, fileUsers, 9, codeEntryDoubtful, `these users cannot log in (user "bob")`},
			{severityError, fileAPIKeys, 4, codeEntryInvalid, `(user_id "a")`},
		}},
		{"apikeys.yaml", file(fileAPIKeys, "keys:\n  - user_id: a\n    key_sha256: abc\n  - user_id: b\n    key_sha256: xyz\n    plan: free\n  - user_id: c\n"), []want{
			{severityError, fileAPIKeys, 3, codeEntryInvalid, `key 1 (user_id "a")`},
			{severityError, fileAPIKeys, 5, codeEntryInvalid, `key 2 (user_id "b")`},
			{severityWarning, fileAPIKeys, 7, codeEntryDoubtful, `(key 3, user_id "c")`},
		}},
		{"the owner next to the files", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_AUTH_PASSWORD", "a password")
			t.Setenv("TOOLMESH_API_KEY", "an API key")
			d.write(t, fileAuthz, "grants:\n  - user: owner\n    backends: [items]\n")
		}, []want{
			{severityError, fileAuthz, 2, codeUserUnknown, `grant 1: there is no user "owner"`},
		}},
		{"the owner next to one file", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_AUTH_PASSWORD", "a password")
			d.write(t, fileAuthz, "grants:\n  - user: owner\n    backends: [items]\n")
			if err := os.Remove(filepath.Join(d.dir, fileUsers)); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"nobody can sign in", func(t *testing.T, d docInstallation) {
			t.Helper()
			for _, name := range []string{fileUsers, fileAPIKeys, fileAuthz} {
				if err := os.Remove(filepath.Join(d.dir, name)); err != nil {
					t.Fatal(err)
				}
			}
		}, []want{{severityWarning, "", 0, codeLoginNotSet, "every request is rejected"}}},
		{"caller-classes.yaml that is no YAML", file(fileClasses, "classes: [\n"), []want{
			{severityError, fileClasses, 1, codeYAMLInvalid, yamlBroken},
		}},
		{"caller classes", file(fileClasses, "classes:\n  partner: [\"cli-*\"]\n  trusted:\n    - desktop\n    - cli-*\n"), []want{
			{severityError, fileClasses, 5, codeEntryInvalid, `the pattern "cli-*" is listed under two classes`},
		}},

		// authz.yaml.
		{"rules about names nothing has", file(fileAuthz, `grants:
  - user: alicia
    backends: [itms, itms]
  - role: suppport
    tools: [items_list_item, nothing_at_all]
  - everyone: true
    access: [raed]
denies:
  - plan: gratis
    backends:
      - items
      - gone
  - company: exmple
    tools: [wiki_edit]
kits:
  cleanup:
    description: Delete items for a while
    grants: ["items:write", "itms:read"]
    tools: [items_delete_items]
approvers:
  - name: bob
    key_sha256: "00000000000000000000000000000000000000000000000000000000000000aa"
    kits: [celanup]
`), []want{
			{severityError, fileAuthz, 2, codeUserUnknown, `grant 1: there is no user "alicia" (similar: alice)`},
			{severityError, fileAuthz, 3, codeBackendUnknown, `grant 1: there is no backend "itms" (similar: items)`},
			{severityWarning, fileAuthz, 4, codeGroupUnknown, `no configured caller has the role "suppport" (similar: support)`},
			{severityError, fileAuthz, 5, codeToolUnknown, `"items_list_item" (similar: items_list_items)`},
			{severityError, fileAuthz, 5, codeToolUnknown, `"nothing_at_all"`},
			{severityWarning, fileAuthz, 7, codeAccessUnknown, `no tool has the access classification "raed"`},
			{severityWarning, fileAuthz, 9, codeGroupUnknown, `plan "gratis"`},
			{severityError, fileAuthz, 12, codeBackendUnknown, `deny 1: there is no backend "gone"`},
			{severityWarning, fileAuthz, 13, codeGroupUnknown, `company "exmple" (similar: example)`},
			{severityInfo, fileAuthz, 14, codeNotChecked, `deny 2: the tool "wiki_edit" is not checked: ` + tools},
			{severityWarning, fileAuthz, 18, codeAccessUnknown, `no tool of the backend "items" has the access classification "write"`},
			{severityError, fileAuthz, 18, codeBackendUnknown, `kit "cleanup": there is no backend "itms"`},
			{severityError, fileAuthz, 19, codeToolUnknown, `kit "cleanup": there is no tool "items_delete_items"`},
			{severityError, fileAuthz, 21, codeEntryInvalid, `there is no kit "celanup"`},
		}},
		{"rules behind an empty one", file(fileAuthz, "grants:\n  - ~\n  - user: alice\n    backends: [~, gone]\n"), []want{
			{severityError, fileAuthz, 4, codeBackendUnknown, `there is no backend "gone"`},
		}},
		{"an empty authz.yaml", file(fileAuthz, "# nothing yet\n"), []want{{severityWarning, fileAuthz, 0, codeEntryDoubtful, nobody}}},
		{"a preset for nobody", file(fileAuthz, "# the owner\npreset: single-user\n"), []want{{severityWarning, fileAuthz, 2, codeEntryDoubtful, nobody}}},
		{"a preset in the environment for nobody", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_AUTHZ_PRESET", "single-user")
			if err := os.Remove(filepath.Join(d.dir, fileAuthz)); err != nil {
				t.Fatal(err)
			}
		}, []want{{severityWarning, "", 0, codeSettingDoubtful, nobody}}},
		{"a preset that covers a caller", file(fileAuthz, "preset: team\n"), nil},
		{"kits and no grants", file(fileAuthz, checkAuthzFile[strings.Index(checkAuthzFile, "kits:"):]), nil},
		{"names that do not read like one", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, "dadl/bad.dadl", strings.NewReplacer("method: DELETE", "method: ERASE", "delete_item", "x7k9q2z4_item").Replace(checkItemsDADL))
			d.write(t, fileBackends, checkBackends+"  - name: bad\n    transport: rest\n    dadl: bad.dadl\n")
			d.write(t, fileAuthz, "grants:\n  - user: alice\n    backends: [q7x9z2k4]\n")
		}, []want{
			{severityError, "dadl/bad.dadl", 14, codeSpecInvalid, `tool "x7k9q2z4_item"`},
			{severityError, fileAuthz, 3, codeBackendUnknown, `there is no backend "q7x9z2k4"`},
		}},
		{"a preset for the owner", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_API_KEY", "an API key")
			d.write(t, fileAuthz, "preset: single-user\n")
			if err := os.Remove(filepath.Join(d.dir, fileAPIKeys)); err != nil {
				t.Fatal(err)
			}
		}, nil},
		{"a preset with callers that are not known", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, fileUsers, "users: [\n")
			d.write(t, fileAuthz, "preset: single-user\n")
		}, []want{{severityError, fileUsers, 1, codeYAMLInvalid, yamlBroken}}},
		{"a tool that is off", set("TOOLMESH_FILE_BROKER_ENABLED", "false"), []want{
			{severityWarning, fileAuthz, 6, codeSettingIgnored, `grant 2: the tool "upload_file" is off (TOOLMESH_FILE_BROKER_ENABLED)`},
		}},
		{"rules that are not valid", file(fileAuthz, "preset: teem\ngrants:\n  - user: alice\n    role: support\n    all_tools: true\n  - user: alice\n    tool: [items_list_items]\nkits:\n  \"a b\":\n    description: x\n    grants: [\"*\"]\n"), []want{
			{severityError, fileAuthz, 1, codeEntryInvalid, `unknown preset "teem"`},
			{severityError, fileAuthz, 3, codeEntryInvalid, "grant 1: name exactly one of"},
			{severityError, fileAuthz, 6, codeEntryInvalid, "grant 2: name at least one of"},
			{severityError, fileAuthz, 7, codeKeyUnknown, `unknown key "tool"`},
			{severityError, fileAuthz, 9, codeEntryInvalid, `"a b"`},
			{severityWarning, fileAuthz, 8, codeEntryDoubtful, "defines kits but no approvers"},
		}},
		{"an approver with the key of a caller", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, fileAuthz, strings.Replace(checkAuthzFile, "00aa", "00bb", 1))
		}, []want{{severityError, fileAuthz, 21, codeEntryInvalid, "its key is also a credential callers connect with"}}},
		{"an approver with TOOLMESH_API_KEY", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_API_KEY", "an API key")
			sum := fmt.Sprintf("%x", sha256.Sum256([]byte("an API key")))
			d.write(t, fileAuthz, strings.Replace(checkAuthzFile, strings.Repeat("0", 62)+"aa", sum, 1))
		}, []want{{severityError, fileAuthz, 21, codeEntryInvalid, "its key is also a credential callers connect with"}}},
		{"names too long for the rules", func(t *testing.T, d docInstallation) {
			t.Helper()
			long := strings.Repeat("u", 600)
			d.write(t, fileUsers, strings.Replace(checkUsersFile(t), "alice", long, 1))
			d.write(t, fileAuthz, "grants:\n  - user: "+long+"\n    all_tools: true\n")
		}, []want{{severityError, fileAuthz, 2, codeEntryInvalid, "grant 1: a name in it is too long"}}},
		{"authz.yaml that is not in effect", set("TOOLMESH_AUTHZ_MODE", "disabled"), []want{
			{severityWarning, fileAuthz, 0, codeSettingIgnored, `TOOLMESH_AUTHZ_MODE is "disabled"`},
		}},

		// Policies.
		{"policies", func(t *testing.T, d docInstallation) {
			t.Helper()
			d.write(t, "policies/a.js", "// first line\nif (ctx.tool === \"items_delete\") {\n  x(;\n}\n")
			d.write(t, "policies/b.js", "if (ctx.tool === \"wiki_edit\") {}\n")
		}, []want{
			{severityError, "policies/a.js", 3, codePolicyInvalid, "policy does not compile"},
			{severityWarning, "policies/a.js", 2, codeToolUnknown, `"items_delete", which does not exist (similar: items_delete_item)`},
			{severityInfo, "policies/b.js", 1, codeNotChecked, `the tool "wiki_edit" is not checked`},
		}},
		{"evaluators", set("GATE_EVALUATORS", "goja, gojja"), []want{
			{severityError, "", 0, codeSettingInvalid, `no evaluator "gojja"`},
		}},

		// The environment.
		{"settings", func(t *testing.T, _ docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_TRANSPORT", "carrier pigeon")
			t.Setenv("TOOLMESH_CODE_MEMORY_LIMIT", "lots")
			t.Setenv("TOOLMESH_EXEC_TIMEOUT", "long")
			t.Setenv("TOOLMESH_AUTHZ_PRESET", "team")
			t.Setenv("TOOLMESH_MEM_LIMIT_BYTES", "1g")
			t.Setenv("REDIS_URL", "http://redis.example.com")
			t.Setenv("OPENFGA_MODE", "bypass")
		}, []want{
			{severityError, "", 0, codeSettingInvalid, "TOOLMESH_TRANSPORT"},
			{severityError, "", 0, codeSettingInvalid, "TOOLMESH_CODE_MEMORY_LIMIT"},
			{severityWarning, "", 0, codeSettingIgnored, "TOOLMESH_EXEC_TIMEOUT"},
			{severityWarning, "", 0, codeSettingIgnored, "TOOLMESH_AUTHZ_PRESET is ignored"},
			{severityWarning, "", 0, codeSettingIgnored, "TOOLMESH_MEM_LIMIT_BYTES"},
			{severityWarning, "", 0, codeSettingIgnored, "REDIS_URL"},
			{severityWarning, "", 0, codeSettingDeprecated, "OPENFGA_MODE"},
		}},
		{"the issuer of the example file", set("TOOLMESH_ISSUER", ""), []want{
			{severityWarning, "", 0, codeSettingDoubtful, "TOOLMESH_ISSUER is still the placeholder"},
		}},
		{"certificates", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_TLS_CERT", filepath.Join(d.dir, "cert.pem"))
			t.Setenv("TOOLMESH_TLS_KEY", filepath.Join(d.dir, "key.pem"))
		}, []want{{severityError, "", 0, codeSettingInvalid, "TOOLMESH_TLS_CERT: the file cannot be read: "}}},
		{"settings ToolMesh finds out about while it starts", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_DATA_DIR", filepath.Join(d.dir, fileUsers))
			t.Setenv("TOOLMESH_CODE_MEMORY_LIMIT", "9223372036854775807")
			t.Setenv("TOOLMESH_METRICS_BIND", "9090")
			t.Setenv("DEBUG_BACKENDS", "items")
			t.Setenv("DEBUG_FILE", filepath.Join(d.dir, "none", "debug.log"))
			t.Setenv("TOOLMESH_ACCESS_ANNOTATIONS", "raed=read")
		}, []want{
			{severityError, "", 0, codeSettingInvalid, "TOOLMESH_DATA_DIR is no directory"},
			{severityError, "", 0, codeSettingInvalid, "TOOLMESH_CODE_MEMORY_LIMIT: more bytes than ToolMesh can count"},
			{severityWarning, "", 0, codeSettingIgnored, "TOOLMESH_METRICS_BIND is no address with a port"},
			{severityWarning, "", 0, codeSettingIgnored, "DEBUG_FILE: its directory does not exist"},
			{severityWarning, "", 0, codeSettingIgnored, "TOOLMESH_ACCESS_ANNOTATIONS"},
		}},
		{"annotations with tools that are not known", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_ACCESS_ANNOTATIONS", "raed=read")
			d.write(t, fileBackends, strings.Replace(checkBackends, "/mcp\n", "/mcp\n    expose_tools: [search]\n", 1))
		}, []want{
			{severityInfo, fileBackends, 8, codeNotChecked, "the names under expose_tools are not checked"},
			{severityInfo, "", 0, codeNotChecked, "TOOLMESH_ACCESS_ANNOTATIONS: whether a tool under expose_tools has the access class is not checked"},
		}},
		{"the credentials page without the store", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_CREDENTIALS_BIND", "127.0.0.1:8444")
			t.Setenv("TOOLMESH_CREDENTIALS_URL", "https://keys.example.com")
			t.Setenv("TOOLMESH_CREDENTIALS_TLS_CERT", filepath.Join(d.dir, "cert.pem"))
			t.Setenv("TOOLMESH_CREDENTIALS_TLS_KEY", filepath.Join(d.dir, "key.pem"))
		}, []want{{severityWarning, "", 0, codeSettingIgnored, "TOOLMESH_CREDENTIALS_BIND is set, but there is no credentials page"}}},
		{"the credentials page", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
			t.Setenv("TOOLMESH_CREDENTIALS_BIND", "127.0.0.1:8444")
			t.Setenv("TOOLMESH_CREDENTIALS_URL", "https://toolmesh.example.com:8444")
			t.Setenv("TOOLMESH_CREDENTIALS_TLS_CERT", filepath.Join(d.dir, "cert.pem"))
			t.Setenv("TOOLMESH_CREDENTIALS_TLS_KEY", filepath.Join(d.dir, "key.pem"))
		}, []want{
			{severityError, "", 0, codeSettingInvalid, "TOOLMESH_CREDENTIALS_TLS_CERT: the file cannot be read: "},
			{severityWarning, "", 0, codeSettingDoubtful, "under the host name of TOOLMESH_ISSUER"},
		}},
		{"a credential store that cannot be used", func(t *testing.T, d docInstallation) {
			t.Helper()
			t.Setenv("CREDENTIAL_STORE", "command")
			t.Setenv("TOOLMESH_CREDENTIAL_COMMAND", "toolmesh-no-such-program")
			d.write(t, fileAuthz, "grants:\n  - user: owner\n    backends: [items]\n")
		}, []want{
			{severityError, "", 0, codeCredentialStore, "(CREDENTIAL_STORE, TOOLMESH_CREDENTIAL_COMMAND): credential store command: first run failed: "},
			{severityInfo, fileAuthz, 2, codeNotChecked, `user "owner" is not checked: the credential store cannot be used`},
		}},
		{"a key for credentials of users that is none", set("TOOLMESH_USER_CREDENTIALS_KEY", "abc"), []want{
			{severityError, "", 0, codeCredentialStore, "TOOLMESH_USER_CREDENTIALS_KEY"},
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			d := newCheckInstallation(t)
			tc.setup(t, d)
			rep, code := check(t)
			checkFindings(t, d, rep, tc.want)

			var counts [3]int
			for _, f := range rep.Findings {
				counts[slices.Index([]severity{severityError, severityWarning, severityInfo}, f.Severity)]++
			}
			if counts != [3]int{rep.Errors, rep.Warnings, rep.Infos} {
				t.Errorf("the report counts %d, %d, %d, there are %d", rep.Errors, rep.Warnings, rep.Infos, counts)
			}
			wantCode := checkOK
			if counts[0] > 0 {
				wantCode = checkFailed
			}
			if code != wantCode {
				t.Errorf("exit code %d, want %d", code, wantCode)
			}
		})
	}
}

// Errors in several files show in one run, with file and line in the text as
// well, and the environment comes first.
func TestCheck_SeveralFilesAsText(t *testing.T) {
	d := newCheckInstallation(t)
	t.Setenv("TOOLMESH_TRANSPORT", "carrier pigeon")
	d.write(t, fileBackends, checkBackends+"  - name: odd\n    transport: rset\n")
	d.write(t, fileAPIKeys, "keys:\n  - user_id: a\n    key_sha256: abc\n    plan: free\n")
	d.write(t, fileAuthz, "grants:\n  - user: alice\n    backends: [gone]\ndenies:\n  - user: alice\n    backends: [gone]\n")
	d.write(t, filePolicy, "x(;\n")

	var out, errOut bytes.Buffer
	if code := runCheck(nil, &out, &errOut); code != checkFailed || errOut.Len() != 0 {
		t.Errorf("exit code %d, want %d; stderr %q", code, checkFailed, &errOut)
	}
	rest := out.String()
	for _, start := range []string{
		"environment: error: ",
		filepath.Join(d.dir, fileBackends) + ":17: error: ",
		filepath.Join(d.dir, fileAPIKeys) + ":3: error: ",
		filepath.Join(d.dir, fileAuthz) + `:3: error: grant 1: there is no backend "gone" [backend_unknown]` + "\n",
		filepath.Join(d.dir, fileAuthz) + `:6: error: deny 1: there is no backend "gone" [backend_unknown]` + "\n",
		filepath.Join(d.dir, "policies", "gate.js") + ":1: error: ",
		"\nRead: ",
		"\n6 errors, 0 warnings, 0 not checked\n",
	} {
		_, after, found := strings.Cut(rest, start)
		if !found {
			t.Fatalf("the report lacks, in this order, %q:\n%s", start, &out)
		}
		rest = after
	}
}

// The names and types of the fields are what programs read.
func TestCheck_JSON(t *testing.T) {
	d := newCheckInstallation(t)
	d.write(t, fileAuthz, "grants:\n  - user: alice\n    backends: [a<b]\n")
	var out, errOut bytes.Buffer
	if code := runCheck([]string{"-json"}, &out, &errOut); code != checkFailed {
		t.Errorf("exit code %d, want %d", code, checkFailed)
	}
	var got map[string]any
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	files, _ := got["files"].([]any)
	if len(files) == 0 {
		t.Errorf("files = %v", got["files"])
	}
	delete(got, "files")
	want := map[string]any{
		"errors": 1.0, "warnings": 0.0, "infos": 0.0,
		"findings": []any{map[string]any{
			"severity": "error", "file": filepath.Join(d.dir, fileAuthz), "line": 3.0,
			"code": "backend_unknown", "message": `grant 1: there is no backend "a<b"`,
		}},
	}
	if g, w := fmt.Sprint(got), fmt.Sprint(want); g != w {
		t.Errorf("report:\n%s\nwant:\n%s", g, w)
	}

	// Without a finding the lists are there and empty.
	report := newCheckReport(nil, nil)
	out.Reset()
	if err := report.writeJSON(&out); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"files": []`, `"findings": []`} {
		if !strings.Contains(out.String(), field) {
			t.Errorf("the report lacks %s:\n%s", field, &out)
		}
	}
}

func TestRunCheck_Usage(t *testing.T) {
	newCheckInstallation(t)
	for _, tc := range []struct {
		args []string
		want int
	}{
		{nil, checkOK},
		{[]string{"-h"}, checkOK},
		{[]string{"--yaml"}, checkUsage},
		{[]string{"--json=perhaps"}, checkUsage},
		{[]string{"config/backends.yaml"}, checkUsage},
	} {
		var out, errOut bytes.Buffer
		if got := runCheck(tc.args, &out, &errOut); got != tc.want {
			t.Errorf("%q: exit code %d, want %d", tc.args, got, tc.want)
		}
		if usage := strings.Contains(errOut.String(), "Usage: toolmesh check"); usage != (tc.args != nil) {
			t.Errorf("%q: usage shown = %v: %s", tc.args, usage, &errOut)
		}
		if (out.Len() == 0) != (tc.args != nil) {
			t.Errorf("%q: report %q", tc.args, &out)
		}
	}

	// A report nobody could read is no success.
	if got := runCheck(nil, failingWriter{}, io.Discard); got != checkFailed {
		t.Errorf("without a place for the report: exit code %d, want %d", got, checkFailed)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("no space left") }

// childMarkerEnv names the file TestCheck_Child creates.
const childMarkerEnv = "TOOLMESH_TEST_CHECK_CHILD"

// TestCheck_Child is the MCP server of TestCheck_ChangesNothing: it leaves a
// file behind when it is started.
func TestCheck_Child(t *testing.T) {
	path := os.Getenv(childMarkerEnv)
	if path == "" {
		t.Skip("started by TestCheck_ChangesNothing only")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil { //nolint:gosec // path from the test that starts this
		t.Fatal(err)
	}
}

// The check writes nothing, also not to the data directory, connects to no
// backend and starts no MCP server.
func TestCheck_ChangesNothing(t *testing.T) {
	d := newCheckInstallation(t)
	var connections atomic.Int32
	srv := httptest.NewUnstartedServer(http.NotFoundHandler())
	srv.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	srv.Start()
	t.Cleanup(srv.Close)
	key := func(s string) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte(s), 16)) }
	t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY", key("k7"))
	t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY_NEXT", key("n8"))
	t.Setenv("REDIS_URL", "redis://"+strings.TrimPrefix(srv.URL, "http://"))
	t.Setenv("AUDIT_STORE", "sqlite")
	marker := filepath.Join(t.TempDir(), "started")
	t.Setenv("CHILD_MARKER", marker)
	program, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const only = "-test.run=^TestCheck_Child$"
	child := fmt.Sprintf("command: %q\n    args: [%q]\n    credential_env: {%s: CHILD_MARKER}\n", program, only, childMarkerEnv)

	items := strings.Replace(checkItemsDADL, "https://api.example.com", srv.URL, 1)
	d.write(t, fileItems, items+"  health:\n    tool: list_items\n")
	d.write(t, fileBackends, checkBackends+
		"  - name: near\n    transport: http\n    url: "+srv.URL+"/mcp\n"+
		"  - name: child\n    transport: stdio\n    "+child)
	d.write(t, fileUnit, "unit: dice\nimplementation: ./dice.js\nbackends:\n"+
		"  - name: near\n    transport: http\n    url: "+srv.URL+"/mcp\n"+
		"  - name: child\n    transport: stdio\n    "+child)
	d.write(t, "units/dice/dice.js", minimalUnitJS)

	before := d.files(t)
	rep, code := check(t)
	checkFindings(t, d, rep, []want{
		{severityWarning, fileBackends, 2, codeEntryDoubtful, "credentials go out over plain http"},
		{severityInfo, fileUnit, 0, codeNotChecked, "are not checked"},
	})
	if code != checkOK {
		t.Errorf("exit code %d, want %d", code, checkOK)
	}
	started := func() bool { _, err := os.Stat(marker); return err == nil }
	for range 10 {
		if started() {
			t.Fatal("the check started the MCP server")
		}
		time.Sleep(30 * time.Millisecond)
	}
	if after := d.files(t); !slices.Equal(before, after) {
		t.Errorf("files before:\n%q\nafter:\n%q", before, after)
	}
	if n := connections.Load(); n != 0 {
		t.Errorf("the check opened %d connections", n)
	}

	// The marker would have shown a start.
	run := exec.CommandContext(t.Context(), program, only) //nolint:gosec // this test binary
	run.Env = append(os.Environ(), childMarkerEnv+"="+marker)
	if out, err := run.CombinedOutput(); err != nil || !started() {
		t.Errorf("the MCP server leaves no marker: %v: %s", err, out)
	}
}

// None of the values an installation keeps secret, in the places meant for
// them and in others, shows in the report, as text or as JSON.
func TestCheck_NoCredentialValues(t *testing.T) {
	d := newSecretInstallation(t)
	secret := func(place string) string {
		d.secrets[place] = "S3cret-check-" + strings.ReplaceAll(place, " ", "-")
		return d.secrets[place]
	}
	d.write(t, fileUsers, fmt.Sprintf("users:\n  - username: alice\n    password_hash: %q\n    roles: %q\n    password: %q\n",
		secret("password instead of its hash"), secret("value in the place of a list"), secret("password in users"))) //nolint:gosec // a test value
	d.write(t, fileAPIKeys, fmt.Sprintf("keys:\n  - user_id: a\n    key_sha256: %q\n  - user_id: b\n    key_hash: %q\n",
		secret("API key instead of its sum"), secret("API key instead of its hash")))
	d.write(t, fileAuthz, fmt.Sprintf("grants: %q\napprovers:\n  - name: bob\n    key_sha256: %q\n    address: %q\n",
		secret("value in the place of the grants"), secret("key of an approver"), secret("private key of an approver")))
	d.write(t, fileUnit, fmt.Sprintf("unit: dice\nbackends:\n  - {name: a, transport: http, url: \"http://u:%s@example.com\", api_key_env: %q}\n  - %q\n",
		secret("password in the URL of a unit"), secret("key in a unit"), secret("value in the place of a backend")))
	backends, err := os.ReadFile(filepath.Join(d.dir, fileBackends))
	if err != nil {
		t.Fatal(err)
	}
	d.write(t, fileBackends, string(backends)+fmt.Sprintf(`
  - {name: port, transport: http, url: "http://user:%s/@example.com/mcp"}
  - {name: restport, transport: rest, dadl: works.dadl, url: "http://user:%s:x@example.com"}
  - {name: list, transport: http, args: %q}
  - {name: alias, transport: http, url: *%s}
`, secret("password with a slash"), secret("password with a colon"), secret("argument in the place of the list"), "x"))

	for _, broken := range []bool{true, false} {
		if !broken {
			// Without the undefined alias the document parses and its
			// entries are looked at one by one.
			data, err := os.ReadFile(filepath.Join(d.dir, fileBackends))
			if err != nil {
				t.Fatal(err)
			}
			d.write(t, fileBackends, strings.Replace(string(data), "  - {name: alias, transport: http, url: *x}\n", "", 1))
		}
		for _, args := range [][]string{nil, {argJSON}} {
			var out, errOut bytes.Buffer
			if code := runCheck(args, &out, &errOut); code != checkFailed || errOut.Len() != 0 {
				t.Errorf("%q: exit code %d, want %d; stderr %q", args, code, checkFailed, &errOut)
			}
			d.searchSecrets(t, out.String())
			for _, place := range []string{fileAuthz, fileUsers, filepath.Base(fileUnit)} {
				if !strings.Contains(out.String(), place) {
					t.Errorf("%q: nothing about %s", args, place)
				}
			}
			if t.Failed() {
				t.Fatalf("report:\n%s", &out)
			}
		}
	}
}

// The example files that come with ToolMesh pass, except for what everybody
// has to fill in: the example grants name backends backends.yaml.example does
// not set up, and the example key is no key.
func TestCheck_ExampleFiles(t *testing.T) {
	examples := filepath.Join("..", "..", "config")
	copyFile := func(t *testing.T, d docInstallation, from, to string) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(examples, filepath.FromSlash(from))) //nolint:gosec // files of this repository
		if err != nil {
			t.Fatal(err)
		}
		d.write(t, to, string(data))
	}
	d := newDocInstallation(t)
	t.Setenv("TOOLMESH_ISSUER", "https://toolmesh.example.com/")
	copyFile(t, d, "backends.yaml.example", fileBackends)
	copyFile(t, d, "users.yaml.example", fileUsers)
	copyFile(t, d, "caller-classes.yaml.example", fileClasses)
	policies, err := filepath.Glob(filepath.Join(examples, "policies", "examples", "*.js"))
	if err != nil || len(policies) == 0 {
		t.Fatalf("no example policies: %v", err)
	}
	for _, path := range policies {
		copyFile(t, d, "policies/examples/"+filepath.Base(path), "policies/"+filepath.Base(path))
	}
	copyFile(t, d, "units/examples/dice/unit.yaml", fileUnit)
	copyFile(t, d, "units/examples/dice/dice.js", "units/dice/dice.js")
	if rep, code := check(t); code != checkOK {
		t.Errorf("exit code %d, want %d: %+v", code, checkOK, rep.Findings)
	}

	copyFile(t, d, "authz.yaml.example", fileAuthz)
	copyFile(t, d, "apikeys.yaml.example", fileAPIKeys)
	rep, code := check(t)
	if code != checkFailed {
		t.Errorf("with the example grants and keys: exit code %d, want %d", code, checkFailed)
	}
	for _, f := range rep.Findings {
		known := f.Code == codeBackendUnknown || f.Code == codeToolUnknown
		if filepath.Base(f.File) == fileAPIKeys {
			known = f.Code == codeEntryInvalid && strings.Contains(f.Message, "key_sha256")
		}
		if f.Severity == severityError && !known {
			t.Errorf("not expected: %+v", f)
		}
	}
}

// Every code is documented, and the documentation names no other.
func TestCheck_CodesAreDocumented(t *testing.T) {
	source, err := os.ReadFile("check.go")
	if err != nil {
		t.Fatal(err)
	}
	defined := regexp.MustCompile(`(?m)^\tcode\w+\s+= "(\w+)"`).FindAllSubmatch(source, -1)
	codes := make([]string, 0, len(defined))
	for _, m := range defined {
		codes = append(codes, string(m[1]))
	}
	docs, err := os.ReadFile(filepath.Join("..", "..", "docs", "configuration.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(docs), "\n| Code | Severity |")
	if !found {
		t.Fatal("docs/configuration.md has no table of the codes")
	}
	section, _, _ = strings.Cut(section, "\n\n")
	rows := regexp.MustCompile("(?m)^\\| `(\\w+)` \\|").FindAllStringSubmatch(section, -1)
	documented := make([]string, 0, len(rows))
	for _, m := range rows {
		documented = append(documented, m[1])
	}
	slices.Sort(codes)
	slices.Sort(documented)
	if len(codes) == 0 || !slices.Equal(codes, documented) {
		t.Errorf("codes in check.go:\n%q\nin the documentation:\n%q", codes, documented)
	}
}
