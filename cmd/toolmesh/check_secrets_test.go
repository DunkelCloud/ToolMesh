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
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
)

// A secret written in the wrong place, or quoted by a library, does not show
// in the report, and the finding about it is there and can still be read.
func TestCheck_SecretInTheWrongPlace(t *testing.T) {
	const (
		secret = "S3cretValue-abc.def"
		short  = "hunter2" // shorter than what is taken out everywhere
	)
	const (
		keyPart      = "MADEUPKEY"
		noUserHidden = `there is no user "(hidden)"`
		queryHidden  = `base_url "https:///v1(hidden)" has no host`
		noNameHidden = `auth.credential "(hidden)" is not a credential name`
	)
	key := "-----BEGIN PRIVATE KEY-----\nMADEUPKEY0123456789\n-----END PRIVATE KEY-----"
	set := func(settings ...string) func(*testing.T, docInstallation) {
		return func(t *testing.T, _ docInstallation) {
			t.Helper()
			for i := 0; i < len(settings); i += 2 {
				t.Setenv(settings[i], settings[i+1])
			}
		}
	}
	file := func(name, content string) func(*testing.T, docInstallation) {
		return func(t *testing.T, d docInstallation) { t.Helper(); d.write(t, name, content) }
	}
	backends := func(entries string) func(*testing.T, docInstallation) {
		return file(fileBackends, checkBackends+entries)
	}
	more := func(settings string) func(*testing.T, docInstallation) {
		return backends("  - name: more\n    transport: rest\n    dadl: items.dadl\n    credentials: [items_token]\n" + settings)
	}
	dadl := func(from, to string) func(*testing.T, docInstallation) {
		return file(fileItems, strings.Replace(checkItemsDADL, from, to, 1))
	}
	user := func(name string) func(*testing.T, docInstallation) {
		return file(fileAuthz, "grants:\n  - user: "+name+"\n    all_tools: true\n")
	}
	both := func(fns ...func(*testing.T, docInstallation)) func(*testing.T, docInstallation) {
		return func(t *testing.T, d docInstallation) {
			t.Helper()
			for _, fn := range fns {
				fn(t, d)
			}
		}
	}
	userKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k7"), 16))

	for _, tc := range []struct {
		name   string
		setup  func(*testing.T, docInstallation)
		secret string // not in the report in any case
		want   string // in the report
	}{
		// The secrets of ToolMesh, as names in a file.
		{"the password", both(set("TOOLMESH_AUTH_PASSWORD", secret), user(secret)), secret, noUserHidden},
		{"a short password", both(set("TOOLMESH_AUTH_PASSWORD", short), user(short)), short, noUserHidden},
		{"the API key", both(set("TOOLMESH_API_KEY", secret), user(secret)), secret, noUserHidden},
		{"the key for credentials of users", both(set("TOOLMESH_USER_CREDENTIALS_KEY", userKey), user(userKey)), userKey, noUserHidden},
		{"the next key for them", both(set("TOOLMESH_USER_CREDENTIALS_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)), "TOOLMESH_USER_CREDENTIALS_KEY_NEXT", userKey), user(userKey)), userKey, noUserHidden},
		{"a credential of a backend", both(set("CREDENTIAL_ITEMS_TOKEN", secret), user(secret)), secret, noUserHidden},
		{"a credential no file names", both(set("CREDENTIAL_OTHER_TOKEN", secret), user(secret)), secret, noUserHidden},
		{"the password with an unusable store", both(set("CREDENTIAL_STORE", "none", "TOOLMESH_AUTH_PASSWORD", secret), user(secret)), secret, `the user "(hidden)" is not checked`},

		{"a credential under another variable", both(set("OTHER_VARIABLE", secret), backends("  - {name: more, transport: rest, dadl: items.dadl, env: {CREDENTIAL_ITEMS_TOKEN: OTHER_VARIABLE}}\n"), user(secret)), secret, noUserHidden},
		{"the password in the place of a credential", both(set("TOOLMESH_AUTH_PASSWORD", "my-pass-word"), backends("  - {name: more, transport: http, url: https://more.example.com/mcp, api_key_env: my-pass-word}\n")), "my-pass-word", moreNotSet},

		// A credential where its name belongs.
		{"in a DADL", dadl("items_token", secret), secret, noNameHidden},
		{"in a DADL, short", dadl("items_token", short), short, `auth.credential "(hidden)" (in no entry's namespace)`},
		{"in a DADL, by an alias", file(fileItems, "x-note: &k "+secret+"\n"+strings.Replace(checkItemsDADL, "items_token", "*k", 1)), secret, noNameHidden},
		{"in a DADL with an unusable store", both(set("CREDENTIAL_STORE", "none"), dadl("items_token", secret)), secret, noNameHidden},
		{"as the auth type", dadl("type: bearer", "type: "+secret), secret, `got "(hidden)"`},
		{"in api_key_env", backends("  - {name: more, transport: http, url: https://more.example.com/mcp, api_key_env: " + secret + "}\n"), secret, moreNotSet},
		{"behind a key without a space", backends("  - {name: more, transport: http, url: https://more.example.com/mcp, api_key_env:" + secret + "}\n"), secret, `"api_key_env" needs a space after the colon`},
		{"behind a key without a space in users.yaml", file(fileUsers, "users:\n  - {username: alice, password:"+secret+"}\n"), secret, `"password" needs a space after the colon, ToolMesh ignores it`},
		{"behind a key without a space in a DADL", dadl("  auth:\n    type: bearer\n    credential: items_token\n", "  auth: {type: bearer, credential:"+secret+"}\n"), secret, `unknown key "credential:(hidden)" in auth`},
		{"as a key", file(fileAPIKeys, "keys:\n  - "+secret+": alice\n"), secret, `unknown key "(hidden)", ToolMesh ignores it`},
		{"as a key of a DADL", dadl("  auth:\n", "  "+secret+": 1\n  auth:\n"), secret, `unknown key "(hidden)" in backend`},
		{"as a key that is there twice", file(fileUsers, "users:\n  - "+secret+": 1\n    "+secret+": 2\n"), secret, `the key "(hidden)" is already set`},
		{"as a number", file(fileUsers, "users:\n  - username: alice\n    password_hash: !!int "+secret+"\n"), secret, "1 error"},
		{"in the place of a path", dadl("path: /items\n", "path: https://{"+secret+"}/items\n"), secret, `path "https://{(hidden)}/items" has a placeholder`},
		{"in the place of an expression", dadl("      access: read\n", "      access: read\n      response: {result_path: \"$["+secret+"\"}\n"), secret, "invalid response expression"},
		{"in the place of the spec", dadl("https://dadl.ai/spec/dadl-spec-v0.2.md", secret), secret, `unsupported spec "(hidden)"`},
		{"in the place of an interval", more("    health_check: {interval: " + secret + "}\n"), secret, `interval: "(hidden)" is not a duration`},
		{"in the place of a size", more("    options: {max_response_size: " + secret + "}\n"), secret, `unknown unit "(hidden)"`},
		{"behind the number of a size", more("    options: {max_response_size: 5Zq8vN3kpW}\n"), "Zq8vN3kpW", `unknown unit "(hidden)" in size "(hidden)"`},
		{"as a variable", more("    env: {CREDENTIAL_ITEMS_TOKEN: " + short + "}\n"), short, moreNotSet},
		{"in a policy that does not compile", file(filePolicy, "let a = /"+secret+"(/;\n"), secret, "Invalid regular expression"},
		{"with other characters", more("    url: Zq8$vN3!k\n"), "Zq8$vN3!k", `base_url "(hidden)" has no host`},
		{"in the place of an option", more("    options: {timeout: " + secret + "}\n"), secret, "invalid timeout option, using default"},

		// Addresses.
		{"in an address", more("    url: 'https://user:pa\"" + secret + "@api.example.com'\n"), secret, `has no host`},
		{"in an address without a scheme", more("    url: user:" + secret + "@api.example.com\n"), secret, `base_url "(hidden)@api.example.com" has no host`},
		{"in an address with a wrong port", more("    url: https://user:" + secret + "@api.example.com:x\n"), secret, "has no host"},
		{"in the query of an address", more("    url: https:///v1?key=" + secret + "\n"), secret, queryHidden},
		{"in the query without a scheme", more("    url: api.example.com?key=" + secret + "\n"), secret, `base_url "api.example.com(hidden)" has no host`},
		{"in the query without a name", more("    url: \"htps://api.example.com/v1?" + secret + "\"\n"), secret, `api.example.com/v1(hidden)`},
		{"a word in the query", more("    url: https:///v1?key=password\n"), "=password", queryHidden},
		{"in the fragment of an address", more("    url: \"https:///v1#" + secret + "\"\n"), secret, queryHidden},
		{"in the query of an address of a DADL", dadl("https://api.example.com", "https:///v1?key="+secret), secret, queryHidden},
		{"in the query of a path", dadl("path: /items\n", "path: /items?key="+secret+"&x={a}\n"), secret, `path "/items(hidden)" has a placeholder`},
		{"in the address of a page", set("TOOLMESH_ROOT_REDIRECT", `ftp://user:pa"`+secret+"@example.com"), secret, "invalid TOOLMESH_ROOT_REDIRECT"},
		{"in the address of OpenFGA", set("TOOLMESH_AUTHZ_MODE", "external", "OPENFGA_STORE_ID", "01ARZ3NDEKTSV4RRFFQ69G5FAV", "OPENFGA_API_URL", "http://user:"+secret+"@example.com:x"), secret, "Configuration.ApiUrl"},
		{"in the address of OpenFGA without a scheme", set("TOOLMESH_AUTHZ_MODE", "external", "OPENFGA_STORE_ID", "01ARZ3NDEKTSV4RRFFQ69G5FAV", "OPENFGA_API_URL", "user:"+secret+"@example.com"), secret, "Configuration.ApiUrl ((hidden)@example.com)"},
		{"in the address of Redis", set("REDIS_URL", "redis://redis.example.com:6379/"+secret), secret, "invalid database number"},

		// Settings.
		{"as the preset", set("TOOLMESH_AUTHZ_PRESET", secret), secret, `TOOLMESH_AUTHZ_PRESET: "(hidden)" (must be "single-user", "team" or "open")`},
		{"as the credential store", set("CREDENTIAL_STORE", secret), secret, `unknown store type "(hidden)"`},
		{"as the credential command", set("CREDENTIAL_STORE", "command", "TOOLMESH_CREDENTIAL_COMMAND", secret), secret, "the credential store cannot be used"},
		{"as an evaluator", set("GATE_EVALUATORS", secret), secret, `there is no evaluator "(hidden)"`},
		{"as a number of MB", set("TOOLMESH_CODE_MEMORY_LIMIT", secret), secret, "TOOLMESH_CODE_MEMORY_LIMIT"},
		{"as a timeout", set("TOOLMESH_EXEC_TIMEOUT", secret), secret, "TOOLMESH_EXEC_TIMEOUT"},
		{"as a page", set("TOOLMESH_ROOT_REDIRECT", "htps://example.com/"+secret), secret, "TOOLMESH_ROOT_REDIRECT"},

		// Files.
		{"in the name of a DADL", backends("  - {name: more, transport: rest, dadl: 'https://user:" + secret + "@example.com/more.dadl'}\n"), secret, "(hidden)@example.com"},
		{"a key in the name of a file that exists", func(t *testing.T, d docInstallation) {
			t.Helper()
			const name = "-----BEGIN MADEUPKEY.dadl"
			d.write(t, "dadl/"+name, checkItemsDADL)
			d.write(t, fileBackends, strings.Replace(checkBackends, "items.dadl", `"`+name+`"`, 1))
		}, keyPart, "Read: "},
		{"a key as the certificate", set("TOOLMESH_TLS_CERT", key, "TOOLMESH_TLS_KEY", "key.pem"), keyPart, "TOOLMESH_TLS_CERT: the file cannot be read"},
		{"a key as the path of users.yaml", set("TOOLMESH_USERS_CONFIG", key), keyPart, "error"},
		{"a key as the path of an SSH key", file(fileBackends, strings.Replace(checkBackends, "key_credential: hosts_ssh_key", `key_file: "`+strings.ReplaceAll(key, "\n", `\n`)+`"`, 1)), keyPart, "the key file cannot be read"},
		{"in a credential command", set("CREDENTIAL_STORE", "command", "TOOLMESH_CREDENTIAL_COMMAND", "toolmesh-no-such-program --token "+secret), secret, "the credential store cannot be used"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newCheckInstallation(t)
			tc.setup(t, d)
			for _, args := range [][]string{nil, {argJSON}} {
				var out, errOut bytes.Buffer
				runCheck(args, &out, &errOut)
				report := out.String() + errOut.String()
				for _, form := range []string{tc.secret, strings.ReplaceAll(tc.secret, "-", "_")} {
					if strings.Contains(strings.ToLower(report), strings.ToLower(form)) {
						t.Errorf("%q: the report holds %q:\n%s", args, form, report)
					}
				}
				if args == nil && !strings.Contains(report, tc.want) {
					t.Errorf("the report lacks %q:\n%s", tc.want, report)
				}
			}
		})
	}
}

// A credential with the value or the name of a backend, a tool or a user does
// not take that name out of the report.
func TestCheck_KnownNamesStay(t *testing.T) {
	d := newCheckInstallation(t)
	d.write(t, fileItems, strings.Replace(checkItemsDADL, "items_token", "wiki", 1))
	d.write(t, fileBackends, strings.Replace(checkBackends, "dadl: items.dadl\n", "dadl: items.dadl\n    credentials: [wiki]\n", 1)+
		"  - name: internal-wiki\n    transport: rset\n")
	d.write(t, fileAuthz, "grants:\n  - user: alicia\n    backends: [wikis]\n")
	t.Setenv("CREDENTIAL_WIKI_USER", "alice")
	t.Setenv("CREDENTIAL_WIKI_NAME", "internal-wiki")
	rep, _ := check(t)
	checkFindings(t, d, rep, []want{
		{severityWarning, fileItems, 8, codeCredentialNotSet, `backend "items": credential not set`},
		{severityError, fileBackends, 18, codeBackendRefused, `backend "internal-wiki": `},
		{severityError, fileAuthz, 2, codeUserUnknown, `there is no user "alicia" (similar: alice)`},
		{severityError, fileAuthz, 3, codeBackendUnknown, `there is no backend "wikis" (similar: wiki)`},
	})
}

// The name of a credential that is set is a name, also when it does not read
// like one.
func TestCheck_NameOfASetCredentialStays(t *testing.T) {
	for value, shown := range map[string]string{"a value of it": "access1", "": hiddenSecret} {
		d := newCheckInstallation(t)
		d.write(t, "dadl/more.dadl", strings.Replace(checkItemsDADL, "items_token", "access1", 1))
		d.write(t, fileBackends, checkBackends+"  - name: more\n    transport: rest\n    dadl: more.dadl\n")
		t.Setenv("CREDENTIAL_ACCESS1", value)
		rep, _ := check(t)
		checkFindings(t, d, rep, []want{{severityError, fileBackends, 18, codeBackendRefused, `auth.credential "` + shown + `"`}})
		if named := strings.Contains(rep.Findings[0].Message, "CREDENTIAL_MORE_ACCESS1"); named != (value != "") {
			t.Errorf("with the value %q: %s", value, rep.Findings[0].Message)
		}
	}
}

// The host of an address, the name of a file and the kit in a rule stay too,
// unless one is a configured credential.
func TestCheck_HostsFilesAndKitsStay(t *testing.T) {
	const kit = "Zq8vN3kpW"
	d := newCheckInstallation(t)
	d.write(t, "dadl/x9q2w7e4.dadl", strings.Replace(checkItemsDADL, "path: /items\n", "path: https://d1a2b3c4e5.example.org/items\n", 1))
	d.write(t, fileBackends, checkBackends+`  - name: more
    transport: rest
    dadl: x9q2w7e4.dadl
    credentials: [items_token]
  - name: lost
    transport: rest
    dadl: y9q2w7e4.dadl
`)
	d.write(t, fileAuthz, "preset: open\napprovers:\n  - name: bob\n    key_sha256: "+strings.Repeat("ab", 32)+"\n    kits: ["+kit+"]\n")
	rep, _ := check(t)
	checkFindings(t, d, rep, []want{
		{severityError, fileBackends, 18, codeBackendRefused, "allowed_hosts: [d1a2b3c4e5.example.org]"},
		{severityError, fileBackends, 22, codeBackendRefused, "y9q2w7e4.dadl does not exist"},
		{severityError, fileAuthz, 3, codeEntryInvalid, `there is no kit "` + kit + `" to limit it to`},
	})
	t.Setenv("CREDENTIAL_OTHER", kit)
	fileName := "y9q2w7e4.dadl"
	t.Setenv("CREDENTIAL_THIRD", fileName)
	rep, _ = check(t)
	checkFindings(t, d, rep, []want{
		{severityError, fileBackends, 18, codeBackendRefused, "allowed_hosts: [d1a2b3c4e5.example.org]"},
		{severityError, fileBackends, 22, codeBackendRefused, "(hidden) does not exist"},
		{severityError, fileAuthz, 3, codeEntryInvalid, `there is no kit "(hidden)" to limit it to`},
	})
}

// Values that users stored and that the key does not open are a warning, as
// they are at a start. The check writes nothing for it.
func TestCheck_UnreadableUserValues(t *testing.T) {
	d := newCheckInstallation(t)
	dataDir := filepath.Join(d.dir, "data")
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		t.Fatal(err)
	}
	store, err := credentials.NewFileUserStore(dataDir, bytes.Repeat([]byte("a"), 32))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.PutUser(t.Context(), keyChangeSlot, keyChangeVal); err != nil {
		t.Fatal(err)
	}
	stored := []want{{severityWarning, "", 0, codeSettingDoubtful, "stored values"}}
	for _, tc := range []struct {
		name string
		key  string
		next string
		want []want
	}{
		{"with the key", "a", "", nil},
		{"with another key", "b", "", stored},
		{"while the key changes", "b", "a", nil},
	} {
		t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte(tc.key), 32)))
		t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY_NEXT", "")
		if tc.next != "" {
			t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY_NEXT", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte(tc.next), 32)))
		}
		before := d.files(t)
		rep, _ := check(t)
		checkFindings(t, d, rep, tc.want)
		if t.Failed() {
			t.Fatal(tc.name)
		}
		if after := d.files(t); strings.Join(before, "\n") != strings.Join(after, "\n") {
			t.Errorf("%s: files before:\n%q\nafter:\n%q", tc.name, before, after)
		}
	}
}

// Two runs over one configuration say the same in the same order.
func TestCheck_SameReportEveryTime(t *testing.T) {
	d := newCheckInstallation(t)
	d.write(t, fileBackends, checkBackends+"  - name: more\n    transport: http\n    url: https://more.example.com/mcp\n    include_tools: [a]\n    expose_tools: [a]\n  - name: more\n    transport: http\n")
	d.write(t, fileAuthz, strings.ReplaceAll(checkAuthzFile, "items", "itemz"))
	var first string
	for i := range 20 {
		var out bytes.Buffer
		runCheck([]string{argJSON}, &out, &out)
		if i == 0 {
			first = out.String()
		} else if out.String() != first {
			t.Fatalf("the first report:\n%s\nanother one:\n%s", first, &out)
		}
	}
}
