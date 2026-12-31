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
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/diagnostics"
	"github.com/DunkelCloud/ToolMesh/internal/health"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/updatecheck"
	"github.com/DunkelCloud/ToolMesh/internal/version"
)

// Backends of the fixture.
const (
	docWorks   = "works"
	docUnset   = "unset"
	docDamaged = "damaged"
	docRemote  = "remote"
	docLocal   = "local"
	docShell   = "shell"
)

// Labels of the report.
const (
	docLoaded   = "  loaded"
	docProblem  = "  problem"
	docVariable = "  credential"
	docAnswers  = "  host answers"
	docProgram  = "  program found"
	docUsers    = "credentials of users"
	docRelease  = "latest release"
	docServer   = "server"
	docHealth   = "  health"
)

// docInstallation is an installation in a directory of its own, described by
// the environment of the test.
type docInstallation struct {
	dir string
}

// newDocInstallation points the settings of the server to a new directory.
func newDocInstallation(t *testing.T) docInstallation {
	t.Helper()
	d := docInstallation{dir: t.TempDir()}
	for name, file := range map[string]string{ //nolint:gosec // file names, not credentials
		"TOOLMESH_BACKENDS_CONFIG": "backends.yaml", "TOOLMESH_DADL_DIR": "dadl", "TOOLMESH_DATA_DIR": "data",
		"TOOLMESH_POLICIES_DIR": "policies", "TOOLMESH_UNITS_DIR": "units", "TOOLMESH_TOOLS_DIR": "tools",
		"TOOLMESH_AUTHZ_CONFIG": "authz.yaml", "TOOLMESH_USERS_CONFIG": "users.yaml",
		"TOOLMESH_APIKEYS_CONFIG": authFileAPIKeys, "TOOLMESH_CALLER_CLASSES_CONFIG": "classes.yaml",
	} {
		t.Setenv(name, filepath.Join(d.dir, file))
	}
	d.write(t, "backends.yaml", "backends: []\n")
	return d
}

// write writes a file of the installation.
func (d docInstallation) write(t *testing.T, name, content string) {
	t.Helper()
	path := filepath.Join(d.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil { //nolint:gosec // G703: a path below t.TempDir()
		t.Fatal(err)
	}
}

// files lists what is in the installation, with the size and the time of the
// last change of every file.
func (d docInstallation) files(t *testing.T) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(d.dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.IsDir() {
			found = append(found, path)
		} else {
			found = append(found, fmt.Sprintf("%s %d %s", path, info.Size(), info.ModTime()))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// doctor runs the command and returns the report.
func doctor(t *testing.T, args ...string) string {
	t.Helper()
	var out, errOut bytes.Buffer
	if code := runDoctor(args, &out, &errOut); code != doctorOK || errOut.Len() != 0 {
		t.Fatalf("exit code %d, stderr %q", code, &errOut)
	}
	return out.String()
}

// section returns the lines of the report about one backend.
func section(t *testing.T, report, name string) string {
	t.Helper()
	_, rest, found := strings.Cut(report, "\n"+name+" (")
	if !found {
		t.Fatalf("the report has no section %q:\n%s", name, report)
	}
	rest, _, _ = strings.Cut(rest, "\n\n")
	return rest
}

// docField returns the value of a field in part of a report.
func docField(part, label string) string {
	for line := range strings.Lines(part) {
		if rest, ok := strings.CutPrefix(line, label+" "); ok {
			return strings.TrimSpace(rest)
		}
	}
	return ""
}

func docDADL(name, baseURL, credential string) string {
	return fmt.Sprintf(`spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
backend:
  name: %s
  type: rest
  base_url: %q
  auth:
    type: bearer
    credential: %s
  tools:
    get_ping:
      method: GET
      path: /ping
`, name, baseURL, credential)
}

// secretInstallation is an installation with a value in every place that one
// keeps credentials in, and in some where they end up by mistake.
type secretInstallation struct {
	docInstallation
	// secrets are the values, by the place each is in.
	secrets map[string]string
	// misplaced are the ones written where the name of their variable
	// belongs.
	misplaced []string
}

// searchSecrets fails the test for each of the values that a report holds, in
// any case and in the forms a report could change it to.
func (d secretInstallation) searchSecrets(t *testing.T, report string) {
	t.Helper()
	folded := strings.ToLower(report)
	for place, secret := range d.secrets {
		forms := []string{secret, url.QueryEscape(secret), strings.ReplaceAll(secret, "-", "_")}
		for _, form := range forms {
			if strings.Contains(folded, strings.ToLower(form)) {
				t.Errorf("the report holds the %s (%q)", place, form)
			}
		}
	}
}

func newSecretInstallation(t *testing.T) secretInstallation {
	t.Helper()
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	userKey := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k7"), 16))
	secrets := map[string]string{ //nolint:gosec // values made up for this test
		"credential of a backend":        "S3cret-backend-value",
		"credential of an MCP server":    "S3cret-mcp-value",
		"credential_env of a program":    "S3cret-program-value",
		"argument of a program":          "S3cret-argument-value",
		"key in the URL of a server":     "S3cret-query-value",
		"password in the URL":            "S3cret-userinfo-value",
		"password of ToolMesh":           "S3cret-login-value",
		"API key of ToolMesh":            "S3cret-apikey-value",
		"password in the Redis URL":      "S3cret-redis-value",
		"key of the user credentials":    userKey,
		"value in a damaged DADL":        "S3cret-damaged-value",
		"value instead of a source code": "S3cret-source-value",
		"SSH key":                        "S3cret-ssh-value",
		"value instead of a transport":   "S3cret-transport-value",
		"value instead of a DADL file":   "S3cret-file-value",
	}
	// Credentials written where the name of their variable belongs. Nothing
	// tells them from a name: most of these could be one.
	misplaced := []string{
		"tok_" + strings.Repeat("a1B2", 9),
		"sk_" + "live_Ab12Cd34Ef56Gh78", // in two parts for the scanners that look for keys
		"a1b2c3d4e5f6a7b8c9d",
		"QwertzuiopAsdfghjklYxcvbnmQwertz",
		"Tr0ub4dor3",
		"S3cret-env-value",
	}
	for i, value := range misplaced {
		secrets["value instead of a name "+strconv.Itoa(i)] = value
	}
	d := newDocInstallation(t)
	t.Setenv("CREDENTIAL_WORKS_TOKEN", secrets["credential of a backend"])
	t.Setenv("CREDENTIAL_REMOTE_KEY", secrets["credential of an MCP server"])
	t.Setenv("CREDENTIAL_LOCAL_TOKEN", secrets["credential_env of a program"])
	t.Setenv("CREDENTIAL_SHELL_SSH_KEY", secrets["SSH key"])
	t.Setenv("TOOLMESH_AUTH_PASSWORD", secrets["password of ToolMesh"])
	t.Setenv("TOOLMESH_API_KEY", secrets["API key of ToolMesh"])
	t.Setenv("REDIS_URL", "redis://:"+secrets["password in the Redis URL"]+"@redis.example.com:6379/0")
	t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY", userKey)
	t.Setenv("TOOLMESH_INSTALL_SOURCE", secrets["value instead of a source code"])

	d.write(t, "dadl/works.dadl", docDADL(docWorks, srv.URL, "works_token"))
	d.write(t, "dadl/unset.dadl", docDADL(docUnset, srv.URL, "unset_token"))
	host := strings.TrimPrefix(srv.URL, "http://")
	var mistakes strings.Builder
	for i, value := range misplaced {
		named := fmt.Sprintf("named%d", i)
		d.write(t, "dadl/"+named+".dadl", docDADL(named, srv.URL, named+"_"+value))
		fmt.Fprintf(&mistakes, `
  - {name: %[1]s, transport: rest, dadl: %[1]s.dadl}
  - {name: remapped%[2]d, transport: rest, dadl: unset.dadl, env: {CREDENTIAL_UNSET_TOKEN: %[3]q}}
  - {name: mistaken%[2]d, transport: http, url: %[4]q, api_key_env: %[3]q}
  - {name: child%[2]d, transport: stdio, command: toolmesh-no-such-program, credential_env: {TOKEN: %[3]q}}
  - name: login%[2]d
    transport: ssh
    commands: ssh/host.yaml
    ssh: {user: ops, hosts: [%[5]q], known_hosts: ssh/known_hosts, key_credential: %[3]q}
`, named, i, value, srv.URL, host)
	}
	d.write(t, "dadl/damaged.dadl", "backend: {auth: ["+secrets["value in a damaged DADL"]+"\n")
	d.write(t, "ssh/host.yaml", testSSHCommands)
	d.write(t, "ssh/known_hosts", "")
	d.write(t, "backends.yaml", fmt.Sprintf(`backends:
  - {name: works, transport: rest, dadl: works.dadl}
  - {name: unset, transport: rest, dadl: unset.dadl}
  - {name: strange, transport: %q}
  - {name: nofile, transport: rest, dadl: %q}
  - {name: damaged, transport: rest, dadl: damaged.dadl}
  - {name: remote, transport: http, url: "http://u:%s@%s/mcp?key=%s", api_key_env: REMOTE_KEY}
  - name: local
    transport: stdio
    command: toolmesh-no-such-program
    args: ["--token", %q]
    credential_env: {TOKEN: CREDENTIAL_LOCAL_TOKEN}
  - name: shell
    transport: ssh
    commands: ssh/host.yaml
    ssh:
      user: ops
      hosts: [%q]
      known_hosts: ssh/known_hosts
      key_credential: shell_ssh_key
`,
		secrets["value instead of a transport"], secrets["value instead of a DADL file"],
		secrets["password in the URL"], host, secrets["key in the URL of a server"],
		secrets["argument of a program"], host)+mistakes.String())
	return secretInstallation{docInstallation: d, secrets: secrets, misplaced: misplaced}
}

// The report holds none of the values of a secretInstallation, and no
// addresses and paths.
func TestDoctor_NoCredentialValues(t *testing.T) {
	d := newSecretInstallation(t)
	report := doctor(t)
	d.searchSecrets(t, report)
	for _, address := range []string{"127.0.0.1:", "example.com", d.dir, filepath.ToSlash(d.dir)} {
		if strings.Contains(report, address) {
			t.Errorf("the report holds the address or path %q", address)
		}
	}

	// It says all the same what a reader needs to know.
	for _, want := range []struct{ backend, label, value string }{
		{docWorks, docLoaded, yesNo(true)},
		{docWorks, docVariable, "CREDENTIAL_WORKS_TOKEN: set"},
		{docWorks, docAnswers, yesNo(true)},
		{docUnset, docLoaded, yesNo(true)},
		{docUnset, docVariable, "auth.credential in unset.dadl: NOT SET"},
		{docDamaged, docLoaded, yesNo(false)},
		{docDamaged, docProblem, "failed to parse DADL file"},
		{docRemote, docLoaded, yesNo(true)},
		{docRemote, docVariable, "CREDENTIAL_REMOTE_KEY: set"},
		{docRemote, docAnswers, yesNo(true)},
		{"named4", docVariable, "auth.credential in named4.dadl: NOT SET"},
		{"remapped0", docVariable, "auth.credential in unset.dadl (env in backends.yaml): NOT SET"},
		{"mistaken0", docVariable, "api_key_env in backends.yaml: NOT SET"},
		{"login0", docVariable, "ssh.key_credential in backends.yaml: NOT SET"},
		{"child0", docVariable, "credential_env in backends.yaml: NOT SET"},
		{"strange", docLoaded, yesNo(false)},
		{"strange", docProblem, "backend refused: transport is missing or unknown"},
		{docLocal, docVariable, "CREDENTIAL_LOCAL_TOKEN: set"},
		{docLocal, docProgram, yesNo(false)},
		{docShell, docVariable, "CREDENTIAL_SHELL_SSH_KEY: set"},
		{docShell, docAnswers, yesNo(true)},
	} {
		if got := docField(section(t, report, want.backend), want.label); got != want.value {
			t.Errorf("%s: %q = %q, want %q", want.backend, strings.TrimSpace(want.label), got, want.value)
		}
	}
	for _, head := range []string{"works (rest, works.dadl)", "damaged (rest, damaged.dadl)", "nofile (rest, DADL file not found)"} {
		if !strings.Contains(report, "\n"+head+"\n") {
			t.Errorf("the report lacks the line %q", head)
		}
	}
	for label, value := range map[string]string{
		"backends": strconv.Itoa(8 + 5*len(d.misplaced)), docUsers: "on", "telemetry": "on, install source not valid and not reported",
		docRelease: "not compared, this build is no release",
	} {
		if got := docField(report, label); got != value {
			t.Errorf("%q = %q, want %q", label, got, value)
		}
	}
	if t.Failed() {
		t.Logf("report:\n%s", report)
	}
}

// Neither -offline nor the switch lets the report ask GitHub. The version is
// one of a release, so that nothing else keeps it from asking.
func TestDoctor_LatestReleaseNotChecked(t *testing.T) {
	running := version.Version
	version.Version = "v0.8.0"
	t.Cleanup(func() { version.Version = running })
	newDocInstallation(t)

	if got, want := docField(doctor(t, "-offline"), docRelease), "not checked, -offline is given"; got != want {
		t.Errorf("with -offline: %q, want %q", got, want)
	}
	t.Setenv(updatecheck.Setting, "false")
	if got, want := docField(doctor(t), docRelease), "not checked, TOOLMESH_UPDATE_CHECK is off"; got != want {
		t.Errorf("with the check off: %q, want %q", got, want)
	}
}

func TestReleaseText(t *testing.T) {
	const tag, page = "v0.9.0", "https://github.com/DunkelCloud/ToolMesh/releases/tag/v0.9.0"
	for _, tc := range []struct {
		name string
		res  updatecheck.Result
		err  error
		want string
	}{
		{"newer", updatecheck.Result{Latest: tag, URL: page, Newer: true}, nil, tag + ", NEWER than this version: " + page},
		{"up to date", updatecheck.Result{Latest: tag, URL: page}, nil, tag + ", no newer one"},
		{"no release", updatecheck.Result{}, updatecheck.ErrNoRelease, "not compared, this build is no release"},
		{"an error, which can quote an address", updatecheck.Result{}, errors.New("proxy.example.com refused"), "not known, GitHub gave no usable answer"},
	} {
		if got := releaseText(tc.res, tc.err); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// The report changes nothing in the installation. The directories it finds
// missing are the server's to create, which may run as another user.
func TestDoctor_ChangesNothing(t *testing.T) {
	d := newDocInstallation(t)
	key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k7"), 16))
	next := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("n8"), 16))
	t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY", key)
	t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY_NEXT", next)
	d.write(t, "dadl/works.dadl", docDADL(docWorks, "https://api.example.com", "works_token"))
	d.write(t, "backends.yaml", "backends:\n  - {name: works, transport: rest, dadl: works.dadl}\n")

	before := d.files(t)
	report := doctor(t, "-offline")
	if after := d.files(t); !slices.Equal(before, after) {
		t.Errorf("files before:\n%q\nafter:\n%q", before, after)
	}
	if got := docField(report, docUsers); got != "on" {
		t.Errorf("credentials of users = %q, want on", got)
	}
}

// A configuration the server does not start with still gives a report: that
// is when somebody needs one.
func TestDoctor_BrokenConfiguration(t *testing.T) {
	const secret = "S3cret-value"
	tests := []struct {
		name  string
		setup func(t *testing.T, d docInstallation)
		label string
		want  string // how the field starts
	}{
		{
			"a setting that does not parse",
			func(t *testing.T, _ docInstallation) { t.Setenv("TOOLMESH_CODE_MEMORY_LIMIT", secret) },
			"configuration", "not valid, the server does not start with it; check TOOLMESH_CODE_MEMORY_LIMIT",
		},
		{
			"an unknown credential store",
			func(t *testing.T, _ docInstallation) { t.Setenv("CREDENTIAL_STORE", secret) },
			"credential store", "not usable, the server does not start with it",
		},
		{
			"a credential command that fails",
			func(t *testing.T, _ docInstallation) {
				t.Setenv("CREDENTIAL_STORE", "command")
				t.Setenv("TOOLMESH_CREDENTIAL_COMMAND", "toolmesh-no-such-program --token "+secret)
			},
			"credential store", "command, not usable, the server does not start with it",
		},
		{
			"a user credentials key of the wrong form",
			func(t *testing.T, _ docInstallation) { t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY", secret) },
			docUsers, "not usable, the server does not start with the key or the file",
		},
		{
			"a next key that is the key in use",
			func(t *testing.T, _ docInstallation) {
				key := base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("k7"), 16))
				t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY", key)
				t.Setenv("TOOLMESH_USER_CREDENTIALS_KEY_NEXT", key)
			},
			docUsers, "not usable, the server does not start with the key or the file",
		},
		{
			"backends.yaml that is no YAML",
			func(t *testing.T, d docInstallation) {
				d.write(t, "backends.yaml", "backends:\n  - name: a\n   api_key_env: "+secret+"\n")
			},
			"backends", "backends.yaml cannot be read (line ",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup(t, newDocInstallation(t))
			report := doctor(t, "-offline")
			if got := docField(report, tc.label); !strings.HasPrefix(got, tc.want) {
				t.Errorf("%q = %q, want %q\n%s", tc.label, got, tc.want, report)
			}
			if strings.Contains(report, secret) {
				t.Errorf("the report repeats the value:\n%s", report)
			}
			if !strings.Contains(report, diagnostics.SetupHelpURL("")) {
				t.Errorf("the report lacks the link to the setup help:\n%s", report)
			}
		})
	}
}

// The report tells how the latest calls ended, newest first, from the record
// the server keeps.
func TestDoctor_LatestCalls(t *testing.T) {
	d := newDocInstallation(t)
	d.write(t, "dadl/works.dadl", docDADL(docWorks, "https://api.example.com", "works_token"))
	d.write(t, "backends.yaml", "backends:\n  - {name: works, transport: rest, dadl: works.dadl}\n")
	if report := doctor(t, "-offline"); !strings.Contains(report, "Latest failures: none on record") {
		t.Errorf("report without a record:\n%s", report)
	}

	d.write(t, "data/keep", "")
	calls := diagnostics.NewRecorder(filepath.Join(d.dir, "data"), false, slog.New(slog.DiscardHandler))
	calls.CallEnded(docWorks, true, "")
	calls.CallEnded(docWorks, false, toolerr.ClassTimeout)
	calls.CallEnded(docWorks, false, "")
	calls.Save()

	report := doctor(t, "-offline")
	_, failures, found := strings.Cut(report, "Latest failures (2 on record)\n")
	if !found {
		t.Fatalf("the report lacks the failures:\n%s", report)
	}
	first, rest, _ := strings.Cut(failures, "\n")
	second, _, _ := strings.Cut(rest, "\n")
	if !strings.Contains(first, "other") || !strings.Contains(second, string(toolerr.ClassTimeout)) {
		t.Errorf("failures = %q, %q, want the newest first", first, second)
	}
	part := section(t, report, docWorks)
	for _, label := range []string{"  last success", "  last failure"} {
		if got := docField(part, label); got == "" || got == "none on record" {
			t.Errorf("%q = %q, want a time", label, got)
		}
	}
	if strings.Contains(part, "host answers") {
		t.Errorf("-offline tried to reach the host:\n%s", part)
	}

	d.write(t, "data/"+diagnostics.File, "{")
	if report := doctor(t, "-offline"); !strings.Contains(report, "cannot be read") {
		t.Errorf("report with a damaged record:\n%s", report)
	}
}

func TestRunDoctor_Usage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want int
	}{
		{[]string{"-h"}, doctorOK},
		{[]string{"-unknown"}, doctorUsage},
		{[]string{"works"}, doctorUsage},
	} {
		var out, errOut bytes.Buffer
		if got := runDoctor(tc.args, &out, &errOut); got != tc.want || out.Len() != 0 || !strings.Contains(errOut.String(), "Usage: toolmesh doctor") {
			t.Errorf("%v: code %d, stdout %q, stderr %q, want code %d and the usage", tc.args, got, &out, &errOut, tc.want)
		}
	}
}

// docHealthHandler answers as a server does whose backend docWorks fails.
func docHealthHandler(t *testing.T) http.Handler {
	t.Helper()
	answer, err := json.Marshal(health.Report{
		Status:   health.StatusDegraded,
		Backends: map[string]health.BackendStatus{docWorks: {Status: health.StatusDegraded, Reason: "HTTP 401"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(answer)
	})
}

// The report finds the running server however its main listener is served,
// and names the backend that fails. With ACME the listener refuses a client
// that does not name the host of the certificate.
func TestDoctor_RunningServer(t *testing.T) {
	for _, mode := range []string{tlsModeOff, tlsModeFiles, tlsModeACME} {
		t.Run(mode, func(t *testing.T) {
			d := newDocInstallation(t)
			d.write(t, "dadl/works.dadl", docDADL(docWorks, "https://api.example.com", "works_token"))
			d.write(t, "backends.yaml", "backends:\n  - {name: works, transport: rest, dadl: works.dadl}\n")
			t.Setenv("TOOLMESH_ISSUER", tlsIssuer)
			switch mode {
			case tlsModeFiles:
				certFile, keyFile, _ := listenCert(t, d.dir, "main")
				t.Setenv("TOOLMESH_TLS_CERT", certFile)
				t.Setenv("TOOLMESH_TLS_KEY", keyFile)
			case tlsModeACME:
				t.Setenv("TOOLMESH_TLS_ACME", "true")
			}
			cfg, err := config.Load()
			if err != nil {
				t.Fatal(err)
			}
			if mode == tlsModeACME {
				cfg.TLSACMEDirectory = newFakeCA(t).directoryURL()
			}
			mt, err := newMainTLS(cfg, quietLogger())
			if err != nil {
				t.Fatal(err)
			}
			if mt.mode != mode {
				t.Fatalf("the listener is served in mode %q, want %q", mt.mode, mode)
			}
			if mode == tlsModeACME {
				// The server has been running and holds its certificate.
				if _, err := mt.certificate(); err != nil {
					t.Fatal(err)
				}
			}
			cfg.Port = portOf(t, tlsServeHandler(t, mt, docHealthHandler(t), quietLogger()))

			var out bytes.Buffer
			(&report{out: &out}).installation(t.Context(), cfg, false)
			if got, want := docField(out.String(), docServer), "runs, health degraded"; got != want {
				t.Errorf("server = %q, want %q", got, want)
			}
			if got, want := docField(section(t, out.String(), docWorks), docHealth), "degraded: HTTP 401"; got != want {
				t.Errorf("health of the backend = %q, want %q", got, want)
			}
		})
	}
}

// portOf returns the port of a listener's address.
func portOf(t *testing.T, addr string) int {
	t.Helper()
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func TestAskServer(t *testing.T) {
	// configFor returns the configuration of a server on the port of srv.
	configFor := func(t *testing.T, srv *httptest.Server) *config.Config {
		t.Helper()
		return &config.Config{Port: portOf(t, srv.Listener.Addr().String())}
	}
	handler := docHealthHandler(t)

	plain := httptest.NewServer(handler)
	t.Cleanup(plain.Close)
	text, rep := askServer(t.Context(), configFor(t, plain))
	if text != "runs, health degraded" || rep == nil || rep.Backends[docWorks].Reason != "HTTP 401" {
		t.Errorf("answer = %q, %+v", text, rep)
	}

	// The certificate of the main listener does not name the loopback.
	secure := httptest.NewTLSServer(handler)
	t.Cleanup(secure.Close)
	cfg := configFor(t, secure)
	cfg.TLSCert = "cert.pem"
	if text, rep := askServer(t.Context(), cfg); rep == nil {
		t.Errorf("answer over TLS = %q", text)
	}

	other := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(other.Close)
	if text, rep := askServer(t.Context(), configFor(t, other)); rep != nil || !strings.Contains(text, "not as ToolMesh") {
		t.Errorf("another program on the port: %q, %+v", text, rep)
	}
	other.Close()
	if text, rep := askServer(t.Context(), configFor(t, other)); rep != nil || !strings.Contains(text, "does not answer") {
		t.Errorf("nobody on the port: %q, %+v", text, rep)
	}
}

func TestHealthText(t *testing.T) {
	if got := healthText("degraded: HTTP 401"); got != "degraded: HTTP 401" {
		t.Errorf("text of ToolMesh = %q, want it unchanged", got)
	}
	if got := healthText("a\nb\x1b[31m" + strings.Repeat("x", 2*maxHealthText)); len(got) != maxHealthText || !strings.HasPrefix(got, "ab[31mx") {
		t.Errorf("text of another program = %q", got)
	}
}

func TestCredentialText(t *testing.T) {
	for _, tc := range []struct {
		state dadl.CredentialState
		want  string
	}{
		{dadl.CredentialState{Set: true}, "set"},
		{dadl.CredentialState{Missing: true}, "NOT SET"},
		{dadl.CredentialState{Missing: true, Optional: true}, "not set (optional)"},
		{dadl.CredentialState{PerUser: true}, "stored by each user"},
		{dadl.CredentialState{}, "unknown, the credential store does not answer"},
	} {
		if got := credentialText(credentialUse{CredentialState: tc.state}); got != tc.want {
			t.Errorf("%+v = %q, want %q", tc.state, got, tc.want)
		}
	}
}
