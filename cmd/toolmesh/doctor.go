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
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/diagnostics"
	"github.com/DunkelCloud/ToolMesh/internal/health"
	"github.com/DunkelCloud/ToolMesh/internal/telemetry"
	"github.com/DunkelCloud/ToolMesh/internal/unit"
	"github.com/DunkelCloud/ToolMesh/internal/updatecheck"
	"github.com/DunkelCloud/ToolMesh/internal/version"
	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
)

// Exit codes of "toolmesh doctor". What the report says does not change the
// code: it describes an installation, it does not judge it.
const (
	doctorOK    = 0
	doctorUsage = 2
)

const (
	doctorUsageText = `Usage: toolmesh doctor [-offline]

Prints a report about this installation for a request for help: the version,
the backends, whether their credentials are set and their hosts answer, and
how the latest calls failed. It holds no credential values, host names or
error texts. ToolMesh sends it nowhere: read it, then pass it on if you want
to.

Run it with the environment of the server, for example
  docker compose exec toolmesh /toolmesh doctor

  -offline  do not try to reach the hosts of the backends, nor ask GitHub
            for the latest release
`

	// doctorTimeout bounds the whole inspection.
	doctorTimeout = 60 * time.Second
	// serverTimeout bounds the question to the running server.
	serverTimeout = 5 * time.Second
	// maxServerAnswer bounds the answer read from it.
	maxServerAnswer = 1 << 20
	// doctorFailures is how many of the latest failures the report lists.
	doctorFailures = 10
)

// runDoctor runs "toolmesh doctor".
func runDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("toolmesh doctor", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, doctorUsageText) }
	offline := fs.Bool("offline", false, "")
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return doctorOK
	case err != nil:
		return doctorUsage
	case fs.NArg() != 0:
		fs.Usage()
		return doctorUsage
	}
	ctx, cancel := context.WithTimeout(context.Background(), doctorTimeout)
	defer cancel()
	r := &report{out: stdout}
	r.write(ctx, !*offline)
	return doctorOK
}

// report writes the lines of the doctor's report. Every text in it is one of
// ToolMesh's own or a name the operator gave: texts of errors are left out,
// because they can quote a setting or an address.
type report struct {
	out io.Writer
}

func (r *report) line(format string, args ...any) {
	_, _ = fmt.Fprintf(r.out, format+"\n", args...)
}

// field writes a line with a label. An indented label belongs to a backend.
func (r *report) field(label, value string) {
	r.line("%-22s %s", label, value)
}

// write inspects the installation and writes the report.
func (r *report) write(ctx context.Context, reach bool) {
	r.line("ToolMesh report, %s", time.Now().UTC().Format(time.RFC3339))
	r.line("No credential values, host names or error texts. It names your backends and")
	r.line("the variables of their credentials: read it before you pass it on.")
	r.line("")
	r.field("version", fmt.Sprintf("%s (commit %s, %s/%s)", version.Version, version.Commit, runtime.GOOS, runtime.GOARCH))

	dataDir := defaultDataDir()
	cfg, err := config.Load()
	if err != nil {
		r.field("configuration", "not valid, the server does not start with it"+settingsIn(err))
	} else {
		dataDir = cfg.DataDir
		r.installation(ctx, cfg, reach)
	}
	r.latestCalls(dataDir)

	r.line("")
	r.line("Help with the setup: open a prefilled request at")
	r.line("%s", diagnostics.SetupHelpURL(""))
}

// installation writes what the configuration describes and what the running
// server says about it.
func (r *report) installation(ctx context.Context, cfg *config.Config, reach bool) {
	r.field("latest release", latestRelease(ctx, cfg.UpdateCheck, reach))
	running, healthReport := askServer(ctx, cfg)
	r.field("server", running)
	r.field("tls", onOff(cfg.TLSEnabled()))
	r.field("authorization", cfg.AuthzMode)

	store, _, err := openCredentialStore(cfg)
	if err != nil {
		// Another name is not repeated: the setting may hold anything.
		text := "not usable, the server does not start with it"
		if cfg.CredentialStore == credentials.CommandStoreName {
			text = credentials.CommandStoreName + ", " + text
		}
		r.field("credential store", text)
		return
	}
	r.field("credential store", cfg.CredentialStore)
	r.field("telemetry", telemetryState())

	users, err := inspectUserCredentials(cfg)
	switch {
	case err != nil:
		r.field("credentials of users", "not usable, the server does not start with the key or the file")
	case users == nil:
		r.field("credentials of users", "off")
	default:
		r.field("credentials of users", "on")
	}
	if units, err := unit.ScanDir(cfg.UnitsDir); err == nil && len(units) > 0 {
		r.field("units", fmt.Sprintf("%d (not examined)", len(units)))
	}

	states, err := inspectBackends(ctx, cfg, store, users, reach)
	if err != nil {
		r.field("backends", "backends.yaml cannot be read"+lineIn(err))
		return
	}
	r.field("backends", strconv.Itoa(len(states)))
	record, _ := diagnostics.Read(cfg.DataDir) // latestCalls reports an error
	for _, s := range states {
		r.backend(s, healthReport, record.Backends[s.Name])
	}
}

// backend writes the part of the report about one backend.
func (r *report) backend(s backendState, healthReport *health.Report, calls diagnostics.Calls) {
	what := s.Transport
	if s.DADL != "" {
		what += ", " + s.DADL
	}
	name := s.Name
	if name == "" {
		name = "(no name)"
	}
	r.line("")
	r.line("%s (%s)", name, what)
	r.field("  loaded", yesNo(s.Loaded))
	for _, p := range s.problems() {
		r.field("  problem", p)
	}
	for _, c := range s.Credentials {
		r.field("  credential", shownCredential(c)+": "+credentialText(c))
	}
	switch {
	case s.Reached == nil:
	case s.Reached.Program:
		r.field("  program found", yesNo(s.Reached.OK))
	case s.Reached.OK:
		r.field("  host answers", yesNo(true))
	default:
		r.field("  host answers", yesNo(false)+" ("+string(s.Reached.Class)+")")
	}
	if healthReport != nil {
		if st, bad := healthReport.Backends[s.Name]; bad {
			r.field("  health", healthText(st.Status+": "+st.Reason))
		}
	}
	if s.Loaded {
		r.field("  last success", when(calls.LastSuccess))
		r.field("  last failure", when(calls.LastFailure))
	}
}

// latestCalls writes the latest failures on record, newest first.
func (r *report) latestCalls(dataDir string) {
	r.line("")
	record, err := diagnostics.Read(dataDir)
	switch {
	case err != nil:
		r.line("Latest failures: the record in the data directory cannot be read")
		return
	case len(record.Failures) == 0:
		r.line("Latest failures: none on record")
		return
	}
	r.line("Latest failures (%d on record)", len(record.Failures))
	shown := slices.Clone(record.Failures)
	slices.Reverse(shown)
	for _, f := range shown[:min(len(shown), doctorFailures)] {
		class := string(f.Class)
		if class == "" {
			class = "other"
		}
		r.line("  %s  %-10s  %s", f.Time.UTC().Format(time.RFC3339), class, f.Backend)
	}
}

// inspectUserCredentials opens the store for credentials of users for an
// inspection, nil when it is off. It writes nothing: the directory is left to
// the server, and so is a change of the key, which seals the values again.
func inspectUserCredentials(cfg *config.Config) (*userCredentialSetup, error) {
	key, _, err := userCredentialKeys(cfg)
	if err != nil || key == nil {
		return nil, err
	}
	store, err := credentials.OpenFileUserStore(cfg.DataDir, key)
	if err != nil {
		return nil, err
	}
	return &userCredentialSetup{store: store, key: key}, nil
}

// askServer asks the ToolMesh that runs on this machine, in the container
// that is, for the health of its backends. The report is nil when it did not
// answer.
func askServer(ctx context.Context, cfg *config.Config) (string, *health.Report) {
	const notRunning = "does not answer on this machine"
	ctx, cancel := context.WithTimeout(ctx, serverTimeout)
	defer cancel()
	target := "http://"
	if cfg.TLSEnabled() {
		target = "https://"
	}
	target += net.JoinHostPort("127.0.0.1", strconv.Itoa(cfg.Port)) + "/health"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, http.NoBody)
	if err != nil {
		return notRunning, nil
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		// With ACME the server has a certificate for this host name alone and
		// refuses a client that names none, as one does that connects to an
		// address. It is empty with certificate files, which need no name.
		ServerName: cfg.TLSACMEHost,
		// The certificate names the public host, not this address, and the
		// question goes to the same machine and carries nothing.
		InsecureSkipVerify: true, //nolint:gosec // see above
	}}}
	resp, err := client.Do(req)
	if err != nil {
		return notRunning, nil
	}
	defer func() { _ = resp.Body.Close() }()
	var rep health.Report
	if resp.StatusCode != http.StatusOK ||
		json.NewDecoder(io.LimitReader(resp.Body, maxServerAnswer)).Decode(&rep) != nil || rep.Status == "" {
		return "answers, but not as ToolMesh does", nil
	}
	return "runs, health " + healthText(rep.Status), &rep
}

// latestRelease says whether a newer release than the running one is
// available. It asks GitHub itself, so that the answer is not a day old,
// unless the operator has turned the check off or wants no requests.
func latestRelease(ctx context.Context, enabled, reach bool) string {
	switch {
	case !enabled:
		return "not checked, " + updatecheck.Setting + " is off"
	case !reach:
		return "not checked, -offline is given"
	}
	return releaseText(updatecheck.New(version.Version).Check(ctx))
}

// releaseText returns the result of the check for a newer release. An error
// is not repeated, like every other one in the report.
func releaseText(res updatecheck.Result, err error) string {
	switch {
	case errors.Is(err, updatecheck.ErrNoRelease):
		return "not compared, this build is no release"
	case err != nil:
		return "not known, GitHub gave no usable answer"
	case res.Newer:
		return res.Latest + ", NEWER than this version: " + res.URL
	}
	return res.Latest + ", no newer one"
}

// telemetryState says whether the telemetry is on and which install source it
// reports.
func telemetryState() string {
	if telemetry.Disabled() {
		return "off"
	}
	source, valid := telemetry.InstallSource()
	switch {
	case !valid:
		return "on, install source not valid and not reported"
	case source != "":
		return "on, install source " + source
	}
	return "on"
}

// settingName finds the names of settings in an error of the configuration.
var settingName = regexp.MustCompile(`\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b`)

// settingsIn names the settings an error of the configuration is about, as
// the end of a sentence. The error itself can quote their values. A name
// counts only when a setting of that name exists in the environment.
func settingsIn(err error) string {
	var names []string
	for _, name := range settingName.FindAllString(err.Error(), -1) {
		if _, set := os.LookupEnv(name); set && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	if len(names) == 0 {
		return "; its log has the reason"
	}
	return "; check " + strings.Join(names, ", ")
}

// lineIn returns the line a YAML error names, as the end of a sentence. The
// error itself can quote the file.
func lineIn(err error) string {
	if line := yamlfile.LineOf(err); line > 0 {
		return " (line " + strconv.Itoa(line) + ")"
	}
	return "; the log of the server has the reason"
}

// shownCredential returns what the report calls a credential: the variable
// when it has a value, and the setting that names the variable otherwise. A
// name without a value may be no name at all: writing the credential itself
// where the name of its variable belongs is a common reason for a credential
// that is not set, and nothing tells a short password from a name.
func shownCredential(c credentialUse) string {
	if c.Set {
		return c.Variable
	}
	return c.Field + " in " + c.File
}

// maxHealthText bounds a text of the health answer in the report.
const maxHealthText = 200

// healthText returns a text of the health answer on one line. ToolMesh puts
// no content of an API into it, but another program may be on the port.
func healthText(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return -1
		}
		return r
	}, s)
	return s[:min(len(s), maxHealthText)]
}

func credentialText(c credentialUse) string {
	switch {
	case c.PerUser:
		return "stored by each user"
	case c.Set:
		return "set"
	case !c.Missing:
		return "unknown, the credential store does not answer"
	case c.Optional:
		return "not set (optional)"
	}
	return "NOT SET"
}

func when(t time.Time) string {
	if t.IsZero() {
		return "none on record"
	}
	return t.UTC().Format(time.RFC3339)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "NO"
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}
