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
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Exit codes of "toolmesh check".
const (
	checkOK     = 0 // no finding is an error
	checkFailed = 1 // at least one is, or the report could not be written
	checkUsage  = 2 // wrong arguments, nothing was checked
)

const (
	checkUsageText = `Usage: toolmesh check [-json]

Checks the configuration a server would start with: the environment,
backends.yaml with its DADL and command files, the units, users.yaml,
apikeys.yaml, authz.yaml, caller-classes.yaml, the policies, the
instructions and the skills, and whether the names they use for each other
exist. It reports everything it finds in one run, writes nothing and
connects to no backend.

Run it with the environment and the files of the server, for example
  docker compose run --rm toolmesh check

  -json  print the findings as JSON

Exit codes: 0 no error found, 1 at least one error, 2 wrong usage.
`

	// checkTimeout bounds what the check looks up. The credential command
	// has a timeout of its own.
	checkTimeout = 60 * time.Second
)

// severity says what a finding means for a start with the configuration.
type severity string

const (
	// severityError: ToolMesh does not start, or does not load the entry the
	// finding is about, or a tool of it cannot work, or a rule names something
	// that does not exist.
	severityError severity = "error"
	// severityWarning: ToolMesh starts and loads the entry, but what the
	// finding is about is ignored or most likely a mistake.
	severityWarning severity = "warning"
	// severityInfo: the check could not decide.
	severityInfo severity = "info"
)

// The codes of the findings. They are part of the interface, documented in
// docs/configuration.md: programs go by them, so a code keeps its meaning.
const (
	codeSettingInvalid    = "setting_invalid"
	codeSettingIgnored    = "setting_ignored"
	codeSettingDeprecated = "setting_deprecated"
	codeSettingDoubtful   = "setting_doubtful"
	codeFileMissing       = "file_missing"
	codeFileUnreadable    = "file_unreadable"
	codeYAMLInvalid       = "yaml_invalid"
	codeKeyUnknown        = "key_unknown"
	codeEntryInvalid      = "entry_invalid"
	codeEntryDoubtful     = "entry_doubtful"
	codeNameDuplicate     = "name_duplicate"
	codeBackendRefused    = "backend_refused"
	codeSpecInvalid       = "spec_invalid"
	codeCredentialStore   = "credential_store"   //nolint:gosec // G101: the code of a finding
	codeCredentialNotSet  = "credential_not_set" //nolint:gosec // G101: the code of a finding
	codeLoginNotSet       = "login_not_set"
	codePolicyInvalid     = "policy_invalid"
	codeBackendUnknown    = "backend_unknown"
	codeToolUnknown       = "tool_unknown"
	codeAccessUnknown     = "access_unknown"
	codeUserUnknown       = "user_unknown"
	codeGroupUnknown      = "group_unknown"
	codeNotChecked        = "not_checked"
)

// finding is one result of the check.
type finding struct {
	Severity severity `json:"severity"`
	// File is the file as ToolMesh reads it, empty when the finding is about
	// the environment; the message then names the setting.
	File string `json:"file"`
	// Line is the line in the file, 0 when the finding is about no single
	// line.
	Line    int    `json:"line"`
	Code    string `json:"code"`
	Message string `json:"message"`
	// named says that the message is about a name in the file, which it has
	// to repeat, see configCheck.misplaced.
	named bool
}

// checkReport is what "toolmesh check -json" prints.
type checkReport struct {
	Errors   int `json:"errors"`
	Warnings int `json:"warnings"`
	Infos    int `json:"infos"`
	// Files are the files that were read, in this order.
	Files    []string  `json:"files"`
	Findings []finding `json:"findings"`
}

// newCheckReport counts the findings and orders them: those about the
// environment first, then by file, in the order the files came up, and by
// line within one.
func newCheckReport(files []string, findings []finding) checkReport {
	rep := checkReport{Files: append([]string{}, files...), Findings: []finding{}}
	rank := map[string]int{"": 0}
	seen := map[finding]bool{}
	for _, f := range findings {
		if _, ok := rank[f.File]; !ok {
			rank[f.File] = len(rank)
		}
		if seen[f] {
			continue
		}
		seen[f] = true
		rep.Findings = append(rep.Findings, f)
		switch f.Severity {
		case severityError:
			rep.Errors++
		case severityWarning:
			rep.Warnings++
		case severityInfo:
			rep.Infos++
		}
	}
	slices.SortStableFunc(rep.Findings, func(a, b finding) int {
		if a.File != b.File {
			return rank[a.File] - rank[b.File]
		}
		return a.Line - b.Line
	})
	return rep
}

// runCheck runs "toolmesh check".
func runCheck(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("toolmesh check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = fmt.Fprint(stderr, checkUsageText) }
	asJSON := fs.Bool("json", false, "")
	switch err := fs.Parse(args); {
	case errors.Is(err, flag.ErrHelp):
		return checkOK
	case err != nil:
		return checkUsage
	case fs.NArg() != 0:
		fs.Usage()
		return checkUsage
	}
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	rep := checkConfiguration(ctx)

	write := rep.writeText
	if *asJSON {
		write = rep.writeJSON
	}
	if err := write(stdout); err != nil {
		_, _ = fmt.Fprintf(stderr, "toolmesh check: write the report: %v\n", err)
		return checkFailed
	}
	if rep.Errors > 0 {
		return checkFailed
	}
	return checkOK
}

func (r checkReport) writeJSON(w io.Writer) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// line returns the finding in the form editors and terminals recognize a
// place in a file by.
func (f finding) line() string {
	place := f.File
	switch {
	case place == "":
		place = "environment"
	case f.Line > 0:
		place += ":" + strconv.Itoa(f.Line)
	}
	return fmt.Sprintf("%s: %s: %s [%s]", place, f.Severity, f.Message, f.Code)
}

// writeText writes a line per finding and a summary.
func (r checkReport) writeText(w io.Writer) error {
	var b strings.Builder
	for _, f := range r.Findings {
		b.WriteString(f.line() + "\n")
	}
	if len(r.Findings) > 0 {
		b.WriteByte('\n')
	}
	if len(r.Files) == 0 {
		b.WriteString("No configuration file was found.\n")
	} else {
		fmt.Fprintf(&b, "Read: %s\n", strings.Join(r.Files, ", "))
	}
	fmt.Fprintf(&b, "%s, %s, %d not checked\n", counted(r.Errors, "error"), counted(r.Warnings, "warning"), r.Infos)
	_, err := io.WriteString(w, b.String())
	return err
}

// counted returns a number with its noun.
func counted(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}
