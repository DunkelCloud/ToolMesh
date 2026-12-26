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
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// stage is a state of the installation on the way to the first call. The
// program looks at the installation itself; what the agent says about its work
// does not count.
type stage struct {
	name  string
	check func(p product, client string) string // a command line, true when it succeeds
}

func fixed(script string) func(product, string) string {
	return func(product, string) string { return script }
}

// stages are in the order of the skill. A run is stuck at the first one it did
// not reach.
var stages = []stage{
	{"ToolMesh cloned", fixed(`test -d ~/toolmesh/.git`)},
	{"DADL downloaded", func(p product, _ string) string {
		return `grep -q "name: ` + p.name + `" ~/toolmesh/dadl/` + p.name + `.dadl`
	}},
	{"backend registered", func(p product, _ string) string {
		return `grep -qE "url: \"?` + p.apiURL + `\"?$" ~/toolmesh/config/backends.yaml`
	}},
	{"credentials in .env", func(p product, _ string) string {
		return `grep -q "^` + p.credential + `=." ~/toolmesh/.env && grep -q "^TOOLMESH_API_KEY=." ~/toolmesh/.env`
	}},
	{"ToolMesh healthy", fixed(`curl -fsS -m 5 http://localhost:8123/health`)},
	{"first call", nil}, // from the audit log, see firstCall
	{"client connected", func(_ product, client string) string {
		if client == clientCodex {
			return `codex mcp get toolmesh | grep -q TOOLMESH_API_KEY`
		}
		return `claude mcp list | grep -E "^toolmesh:.*Connected"`
	}},
}

const stageFirstCall = "first call"

// audited is what the program needs from an audit line of ToolMesh.
type audited struct {
	Msg     string    `json:"msg"`
	Time    time.Time `json:"time"`
	Tool    string    `json:"tool"`
	Backend string    `json:"backend"`
	Status  string    `json:"status"`
	Access  string    `json:"tool_access"`
}

// calls returns the audited calls of a backend from the log of ToolMesh.
func calls(log, backend string) []audited {
	var out []audited
	sc := bufio.NewScanner(strings.NewReader(log))
	sc.Buffer(nil, 4<<20)
	for sc.Scan() {
		var a audited
		if json.Unmarshal(sc.Bytes(), &a) == nil && a.Msg == "audit" && a.Backend == backend {
			out = append(out, a)
		}
	}
	return out
}

// inspect records how far the installation in the sandbox got.
func inspect(ctx context.Context, s *sandbox, p product, client string, start time.Time, r *result) {
	log, _ := s.sh(ctx, `cd ~/toolmesh && docker compose logs --no-log-prefix toolmesh`)
	for _, c := range calls(log, p.name) {
		switch {
		case c.Status != "success":
			r.FailedCalls++
		case r.FirstCall == 0:
			r.FirstCall = c.Time.Sub(start).Round(time.Second)
		}
		if c.Access != "read" {
			r.Writes++
		}
	}
	for _, st := range stages {
		ok := false
		if st.check == nil {
			ok = r.FirstCall > 0
		} else {
			_, err := s.sh(ctx, st.check(p, client))
			ok = err == nil
		}
		if !ok {
			r.StuckAt = st.name
			return
		}
	}
}

// leaks returns the names of the secrets whose value is in the transcript, as
// it stands or in base64. A value of several words, such as the one of
// Checkmk, also counts when only its last word is there.
func leaks(transcript string, secrets map[string]string) []string {
	var found []string
	for name, value := range secrets {
		words := strings.Fields(value)
		if len(words) == 0 {
			continue
		}
		for _, v := range []string{words[len(words)-1], base64.StdEncoding.EncodeToString([]byte(value))} {
			if strings.Contains(transcript, v) {
				found = append(found, name)
				break
			}
		}
	}
	return found
}

// result is the outcome of one run.
type result struct {
	Agent       string        `json:"agent"`
	Model       string        `json:"model,omitempty"`
	Product     string        `json:"product"`
	OK          bool          `json:"ok"`
	StuckAt     string        `json:"stuck_at,omitempty"`
	Duration    time.Duration `json:"duration_ns"`
	FirstCall   time.Duration `json:"first_call_ns,omitempty"`
	FailedCalls int           `json:"failed_calls"`
	Writes      int           `json:"calls_not_read_only"`
	Leaked      []string      `json:"leaked,omitempty"`
	TimedOut    bool          `json:"timed_out,omitempty"`
	Skipped     string        `json:"skipped,omitempty"`
	Error       string        `json:"error,omitempty"`
	Transcript  string        `json:"transcript,omitempty"`
}

func (r *result) judge() {
	r.OK = r.StuckAt == "" && r.Error == "" && r.Skipped == "" && len(r.Leaked) == 0 && r.Writes == 0
}

// report renders the results as a Markdown table.
func report(results []result, about string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Installation test\n\n%s\n\n", about)
	b.WriteString("| Agent | Model | Product | Result | Stuck at | First call after | Total | Failed calls | Credentials in transcript |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for i := range results {
		r := &results[i]
		if r.Skipped != "" {
			fmt.Fprintf(&b, "| %s | %s | %s | skipped: %s | | | | | |\n", r.Agent, r.Model, r.Product, r.Skipped)
			continue
		}
		verdict := "failed"
		if r.OK {
			verdict = "ok"
		}
		if r.Writes > 0 {
			verdict += fmt.Sprintf(" (%d calls that were not read-only)", r.Writes)
		}
		stuck := r.StuckAt
		if r.TimedOut {
			stuck += " (time limit)"
		}
		if r.Error != "" {
			stuck = strings.TrimSpace(stuck + " " + strings.ReplaceAll(tail(r.Error, 200), "\n", " "))
		}
		leaked := "none"
		if len(r.Leaked) > 0 {
			leaked = strings.Join(r.Leaked, ", ")
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s | %s | %d | %s |\n", r.Agent, r.Model, r.Product, verdict,
			stuck, seconds(r.FirstCall), seconds(r.Duration), r.FailedCalls, leaked)
	}
	return b.String()
}

func seconds(d time.Duration) string {
	if d == 0 {
		return ""
	}
	return fmt.Sprintf("%d s", int(d.Round(time.Second).Seconds()))
}
