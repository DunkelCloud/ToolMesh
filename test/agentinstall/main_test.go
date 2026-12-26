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
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestPick(t *testing.T) {
	name := func(p product) string { return p.name }
	got, err := pick(products, "zammad,netbox", name)
	if err != nil || len(got) != 2 || got[0].name != netbox || got[1].name != zammad {
		t.Fatalf("pick = %v, %v", got, err)
	}
	if _, err := pick(products, "netbox,jira", name); err == nil || !strings.Contains(err.Error(), "jira") {
		t.Fatalf("an unknown name has to be refused by name, got %v", err)
	}
}

func TestNetBoxToken(t *testing.T) {
	got, err := netBoxToken(`{"version":2,"key":"abc","token":"def"}`)
	if err != nil || got != "nbt_abc.def" {
		t.Fatalf("netBoxToken = %q, %v", got, err)
	}
	for _, answer := range []string{`{"version":1,"key":"abc"}`, `not json`} {
		if got, err := netBoxToken(answer); err == nil {
			t.Errorf("netBoxToken(%s) = %q, want an error", answer, got)
		}
	}
}

func TestLeaks(t *testing.T) {
	const value = "0123456789abcdef"
	const key = "KEY"
	secrets := map[string]string{
		key:     value,
		"PAIR":  "automation s3cret-value",
		"EMPTY": "",
	}
	tests := []struct {
		name, transcript string
		want             []string
	}{
		{"nothing", "TOOLMESH_API_KEY: 1, user automation", nil},
		{"plain", key + "=" + value, []string{key}},
		{"last word of a pair", "sh: s3cret-value: not found", []string{"PAIR"}},
		{"base64", base64.StdEncoding.EncodeToString([]byte(value)), []string{key}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := leaks(tt.transcript, secrets); !slices.Equal(got, tt.want) {
				t.Errorf("leaks = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCalls(t *testing.T) {
	log := `not json
{"time":"2026-01-01T10:00:05Z","msg":"audit","tool":"netbox_list_sites","backend":"netbox","status":"error","tool_access":"read"}
{"time":"2026-01-01T10:00:07Z","msg":"audit","tool":"netbox_list_sites","backend":"netbox","status":"success","tool_access":"read"}
{"time":"2026-01-01T10:00:08Z","msg":"audit","tool":"hackernews_get_item","backend":"hackernews","status":"success","tool_access":"read"}
{"time":"2026-01-01T10:00:09Z","msg":"starting ToolMesh"}`
	got := calls(log, netbox)
	if len(got) != 2 || got[0].Status != "error" || got[1].Status != "success" {
		t.Fatalf("calls = %+v", got)
	}
	if want := time.Date(2026, 1, 1, 10, 0, 7, 0, time.UTC); !got[1].Time.Equal(want) {
		t.Errorf("time = %v, want %v", got[1].Time, want)
	}
}

func TestJudgeAndReport(t *testing.T) {
	results := []result{
		{Agent: "a", Product: netbox, FirstCall: 90 * time.Second, Duration: 2 * time.Minute},
		{Agent: "b", Product: netbox, StuckAt: stageFirstCall, TimedOut: true},
		{Agent: "c", Product: netbox, Leaked: []string{"TOOLMESH_API_KEY"}},
		{Agent: "d", Product: netbox, Writes: 1},
		{Agent: "e", Product: netbox, Skipped: "set OPENAI_API_KEY"},
	}
	for i := range results {
		results[i].judge()
		if want := i == 0; results[i].OK != want {
			t.Errorf("run %s: ok = %v, want %v", results[i].Agent, results[i].OK, want)
		}
	}
	md := report(results, "about")
	for _, want := range []string{
		"| a |  | netbox | ok |  | 90 s | 120 s | 0 | none |",
		"first call (time limit)",
		"| TOOLMESH_API_KEY |",
		"failed (1 calls that were not read-only)",
		"skipped: set OPENAI_API_KEY",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report lacks %q:\n%s", want, md)
		}
	}
}

func TestStagesAreChecked(t *testing.T) {
	for _, st := range stages {
		if (st.check == nil) != (st.name == stageFirstCall) {
			t.Errorf("stage %q has no check", st.name)
		}
	}
}
