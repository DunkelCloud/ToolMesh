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

package telemetry

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// Backend and DADL hash of the tests below.
const (
	classBackend = "api"
	classHash    = "hashA"
)

// newClassCollector returns a collector on dir with one backend.
func newClassCollector(dir string) *Collector {
	c := New(dir, "v1", quietLogger())
	c.RegisterBackend(classBackend, classHash)
	return c
}

// sentEntry sends a report of c and returns its only entry as the receiver
// reads it.
func sentEntry(t *testing.T, c *Collector) map[string]any {
	t.Helper()
	var entries []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &entries); err != nil {
			t.Errorf("payload %s: %v", body, err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	c.SetEndpoint(srv.URL)
	c.send(t.Context())
	if len(entries) != 1 {
		t.Fatalf("the report has %d entries, want 1", len(entries))
	}
	return entries[0]
}

func TestSend_ErrorClasses(t *testing.T) {
	c := newClassCollector(t.TempDir())
	c.RecordCall(classBackend, true)
	c.RecordFailure(classBackend, toolerr.ClassAuth)
	c.RecordFailure(classBackend, toolerr.ClassAuth)
	c.RecordFailure(classBackend, toolerr.ClassTimeout)
	c.RecordFailure(classBackend, "")                // fits no class
	c.RecordFailure(classBackend, "api.example.com") // not one of the words
	c.RecordFailure("unknown", toolerr.ClassAuth)    // no DADL

	entry := sentEntry(t, c)
	if entry["call_count"] != 1.0 || entry["error_count"] != 5.0 {
		t.Errorf("calls %v, errors %v, want 1 and 5", entry["call_count"], entry["error_count"])
	}
	got, _ := entry["error_classes"].(map[string]any)
	if want := (map[string]any{"auth": 2.0, "timeout": 1.0}); !maps.Equal(got, want) {
		t.Errorf("error_classes = %v, want %v", got, want)
	}

	// The next report starts at zero, and says that it counts by class.
	entry = sentEntry(t, c)
	if got, ok := entry["error_classes"].(map[string]any); !ok || len(got) != 0 {
		t.Errorf("error_classes without errors = %#v, want an empty object", entry["error_classes"])
	}
}

// The report carries these fields and no others. A new one needs the
// documentation of the telemetry and the consent of its readers first.
func TestSend_NoFurtherFields(t *testing.T) {
	t.Setenv(installSourceEnv, "readme")
	c := newClassCollector(t.TempDir())
	c.SetMCPServerCount(2)
	c.RecordFailure(classBackend, toolerr.ClassAuth)

	documented := map[string]bool{
		"site_id": true, "dadl_hash": true, "call_count": true, "error_count": true, "error_classes": true,
		"version": true, "mcp_server_count": true, "install_source": true,
	}
	entry := sentEntry(t, c)
	for field := range entry {
		if !documented[field] {
			t.Errorf("the report has the field %q", field)
		}
	}
	if len(entry) != len(documented) {
		t.Errorf("the report has %d fields, want %d: %v", len(entry), len(documented), entry)
	}
}

// Errors counted while a report is on its way stay for the next one.
func TestResetCounters_KeepsLaterErrorClasses(t *testing.T) {
	c := newClassCollector(t.TempDir())
	c.RecordFailure(classBackend, toolerr.ClassAuth)
	sent := c.buildPayload()
	c.RecordFailure(classBackend, toolerr.ClassAuth)
	c.RecordFailure(classBackend, toolerr.ClassTarget)
	c.resetCounters(sent)

	left := c.buildPayload()[0]
	want := classCounts{toolerr.ClassAuth: 1, toolerr.ClassTarget: 1}
	if left.ErrorCount != 2 || !maps.Equal(left.ErrorClasses, want) {
		t.Errorf("left: %d errors, classes %v, want 2 and %v", left.ErrorCount, left.ErrorClasses, want)
	}
	if got := sent[0].ErrorClasses; !maps.Equal(got, classCounts{toolerr.ClassAuth: 1}) {
		t.Errorf("the report changed after it was built: %v", got)
	}
}

func TestState_ErrorClasses(t *testing.T) {
	dir := t.TempDir()
	c := newClassCollector(dir)
	c.RecordFailure(classBackend, toolerr.ClassConnection)
	c.persistState()

	c = newClassCollector(dir)
	c.RecordFailure(classBackend, toolerr.ClassConnection)
	if got := c.buildPayload()[0].ErrorClasses; !maps.Equal(got, classCounts{toolerr.ClassConnection: 2}) {
		t.Errorf("classes after a restart = %v, want connection 2", got)
	}
}

// Whatever the state file holds, the report carries only the known words with
// counts above zero.
func TestState_UnknownErrorClassesAreDropped(t *testing.T) {
	dir := t.TempDir()
	state := `{"telemetry":{"counters":{"hashA":{"call_count":1,"error_count":4,` +
		`"error_classes":{"auth":2,"api.example.com":1,"timeout":0,"target":-3}},"hashB":null}}}`
	if err := os.WriteFile(filepath.Join(dir, stateFile), []byte(state), 0o600); err != nil {
		t.Fatal(err)
	}
	r := newClassCollector(dir).buildPayload()[0]
	if r.CallCount != 1 || r.ErrorCount != 4 || !maps.Equal(r.ErrorClasses, classCounts{toolerr.ClassAuth: 2}) {
		t.Errorf("report = %+v, want 1 call, 4 errors and auth 2", r)
	}
}

// The classes divide the errors. A state file in which they add up to more
// keeps its errors and loses the classes, so that no report says so.
func TestState_ClassesBeyondTheErrorsAreDropped(t *testing.T) {
	for _, tc := range []struct {
		name, classes string
		want          classCounts
	}{
		{"as many as errors", `{"auth":2,"timeout":1}`, classCounts{toolerr.ClassAuth: 2, toolerr.ClassTimeout: 1}},
		{"one class too many", `{"auth":4}`, classCounts{}},
		{"too many together", `{"auth":2,"timeout":2}`, classCounts{}},
		{"a sum beyond an integer", `{"auth":9223372036854775807,"timeout":9223372036854775807}`, classCounts{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			state := `{"telemetry":{"counters":{"hashA":{"call_count":1,"error_count":3,"error_classes":` + tc.classes + `}}}}`
			if err := os.WriteFile(filepath.Join(dir, stateFile), []byte(state), 0o600); err != nil {
				t.Fatal(err)
			}
			c := newClassCollector(dir)
			if r := c.buildPayload()[0]; r.ErrorCount != 3 || !maps.Equal(r.ErrorClasses, tc.want) {
				t.Errorf("report = %+v, want 3 errors and the classes %v", r, tc.want)
			}
			// Counting goes on from there.
			c.RecordFailure(classBackend, toolerr.ClassPolicy)
			if r := c.buildPayload()[0]; r.ErrorCount != 4 || r.ErrorClasses[toolerr.ClassPolicy] != 1 {
				t.Errorf("report after another failure = %+v", r)
			}
		})
	}
}

func TestInstallSource(t *testing.T) {
	tests := []struct {
		name, value, want string
		valid             bool
	}{
		{"not set", "", "", true},
		{"a code", "readme", "readme", true},
		{"spaces around", " toolmesh-io ", "toolmesh-io", true},
		{"longest", strings.Repeat("a", 32), strings.Repeat("a", 32), true},
		{"too long", strings.Repeat("a", 33), "", false},
		{"upper case", "README", "", false},
		{"a host name", "mesh.example.com", "", false},
		{"an address", "someone@example.com", "", false},
		{"a sentence", "from a friend", "", false},
		{"two lines", "readme\nx", "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(installSourceEnv, tc.value)
			got, valid := InstallSource()
			if got != tc.want || valid != tc.valid {
				t.Fatalf("InstallSource() = %q, %v, want %q, %v", got, valid, tc.want, tc.valid)
			}

			var log bytes.Buffer
			c := New(t.TempDir(), "v1", slog.New(slog.NewTextHandler(&log, nil)))
			c.RegisterBackend(classBackend, classHash)
			if warned := strings.Contains(log.String(), installSourceEnv); warned == tc.valid {
				t.Errorf("warned: %v, log %q", warned, &log)
			}
			if !tc.valid && strings.Contains(log.String(), tc.value) {
				t.Errorf("the log repeats the value: %q", &log)
			}
			reported, present := sentEntry(t, c)["install_source"]
			if present != (tc.want != "") || (present && reported != tc.want) {
				t.Errorf("reported install_source = %v (present: %v), want %q", reported, present, tc.want)
			}
		})
	}
}
