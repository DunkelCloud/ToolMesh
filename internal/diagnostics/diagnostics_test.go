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

package diagnostics

import (
	"bytes"
	"context"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/version"
)

const testBackend = "demo"

// newRecorder returns a recorder on dataDir and the text of its log.
func newRecorder(dataDir string) (*Recorder, *bytes.Buffer) {
	var log bytes.Buffer
	return NewRecorder(dataDir, false, slog.New(slog.NewTextHandler(&log, nil))), &log
}

// readRecord returns the record in dataDir.
func readRecord(t *testing.T, dataDir string) Record {
	t.Helper()
	rec, err := Read(dataDir)
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
	return rec
}

func TestRecorder_KeepsTheRecordAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	r, _ := newRecorder(dir)
	r.CallEnded(testBackend, true, "")
	r.CallEnded(testBackend, false, toolerr.ClassTimeout)
	r.Save()

	r, _ = newRecorder(dir)
	r.CallEnded("other", false, "")
	r.Save()

	rec := readRecord(t, dir)
	if c := rec.Backends[testBackend]; c.LastSuccess.IsZero() || c.LastFailure.IsZero() {
		t.Errorf("calls of %s = %+v, want both times kept", testBackend, c)
	}
	if len(rec.Failures) != 2 {
		t.Fatalf("failures = %+v, want 2", rec.Failures)
	}
	if f := rec.Failures[0]; f.Backend != testBackend || f.Class != toolerr.ClassTimeout {
		t.Errorf("first failure = %+v", f)
	}
	if f := rec.Failures[1]; f.Backend != "other" || f.Class != "" {
		t.Errorf("second failure = %+v", f)
	}
}

func TestRecorder_KeepsOnlyTheLatestFailures(t *testing.T) {
	r, _ := newRecorder(t.TempDir())
	for i := range maxFailures + 3 {
		r.CallEnded(strconv.Itoa(i), false, toolerr.ClassTarget)
	}
	got := r.rec.Failures
	if len(got) != maxFailures || got[0].Backend != "3" || got[maxFailures-1].Backend != strconv.Itoa(maxFailures+2) {
		t.Errorf("kept %d failures from %q to %q", len(got), got[0].Backend, got[len(got)-1].Backend)
	}
}

func TestRead(t *testing.T) {
	dir := t.TempDir()
	if rec := readRecord(t, dir); len(rec.Backends) != 0 || len(rec.Failures) != 0 {
		t.Errorf("record of an installation without one = %+v", rec)
	}
	if err := os.WriteFile(filepath.Join(dir, File), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(dir); err == nil {
		t.Error("a damaged record was read without an error")
	}
	r, log := newRecorder(dir)
	r.CallEnded(testBackend, true, "")
	r.Save()
	if !strings.Contains(log.String(), "starting a new record") {
		t.Errorf("log = %q, want a word about the damaged record", log)
	}
	if rec := readRecord(t, dir); len(rec.Backends) != 1 {
		t.Errorf("record after the damaged one = %+v", rec)
	}
}

// A class is one of the fixed words, also when the file says something else.
func TestRead_UnknownClass(t *testing.T) {
	dir := t.TempDir()
	record := `{"failures":[{"backend":"demo","class":"dial tcp db.example.com\nversion v9"},{"backend":"demo","class":"auth"}]}`
	if err := os.WriteFile(filepath.Join(dir, File), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	got := readRecord(t, dir).Failures
	if len(got) != 2 || got[0].Class != "" || got[1].Class != toolerr.ClassAuth {
		t.Errorf("failures = %+v, want no class and auth", got)
	}
}

func TestRecorder_SetupHelp(t *testing.T) {
	tests := []struct {
		class toolerr.Class
		want  bool
	}{
		{toolerr.ClassAuth, true},
		{toolerr.ClassPermission, true},
		{toolerr.ClassConnection, true},
		{toolerr.ClassSchema, false},
		{toolerr.ClassTimeout, false},
		{toolerr.ClassTarget, false},
		{toolerr.ClassPolicy, false},
		{"", false},
	}
	for _, tc := range tests {
		t.Run("class "+string(tc.class), func(t *testing.T) {
			r, log := newRecorder(t.TempDir())
			r.CallEnded(testBackend, false, tc.class)
			note := r.SetupHelp(testBackend, tc.class)
			if (note != "") != tc.want {
				t.Fatalf("SetupHelp = %q, want a note: %v", note, tc.want)
			}
			if !tc.want {
				return
			}
			link := SetupHelpURL(tc.class)
			if !strings.Contains(note, link) || !strings.Contains(note, "toolmesh doctor") {
				t.Errorf("note = %q, want the command and %s", note, link)
			}
			if !strings.Contains(log.String(), "level=WARN") || !strings.Contains(log.String(), link) {
				t.Errorf("log = %q, want a warning with the link", log)
			}
		})
	}
}

func TestRecorder_SetupHelpOnlyForABackendThatNeverWorked(t *testing.T) {
	dir := t.TempDir()
	r, _ := newRecorder(dir)
	r.CallEnded(testBackend, true, "")
	r.Save()
	r, _ = newRecorder(dir)
	if note := r.SetupHelp(testBackend, toolerr.ClassAuth); note != "" {
		t.Errorf("SetupHelp after a success of an earlier start = %q, want none", note)
	}
	if note := r.SetupHelp("other", toolerr.ClassAuth); note == "" {
		t.Error("SetupHelp of another backend is empty")
	}
}

// A backend of an installation that ran a version without the record may have
// worked all along: one refused call is no sign of a missing setup there.
func TestRecorder_SetupHelpAfterAnUpgrade(t *testing.T) {
	dir := t.TempDir()
	quiet := slog.New(slog.DiscardHandler)
	NewRecorder(dir, true, quiet)
	// It stays that way over a restart, and a new installation that starts
	// for the second time is no upgraded one.
	r := NewRecorder(dir, true, quiet)
	r.CallEnded(testBackend, false, toolerr.ClassPermission)
	if note := r.SetupHelp(testBackend, toolerr.ClassPermission); note != "" {
		t.Errorf("note after the first failure = %q, want none", note)
	}
	r.CallEnded(testBackend, false, toolerr.ClassPermission)
	if r.SetupHelp(testBackend, toolerr.ClassPermission) == "" {
		t.Error("no note after the second failure")
	}

	dir = filepath.Join(t.TempDir(), "data")
	NewRecorder(dir, false, quiet) // a start that ended before the server ran
	r = NewRecorder(dir, true, quiet)
	r.CallEnded(testBackend, false, toolerr.ClassAuth)
	if r.SetupHelp(testBackend, toolerr.ClassAuth) == "" {
		t.Error("no note after the second start of a new installation")
	}
}

// Failures of other backends push the first failure out of the record. The
// second one still gets its note, also when ToolMesh restarts in between.
func TestRecorder_SetupHelpAfterAnUpgradeWithManyOtherFailures(t *testing.T) {
	for _, tc := range []struct {
		name          string
		before, after bool // a restart before or after the other failures
	}{
		{name: "no restart"},
		{name: "restart before the others", before: true},
		{name: "restart after the others", after: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			quiet := slog.New(slog.DiscardHandler)
			r := NewRecorder(dir, true, quiet)
			restart := func() {
				r.Save()
				r = NewRecorder(dir, true, quiet)
			}
			r.CallEnded(testBackend, false, toolerr.ClassAuth)
			if tc.before {
				restart()
			}
			for range maxFailures {
				r.CallEnded("other", false, toolerr.ClassPolicy)
			}
			if tc.after {
				restart()
			}
			r.CallEnded(testBackend, false, toolerr.ClassAuth)
			if r.SetupHelp(testBackend, toolerr.ClassAuth) == "" {
				t.Error("no note after the second failure")
			}
			r.CallEnded("other", false, toolerr.ClassAuth)
			if note := r.SetupHelp("other", toolerr.ClassAuth); note != "" {
				t.Errorf("note after the first such failure of the other backend = %q, want none", note)
			}
		})
	}
}

func TestRecorder_SetupHelpOnceAnHour(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		r, _ := newRecorder(t.TempDir())
		if r.SetupHelp(testBackend, toolerr.ClassAuth) == "" {
			t.Fatal("no note for the first failure")
		}
		time.Sleep(helpInterval - time.Second)
		if r.SetupHelp(testBackend, toolerr.ClassAuth) != "" {
			t.Error("a second note within the hour")
		}
		time.Sleep(time.Second)
		if r.SetupHelp(testBackend, toolerr.ClassAuth) == "" {
			t.Error("no note an hour later")
		}
	})
}

// start runs r until the test ends.
func start(t *testing.T, r *Recorder) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Run(ctx)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
}

func TestRun_WritesAFailureAtOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		r, _ := newRecorder(dir)
		start(t, r)

		r.CallEnded(testBackend, false, toolerr.ClassAuth)
		time.Sleep(saveDelay + time.Millisecond)
		if n := len(readRecord(t, dir).Failures); n != 1 {
			t.Fatalf("failures on record = %d, want 1", n)
		}

		// The first success is news, a further one waits for its turn.
		r.CallEnded(testBackend, true, "")
		time.Sleep(saveDelay + time.Millisecond)
		first := readRecord(t, dir).Backends[testBackend].LastSuccess
		if first.IsZero() {
			t.Fatal("the first success is not on record")
		}
		r.CallEnded(testBackend, true, "")
		time.Sleep(saveDelay + time.Millisecond)
		if got := readRecord(t, dir).Backends[testBackend].LastSuccess; !got.Equal(first) {
			t.Error("a further success was written at once")
		}
		time.Sleep(saveInterval)
		if got := readRecord(t, dir).Backends[testBackend].LastSuccess; !got.After(first) {
			t.Error("a further success was not written after the interval")
		}
	})
}

func TestRun_HintWhenNothingWasCalled(t *testing.T) {
	const hint = "no tool has been called yet"
	tests := []struct {
		name string
		call bool
		want int
	}{
		{"no call", false, 1},
		{"a failed call", true, 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				r, log := newRecorder(t.TempDir())
				start(t, r)
				if tc.call {
					r.CallEnded(testBackend, false, toolerr.ClassTarget)
				}
				time.Sleep(idleHintAfter - time.Second)
				synctest.Wait()
				if strings.Contains(log.String(), hint) {
					t.Error("the hint came before a day had passed")
				}
				time.Sleep(idleHintAfter * 2)
				synctest.Wait()
				if got := strings.Count(log.String(), hint); got != tc.want {
					t.Errorf("the hint was logged %d times, want %d", got, tc.want)
				}
				if tc.want > 0 && !strings.Contains(log.String(), SetupHelpURL("")) {
					t.Errorf("log = %q, want the link", log)
				}
			})
		})
	}
}

// inTheWay returns the path of a data directory that cannot be created or
// written, because a file has its name.
func inTheWay(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "data")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSave_ReadOnlyDirectoryIsLoggedOnce(t *testing.T) {
	r, log := newRecorder(inTheWay(t))
	for range 3 {
		r.CallEnded(testBackend, true, "")
		r.Save()
	}
	if got := strings.Count(log.String(), "cannot be written"); got != 1 {
		t.Errorf("the failed write was logged %d times, want once: %s", got, log)
	}
}

// What could not be written is written as soon as it can be, without another
// call.
func TestSave_TriesAgain(t *testing.T) {
	dir := inTheWay(t)
	r, _ := newRecorder(dir)
	r.CallEnded(testBackend, false, toolerr.ClassAuth)
	r.Save()
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	r.Save()
	if n := len(readRecord(t, dir).Failures); n != 1 {
		t.Errorf("failures on record = %d, want 1", n)
	}
}

func TestSetupHelpURL(t *testing.T) {
	defer func(v string) { version.Version = v }(version.Version)
	version.Version = "v1.2.3+dirty build"

	u, err := url.Parse(SetupHelpURL(toolerr.ClassAuth))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "https" || u.Host != "github.com" || u.Path != "/DunkelCloud/ToolMesh/issues/new" {
		t.Errorf("address = %s", u)
	}
	want := url.Values{"template": {"setup-help.yml"}, "version": {version.Version}, "error-class": {"auth"}}
	if u.Query().Encode() != want.Encode() {
		t.Errorf("query = %v, want %v", u.Query(), want)
	}
	if strings.Contains(SetupHelpURL(""), "error-class") {
		t.Error("a link without a class names one")
	}
}

// TestSetupHelpURL_FillsTheForm makes sure that the form exists and has the
// fields the link fills in.
func TestSetupHelpURL_FillsTheForm(t *testing.T) {
	form, err := os.ReadFile(filepath.Join("..", "..", ".github", "ISSUE_TEMPLATE", setupTemplate))
	if err != nil {
		t.Fatal(err)
	}
	words := strings.Fields(string(form))
	for _, field := range []string{setupFieldVersion, setupFieldClass} {
		if i := slices.Index(words, field); i < 1 || words[i-1] != "id:" {
			t.Errorf("the form has no field %q", field)
		}
	}
}
