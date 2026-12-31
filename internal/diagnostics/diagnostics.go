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

// Package diagnostics remembers how the latest tool calls ended, for the
// operator of this installation. "toolmesh doctor" shows it, and a failure of
// a backend that has never worked gets a pointer to help with the setup.
//
// The record is a file in the data directory. It holds backend names, times
// and failure classes, no error texts, arguments or results, and ToolMesh
// sends it nowhere. It is kept apart from the telemetry, which counts by DADL
// hash and does not know the names.
package diagnostics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

const (
	// File is the name of the record in the data directory.
	File = "diagnostics.json"

	// maxFailures is how many of the latest failures are kept.
	maxFailures = 50
	// saveInterval is how often a changed record is written. News is
	// written after saveDelay already: whoever runs the report does it right
	// after a failure, or after the first call that worked.
	saveInterval = time.Minute
	saveDelay    = time.Second
	// helpInterval is how long a backend that keeps failing gets no second
	// pointer to help: a caller that tries again learns nothing from it.
	helpInterval = time.Hour
	// idleHintAfter is how long after the start an installation without a
	// tool call on record gets a pointer to help in its log.
	idleHintAfter = 24 * time.Hour
)

// Failure is one failed call.
type Failure struct {
	Time    time.Time `json:"time"`
	Backend string    `json:"backend"`
	// Class is "" for a failure that fits no class.
	Class toolerr.Class `json:"class,omitempty"`
}

// Calls says when a backend was last called.
type Calls struct {
	LastSuccess time.Time `json:"last_success,omitzero"`
	LastFailure time.Time `json:"last_failure,omitzero"`
	// SetupFailures counts the failures that look like those of a backend
	// that is not set up. It is kept apart from Record.Failures, which
	// failures of other backends push them out of.
	SetupFailures int `json:"setup_failures,omitempty"`
}

// Record is what is known about the calls of an installation.
type Record struct {
	// Backends has an entry for every backend that has been called.
	Backends map[string]Calls `json:"backends,omitempty"`
	// Failures are the latest failures of all backends, oldest first.
	Failures []Failure `json:"failures,omitempty"`
	// Upgraded says that the installation is older than its record, so that
	// a backend may have worked without a success on record.
	Upgraded bool `json:"upgraded,omitempty"`
}

// Read returns the record in dataDir. An installation without one has an
// empty record.
func Read(dataDir string) (Record, error) {
	var rec Record
	data, err := os.ReadFile(filepath.Join(dataDir, File)) //nolint:gosec // the operator's own data directory
	if errors.Is(err, fs.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return rec, fmt.Errorf("read the record of the latest calls: %w", err)
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return Record{}, fmt.Errorf("read the record of the latest calls: %w", err)
	}
	for i, f := range rec.Failures {
		if !f.Class.Known() {
			// Of another version, or no class at all: the report shows only
			// the fixed words.
			rec.Failures[i].Class = ""
		}
	}
	return rec, nil
}

// Recorder keeps the record of a running server. It is safe for concurrent
// use.
type Recorder struct {
	dataDir string
	logger  *slog.Logger

	mu     sync.Mutex
	rec    Record
	dirty  bool                 // rec has changed since it was written
	helped map[string]time.Time // when a backend last got a pointer to help
	news   chan struct{}        // filled when the record should be written soon

	// saving lets one write at a time replace the file. It guards
	// writeFailed, which says that the last write failed.
	saving      sync.Mutex
	writeFailed bool
}

// NewRecorder returns a recorder that continues the record in dataDir. A
// record that cannot be read is started afresh. ranBefore says that this
// installation has been started before; without a record it then comes from a
// version that kept none.
func NewRecorder(dataDir string, ranBefore bool, logger *slog.Logger) *Recorder {
	rec, err := Read(dataDir)
	if err != nil {
		logger.Warn("diagnostics: starting a new record", "error", err)
	}
	r := &Recorder{
		dataDir: dataDir,
		logger:  logger,
		rec:     rec,
		helped:  make(map[string]time.Time),
		news:    make(chan struct{}, 1),
	}
	if r.rec.Backends == nil {
		r.rec.Backends = make(map[string]Calls)
	}
	if _, err := os.Stat(filepath.Join(dataDir, File)); errors.Is(err, fs.ErrNotExist) {
		// Written at once: after a first start that ends early, the next one
		// has run before too.
		r.rec.Upgraded = ranBefore
		r.dirty = true
		r.Save()
	}
	return r
}

// CallEnded notes how a call of backend ended. The class says what kind of
// failure it was, "" for a success or a failure that fits no class.
func (r *Recorder) CallEnded(backend string, success bool, class toolerr.Class) {
	now := time.Now().UTC()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dirty = true
	calls := r.rec.Backends[backend]
	if !success || calls.LastSuccess.IsZero() {
		select {
		case r.news <- struct{}{}:
		default: // already announced
		}
	}
	if success {
		calls.LastSuccess = now
		r.rec.Backends[backend] = calls
		return
	}
	if looksLikeSetup(class) {
		calls.SetupFailures++
	}
	calls.LastFailure = now
	r.rec.Backends[backend] = calls
	r.rec.Failures = append(r.rec.Failures, Failure{Time: now, Backend: backend, Class: class})
	if over := len(r.rec.Failures) - maxFailures; over > 0 {
		r.rec.Failures = slices.Delete(r.rec.Failures, 0, over)
	}
}

// looksLikeSetup reports whether a failure of this class is what a backend
// that is not set up yet shows: no valid credentials, an account without the
// rights, or a host that is not reached.
func looksLikeSetup(class toolerr.Class) bool {
	return class == toolerr.ClassAuth || class == toolerr.ClassPermission || class == toolerr.ClassConnection
}

// SetupHelp returns a note for the answer to a failed call that points to
// help with the setup, and "" when the failure does not look like one of the
// setup: the class is another one, or a call of the backend has succeeded
// before. In an upgraded installation one failure says little, since a
// backend that has worked for months has no success on record either; there
// it takes a second one. A backend gets the note once an hour, and the log a
// warning with it, because the caller of the tool is often not the one who
// can act on it.
func (r *Recorder) SetupHelp(backend string, class toolerr.Class) string {
	if !looksLikeSetup(class) {
		return ""
	}
	now := time.Now()
	r.mu.Lock()
	last, helped := r.helped[backend]
	calls := r.rec.Backends[backend]
	due := calls.LastSuccess.IsZero() &&
		(!helped || now.Sub(last) >= helpInterval) &&
		(!r.rec.Upgraded || calls.SetupFailures > 1)
	if due {
		r.helped[backend] = now
	}
	r.mu.Unlock()
	if !due {
		return ""
	}
	link := SetupHelpURL(class)
	r.logger.Warn("a backend that has not worked yet failed; this may be its setup",
		"backend", backend, "errorClass", string(class), "report", DoctorHint, "setupHelp", link)
	return fmt.Sprintf("ToolMesh has no successful call of backend %q on record, so this may be a matter of its setup. For the operator: %s prints a report without secrets, and %s opens a prefilled request for help.",
		backend, DoctorHint, link)
}

// Run writes the record while the server runs, and logs a pointer to help
// once when no tool call is on record a day after the start. It returns
// when ctx is canceled; Save then writes what is left.
func (r *Recorder) Run(ctx context.Context) {
	save := time.NewTicker(saveInterval)
	defer save.Stop()
	idle := time.NewTimer(idleHintAfter)
	defer idle.Stop()
	var soon <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.news:
			if soon == nil {
				soon = time.After(saveDelay)
			}
		case <-soon:
			soon = nil
			r.Save()
		case <-save.C:
			r.Save()
		case <-idle.C:
			r.hintIfIdle()
		}
	}
}

// hintIfIdle logs the pointer to help when no call is on record.
func (r *Recorder) hintIfIdle() {
	r.mu.Lock()
	idle := len(r.rec.Backends) == 0
	r.mu.Unlock()
	if idle {
		r.logger.Info("no tool has been called yet, a day after the start. If something keeps you from it, the report shows the state of the installation and the link opens a prefilled request for help",
			"report", DoctorHint, "setupHelp", SetupHelpURL(""))
	}
}

// Save writes the record when it has changed since the last write.
func (r *Recorder) Save() {
	r.saving.Lock()
	defer r.saving.Unlock()

	r.mu.Lock()
	if !r.dirty {
		r.mu.Unlock()
		return
	}
	r.dirty = false
	rec := r.rec
	rec.Backends, rec.Failures = maps.Clone(rec.Backends), slices.Clone(rec.Failures)
	r.mu.Unlock()

	err := write(filepath.Join(r.dataDir, File), rec)
	if err != nil {
		r.mu.Lock()
		r.dirty = true // the next turn tries again
		r.mu.Unlock()
	}
	if err != nil && !r.writeFailed {
		// Said once: a data directory that is read-only stays that way.
		r.logger.Info("diagnostics: the record of the latest calls cannot be written, so toolmesh doctor does not show them", "error", err)
	}
	r.writeFailed = err != nil
}

// write replaces the file at path with rec and creates its directory when
// needed.
func write(path string, rec Record) error {
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
