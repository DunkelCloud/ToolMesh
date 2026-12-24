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

package audit

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// logTo makes w the output of the default logger, at level.
func logTo(t *testing.T, w io.Writer, level slog.Level) {
	t.Helper()
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	slog.SetDefault(slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})))
}

// TestLogStore_WritesAtEveryLevel pins that the level of the program's log
// does not switch the audit trail off.
func TestLogStore_WritesAtEveryLevel(t *testing.T) {
	for _, level := range []slog.Level{slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError} {
		var buf bytes.Buffer
		logTo(t, &buf, level)
		if err := NewLogStore().Record(t.Context(), AuditEntry{Tool: lossyTool, Modifications: []PolicyModification{{Policy: "p.js"}}}); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`"level":"INFO","msg":"audit"`, `"msg":"audit.policy_modification"`} {
			if !strings.Contains(buf.String(), want) {
				t.Errorf("LOG_LEVEL %s: no line %s in %q", level, want, buf.String())
			}
		}
	}
}

// brokenWriter fails like a closed pipe.
type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

// TestCountFailures pins that an entry that was not written is an error and
// is counted.
func TestCountFailures(t *testing.T) {
	failures := 0
	store := CountFailures(NewLogStore(), func() { failures++ })
	logTo(t, io.Discard, slog.LevelInfo)
	if err := store.Record(t.Context(), AuditEntry{Tool: lossyTool}); err != nil || failures != 0 {
		t.Fatalf("err = %v, failures = %d", err, failures)
	}
	logTo(t, brokenWriter{}, slog.LevelInfo)
	if err := store.Record(t.Context(), AuditEntry{Tool: lossyTool}); !errors.Is(err, io.ErrClosedPipe) || failures != 1 {
		t.Errorf("err = %v, failures = %d, want the error of the writer and 1", err, failures)
	}
}

// TestSQLiteStore_RecordsForACallerThatIsGone pins that an entry is written
// although the context of its call has ended.
func TestSQLiteStore_RecordsForACallerThatIsGone(t *testing.T) {
	store, err := NewSQLiteStore(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := store.Record(ctx, AuditEntry{Tool: lossyTool, Timestamp: time.Now()}); err != nil {
		t.Errorf("Record: %v", err)
	}
	if got, err := store.Query(t.Context(), AuditFilter{}); err != nil || len(got) != 1 {
		t.Errorf("%d entries, %v, want 1", len(got), err)
	}
}

// TestSQLiteStore_ManyWriters pins that writers wait for each other in one
// line: in the database, many of them time out with "database is locked".
func TestSQLiteStore_ManyWriters(t *testing.T) {
	store, err := NewSQLiteStore(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = store.Close() }()
	const writers = 200
	var wg sync.WaitGroup
	for range writers {
		wg.Go(func() {
			if err := store.Record(t.Context(), AuditEntry{Tool: lossyTool, Timestamp: time.Now()}); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if open := store.db.Stats().MaxIdleClosed + int64(store.db.Stats().OpenConnections); open > 5 {
		t.Errorf("%d connections for writers that wait for each other", open)
	}
	if got, err := store.Query(t.Context(), AuditFilter{Limit: 2 * writers}); err != nil || len(got) != writers {
		t.Errorf("%d entries, %v, want %d", len(got), err, writers)
	}
}

// TestPolicyModification_Recorded pins what an entry keeps of a change: of a
// response nothing a policy masked, unless the operator asks for snapshots,
// and of the arguments no secret even then.
func TestPolicyModification_Recorded(t *testing.T) {
	content := PolicyModification{Target: ModificationTargetResponseContent, Before: []byte(`"card 4111"`), After: []byte(`"card [CARD]"`)}
	got := content.Recorded(false)
	if got.Before != nil || got.After != nil || got.BeforeBytes != 11 || got.AfterBytes != 13 ||
		got.AfterSHA256 != "39966619a2c18317def9ef3433e72148de31ea9e84b82cec4fb7654e34661dd9" {
		t.Errorf("recorded = %+v", got)
	}
	if got = content.Recorded(true); string(got.Before) != `"card 4111"` || string(got.After) != `"card [CARD]"` {
		t.Errorf("with snapshots = %+v", got)
	}
	params := PolicyModification{Target: ModificationTargetParams, Before: []byte(`{"n":1,"o":{"password":"hunter2"}}`), After: []byte(`{"n":2,"o":{"password":"hunter2"}}`)}
	for _, snapshots := range []bool{false, true} {
		got = params.Recorded(snapshots)
		if string(got.Before) != `{"n":1,"o":{"password":"[REDACTED]"}}` || string(got.After) != `{"n":2,"o":{"password":"[REDACTED]"}}` || got.AfterSHA256 != "" {
			t.Errorf("arguments, snapshots %v = %+v", snapshots, got)
		}
	}
	params.After = []byte(`{"a":"` + strings.Repeat("x", 1<<20) + `"}`)
	if got = params.Recorded(true); len(got.After) > 10<<10 {
		t.Errorf("%d bytes of arguments", len(got.After))
	}
}
