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
	"log/slog"
	"strings"
	"testing"
	"time"
)

// failingStore fails every write and check, and answers no queries.
type failingStore struct{ records int }

var errDown = errors.New("store down")

func (f *failingStore) Record(context.Context, AuditEntry) error { f.records++; return errDown }
func (f *failingStore) Query(context.Context, AuditFilter) ([]AuditEntry, error) {
	return nil, ErrQueryNotSupported
}
func (f *failingStore) Healthy(context.Context) error { return errDown }

// multiTool is the tool of the entries in these tests.
const multiTool = "multi_store_tool"

func multiEntry() AuditEntry {
	return AuditEntry{TraceID: "trace-multi", Timestamp: time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC), UserID: "bob", Tool: multiTool, Status: "success", Backend: "multi"}
}

// captureLog sends the default logger to a buffer for the test.
func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &buf
}

// With "log,sqlite" an entry lands in both: as a log line for the log
// pipeline and as a row that queries find.
func TestNew_LogAndSQLite(t *testing.T) {
	logs := captureLog(t)
	store, err := New(StoreLog+","+StoreSQLite, map[string]string{ConfigDataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	m, ok := store.(*MultiStore)
	if !ok {
		t.Fatalf("store is %T, want *MultiStore", store)
	}
	t.Cleanup(func() { _ = m.Close() })
	ctx := context.Background()
	if err := store.Record(ctx, multiEntry()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), `"trace_id":"trace-multi"`) {
		t.Errorf("no log line: %s", logs.String())
	}
	got, err := store.Query(ctx, AuditFilter{Tool: multiTool})
	if err != nil || len(got) != 1 || got[0].TraceID != "trace-multi" {
		t.Fatalf("query = %+v, %v", got, err)
	}
	if err := store.Healthy(ctx); err != nil {
		t.Errorf("healthy: %v", err)
	}
	// A single name still gives the store itself.
	single, err := New(StoreLog, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := single.(*LogStore); !ok {
		t.Errorf("single store is %T", single)
	}
}

// A store that fails does not keep the entry from the others, and its
// error comes back named.
func TestMultiStore_FailingStore(t *testing.T) {
	logs := captureLog(t)
	down := &failingStore{}
	m := NewMultiStore([]string{"down", StoreLog}, []AuditStore{down, NewLogStore()})
	ctx := context.Background()
	err := m.Record(ctx, multiEntry())
	if !errors.Is(err, errDown) || !strings.Contains(err.Error(), "down:") {
		t.Errorf("record error = %v", err)
	}
	if down.records != 1 || !strings.Contains(logs.String(), "trace-multi") {
		t.Errorf("the other store did not get the entry: %s", logs.String())
	}
	if err := m.Healthy(ctx); !errors.Is(err, errDown) {
		t.Errorf("healthy = %v", err)
	}
	// Neither store answers queries.
	if _, err := m.Query(ctx, AuditFilter{}); !errors.Is(err, ErrQueryNotSupported) {
		t.Errorf("query = %v", err)
	}
	if err := m.Close(); err != nil {
		t.Errorf("close = %v", err)
	}
}

func TestParseNames(t *testing.T) {
	for in, want := range map[string]string{StoreLog: StoreLog, " log , sqlite ": "log|sqlite", "sqlite,log": "sqlite|log"} {
		got, err := ParseNames(in)
		if err != nil || strings.Join(got, "|") != want {
			t.Errorf("ParseNames(%q) = %v, %v; want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"", ",", "log,", "log,,sqlite", "log,log"} {
		if _, err := ParseNames(in); err == nil {
			t.Errorf("ParseNames(%q) accepted", in)
		}
	}
	if _, err := New("log,postgres", nil); err == nil {
		t.Error("New accepted an unknown store in a list")
	}
}
