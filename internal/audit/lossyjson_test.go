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
	"database/sql"
	"encoding/json"
	"log/slog"
	"math"
	"strings"
	"testing"
)

// Fixture values of the tests of entries with values without a JSON form.
const (
	lossyTool      = "values_probe"
	lossyChildTool = "values_probe_child"
	lossyPolicy    = "values_probe.js"
	lossyTrace     = "trace-lossy"
	lossyBadRaw    = "{not json"
	lossyTerm      = "term"
	lossyColParams = "params"
)

// TestSQLiteStore_RecordsValuesWithoutJSONForm pins that an entry is written
// when one of its fields has no JSON encoding as it stands, and that the
// field keeps what can be kept: until now Record returned an error before
// the insert, and the entry was lost.
func TestSQLiteStore_RecordsValuesWithoutJSONForm(t *testing.T) {
	cyclic := map[string]any{"label": "loop"}
	cyclic["self"] = cyclic

	cases := []struct {
		name   string
		modify func(e *AuditEntry)
		column string
		want   string
	}{
		{
			name: "NaN in a string parameter",
			modify: func(e *AuditEntry) {
				e.Params = map[string]any{lossyTerm: math.NaN(), "page": 2}
			},
			column: lossyColParams,
			want:   `{"page":2,"term":"NaN"}`,
		},
		{
			name: "infinities in an array parameter",
			modify: func(e *AuditEntry) {
				e.Params = map[string]any{"codes": []any{1.5, math.Inf(1), math.Inf(-1)}}
			},
			column: lossyColParams,
			want:   `{"codes":[1.5,"+Inf","-Inf"]}`,
		},
		{
			name: "NaN in a typed list",
			modify: func(e *AuditEntry) {
				e.Params = map[string]any{"weights": []float64{0.25, math.NaN()}, "bytes": []byte{1, 2}}
			},
			column: lossyColParams,
			want:   `{"bytes":"AQI=","weights":[0.25,"NaN"]}`,
		},
		{
			name: "parameter that contains itself",
			modify: func(e *AuditEntry) {
				e.Params = map[string]any{"node": cyclic}
			},
			column: lossyColParams,
			want:   `{"node":{"label":"loop","self":"[contains itself]"}}`,
		},
		{
			name: "NaN in a child event",
			modify: func(e *AuditEntry) {
				e.IsComposite = true
				e.ChildEvents = []AuditEntry{{Tool: lossyChildTool, Status: testStatusSuccess, Params: map[string]any{"ratio": math.NaN()}}}
			},
			column: "child_events",
			want:   `"params":{"ratio":"NaN"}`,
		},
		{
			name: "invalid raw JSON in a modification",
			modify: func(e *AuditEntry) {
				e.Modifications = []PolicyModification{{
					Policy: lossyPolicy, Phase: "pre", Target: ModificationTargetParams,
					Before: json.RawMessage(lossyBadRaw), After: json.RawMessage(`{"term":"x"}`),
				}}
			},
			column: "modifications",
			want:   `"before":"{not json","after":{"term":"x"}`,
		},
		{
			name: "metadata",
			modify: func(e *AuditEntry) {
				e.Params = map[string]any{lossyTerm: math.NaN()}
				e.Metadata = map[string]string{"held_kits": "net-diag"}
			},
			column: "metadata",
			want:   `{"held_kits":"net-diag"}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store, err := NewSQLiteStore(t.TempDir(), 90)
			if err != nil {
				t.Fatalf("NewSQLiteStore() error = %v", err)
			}
			t.Cleanup(func() { _ = store.Close() })
			ctx := context.Background()

			entry := sampleEntry()
			entry.TraceID = lossyTrace
			entry.Tool = lossyTool
			tc.modify(&entry)
			if err := store.Record(ctx, entry); err != nil {
				t.Fatalf("Record() error = %v, want the entry written", err)
			}

			got, err := store.Query(ctx, AuditFilter{Tool: lossyTool})
			if err != nil {
				t.Fatalf("Query() error = %v", err)
			}
			if len(got) != 1 || got[0].TraceID != lossyTrace || got[0].Status != testStatusSuccess {
				t.Fatalf("Query() = %+v, want the one entry", got)
			}

			var stored sql.NullString
			//nolint:gosec // G202: the column name comes from the table above
			row := store.db.QueryRowContext(ctx, "SELECT "+tc.column+" FROM audit_events WHERE trace_id = ?", lossyTrace)
			if err := row.Scan(&stored); err != nil {
				t.Fatalf("read %s: %v", tc.column, err)
			}
			if !json.Valid([]byte(stored.String)) || !strings.Contains(stored.String, tc.want) {
				t.Errorf("%s = %s, want valid JSON containing %s", tc.column, stored.String, tc.want)
			}
		})
	}
}

// TestLogStore_RecordsValuesWithoutJSONForm pins that the log store writes
// such an entry as well: its audit line holds no parameters, and the before
// and after of a modification are written as text.
func TestLogStore_RecordsValuesWithoutJSONForm(t *testing.T) {
	prev := slog.Default()
	t.Cleanup(func() { slog.SetDefault(prev) })
	var buf bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))

	entry := sampleEntry()
	entry.TraceID = lossyTrace
	entry.Params = map[string]any{lossyTerm: math.NaN()}
	entry.IsComposite = true
	entry.ChildEvents = []AuditEntry{{Tool: lossyChildTool, Status: testStatusError, Params: map[string]any{"ratio": math.Inf(1)}}}
	entry.Modifications = []PolicyModification{{
		Policy: lossyPolicy, Phase: "pre", Target: ModificationTargetParams,
		Before: json.RawMessage(lossyBadRaw), After: json.RawMessage(`{}`),
	}}
	if err := NewLogStore().Record(context.Background(), entry); err != nil {
		t.Fatalf("Record() error = %v", err)
	}

	out := buf.String()
	for _, want := range []string{
		`"msg":"audit","trace_id":"` + lossyTrace + `"`,
		`"msg":"audit.child","parent_trace_id":"` + lossyTrace + `","tool":"` + lossyChildTool + `"`,
		`"msg":"audit.policy_modification","trace_id":"` + lossyTrace + `"`,
		`"before":"{not json"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("audit log lacks %s:\n%s", want, out)
		}
	}
}

// TestLossyJSON_KeepsEveryArgumentBesideALargeList pins that a lossy copy
// keeps a large list in full and every other argument beside it. Before,
// one budget of maxLossyValues values was shared by the whole field and
// spent in the order Go walks a map in, so a list of that size could take
// the place of the other arguments, which were then written as
// "[truncated]".
func TestLossyJSON_KeepsEveryArgumentBesideALargeList(t *testing.T) {
	ids := make([]any, 2*maxLossyValues)
	for i := range ids {
		ids[i] = float64(i)
	}
	params := map[string]any{"share": math.NaN(), "ids": ids, "label": "nightly-report", "region": "eu-central"}

	for range 10 {
		out := string(lossyJSON(params))
		if !json.Valid([]byte(out)) || strings.Contains(out, lossyTruncated) {
			t.Fatalf("lossy copy cut the arguments: ...%s", out[max(0, len(out)-120):])
		}
		for _, want := range []string{`"label":"nightly-report"`, `"region":"eu-central"`, `"share":"NaN"`, `,19999]`} {
			if !strings.Contains(out, want) {
				t.Fatalf("lossy copy lacks %s", want)
			}
		}
	}
}

// TestLossyJSON_BoundsSharedParts pins that a value whose parts are shared
// many times over is copied within the budget, and that the copy is the
// same each time.
func TestLossyJSON_BoundsSharedParts(t *testing.T) {
	part := any([]any{math.Inf(1)})
	for range 40 {
		part = []any{part, map[string]any{"left": part, "right": part}}
	}
	params := map[string]any{"tree": part, "name": "shared-parts"}

	first := lossyJSON(params)
	if !json.Valid(first) || !bytes.Contains(first, []byte(lossyTruncated)) || !bytes.Contains(first, []byte(`"name":"shared-parts"`)) {
		t.Fatalf("lossy copy = %.200s, want valid JSON with the shared parts cut", first)
	}
	if len(first) > 1<<20 {
		t.Errorf("lossy copy has %d bytes, want it bounded", len(first))
	}
	if again := lossyJSON(params); !bytes.Equal(again, first) {
		t.Error("lossy copy differs between two runs")
	}
}
