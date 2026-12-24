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

package grantanchor

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/grants"
)

func TestBackfill(t *testing.T) {
	e := newEnv(t, 1)
	s := newSigner(t)
	ctx := context.Background()
	as, err := audit.NewSQLiteStore(t.TempDir(), 3650)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = as.Close() })
	signed := func(id string, at time.Time, sig string) audit.AuditEntry {
		st := statement(id)
		if id == "aaaaaaaaaa" {
			// A kit of many tools makes a long statement.
			st += strings.Repeat("\nTool: netbox_list_prefixes", 500)
		}
		if sig == "" {
			sig = s.sign(vecWIF, st)
		}
		return audit.AuditEntry{
			TraceID: "trace-" + id, Timestamp: at, Tool: grants.AuditApprove, Backend: "toolmesh", Status: auditSuccess,
			Metadata: map[string]string{mdApprovedWith: grants.ApprovedWithSignature, mdAddress: vecAddress, mdSignature: sig, mdStatement: st},
		}
	}
	// A refused signed approval is not an approval.
	failed := signed("dddddddddd", t0, "")
	failed.Status = "error"
	entries := []audit.AuditEntry{
		failed,
		signed("aaaaaaaaaa", t0.Add(-48*time.Hour), ""),
		signed("bbbbbbbbbb", t0.Add(-24*time.Hour), ""),
		// A signature that does not hold is not anchored.
		signed("cccccccccc", t0.Add(-12*time.Hour), s.sign(otherKey, statement("cccccccccc"))),
		// An approval with an approver key has nothing to anchor.
		{TraceID: "trace-key", Timestamp: t0, Tool: grants.AuditApprove, Status: auditSuccess, Metadata: map[string]string{mdApprovedWith: grants.ApprovedWithKey}},
	}
	for _, en := range entries {
		if err := as.Record(ctx, en); err != nil {
			t.Fatal(err)
		}
	}
	e.a.audit = as
	if n := e.a.Backfill(ctx); n != 2 {
		t.Fatalf("Backfill kept %d, want 2", n)
	}
	// Again: nothing new.
	if n := e.a.Backfill(ctx); n != 0 {
		t.Fatalf("second Backfill kept %d, want 0", n)
	}
	p, err := e.store.ProofFor(ctx, "aaaaaaaaaa")
	if err != nil {
		t.Fatal(err)
	}
	rec, err := ParseRecord(p.Entry.Record)
	if err != nil {
		t.Fatal(err)
	}
	if rec.From != FromAuditTrail || !rec.ApprovedAt.Equal(t0.Add(-48*time.Hour)) {
		t.Errorf("record from %q at %v", rec.From, rec.ApprovedAt)
	}
	if _, err := e.store.ProofFor(ctx, "cccccccccc"); err == nil {
		t.Error("an approval whose signature does not hold was kept")
	}
	// An approval kept live is not kept a second time from the audit trail.
	live := s.approval("eeeeeeeeee")
	if err := e.a.RecordApproval(ctx, live); err != nil {
		t.Fatal(err)
	}
	if err := as.Record(ctx, signed("eeeeeeeeee", t0, "")); err != nil {
		t.Fatal(err)
	}
	if n := e.a.Backfill(ctx); n != 0 {
		t.Errorf("Backfill kept %d approvals already kept", n)
	}
}

func TestBackfill_Pages(t *testing.T) {
	e := newEnv(t, 1)
	s := newSigner(t)
	ctx := context.Background()
	as, err := audit.NewSQLiteStore(t.TempDir(), 3650)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = as.Close() })
	// Signing is slow in JavaScript: most entries repeat one statement and
	// are kept once, every 50th has its own.
	shared := statement("x")
	sharedSig := s.sign(vecWIF, shared)
	n := backfillPage + 7
	for i := range n {
		stmt, sig := shared, sharedSig
		if i%50 == 0 {
			stmt = statement(fmt.Sprintf("p%09d", i))
			sig = s.sign(vecWIF, stmt)
		}
		if err := as.Record(ctx, audit.AuditEntry{
			TraceID: fmt.Sprint(i), Timestamp: t0.Add(time.Duration(i) * time.Second), Tool: grants.AuditApprove, Status: auditSuccess,
			Metadata: map[string]string{mdApprovedWith: grants.ApprovedWithSignature, mdAddress: vecAddress, mdSignature: sig, mdStatement: stmt},
		}); err != nil {
			t.Fatal(err)
		}
	}
	e.a.audit = as
	// 11 statements of their own (i = 0, 50, ..., 500) and the shared one.
	if got := e.a.Backfill(ctx); got != 12 {
		t.Errorf("Backfill over %d entries kept %d, want 12", n, got)
	}
}

func TestBackfill_LogStore(t *testing.T) {
	e := newEnv(t, 1)
	as, err := audit.New("log", nil)
	if err != nil {
		t.Fatal(err)
	}
	e.a.audit = as
	if n := e.a.Backfill(context.Background()); n != 0 {
		t.Errorf("Backfill from the log store kept %d", n)
	}
}
