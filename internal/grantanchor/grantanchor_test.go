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
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/ots"
)

func TestRecord_RoundTripAndVerify(t *testing.T) {
	s := newSigner(t)
	ga := s.approval("abcdefghij")
	rec := Record{ApprovedAt: ga.ApprovedAt, From: FromApproval, Address: ga.Address, Signature: ga.Signature, Statement: ga.Statement}
	back, err := ParseRecord(rec.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back.Bytes(), rec.Bytes()) || !back.ApprovedAt.Equal(rec.ApprovedAt) {
		t.Fatalf("round trip changed the record:\n%s", back.Bytes())
	}
	if err := back.Verify(); err != nil {
		t.Fatal(err)
	}
	if back.GrantID() != "abcdefghij" || back.Field("Approver") != "alice" || back.Field("Kit") != testKit {
		t.Errorf("fields: %q %q %q", back.GrantID(), back.Field("Approver"), back.Field("Kit"))
	}
	// The requester's words cannot pose as ToolMesh's facts: the first line
	// of a name counts.
	if back.Field("Address") != vecAddress {
		t.Errorf("address field = %q", back.Field("Address"))
	}
}

// A signature that a wallet wrapped verifies, since base64 decoding skips
// line breaks; its record is written on one line and reads back.
func TestNewRecord_SignatureWithLineBreaks(t *testing.T) {
	s := newSigner(t)
	ga := s.approval("abcdefghij")
	wrapped := " " + ga.Signature[:20] + "\r\n" + ga.Signature[20:40] + "\n" + ga.Signature[40:] + "\n"
	rec, err := NewRecord(t0, FromApproval, ga.Address, wrapped, ga.Statement)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Signature != ga.Signature {
		t.Errorf("signature %q, want %q", rec.Signature, ga.Signature)
	}
	if _, err := ParseRecord(rec.Bytes()); err != nil {
		t.Errorf("the record does not read back: %v", err)
	}
	// A record whose signature does not hold is refused, and so is one that
	// could not be read back.
	if _, err := NewRecord(t0, FromApproval, ga.Address, s.sign(otherKey, ga.Statement), ga.Statement); !errors.Is(err, ErrRecord) {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := NewRecord(t0, FromApproval, ga.Address, ga.Signature, ga.Statement+"\x1b[2J"); !errors.Is(err, ErrRecord) {
		t.Errorf("escape in the statement: %v", err)
	}
}

func TestRecord_VerifyRefuses(t *testing.T) {
	s := newSigner(t)
	ga := s.approval("abcdefghij")
	good := Record{ApprovedAt: t0, From: FromApproval, Address: ga.Address, Signature: ga.Signature, Statement: ga.Statement}
	otherAddr := s.eval(fmt.Sprintf("B.addressOf(B.publicKey(B.parsePrivateKey(%q)), 'bc')", otherKey))
	cases := map[string]func(r *Record){
		"statement changed": func(r *Record) { r.Statement = strings.Replace(r.Statement, "30m", "24h", 1) },
		"signature of another key": func(r *Record) {
			r.Signature = s.sign(otherKey, r.Statement)
		},
		// Signed by the other key, but the statement names alice's address.
		"address not the statement's": func(r *Record) {
			r.Address = otherAddr
			r.Signature = s.sign(otherKey, r.Statement)
		},
		"not a ToolMesh statement": func(r *Record) {
			r.Statement = "Hello\nAddress: " + vecAddress + "\nRequest: x\n"
			r.Signature = s.sign(vecWIF, r.Statement)
		},
		"no request": func(r *Record) {
			r.Statement = strings.Replace(r.Statement, "Request: abcdefghij\n", "", 1)
			r.Signature = s.sign(vecWIF, r.Statement)
		},
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			r := good
			mutate(&r)
			if err := r.Verify(); !errors.Is(err, ErrRecord) {
				t.Errorf("err = %v, want ErrRecord", err)
			}
		})
	}
}

func TestParseRecord_Refuses(t *testing.T) {
	s := newSigner(t)
	ga := s.approval("abcdefghij")
	good := string(Record{ApprovedAt: t0, From: FromApproval, Address: ga.Address, Signature: ga.Signature, Statement: ga.Statement}.Bytes())
	cases := map[string]string{
		"empty":          "",
		"other header":   strings.Replace(good, RecordHeader, "ToolMesh signed approval, record version 2", 1),
		"no statement":   strings.Replace(good, "\nStatement:\n", "\nStatement\n", 1),
		"bad time":       strings.Replace(good, "Approved at: 2026", "Approved at: x2026", 1),
		"unknown source": strings.Replace(good, FromApproval, "somewhere", 1),
		"extra line":     strings.Replace(good, "Address: ", "Extra: x\nAddress: ", 1),
		"crlf":           strings.Replace(good, "Address: "+vecAddress+"\n", "Address: "+vecAddress+"\r\n", 1),
		"not utf-8":      good + "\xff",
		"too large":      good + strings.Repeat("x", MaxRecordSize),
		// Terminal escapes, a carriage return or a direction override in
		// the statement could make a crafted record print what it is not.
		"escape":   strings.Replace(good, "Kit: ops-admin", "Kit: ops-admin\x1b[8m", 1),
		"cr":       strings.Replace(good, "Kit: ops-admin", "Kit: ops-admin\rPROVEN", 1),
		"override": strings.Replace(good, "Kit: ops-admin", "Kit: "+string(rune(0x202e))+"ops-admin", 1),
		"c1":       strings.Replace(good, "Kit: ops-admin", "Kit: \u009bops-admin", 1),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseRecord([]byte(data)); !errors.Is(err, ErrRecord) {
				t.Errorf("err = %v, want ErrRecord", err)
			}
		})
	}
}

func TestAnchor_EndToEnd(t *testing.T) {
	e := newEnv(t, 2)
	s := newSigner(t)
	ctx := context.Background()
	if err := e.a.RecordApproval(ctx, s.approval("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	// The same approval again is kept once.
	if err := e.a.RecordApproval(ctx, s.approval("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	// Before the round: kept, no window yet.
	p, err := e.store.ProofFor(ctx, "abcdefghij")
	if err != nil || p.OTS != nil || p.Entry.WindowID != 0 {
		t.Fatalf("before the round: %+v, %v", p, err)
	}
	e.a.Round(ctx)
	for _, c := range e.cals {
		if sub, _ := c.counts(); sub != 1 {
			t.Fatalf("calendar took %d submissions, want 1", sub)
		}
	}
	p, err = e.store.ProofFor(ctx, "abcdefghij")
	if err != nil {
		t.Fatal(err)
	}
	if p.OTS == nil || len(p.Report.Pending) != 2 || len(p.Report.Bitcoin) != 0 {
		t.Fatalf("after submission: pending %v, bitcoin %v", p.Report.Pending, p.Report.Bitcoin)
	}
	// The window is a window of one: it starts and ends with the approval.
	if p.Window.Entries != 1 || !p.Window.OpenedAt.Equal(p.Window.ClosedAt) {
		t.Errorf("window %+v", p.Window)
	}
	// The pending proof already verifies as far as it goes.
	v, err := Verify(ctx, p.Entry.Record, p.OTS, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.Report.Earliest(); ok {
		t.Error("a pending proof reports a time")
	}

	// Calendars are asked again only after askEvery.
	e.cals[0].set(func(c *calendar) { c.confirmed = true })
	e.a.Round(ctx)
	if _, up := e.cals[0].counts(); up != 0 {
		t.Fatalf("calendar asked %d times before it was due", up)
	}
	e.clock.advance(askEvery)
	e.a.Round(ctx)
	p, _ = e.store.ProofFor(ctx, "abcdefghij")
	if len(p.Report.Bitcoin) != 1 || p.Window.BitcoinAt.IsZero() {
		t.Fatalf("after confirmation: %+v", p.Report)
	}
	if !p.Window.CompleteAt.IsZero() {
		t.Error("complete while the second calendar still has a promise out")
	}
	// The second calendar confirms too: then ToolMesh stops asking.
	e.cals[1].set(func(c *calendar) { c.confirmed = true; c.height = 900002 })
	e.clock.advance(askEvery)
	e.a.Round(ctx)
	p, _ = e.store.ProofFor(ctx, "abcdefghij")
	if len(p.Report.Bitcoin) != 2 || p.Window.CompleteAt.IsZero() {
		t.Fatalf("after both: bitcoin %v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
	}
	_, up0 := e.cals[0].counts()
	e.clock.advance(24 * time.Hour)
	e.a.Round(ctx)
	if _, up := e.cals[0].counts(); up != up0 {
		t.Error("a complete window was asked about again")
	}

	// The exported files verify against the blocks.
	blocks := chain{}
	for _, b := range p.Report.Bitcoin {
		blocks[b.Height] = block(b.MerkleRoot, t0.Add(time.Duration(b.Height-900000)*time.Hour)) //nolint:gosec // G115: test heights are small
	}
	v, err = Verify(ctx, p.Entry.Record, p.OTS, blocks)
	if err != nil {
		t.Fatal(err)
	}
	when, ok := v.Report.Earliest()
	if !ok || !when.Equal(t0.Add(time.Hour)) {
		t.Errorf("earliest %v, %v", when, ok)
	}
	// Another record does not verify with this proof.
	other := bytes.Replace(p.Entry.Record, []byte("Approved at: 2026"), []byte("Approved at: 2025"), 1)
	if _, err := Verify(ctx, other, p.OTS, blocks); err == nil {
		t.Error("a changed record verified")
	}
	// The proof file is one the format reader takes back as it is.
	f, err := ots.ReadFile(p.OTS)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := f.Bytes(); !bytes.Equal(again, p.OTS) {
		t.Error("proof file changes on a round trip")
	}
}

func TestAnchor_WindowOfSeveral(t *testing.T) {
	// The format takes windows of any size: three approvals in one window
	// each get a proof through the tree.
	e := newEnv(t, 1)
	s := newSigner(t)
	ctx := context.Background()
	ids := []string{"aaaaaaaaaa", "bbbbbbbbbb", "cccccccccc"}
	for _, id := range ids {
		if err := e.a.RecordApproval(ctx, s.approval(id)); err != nil {
			t.Fatal(err)
		}
		e.clock.advance(time.Minute)
	}
	if n, err := e.store.FormWindows(ctx, 3, 10); err != nil || n != 1 {
		t.Fatalf("FormWindows = %d, %v", n, err)
	}
	e.cals[0].set(func(c *calendar) { c.confirmed = true })
	e.a.Round(ctx)
	e.clock.advance(askEvery)
	e.a.Round(ctx)
	for _, id := range ids {
		p, err := e.store.ProofFor(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if p.Window.Entries != 3 || p.Window.ClosedAt.Sub(p.Window.OpenedAt) != 2*time.Minute {
			t.Errorf("%s: window %+v", id, p.Window)
		}
		blocks := chain{}
		for _, b := range p.Report.Bitcoin {
			blocks[b.Height] = block(b.MerkleRoot, t0)
		}
		v, err := Verify(ctx, p.Entry.Record, p.OTS, blocks)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if _, ok := v.Report.Earliest(); !ok {
			t.Errorf("%s: not proven", id)
		}
	}
}

func TestAnchor_CalendarsDown(t *testing.T) {
	e := newEnv(t, 1)
	s := newSigner(t)
	ctx := context.Background()
	e.cals[0].set(func(c *calendar) { c.fail = true })
	if err := e.a.RecordApproval(ctx, s.approval("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	e.a.Round(ctx)
	p, _ := e.store.ProofFor(ctx, "abcdefghij")
	if p.OTS != nil || p.Entry.WindowID == 0 {
		t.Fatalf("with the calendar down: window %d, proof %v", p.Entry.WindowID, p.OTS != nil)
	}
	// The next round submits the same window again.
	e.cals[0].set(func(c *calendar) { c.fail = false })
	e.a.Round(ctx)
	p, _ = e.store.ProofFor(ctx, "abcdefghij")
	if p.OTS == nil {
		t.Fatal("not submitted once the calendar was back")
	}
	var windows int
	_ = e.store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM windows`).Scan(&windows)
	if windows != 1 {
		t.Errorf("%d windows, want 1", windows)
	}
}

func TestAnchor_ResubmitAndGiveUp(t *testing.T) {
	e := newEnv(t, 1)
	s := newSigner(t)
	ctx := context.Background()
	if err := e.a.RecordApproval(ctx, s.approval("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	e.a.Round(ctx)
	// The calendar never confirms. After two days the root goes again.
	e.clock.advance(resubmitAfter)
	e.a.Round(ctx)
	if sub, _ := e.cals[0].counts(); sub != 2 {
		t.Fatalf("submissions = %d, want 2", sub)
	}
	p, _ := e.store.ProofFor(ctx, "abcdefghij")
	if len(p.Report.Pending) != 1 {
		t.Errorf("pending %v", p.Report.Pending)
	}
	// After 14 days ToolMesh stops asking and keeps the record.
	for range 7 {
		e.clock.advance(resubmitAfter)
		e.a.Round(ctx)
	}
	p, err := e.store.ProofFor(ctx, "abcdefghij")
	if err != nil || p.Window.CompleteAt.IsZero() || len(p.Report.Bitcoin) != 0 {
		t.Fatalf("after 16 days: %+v, %v", p.Window, err)
	}
	sub, up := e.cals[0].counts()
	if sub > 8 {
		t.Errorf("%d submissions in 16 days", sub)
	}
	e.clock.advance(resubmitAfter)
	e.a.Round(ctx)
	if sub2, up2 := e.cals[0].counts(); sub2 != sub || up2 != up {
		t.Error("a given-up window is still asked about")
	}
}

func TestAnchor_OnlyConfiguredCalendarsAreAsked(t *testing.T) {
	// A calendar whose promise names another server: ToolMesh does not
	// follow it there.
	e := newEnv(t, 1)
	elsewhere := newCalendar(t)
	e.cals[0].set(func(c *calendar) { c.uri = elsewhere.URL() })
	s := newSigner(t)
	ctx := context.Background()
	if err := e.a.RecordApproval(ctx, s.approval("abcdefghij")); err != nil {
		t.Fatal(err)
	}
	e.a.Round(ctx)
	e.clock.advance(askEvery)
	e.a.Round(ctx)
	if sub, up := elsewhere.counts(); sub != 0 || up != 0 {
		t.Errorf("the unconfigured server got %d submissions and %d upgrade requests", sub, up)
	}
	if _, up := e.cals[0].counts(); up != 0 {
		t.Errorf("the configured calendar was asked under another name %d times", up)
	}
}

func TestStore_AddKeepsOnce(t *testing.T) {
	e := newEnv(t, 1)
	s := newSigner(t)
	ctx := context.Background()
	ga := s.approval("abcdefghij")
	rec := Record{ApprovedAt: t0, From: FromApproval, Address: ga.Address, Signature: ga.Signature, Statement: ga.Statement}
	if added, err := e.store.Add(ctx, rec, t0); err != nil || !added {
		t.Fatalf("first add: %v, %v", added, err)
	}
	// The same statement from the audit trail, recorded at another time.
	rec.From, rec.ApprovedAt = FromAuditTrail, t0.Add(time.Second)
	if added, err := e.store.Add(ctx, rec, t0); err != nil || added {
		t.Fatalf("second add: %v, %v", added, err)
	}
	if _, err := e.store.ProofFor(ctx, "nosuchid00"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown request: %v", err)
	}
}
