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
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/ots"
)

// hostileCalendar answers submissions and upgrades with what the test
// makes. An upgrade function that returns nil, or none, answers 404.
type hostileCalendar struct {
	srv     *httptest.Server
	submit  func(root []byte) []byte
	upgrade func(commit []byte) []byte
	mu      sync.Mutex
	gets    int
}

func newHostileCalendar(t *testing.T) *hostileCalendar {
	t.Helper()
	h := &hostileCalendar{}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			body, _ := io.ReadAll(r.Body)
			_, _ = w.Write(h.submit(body)) //nolint:gosec // G705: a test calendar answering a proof
			return
		}
		h.mu.Lock()
		h.gets++
		h.mu.Unlock()
		if h.upgrade == nil {
			http.NotFound(w, r)
			return
		}
		msg, _ := hex.DecodeString(strings.TrimPrefix(r.URL.Path, "/timestamp/"))
		b := h.upgrade(msg)
		if b == nil {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b) //nolint:gosec // G705: a test calendar answering a proof
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *hostileCalendar) URL() string { return h.srv.URL }

func (h *hostileCalendar) upgrades() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.gets
}

// promise answers a submission as a calendar does: a nonce, SHA-256 and
// the calendar's promise.
func (h *hostileCalendar) promise(root []byte) []byte {
	t := ots.New(root)
	n, _ := t.Then(ots.Append([]byte("hostile-" + h.srv.URL)))
	n, _ = n.Then(ots.SHA256())
	n.Attest(ots.PendingAttestation(h.srv.URL))
	b, _ := t.Bytes()
	return b
}

// chainTo returns a proof from msg through depth SHA-256 operations to the
// attestation.
func chainTo(msg []byte, depth int, att ots.Attestation) []byte {
	t := ots.New(msg)
	n := t
	for range depth {
		n, _ = n.Then(ots.SHA256())
	}
	n.Attest(att)
	b, _ := t.Bytes()
	return b
}

// hostileEnv is an anchorer over the given calendar URLs, logging to logw.
func hostileEnv(t *testing.T, logw io.Writer, urls ...string) (*Store, *Anchorer, *clock) {
	t.Helper()
	store, err := OpenStore(filepath.Join(t.TempDir(), StoreFile))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	cl := &clock{t: t0}
	a := New(Options{Store: store, Calendars: urls, Client: ots.NewClient(5*time.Second, "test"), Logger: slog.New(slog.NewTextHandler(logw, nil))})
	a.now = cl.now
	return store, a, cl
}

// rawRecord is a record that is not checked: the store keeps what it is
// given, and these tests are about the calendars.
func rawRecord(id string) Record {
	return Record{ApprovedAt: t0, From: FromApproval, Address: vecAddress, Signature: "x", Statement: statement(id)}
}

// rounds runs n rounds, step apart.
func rounds(ctx context.Context, a *Anchorer, cl *clock, n int, step time.Duration) {
	for range n {
		cl.advance(step)
		a.Round(ctx)
	}
}

// A calendar cannot end the anchoring with a Bitcoin block of its own
// making: not in the answer to a submission, and not, in an upgrade, before
// the other calendars have delivered.
func TestHostile_FakeBitcoin(t *testing.T) {
	ctx := context.Background()
	t.Run("in the answer to a submission", func(t *testing.T) {
		honest := newCalendar(t)
		evil := newHostileCalendar(t)
		evil.submit = func(root []byte) []byte { return chainTo(root, 1, ots.BitcoinAttestation(123456)) }
		store, a, cl := hostileEnv(t, io.Discard, honest.URL(), evil.URL())
		if _, err := store.Add(ctx, rawRecord("f1"), cl.now()); err != nil {
			t.Fatal(err)
		}
		a.Round(ctx)
		rounds(ctx, a, cl, 4, askEvery)
		p, _ := store.ProofFor(ctx, "f1")
		if len(p.Report.Bitcoin) != 0 || !p.Window.CompleteAt.IsZero() {
			t.Fatalf("the fake block was taken: %+v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
		}
		honest.set(func(c *calendar) { c.confirmed = true })
		rounds(ctx, a, cl, 1, askEvery)
		p, _ = store.ProofFor(ctx, "f1")
		if len(p.Report.Bitcoin) != 1 || p.Report.Bitcoin[0].Height != 900001 {
			t.Fatalf("after the honest calendar: %+v", p.Report.Bitcoin)
		}
		// The calendar whose answer was refused holds no promise; the
		// window waits a day for it, offering it the root at every ask,
		// then completes on the honest proof.
		if !p.Window.CompleteAt.IsZero() {
			t.Fatal("complete while a calendar that holds no promise is still waited for")
		}
		rounds(ctx, a, cl, 2*24, askEvery)
		p, _ = store.ProofFor(ctx, "f1")
		if len(p.Report.Bitcoin) != 1 || p.Window.CompleteAt.IsZero() || p.Window.CompleteAt.Sub(t0) > waitForMissing+askEvery {
			t.Fatalf("after a day: %+v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
		}
	})
	t.Run("in an upgrade, before a slow calendar", func(t *testing.T) {
		honest := newCalendar(t)
		evil := newHostileCalendar(t)
		evil.submit = evil.promise
		evil.upgrade = func(commit []byte) []byte { return chainTo(commit, 1, ots.BitcoinAttestation(123456)) }
		store, a, cl := hostileEnv(t, io.Discard, honest.URL(), evil.URL())
		if _, err := store.Add(ctx, rawRecord("f2"), cl.now()); err != nil {
			t.Fatal(err)
		}
		a.Round(ctx)
		// The honest calendar takes 30 hours; it is still asked.
		rounds(ctx, a, cl, 60, askEvery)
		p, _ := store.ProofFor(ctx, "f2")
		if !p.Window.CompleteAt.IsZero() {
			t.Fatal("complete before the honest calendar delivered")
		}
		honest.set(func(c *calendar) { c.confirmed = true })
		rounds(ctx, a, cl, 1, askEvery)
		p, _ = store.ProofFor(ctx, "f2")
		if len(p.Report.Bitcoin) != 2 || p.Window.CompleteAt.IsZero() {
			t.Fatalf("after the honest calendar: %+v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
		}
	})
}

// An answer that would make the proof nest too deep is refused, and the
// rest is kept: the honest calendar's proof is saved, the window is asked
// about only when due, and the export works.
func TestHostile_DeepAnswers(t *testing.T) {
	ctx := context.Background()
	t.Run("upgrade", func(t *testing.T) {
		honest := newCalendar(t)
		evil := newHostileCalendar(t)
		evil.submit = evil.promise
		evil.upgrade = func(commit []byte) []byte { return chainTo(commit, 250, ots.BitcoinAttestation(1)) }
		var logs bytes.Buffer
		store, a, cl := hostileEnv(t, &logs, honest.URL(), evil.URL())
		if _, err := store.Add(ctx, rawRecord("d1"), cl.now()); err != nil {
			t.Fatal(err)
		}
		a.Round(ctx)
		honest.set(func(c *calendar) { c.confirmed = true })
		rounds(ctx, a, cl, 2, askEvery)
		p, err := store.ProofFor(ctx, "d1")
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Report.Bitcoin) != 1 || p.Report.Bitcoin[0].Height != 900001 {
			t.Fatalf("the honest proof was not kept: %+v", p.Report.Bitcoin)
		}
		if _, err := ots.ReadFile(p.OTS); err != nil {
			t.Fatalf("export unreadable: %v", err)
		}
		// Asked twice in two due rounds, not on every round.
		before := evil.upgrades()
		rounds(ctx, a, cl, 3, 10*time.Minute)
		if got := evil.upgrades() - before; got > 1 {
			t.Errorf("asked %d times in 30 minutes", got)
		}
		if !strings.Contains(logs.String(), "nest") {
			t.Error("the refusal is not logged")
		}
	})
	t.Run("submission", func(t *testing.T) {
		honest := newCalendar(t)
		evil := newHostileCalendar(t)
		evil.submit = func(root []byte) []byte { return chainTo(root, 250, ots.PendingAttestation(evil.URL())) }
		store, a, cl := hostileEnv(t, io.Discard, honest.URL(), evil.URL())
		if _, err := store.Add(ctx, rawRecord("d2"), cl.now()); err != nil {
			t.Fatal(err)
		}
		a.Round(ctx)
		p, err := store.ProofFor(ctx, "d2")
		if err != nil || p.OTS == nil {
			t.Fatalf("export: %v", err)
		}
		if got := ots.Inspect(mustRead(t, p.OTS)).Pending; len(got) != 1 || got[0] != honest.URL() {
			t.Errorf("pending %v", got)
		}
	})
}

func mustRead(t *testing.T, b []byte) *ots.Timestamp {
	t.Helper()
	f, err := ots.ReadFile(b)
	if err != nil {
		t.Fatal(err)
	}
	return f.Timestamp
}

// A calendar's answer may name only that calendar: ToolMesh sends nothing
// to another calendar because of it, configured or not.
func TestHostile_NamesAnotherCalendar(t *testing.T) {
	ctx := context.Background()
	var victimGets atomic.Int64
	victim := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			victimGets.Add(1)
		}
		http.NotFound(w, r)
	}))
	defer victim.Close()
	evil := newHostileCalendar(t)
	evil.submit = func(root []byte) []byte {
		t := ots.New(root)
		for i := range 2 {
			n, _ := t.Then(ots.Append([]byte{byte(i)}))
			n.Attest(ots.PendingAttestation(victim.URL))
		}
		b, _ := t.Bytes()
		return b
	}
	var logs bytes.Buffer
	store, a, cl := hostileEnv(t, &logs, victim.URL, evil.URL())
	if _, err := store.Add(ctx, rawRecord("n1"), cl.now()); err != nil {
		t.Fatal(err)
	}
	a.Round(ctx)
	rounds(ctx, a, cl, 3, askEvery)
	if victimGets.Load() != 0 {
		t.Errorf("the other calendar got %d requests", victimGets.Load())
	}
	if p, _ := store.ProofFor(ctx, "n1"); p.OTS != nil {
		t.Error("the answer was taken")
	}
	if !strings.Contains(logs.String(), "configured URL must be the name it gives itself") {
		t.Error("the refusal is not logged")
	}
}

// Answers too large, with too many attestations or too many promises are
// refused, the stored proof of a window stays small enough to export, and
// the log has one line per round.
func TestHostile_Size(t *testing.T) {
	ctx := context.Background()
	t.Run("too large to read", func(t *testing.T) {
		evil := newHostileCalendar(t)
		evil.submit = func(root []byte) []byte {
			// A valid answer with one promise, only too large.
			t := ots.New(root)
			n := t
			for i := range 3 {
				n, _ = n.Then(ots.Append(bytes.Repeat([]byte{byte(i)}, 4000)))
				n, _ = n.Then(ots.SHA256())
			}
			n.Attest(ots.PendingAttestation(evil.URL()))
			b, err := t.Bytes()
			if err != nil || len(b) <= 10000 {
				panic(fmt.Sprintf("test answer of %d bytes: %v", len(b), err))
			}
			return b
		}
		store, a, cl := hostileEnv(t, io.Discard, evil.URL())
		_, _ = store.Add(ctx, rawRecord("s1"), cl.now())
		a.Round(ctx)
		if p, _ := store.ProofFor(ctx, "s1"); p.OTS != nil {
			t.Error("an answer above the size limit was taken")
		}
	})
	t.Run("too many attestations", func(t *testing.T) {
		evil := newHostileCalendar(t)
		evil.submit = func(root []byte) []byte {
			t := ots.New(root)
			t.Attest(ots.PendingAttestation(evil.URL()))
			for i := range maxAttestationsPerAnswer {
				t.Attest(ots.BitcoinAttestation(uint64(i + 1))) //nolint:gosec // G115: small test numbers
			}
			b, _ := t.Bytes()
			return b
		}
		var logs bytes.Buffer
		store, a, cl := hostileEnv(t, &logs, evil.URL())
		_, _ = store.Add(ctx, rawRecord("s2"), cl.now())
		a.Round(ctx)
		if p, _ := store.ProofFor(ctx, "s2"); p.OTS != nil {
			t.Error("an answer with too many attestations was taken")
		}
		if n := strings.Count(logs.String(), "level=WARN"); n != 2 {
			t.Errorf("%d warnings for one round, want 2 (the calendar, the window)", n)
		}
	})
	t.Run("answer to a submission too large", func(t *testing.T) {
		evil := newHostileCalendar(t)
		evil.submit = func(root []byte) []byte {
			// A valid answer with one promise, larger than any real one.
			t := ots.New(root)
			n, _ := t.Then(ots.Append(bytes.Repeat([]byte{7}, 3000)))
			n, _ = n.Then(ots.SHA256())
			n.Attest(ots.PendingAttestation(evil.URL()))
			b, _ := t.Bytes()
			return b
		}
		store, a, cl := hostileEnv(t, io.Discard, evil.URL())
		_, _ = store.Add(ctx, rawRecord("s3"), cl.now())
		a.Round(ctx)
		if p, _ := store.ProofFor(ctx, "s3"); p.OTS != nil {
			t.Error("an answer above the limit for submissions was taken")
		}
	})
}

// bigBlock returns an upgrade answer of about size bytes that reaches a
// Bitcoin block.
func bigBlock(commit []byte, size int) []byte {
	t := ots.New(commit)
	n := t
	for i := 0; i*1500 < size; i++ {
		n, _ = n.Then(ots.Append(bytes.Repeat([]byte{byte(i)}, 1500))) //nolint:gosec // G115: small test numbers
		n, _ = n.Then(ots.SHA256())
	}
	n.Attest(ots.BitcoinAttestation(123456))
	b, _ := t.Bytes()
	return b
}

// Each calendar's proof of a window has a budget of its own: a calendar
// that sends large answers cannot crowd out another calendar's proof.
func TestHostile_BudgetPerCalendar(t *testing.T) {
	ctx := context.Background()
	honest := newCalendar(t)
	evil := newHostileCalendar(t)
	evil.submit = func(root []byte) []byte {
		// Close to the limit for submissions, and valid.
		t := ots.New(root)
		n, _ := t.Then(ots.Append(bytes.Repeat([]byte{9}, 1900)))
		n, _ = n.Then(ots.SHA256())
		n.Attest(ots.PendingAttestation(evil.URL()))
		b, _ := t.Bytes()
		return b
	}
	evil.upgrade = func(commit []byte) []byte { return bigBlock(commit, 9000) }
	var logs bytes.Buffer
	store, a, cl := hostileEnv(t, &logs, honest.URL(), evil.URL())
	_, _ = store.Add(ctx, rawRecord("b1"), cl.now())
	a.Round(ctx)
	honest.set(func(c *calendar) { c.confirmed = true })
	rounds(ctx, a, cl, 6, askEvery)
	p, err := store.ProofFor(ctx, "b1")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Report.Bitcoin) != 1 || p.Report.Bitcoin[0].Height != 900001 {
		t.Fatalf("the honest proof is not in the window's: %+v", p.Report.Bitcoin)
	}
	if _, err := ots.ReadFile(p.OTS); err != nil {
		t.Errorf("export unreadable: %v", err)
	}
	if !strings.Contains(logs.String(), "larger than") {
		t.Error("the refusal of the large answer is not logged")
	}
	// A calendar's answer that fits its own budget is taken.
	evil.upgrade = func(commit []byte) []byte { return bigBlock(commit, 3000) }
	rounds(ctx, a, cl, 1, askEvery)
	p, _ = store.ProofFor(ctx, "b1")
	if len(p.Report.Bitcoin) != 2 || p.Window.CompleteAt.IsZero() {
		t.Errorf("after an answer within the budget: %+v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
	}
}

// An answer to an upgrade must reach a block and may not promise again: a
// calendar cannot multiply its promises, and is asked only about the one
// it made when the root was submitted.
func TestHostile_UpgradeMayNotPromise(t *testing.T) {
	ctx := context.Background()
	evil := newHostileCalendar(t)
	evil.submit = evil.promise
	k := 0
	evil.upgrade = func(commit []byte) []byte {
		k++
		t := ots.New(commit)
		for i := range maxPendingPerAnswer {
			n, _ := t.Then(ots.Append([]byte{byte(k), byte(k >> 8), byte(i)})) //nolint:gosec // G115: small test numbers
			n.Attest(ots.PendingAttestation(evil.URL()))
		}
		b, _ := t.Bytes()
		return b
	}
	store, a, cl := hostileEnv(t, io.Discard, evil.URL())
	_, _ = store.Add(ctx, rawRecord("m1"), cl.now())
	a.Round(ctx)
	for range 8 {
		before := evil.upgrades()
		rounds(ctx, a, cl, 1, askEvery)
		if got := evil.upgrades() - before; got > 1 {
			t.Fatalf("%d questions in one round", got)
		}
	}
	p, _ := store.ProofFor(ctx, "m1")
	if len(p.Report.Pending) != 1 {
		t.Errorf("promises in the proof: %v", p.Report.Pending)
	}
	// An answer to an upgrade that reaches no block is refused as well.
	evil.upgrade = func(commit []byte) []byte {
		t := ots.New(commit)
		n, _ := t.Then(ots.SHA256())
		n.Attest(ots.PendingAttestation(evil.URL()))
		b, _ := t.Bytes()
		return b
	}
	rounds(ctx, a, cl, 1, askEvery)
	if p, _ := store.ProofFor(ctx, "m1"); len(p.Report.Pending) != 1 {
		t.Errorf("promises in the proof: %v", p.Report.Pending)
	}
}

// A calendar that lost the root gets it again after two days, and its new
// promise replaces the old one, however often that happens.
func TestAnchor_ResubmissionReplacesPromise(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, 1)
	// The calendar loses the first five submissions.
	e.cals[0].set(func(c *calendar) { c.confirmed = true; c.lost = 5 })
	if _, err := e.store.Add(ctx, rawRecord("r1"), e.clock.now()); err != nil {
		t.Fatal(err)
	}
	e.a.Round(ctx)
	for range 12 * 24 * 2 {
		e.clock.advance(askEvery)
		e.a.Round(ctx)
		if p, _ := e.store.ProofFor(ctx, "r1"); !p.Window.CompleteAt.IsZero() {
			break
		}
	}
	p, _ := e.store.ProofFor(ctx, "r1")
	if len(p.Report.Bitcoin) != 1 || p.Window.CompleteAt.IsZero() || p.Window.CompleteAt.Sub(t0) >= giveUpAfter {
		t.Fatalf("bitcoin %v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
	}
	if sub, _ := e.cals[0].counts(); sub != 6 {
		t.Errorf("%d submissions, want 6", sub)
	}
	if len(p.Report.Pending) != 1 {
		t.Errorf("old promises kept: %v", p.Report.Pending)
	}
}

// One calendar's claim to have put the root into Bitcoin does not stop
// the root from going again to a calendar that lost it.
func TestHostile_ClaimDoesNotStopResubmission(t *testing.T) {
	ctx := context.Background()
	honest := newCalendar(t)
	honest.set(func(c *calendar) { c.confirmed = true; c.lost = 1 })
	evil := newHostileCalendar(t)
	evil.submit = evil.promise
	evil.upgrade = func(commit []byte) []byte { return chainTo(commit, 1, ots.BitcoinAttestation(123456)) }
	store, a, cl := hostileEnv(t, io.Discard, honest.URL(), evil.URL())
	_, _ = store.Add(ctx, rawRecord("c1"), cl.now())
	a.Round(ctx)
	rounds(ctx, a, cl, 2*48+2, askEvery)
	p, _ := store.ProofFor(ctx, "c1")
	heights := map[uint64]bool{}
	for _, b := range p.Report.Bitcoin {
		heights[b.Height] = true
	}
	if !heights[900001] || p.Window.CompleteAt.IsZero() {
		t.Fatalf("the honest calendar's proof is missing: %+v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
	}
}

// A calendar that fails at the first submission gets the root at the next
// ask, and the window does not complete on the other calendar's claim
// before it has had the chance.
func TestAnchor_MissedCalendarRetried(t *testing.T) {
	ctx := context.Background()
	honest := newCalendar(t)
	honest.set(func(c *calendar) { c.fail = true; c.confirmed = true })
	evil := newHostileCalendar(t)
	evil.submit = evil.promise
	evil.upgrade = func(commit []byte) []byte { return chainTo(commit, 1, ots.BitcoinAttestation(123456)) }
	store, a, cl := hostileEnv(t, io.Discard, honest.URL(), evil.URL())
	_, _ = store.Add(ctx, rawRecord("r31"), cl.now())
	a.Round(ctx) // the honest calendar answers 503 this once
	honest.set(func(c *calendar) { c.fail = false })
	// At the first ask the other calendar claims its block, and the one
	// that failed gets the root; at the second it delivers.
	rounds(ctx, a, cl, 1, askEvery)
	if sub, _ := honest.counts(); sub != 1 {
		t.Fatalf("the calendar that failed got %d submissions after it was back, want 1", sub)
	}
	p, _ := store.ProofFor(ctx, "r31")
	if !p.Window.CompleteAt.IsZero() {
		t.Fatal("complete before the honest calendar delivered")
	}
	rounds(ctx, a, cl, 1, askEvery)
	p, _ = store.ProofFor(ctx, "r31")
	heights := map[uint64]bool{}
	for _, b := range p.Report.Bitcoin {
		heights[b.Height] = true
	}
	if !heights[900001] || p.Window.CompleteAt.IsZero() {
		t.Fatalf("the honest calendar's proof: %+v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
	}
}

// A calendar's stored proof that cannot be read counts as no promise: the
// calendar gets the root again, and the window goes on.
func TestAnchor_UnreadableCalendarProof(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, 1)
	_, _ = e.store.Add(ctx, rawRecord("r32"), e.clock.now())
	e.a.Round(ctx)
	// The calendar's row and the window's proof are both damaged, so the
	// part cannot be taken from the window's proof.
	if _, err := e.store.db.ExecContext(ctx, `UPDATE calendar_proofs SET proof = x'ff'`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.db.ExecContext(ctx, `UPDATE windows SET proof = x'ff'`); err != nil {
		t.Fatal(err)
	}
	e.cals[0].set(func(c *calendar) { c.confirmed = true })
	rounds(ctx, e.a, e.clock, 3, askEvery)
	p, err := e.store.ProofFor(ctx, "r32")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Report.Bitcoin) != 1 || p.Window.CompleteAt.IsZero() {
		t.Fatalf("after the damaged row: %+v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
	}
	if sub, _ := e.cals[0].counts(); sub != 2 {
		t.Errorf("%d submissions, want 2", sub)
	}
}

// A damaged calendar row is taken from the window's proof, which holds all
// parts: the block it held stays, whether the calendar is up or down, and
// the root does not go to the calendar again.
func TestAnchor_DamagedRowKeepsPart(t *testing.T) {
	ctx := context.Background()
	c1, c2 := newCalendar(t), newCalendar(t)
	store, a, cl := hostileEnv(t, io.Discard, c1.URL(), c2.URL())
	_, _ = store.Add(ctx, rawRecord("r41"), cl.now())
	a.Round(ctx)
	c1.set(func(c *calendar) { c.confirmed = true })
	rounds(ctx, a, cl, 1, askEvery)
	if p, _ := store.ProofFor(ctx, "r41"); len(p.Report.Bitcoin) != 1 {
		t.Fatalf("before: %+v", p.Report.Bitcoin)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE calendar_proofs SET proof = x'ff' WHERE calendar = ?`, normalizeCalendar(c1.URL())); err != nil {
		t.Fatal(err)
	}
	rounds(ctx, a, cl, 2, askEvery)
	p, _ := store.ProofFor(ctx, "r41")
	if len(p.Report.Bitcoin) != 1 {
		t.Errorf("the calendar's part left the window's proof: %+v", p.Report.Bitcoin)
	}
	var stored []byte
	_ = store.db.QueryRowContext(ctx, `SELECT proof FROM calendar_proofs WHERE calendar = ?`, normalizeCalendar(c1.URL())).Scan(&stored)
	if part, err := ots.Parse(stored, p.Window.Root); err != nil || !part.HasBitcoin() {
		t.Errorf("the row was not restored with its block: %v", err)
	}
	if sub, _ := c1.counts(); sub != 1 {
		t.Errorf("the calendar got the root %d times, want once", sub)
	}
	// The second calendar's proof still reaches the window's.
	c2.set(func(c *calendar) { c.confirmed = true })
	rounds(ctx, a, cl, 2, askEvery)
	p, _ = store.ProofFor(ctx, "r41")
	if len(p.Report.Bitcoin) < 2 || p.Window.CompleteAt.IsZero() {
		t.Errorf("after the calendar was back: %+v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
	}
}

// The day of waiting for a calendar that holds no promise counts from when
// calendars first took the root, not from the approval: after an outage on
// ToolMesh's side, a calendar that fails at that submission still gets its
// day.
func TestAnchor_WaitCountsFromFirstSubmission(t *testing.T) {
	ctx := context.Background()
	honest := newCalendar(t)
	evil := newHostileCalendar(t)
	evil.submit = evil.promise
	evil.upgrade = func(commit []byte) []byte { return chainTo(commit, 1, ots.BitcoinAttestation(123456)) }
	honest.set(func(c *calendar) { c.fail = true })
	down := true
	evilSubmit := evil.submit
	evil.submit = func(root []byte) []byte {
		if down {
			return []byte("no")
		}
		return evilSubmit(root)
	}
	store, a, cl := hostileEnv(t, io.Discard, honest.URL(), evil.URL())
	_, _ = store.Add(ctx, rawRecord("w1"), cl.now())
	// Two days in which no calendar takes the root.
	a.Round(ctx)
	rounds(ctx, a, cl, 2*24*6, 10*time.Minute)
	down = false
	rounds(ctx, a, cl, 1, 10*time.Minute)
	p, _ := store.ProofFor(ctx, "w1")
	if p.OTS == nil {
		t.Fatal("not taken once the calendar was back")
	}
	// The hostile calendar claims a block at once; the window still waits
	// for the honest one.
	rounds(ctx, a, cl, 4, askEvery)
	if p, _ := store.ProofFor(ctx, "w1"); !p.Window.CompleteAt.IsZero() {
		t.Fatal("complete on the claim without waiting for the calendar that failed")
	}
}

// A window that calendars first take after a long outage is followed up
// for 14 days from then, not given up at its first ask.
func TestAnchor_LateTakenWindow(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, 1)
	e.cals[0].set(func(c *calendar) { c.fail = true })
	_, _ = e.store.Add(ctx, rawRecord("l1"), e.clock.now())
	e.a.Round(ctx)
	rounds(ctx, e.a, e.clock, 15*24, time.Hour)
	e.cals[0].set(func(c *calendar) { c.fail = false })
	rounds(ctx, e.a, e.clock, 1, 10*time.Minute)
	// The calendar takes hours, as real ones do: not yet at the first ask.
	rounds(ctx, e.a, e.clock, 1, askEvery)
	e.cals[0].set(func(c *calendar) { c.confirmed = true })
	rounds(ctx, e.a, e.clock, 1, askEvery)
	p, _ := e.store.ProofFor(ctx, "l1")
	if len(p.Report.Bitcoin) != 1 {
		t.Fatalf("not followed up: %+v, complete %v", p.Report.Bitcoin, p.Window.CompleteAt)
	}
}

// A calendar's promise must come after at least one operation: a promise at
// the root itself would make the root of every other calendar's part its
// own, so restoring its row from the window's proof would take all of them.
func TestHostile_PromiseAtRoot(t *testing.T) {
	ctx := context.Background()
	honest := newCalendar(t)
	evil := newHostileCalendar(t)
	evil.submit = func(root []byte) []byte {
		t := ots.New(root)
		t.Attest(ots.PendingAttestation(evil.URL()))
		b, _ := t.Bytes()
		return b
	}
	store, a, cl := hostileEnv(t, io.Discard, honest.URL(), evil.URL())
	_, _ = store.Add(ctx, rawRecord("pr1"), cl.now())
	a.Round(ctx)
	p, _ := store.ProofFor(ctx, "pr1")
	if len(p.Report.Pending) != 1 || p.Report.Pending[0] != normalizeCalendar(honest.URL()) {
		t.Fatalf("pending %v, want the honest calendar's promise only", p.Report.Pending)
	}
	// Restoring the honest calendar's damaged row takes its part only.
	var before []byte
	_ = store.db.QueryRowContext(ctx, `SELECT proof FROM calendar_proofs WHERE calendar = ?`, normalizeCalendar(honest.URL())).Scan(&before)
	if _, err := store.db.ExecContext(ctx, `UPDATE calendar_proofs SET proof = x'ff' WHERE calendar = ?`, normalizeCalendar(honest.URL())); err != nil {
		t.Fatal(err)
	}
	rounds(ctx, a, cl, 1, askEvery)
	var after []byte
	_ = store.db.QueryRowContext(ctx, `SELECT proof FROM calendar_proofs WHERE calendar = ?`, normalizeCalendar(honest.URL())).Scan(&after)
	if !bytes.Equal(before, after) {
		t.Errorf("restored row %x, was %x", after, before)
	}
}

// aliceCalendar is one of the default calendars.
const aliceCalendar = "https://alice.btc.calendar.opentimestamps.org"

// A calendar configured with another spelling of its own name, in capitals
// or with the default port, is still recognized in its answers.
func TestNormalizeCalendar(t *testing.T) {
	for in, want := range map[string]string{
		aliceCalendar: aliceCalendar,
		"HTTPS://Alice.BTC.calendar.opentimestamps.org/": aliceCalendar,
		aliceCalendar + ":443/":                          aliceCalendar,
		"https://ots.example.com:8443/cal/":              "https://ots.example.com:8443/cal",
		"http://127.0.0.1:80":                            "http://127.0.0.1",
	} {
		if got := normalizeCalendar(in); got != want {
			t.Errorf("normalizeCalendar(%q) = %q, want %q", in, got, want)
		}
	}
	ctx := context.Background()
	c := newCalendar(t)
	store, a, cl := hostileEnv(t, io.Discard, "HTTP"+strings.TrimPrefix(c.URL(), "http")+"/")
	_, _ = store.Add(ctx, rawRecord("n2"), cl.now())
	a.Round(ctx)
	if p, _ := store.ProofFor(ctx, "n2"); p.OTS == nil {
		t.Error("the calendar's answer was refused under another spelling of its name")
	}
}

// Windows that are not due take no place among the 64 a round asks about:
// a window formed later is asked about when it is due.
func TestStore_DueWindowsNotStarved(t *testing.T) {
	ctx := context.Background()
	good := newCalendar(t)
	slow := newCalendar(t) // promises, never confirms
	store, a, cl := hostileEnv(t, io.Discard, good.URL(), slow.URL())
	for i := range maxWindowsPerRound {
		_, _ = store.Add(ctx, rawRecord(fmt.Sprintf("a%d", i)), cl.now())
	}
	a.Round(ctx)
	cl.advance(20 * time.Minute)
	_, _ = store.Add(ctx, rawRecord("late"), cl.now())
	a.Round(ctx)
	good.set(func(c *calendar) { c.confirmed = true })
	rounds(ctx, a, cl, 12, 10*time.Minute)
	p, _ := store.ProofFor(ctx, "late")
	p0, _ := store.ProofFor(ctx, "a0")
	if len(p.Report.Bitcoin) == 0 || len(p0.Report.Bitcoin) == 0 {
		t.Fatalf("after 2 hours: window 1 has %d blocks, the late window %d", len(p0.Report.Bitcoin), len(p.Report.Bitcoin))
	}
}
