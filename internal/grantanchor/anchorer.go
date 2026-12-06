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
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/grants"
	"github.com/DunkelCloud/ToolMesh/internal/ots"
)

// How the anchoring loop paces itself.
const (
	// roundInterval is how often the loop runs when nothing wakes it: it
	// submits what no calendar took and asks calendars for the rest of
	// their proofs. A kept approval wakes it at once.
	roundInterval = 10 * time.Minute
	// roundDeadline bounds one round; what it does not reach is due in the
	// next.
	roundDeadline = 5 * time.Minute
	// askEvery is how often the calendars are asked about one window.
	// Calendars put commitments into Bitcoin within hours.
	askEvery = 30 * time.Minute
	// resubmitAfter is how long a window may wait for Bitcoin before its
	// root is submitted again, in case a calendar lost it.
	resubmitAfter = 48 * time.Hour
	// giveUpAfter is how long the calendars are asked about a window at
	// most. A window not in Bitcoin by then is logged as an error; the
	// record stays kept.
	giveUpAfter = 14 * 24 * time.Hour
	// perWindow is how many records a window holds: one, so a window starts
	// and ends with its approval and is anchored at once.
	perWindow = 1
	// backfillWindow is how many records taken over from the audit trail
	// share a window.
	backfillWindow = 256
	// maxWindowsPerRound bounds the windows one round submits and the ones
	// it asks about; the rest waits for the next.
	maxWindowsPerRound = 64
)

// What ToolMesh takes from a calendar. A calendar promises once per
// submission and answers for its own promises; anything beyond is refused.
const (
	// maxPendingPerAnswer is how many promises one answer may make.
	maxPendingPerAnswer = 2
	// maxAsksPerCalendar is how many of its promises a calendar is asked
	// about per window and round, however many it has made.
	maxAsksPerCalendar = 4
	// maxAttestationsPerAnswer bounds the attestations of one answer.
	maxAttestationsPerAnswer = 8
	// maxProofDepth is how deep the proof of a window may nest. The format
	// allows 256; the rest is room for the merkle path of a record in a
	// window of up to 2^20 records.
	maxProofDepth = 192
	// maxProofSize bounds the stored proof of a window, so that the proof
	// file of a record stays within what ots.ReadFile reads.
	maxProofSize = 32 << 10
)

// Options configures an Anchorer.
type Options struct {
	Store *Store
	// Calendars are the OpenTimestamps calendars roots are submitted to.
	// A calendar's answer may name only that calendar.
	Calendars []string
	Client    *ots.Client
	Logger    *slog.Logger
	// Audit is read once at the start for signed approvals made before
	// anchoring was on; nil, or a store that keeps no queryable history,
	// reads nothing.
	Audit audit.AuditStore
}

// Anchorer keeps signed approvals and anchors them.
type Anchorer struct {
	store     *Store
	calendars []string
	client    *ots.Client
	logger    *slog.Logger
	audit     audit.AuditStore
	wake      chan struct{}
	now       func() time.Time
}

// New returns an anchorer. Run starts its loop.
func New(opts Options) *Anchorer {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	cals := make([]string, 0, len(opts.Calendars))
	for _, c := range opts.Calendars {
		cals = append(cals, strings.TrimRight(c, "/"))
	}
	return &Anchorer{
		store:     opts.Store,
		calendars: cals,
		client:    opts.Client,
		logger:    logger,
		audit:     opts.Audit,
		wake:      make(chan struct{}, 1),
		now:       time.Now,
	}
}

// RecordApproval keeps a signed approval and wakes the loop to anchor it.
// It refuses an approval whose record would not read back or verify.
func (a *Anchorer) RecordApproval(ctx context.Context, ga grants.RecordedApproval) error {
	rec, err := NewRecord(ga.ApprovedAt, FromApproval, ga.Address, ga.Signature, ga.Statement)
	if err != nil {
		return err
	}
	added, err := a.store.Add(ctx, rec, a.now())
	if err != nil {
		return err
	}
	if added {
		a.logger.InfoContext(ctx, "signed approval kept for anchoring", "id", rec.GrantID(), "approver", rec.Field("Approver"))
		select {
		case a.wake <- struct{}{}:
		default:
		}
	}
	return nil
}

// Run takes over signed approvals from the audit trail, then anchors until
// ctx ends.
func (a *Anchorer) Run(ctx context.Context) {
	a.logger.InfoContext(ctx, "signed approvals are anchored with OpenTimestamps", "calendars", a.calendars)
	if a.Backfill(ctx) > 0 {
		// Approvals from before share windows, so that a large backlog
		// costs few anchors.
		if _, err := a.store.FormWindows(ctx, backfillWindow, 1<<20); err != nil {
			a.logger.ErrorContext(ctx, "anchoring: cannot form windows", "error", err)
		}
	}
	ticker := time.NewTicker(roundInterval)
	defer ticker.Stop()
	for {
		a.Round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-a.wake:
		}
	}
}

// Round forms windows for kept records, submits the roots no calendar has
// taken, and asks calendars for the rest of the proofs that are due.
func (a *Anchorer) Round(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, roundDeadline)
	defer cancel()
	st := &roundStats{failed: map[string]string{}}
	defer a.report(ctx, st)
	if _, err := a.store.FormWindows(ctx, perWindow, maxWindowsPerRound); err != nil {
		a.logger.ErrorContext(ctx, "anchoring: cannot form windows", "error", err)
	}
	fresh, err := a.store.Unanchored(ctx, maxWindowsPerRound)
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: cannot read windows", "error", err)
	}
	for _, w := range fresh {
		if ctx.Err() != nil {
			return
		}
		a.submit(ctx, w, st)
	}
	due, err := a.store.Due(ctx, a.now().Add(-askEvery), maxWindowsPerRound)
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: cannot read windows", "error", err)
	}
	for _, w := range due {
		if ctx.Err() != nil {
			return
		}
		a.advance(ctx, w, st)
	}
}

// submit sends the root of a window to every calendar and keeps what they
// answer. A window no calendar took stays for the next round.
func (a *Anchorer) submit(ctx context.Context, w Window, st *roundStats) {
	t, err := a.loadProof(w)
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: stored proof unreadable", "window", w.ID, "error", err)
		return
	}
	took := a.submitAll(ctx, t, w.Root, st)
	if took == 0 {
		st.untaken++
		return
	}
	now := a.now()
	if err := a.save(ctx, &w, t, func(w *Window) { w.SubmittedAt, w.CheckedAt = now, now }); err != nil {
		a.logger.ErrorContext(ctx, "anchoring: cannot save the proof", "window", w.ID, "error", err)
		return
	}
	a.logger.InfoContext(ctx, "approval submitted to OpenTimestamps calendars", "window", w.ID, "calendars", took, "root", fmt.Sprintf("%x", w.Root))
}

// submitAll submits root to every calendar at once and merges each answer
// it accepts into t. It returns how many calendars took it.
func (a *Anchorer) submitAll(ctx context.Context, t *ots.Timestamp, root []byte, st *roundStats) int {
	type answer struct {
		cal string
		ts  *ots.Timestamp
		err error
	}
	answers := make(chan answer, len(a.calendars))
	for _, cal := range a.calendars {
		go func() {
			ts, err := a.client.Submit(ctx, cal, root)
			answers <- answer{cal, ts, err}
		}()
	}
	took := 0
	for range a.calendars {
		ans := <-answers
		if ans.err == nil {
			ans.err = a.accept(t, t, 0, ans.ts, ans.cal, true)
		}
		if ans.err != nil {
			st.failed[ans.cal] = ans.err.Error()
			continue
		}
		took++
	}
	return took
}

// accept merges a calendar's answer into the node at of the window's proof
// root, at the given depth below the root, if it holds only what a calendar
// may say: its own promises, a few at most, no Bitcoin block in the answer
// to a submission (no calendar can have put a fresh digest into Bitcoin),
// and nothing that makes the proof nest too deep or grow too large.
func (a *Anchorer) accept(root, at *ots.Timestamp, depth int, answer *ots.Timestamp, cal string, submission bool) error {
	atts := answer.AllAttestations()
	if len(atts) > maxAttestationsPerAnswer {
		return fmt.Errorf("the answer holds %d attestations, more than %d", len(atts), maxAttestationsPerAnswer)
	}
	pending := 0
	for _, att := range atts {
		if uri, ok := att.PendingURI(); ok {
			if strings.TrimRight(uri, "/") != cal {
				return fmt.Errorf("the answer names another calendar, %q", uri)
			}
			pending++
		}
		if _, ok := att.BitcoinHeight(); ok && submission {
			return errors.New("the answer to a submission names a Bitcoin block")
		}
	}
	if pending > maxPendingPerAnswer {
		return fmt.Errorf("the answer makes %d promises, more than %d", pending, maxPendingPerAnswer)
	}
	if submission && pending == 0 {
		return errors.New("the answer to a submission makes no promise")
	}
	if d := depth + answer.Depth(); d > maxProofDepth {
		return fmt.Errorf("the answer makes the proof nest %d deep, more than %d", d, maxProofDepth)
	}
	ab, err := answer.Bytes()
	if err != nil {
		return err
	}
	size := 0
	if len(root.Attestations) > 0 || len(root.Branches) > 0 {
		cur, err := root.Bytes()
		if err != nil {
			return err
		}
		size = len(cur)
	}
	if size+len(ab) > maxProofSize {
		return fmt.Errorf("the answer makes the proof of the window larger than %d bytes", maxProofSize)
	}
	return at.Merge(answer)
}

// advance asks the calendars whose promises have not reached Bitcoin for
// the rest of their proofs, and decides when to stop asking.
func (a *Anchorer) advance(ctx context.Context, w Window, st *roundStats) {
	t, err := a.loadProof(w)
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: stored proof unreadable", "window", w.ID, "error", err)
		return
	}
	hadBitcoin := t.HasBitcoin()
	var asks []pendingNode
	perCalendar := map[string]int{}
	for _, p := range a.pending(t) {
		if perCalendar[p.uri] < maxAsksPerCalendar {
			perCalendar[p.uri]++
			asks = append(asks, p)
		}
	}
	type answer struct {
		p   pendingNode
		ts  *ots.Timestamp
		err error
	}
	answers := make(chan answer, len(asks))
	for _, p := range asks {
		go func() {
			ts, err := a.client.Upgrade(ctx, p.uri, p.node.Msg)
			answers <- answer{p, ts, err}
		}()
	}
	for range asks {
		ans := <-answers
		switch {
		case errors.Is(ans.err, ots.ErrNotYet):
		case ans.err != nil:
			st.failed[ans.p.uri] = ans.err.Error()
		default:
			if err := a.accept(t, ans.p.node, ans.p.depth, ans.ts, ans.p.uri, false); err != nil {
				st.failed[ans.p.uri] = err.Error()
			}
		}
	}
	now := a.now()
	has := t.HasBitcoin()
	waiting := len(a.pending(t))
	age := now.Sub(w.OpenedAt)
	resubmit := !has && age < giveUpAfter && now.Sub(w.SubmittedAt) >= resubmitAfter
	if resubmit {
		a.logger.WarnContext(ctx, "anchoring: window not in Bitcoin after two days; submitting its root again", "window", w.ID)
		if a.submitAll(ctx, t, w.Root, st) == 0 {
			resubmit = false
		}
	}
	done := has && waiting == 0
	giveUp := !done && age >= giveUpAfter
	err = a.save(ctx, &w, t, func(w *Window) {
		w.CheckedAt = now
		if resubmit {
			w.SubmittedAt = now
		}
		if has && w.BitcoinAt.IsZero() {
			w.BitcoinAt = now
		}
		if done || giveUp {
			w.CompleteAt = now
		}
	})
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: cannot save the proof", "window", w.ID, "error", err)
		return
	}
	if !hadBitcoin && has {
		var heights []uint64
		for _, b := range ots.Inspect(t).Bitcoin {
			heights = append(heights, b.Height)
		}
		a.logger.InfoContext(ctx, "approval anchored in Bitcoin, as the calendars say", "window", w.ID, "blocks", heights)
	}
	switch {
	case giveUp && !has:
		a.logger.ErrorContext(ctx, "anchoring: window not in Bitcoin after 14 days; no longer asking the calendars, the approval stays kept",
			"window", w.ID, "pending", ots.Inspect(t).Pending)
	case giveUp:
		a.logger.InfoContext(ctx, "anchoring: calendars that did not answer in 14 days are no longer asked; the window is in Bitcoin", "window", w.ID)
	}
}

// pendingNode is a promise of a configured calendar whose proof has not yet
// reached Bitcoin, and how deep it is in the window's proof.
type pendingNode struct {
	uri   string
	node  *ots.Timestamp
	depth int
}

func (a *Anchorer) pending(t *ots.Timestamp) []pendingNode {
	var out []pendingNode
	var walk func(n *ots.Timestamp, depth int)
	walk = func(n *ots.Timestamp, depth int) {
		for _, att := range n.Attestations {
			uri, ok := att.PendingURI()
			uri = strings.TrimRight(uri, "/")
			if ok && slices.Contains(a.calendars, uri) && !n.HasBitcoin() {
				out = append(out, pendingNode{uri: uri, node: n, depth: depth})
			}
		}
		for _, br := range n.Branches {
			walk(br.Next, depth+1)
		}
	}
	walk(t, 0)
	return out
}

// roundStats collects what went wrong in a round, so that the log gets one
// line per round and not one per window and calendar.
type roundStats struct {
	// failed maps a calendar to its last error in the round.
	failed map[string]string
	// untaken counts the windows no calendar took.
	untaken int
}

// report logs what went wrong in a round.
func (a *Anchorer) report(ctx context.Context, st *roundStats) {
	if len(st.failed) > 0 {
		a.logger.WarnContext(ctx, "anchoring: calendars did not answer as expected", "calendars", st.failed)
	}
	if st.untaken > 0 {
		a.logger.WarnContext(ctx, "anchoring: approvals not yet taken by any calendar; trying again in the next round", "windows", st.untaken)
	}
}

func (a *Anchorer) loadProof(w Window) (*ots.Timestamp, error) {
	if len(w.Proof) == 0 {
		return ots.New(w.Root), nil
	}
	return ots.Parse(w.Proof, w.Root)
}

// save stores the proof and the times update sets. A proof that cannot be
// written leaves the stored one in place; the times are stored either way,
// so that a window is not asked about again at once.
func (a *Anchorer) save(ctx context.Context, w *Window, t *ots.Timestamp, update func(*Window)) error {
	if b, err := t.Bytes(); err != nil {
		a.logger.ErrorContext(ctx, "anchoring: proof cannot be written; keeping the stored one", "window", w.ID, "error", err)
	} else {
		w.Proof = b
	}
	update(w)
	return a.store.SaveProgress(ctx, *w)
}
