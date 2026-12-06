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
	"sync"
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
	// askEvery is how often the calendars are asked about one window.
	// Calendars put commitments into Bitcoin within hours.
	askEvery = 30 * time.Minute
	// resubmitAfter is how long a window may wait for Bitcoin before its
	// root is submitted again, in case a calendar lost it.
	resubmitAfter = 48 * time.Hour
	// settleAfter is how long the calendars that have not answered are
	// still asked once one proof has reached Bitcoin.
	settleAfter = 24 * time.Hour
	// giveUpAfter is how long a window may wait for Bitcoin at all. Then
	// ToolMesh stops asking and logs an error; the record stays kept.
	giveUpAfter = 14 * 24 * time.Hour
	// perWindow is how many records a window holds: one, so a window starts
	// and ends with its approval and is anchored at once.
	perWindow = 1
	// maxWindowsPerRound bounds the work of one round; the rest waits for
	// the next.
	maxWindowsPerRound = 64
)

// Options configures an Anchorer.
type Options struct {
	Store *Store
	// Calendars are the OpenTimestamps calendars roots are submitted to.
	// Only these are asked for the rest of a proof, whatever URI a
	// calendar's answer names.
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
	// warned are the calendar URIs already logged as not configured.
	mu     sync.Mutex
	warned map[string]bool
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
		warned:    map[string]bool{},
	}
}

// RecordApproval keeps a signed approval and wakes the loop to anchor it.
func (a *Anchorer) RecordApproval(ctx context.Context, ga grants.RecordedApproval) error {
	rec := Record{ApprovedAt: ga.ApprovedAt, From: FromApproval, Address: ga.Address, Signature: ga.Signature, Statement: ga.Statement}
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
	a.Backfill(ctx)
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
	open, err := a.store.Unfinished(ctx, maxWindowsPerRound)
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: cannot read windows", "error", err)
	}
	for _, w := range open {
		if ctx.Err() != nil {
			return
		}
		if a.now().Sub(w.CheckedAt) >= askEvery {
			a.advance(ctx, w, st)
		}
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
// into t. It returns how many calendars took it.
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
		if ans.err != nil {
			st.failed[ans.cal] = ans.err.Error()
			continue
		}
		if err := t.Merge(ans.ts); err != nil {
			st.failed[ans.cal] = err.Error()
			continue
		}
		a.warnUnconfigured(ctx, ans.cal, ans.ts)
		took++
	}
	return took
}

// advance asks the calendars whose promise has not reached Bitcoin for the
// rest of their proofs, and decides when to stop asking.
func (a *Anchorer) advance(ctx context.Context, w Window, st *roundStats) {
	t, err := a.loadProof(w)
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: stored proof unreadable", "window", w.ID, "error", err)
		return
	}
	hadBitcoin := t.HasBitcoin()
	waiting := 0
	for _, p := range a.pending(t) {
		up, err := a.client.Upgrade(ctx, p.uri, p.node.Msg)
		switch {
		case errors.Is(err, ots.ErrNotYet):
			waiting++
		case err != nil:
			waiting++
			st.failed[p.uri] = err.Error()
		default:
			if err := p.node.Merge(up); err != nil {
				waiting++
				st.failed[p.uri] = err.Error()
			} else if !p.node.HasBitcoin() {
				waiting++
			}
		}
	}
	now := a.now()
	giveUp := !t.HasBitcoin() && now.Sub(w.OpenedAt) >= giveUpAfter
	resubmit := !giveUp && !t.HasBitcoin() && now.Sub(w.SubmittedAt) >= resubmitAfter
	if resubmit {
		a.logger.WarnContext(ctx, "anchoring: window not in Bitcoin after two days; submitting its root again", "window", w.ID)
		if a.submitAll(ctx, t, w.Root, st) == 0 {
			resubmit = false
		}
	}
	err = a.save(ctx, &w, t, func(w *Window) {
		w.CheckedAt = now
		if resubmit {
			w.SubmittedAt = now
		}
		if !hadBitcoin && t.HasBitcoin() && w.BitcoinAt.IsZero() {
			w.BitcoinAt = now
		}
		if giveUp || t.HasBitcoin() && (waiting == 0 || now.Sub(w.BitcoinAt) >= settleAfter) {
			w.CompleteAt = now
		}
	})
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: cannot save the proof", "window", w.ID, "error", err)
		return
	}
	if giveUp {
		a.logger.ErrorContext(ctx, "anchoring: window not in Bitcoin after 14 days; no longer asking the calendars, the approval stays kept",
			"window", w.ID, "pending", ots.Inspect(t).Pending)
	}
	if !hadBitcoin && t.HasBitcoin() {
		var heights []uint64
		for _, b := range ots.Inspect(t).Bitcoin {
			heights = append(heights, b.Height)
		}
		a.logger.InfoContext(ctx, "approval anchored in Bitcoin", "window", w.ID, "blocks", heights)
	}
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

// pendingNode is a promise of a configured calendar whose proof has not yet
// reached Bitcoin.
type pendingNode struct {
	uri  string
	node *ots.Timestamp
}

func (a *Anchorer) pending(t *ots.Timestamp) []pendingNode {
	var out []pendingNode
	t.Walk(func(n *ots.Timestamp) {
		for _, att := range n.Attestations {
			uri, ok := att.PendingURI()
			if !ok || !slices.Contains(a.calendars, strings.TrimRight(uri, "/")) || n.HasBitcoin() {
				continue
			}
			out = append(out, pendingNode{uri: strings.TrimRight(uri, "/"), node: n})
		}
	})
	return out
}

// warnUnconfigured logs once per URI that a calendar's answer names a
// calendar ToolMesh does not ask: its promise is never followed up.
func (a *Anchorer) warnUnconfigured(ctx context.Context, cal string, t *ots.Timestamp) {
	for _, uri := range ots.Inspect(t).Pending {
		u := strings.TrimRight(uri, "/")
		if slices.Contains(a.calendars, u) {
			continue
		}
		a.mu.Lock()
		seen := a.warned[u]
		a.warned[u] = true
		a.mu.Unlock()
		if !seen {
			a.logger.WarnContext(ctx, "anchoring: a calendar refers to another calendar that is not configured; its promise is not followed up",
				"calendar", cal, "refers_to", u)
		}
	}
}

func (a *Anchorer) loadProof(w Window) (*ots.Timestamp, error) {
	if len(w.Proof) == 0 {
		return ots.New(w.Root), nil
	}
	return ots.Parse(w.Proof, w.Root)
}

func (a *Anchorer) save(ctx context.Context, w *Window, t *ots.Timestamp, update func(*Window)) error {
	b, err := t.Bytes()
	if err != nil {
		return err
	}
	w.Proof = b
	update(w)
	return a.store.SaveProgress(ctx, *w)
}
