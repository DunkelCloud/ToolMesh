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
	"net/url"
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
	// resubmitAfter is how long a calendar may hold a window's root without
	// putting it into Bitcoin before the root is submitted to it again, in
	// case it lost it. Its new promise replaces the old one.
	resubmitAfter = 48 * time.Hour
	// giveUpAfter is how long the calendars are asked about a window at
	// most. A window not in Bitcoin by then is logged as an error; the
	// record stays kept.
	giveUpAfter = 14 * 24 * time.Hour
	// waitForMissing is how long a window waits, after calendars first took
	// its root, for a calendar that holds no promise for it, such as one
	// that failed at that submission. Such a calendar gets the root at
	// every ask while the window is open.
	waitForMissing = 24 * time.Hour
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

// What ToolMesh takes from a calendar. Each calendar's proof of a window
// is kept apart and has a budget of its own, so that no calendar can crowd
// out another; the proof of the window is all of them merged.
const (
	// maxSubmitAnswerSize bounds the answer to a submission. Real ones are
	// about 200 bytes.
	maxSubmitAnswerSize = 2 << 10
	// calendarProofSize bounds the proof one calendar holds for a window:
	// its answer to the last submission and the path into Bitcoin. With
	// at most eight calendars the proof file of a record stays within
	// what ots.ReadFile reads.
	calendarProofSize = 6 << 10
	// maxPendingPerAnswer is how many promises one answer may make.
	maxPendingPerAnswer = 2
	// maxAttestationsPerAnswer bounds the attestations of one answer.
	maxAttestationsPerAnswer = 8
	// maxProofDepth is how deep the proof of a window may nest. The format
	// allows 256; the rest is room for the merkle path of a record in a
	// window of up to 2^20 records.
	maxProofDepth = 192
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
	var cals []string
	for _, c := range opts.Calendars {
		if n := normalizeCalendar(c); !slices.Contains(cals, n) {
			cals = append(cals, n)
		}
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

// normalizeCalendar writes a calendar URL as calendars name themselves:
// scheme and host in lower case, no default port, no trailing slash.
func normalizeCalendar(s string) string {
	s = strings.TrimRight(strings.TrimSpace(s), "/")
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return s
	}
	u.Scheme = strings.ToLower(u.Scheme)
	host, port := strings.ToLower(u.Hostname()), u.Port()
	if port == "" || u.Scheme == "https" && port == "443" || u.Scheme == "http" && port == "80" {
		u.Host = host
	} else {
		u.Host = host + ":" + port
	}
	return strings.TrimRight(u.String(), "/")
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

// calendarState is one calendar's part of a window.
type calendarState struct {
	cal string
	// configured is unset for a calendar no longer configured: its proof
	// stays part of the window's, and it is not asked again.
	configured bool
	// t is the calendar's proof from the window's root; nil while it holds
	// no promise.
	t           *ots.Timestamp
	submittedAt time.Time
	// unreadable is set when the stored proof could not be read. The row is
	// left as it is until the calendar's next answer is accepted.
	unreadable bool
}

func (s *calendarState) hasBitcoin() bool { return s.t != nil && s.t.HasBitcoin() }

// states returns every configured calendar's part of a window, and the
// parts of calendars no longer configured. A part that cannot be read is
// taken from the window's proof, which holds all parts; if it is not there
// either, it counts as no promise and the calendar gets the root again.
func (a *Anchorer) states(ctx context.Context, w Window) ([]*calendarState, error) {
	rows, err := a.store.CalendarProofs(ctx, w.ID)
	if err != nil {
		return nil, err
	}
	var windowProof *ots.Timestamp
	if len(w.Proof) > 0 {
		windowProof, _ = ots.Parse(w.Proof, w.Root)
	}
	var out []*calendarState
	byCal := map[string]*calendarState{}
	for _, cal := range a.calendars {
		s := &calendarState{cal: cal, configured: true}
		byCal[cal] = s
		out = append(out, s)
	}
	for _, r := range rows {
		s, ok := byCal[r.Calendar]
		if !ok {
			s = &calendarState{cal: r.Calendar}
			byCal[r.Calendar] = s
			out = append(out, s)
		}
		s.submittedAt = r.SubmittedAt
		if len(r.Proof) > 0 {
			t, err := ots.Parse(r.Proof, w.Root)
			if err != nil {
				if part := partOf(windowProof, r.Calendar); part != nil {
					a.logger.ErrorContext(ctx, "anchoring: a calendar's stored proof is unreadable; taken from the window's proof", "window", w.ID, "calendar", r.Calendar, "error", err)
					s.t = part
					continue
				}
				msg := "anchoring: a calendar's stored proof is unreadable; submitting the root to it again"
				if !s.configured {
					msg = "anchoring: a calendar's stored proof is unreadable; the calendar is no longer configured"
				}
				a.logger.ErrorContext(ctx, msg, "window", w.ID, "calendar", r.Calendar, "error", err)
				s.submittedAt = time.Time{}
				s.unreadable = true
				continue
			}
			s.t = t
		}
	}
	return out, nil
}

// submit sends the root of a window to every calendar and keeps what they
// answer. A window no calendar took stays for the next round.
func (a *Anchorer) submit(ctx context.Context, w Window, st *roundStats) {
	states, err := a.states(ctx, w)
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: stored proof unreadable", "window", w.ID, "error", err)
		return
	}
	now := a.now()
	var targets []*calendarState
	for _, s := range states {
		if s.configured {
			targets = append(targets, s)
		}
	}
	took := a.submitTo(ctx, w.Root, targets, now, st)
	if took == 0 {
		st.untaken++
		return
	}
	if err := a.save(ctx, &w, states, func(w *Window) { w.SubmittedAt, w.CheckedAt = now, now }); err != nil {
		a.logger.ErrorContext(ctx, "anchoring: cannot save the proof", "window", w.ID, "error", err)
		return
	}
	a.logger.InfoContext(ctx, "approval submitted to OpenTimestamps calendars", "window", w.ID, "calendars", took, "root", fmt.Sprintf("%x", w.Root))
}

// submitTo submits root to the calendars at once. A calendar whose answer
// is accepted holds that answer as its proof from now on, in place of any
// promise it held before. It returns how many calendars took the root.
func (a *Anchorer) submitTo(ctx context.Context, root []byte, targets []*calendarState, now time.Time, st *roundStats) int {
	type answer struct {
		s   *calendarState
		ts  *ots.Timestamp
		err error
	}
	answers := make(chan answer, len(targets))
	for _, s := range targets {
		go func() {
			ts, err := a.client.Submit(ctx, s.cal, root)
			answers <- answer{s, ts, err}
		}()
	}
	took := 0
	for range targets {
		ans := <-answers
		if ans.err == nil {
			fresh := ots.New(root)
			if ans.err = a.accept(fresh, fresh, 0, ans.ts, ans.s.cal, true); ans.err == nil {
				ans.s.t = fresh
				ans.s.submittedAt = now
				took++
				continue
			}
		}
		st.failed[ans.s.cal] = ans.err.Error()
	}
	return took
}

// accept merges a calendar's answer into the node at of the calendar's
// proof calRoot, at the given depth below it, if the answer holds only what
// a calendar may say. The answer to a submission makes one or two promises
// of that calendar and names no Bitcoin block: no calendar can have put a
// fresh digest into Bitcoin. The answer to an upgrade names a Bitcoin block
// and makes no new promise: a calendar answers 404 until it has the block.
// Neither may make the proof nest too deep or the calendar's proof exceed
// its budget.
func (a *Anchorer) accept(calRoot, at *ots.Timestamp, depth int, answer *ots.Timestamp, cal string, submission bool) error {
	atts := answer.AllAttestations()
	if len(atts) > maxAttestationsPerAnswer {
		return fmt.Errorf("the answer holds %d attestations, more than %d", len(atts), maxAttestationsPerAnswer)
	}
	pending, blocks := 0, 0
	for _, att := range atts {
		if uri, ok := att.PendingURI(); ok {
			if normalizeCalendar(uri) != cal {
				return fmt.Errorf("the answer names %q; a calendar's configured URL must be the name it gives itself", uri)
			}
			pending++
		}
		if _, ok := att.BitcoinHeight(); ok {
			blocks++
		}
	}
	switch {
	case submission && len(answer.Attestations) > 0:
		// A calendar commits to the root through a nonce and a hash; a
		// promise at the root itself would be the root of every other
		// calendar's part as well.
		return errors.New("the answer to a submission makes its promise at the root itself")
	case submission && blocks > 0:
		return errors.New("the answer to a submission names a Bitcoin block")
	case submission && pending == 0:
		return errors.New("the answer to a submission makes no promise")
	case submission && pending > maxPendingPerAnswer:
		return fmt.Errorf("the answer makes %d promises, more than %d", pending, maxPendingPerAnswer)
	case !submission && pending > 0:
		return errors.New("the answer to an upgrade makes a new promise")
	case !submission && blocks == 0:
		return errors.New("the answer to an upgrade names no Bitcoin block")
	}
	if d := depth + answer.Depth(); d > maxProofDepth {
		return fmt.Errorf("the answer makes the proof nest %d deep, more than %d", d, maxProofDepth)
	}
	ab, err := answer.Bytes()
	if err != nil {
		return err
	}
	if submission && len(ab) > maxSubmitAnswerSize {
		return fmt.Errorf("the answer to a submission has %d bytes, more than %d", len(ab), maxSubmitAnswerSize)
	}
	size := 0
	if len(calRoot.Attestations) > 0 || len(calRoot.Branches) > 0 {
		cur, err := calRoot.Bytes()
		if err != nil {
			return err
		}
		size = len(cur)
	}
	if size+len(ab) > calendarProofSize {
		return fmt.Errorf("the answer makes the calendar's proof of the window larger than %d bytes", calendarProofSize)
	}
	return at.Merge(answer)
}

// advance asks each calendar whose promise has not reached Bitcoin for the
// rest of its proof, submits the root again to a calendar that has not put
// it into Bitcoin for two days, and decides when to stop asking.
func (a *Anchorer) advance(ctx context.Context, w Window, st *roundStats) {
	states, err := a.states(ctx, w)
	if err != nil {
		a.logger.ErrorContext(ctx, "anchoring: stored proof unreadable", "window", w.ID, "error", err)
		return
	}
	hadBitcoin := slices.ContainsFunc(states, (*calendarState).hasBitcoin)
	type ask struct {
		s     *calendarState
		node  *ots.Timestamp
		depth int
	}
	var asks []ask
	for _, s := range states {
		if !s.configured || s.t == nil || s.t.HasBitcoin() {
			continue
		}
		for _, p := range promises(s.t, s.cal) {
			asks = append(asks, ask{s, p.node, p.depth})
		}
	}
	type answer struct {
		ask
		ts  *ots.Timestamp
		err error
	}
	answers := make(chan answer, len(asks))
	for _, q := range asks {
		go func() {
			ts, err := a.client.Upgrade(ctx, q.s.cal, q.node.Msg)
			answers <- answer{q, ts, err}
		}()
	}
	for range asks {
		ans := <-answers
		switch {
		case errors.Is(ans.err, ots.ErrNotYet):
		case ans.err != nil:
			st.failed[ans.s.cal] = ans.err.Error()
		default:
			if err := a.accept(ans.s.t, ans.node, ans.depth, ans.ts, ans.s.cal, false); err != nil {
				st.failed[ans.s.cal] = err.Error()
			}
		}
	}

	now := a.now()
	// The 14 days count from when calendars first took the root, so that
	// approvals made during a long outage are still followed up.
	age := now.Sub(w.SubmittedAt)
	// The root goes again to a calendar that holds no promise for it, at
	// every ask, and to one that has not put it into Bitcoin two days
	// after it was last submitted to it.
	var again, stale []*calendarState
	if age < giveUpAfter {
		for _, s := range states {
			switch {
			case !s.configured || s.hasBitcoin():
			case s.t == nil:
				again = append(again, s)
			case now.Sub(s.submittedAt) >= resubmitAfter:
				again = append(again, s)
				stale = append(stale, s)
			}
		}
	}
	if len(again) > 0 {
		a.submitTo(ctx, w.Root, again, now, st)
		// Failures are in the round's warning; a resubmission that a
		// calendar took is worth a line of its own.
		var names []string
		for _, s := range stale {
			if s.submittedAt.Equal(now) {
				names = append(names, s.cal)
			}
		}
		if len(names) > 0 {
			a.logger.InfoContext(ctx, "anchoring: calendars had not put a window into Bitcoin two days after its root was submitted to them; they took it again", "window", w.ID, "calendars", names)
		}
	}
	has := slices.ContainsFunc(states, (*calendarState).hasBitcoin)
	// A window stays open while a calendar's promise has not reached
	// Bitcoin, and for a day after calendars first took the root while a
	// calendar holds no promise at all.
	waited := now.Sub(w.SubmittedAt)
	open := slices.ContainsFunc(states, func(s *calendarState) bool {
		return s.configured && (s.t != nil && !s.t.HasBitcoin() || s.t == nil && waited < waitForMissing)
	})
	done := has && !open
	giveUp := !done && age >= giveUpAfter
	err = a.save(ctx, &w, states, func(w *Window) {
		w.CheckedAt = now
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
		for _, s := range states {
			if s.t != nil {
				for _, b := range ots.Inspect(s.t).Bitcoin {
					heights = append(heights, b.Height)
				}
			}
		}
		a.logger.InfoContext(ctx, "approval anchored in Bitcoin, as the calendars say", "window", w.ID, "blocks", heights)
	}
	switch {
	case giveUp && !has:
		a.logger.ErrorContext(ctx, "anchoring: window not in Bitcoin after 14 days; no longer asking the calendars, the approval stays kept", "window", w.ID)
	case giveUp:
		a.logger.InfoContext(ctx, "anchoring: calendars that did not answer in 14 days are no longer asked; the window is in Bitcoin, as the other calendars say", "window", w.ID)
	}
}

// promise is an open promise of a calendar and how deep it is in the
// calendar's proof.
type promise struct {
	node  *ots.Timestamp
	depth int
}

// promises returns the promises of cal in t that have not reached Bitcoin.
func promises(t *ots.Timestamp, cal string) []promise {
	var out []promise
	var walk func(n *ots.Timestamp, depth int)
	walk = func(n *ots.Timestamp, depth int) {
		for _, att := range n.Attestations {
			if uri, ok := att.PendingURI(); ok && normalizeCalendar(uri) == cal && !n.HasBitcoin() {
				out = append(out, promise{node: n, depth: depth})
				break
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

// partOf returns the part of a window's proof that belongs to cal: the
// paths from the root to the calendar's promises, with everything below
// them. It returns nil when there is none.
func partOf(t *ots.Timestamp, cal string) *ots.Timestamp {
	if t == nil {
		return nil
	}
	for _, att := range t.Attestations {
		if uri, ok := att.PendingURI(); ok && normalizeCalendar(uri) == cal {
			return t
		}
	}
	var out *ots.Timestamp
	for _, br := range t.Branches {
		if sub := partOf(br.Next, cal); sub != nil {
			if out == nil {
				out = &ots.Timestamp{Msg: t.Msg}
			}
			out.Branches = append(out.Branches, ots.Branch{Op: br.Op, Next: sub})
		}
	}
	return out
}

// save stores each calendar's proof, the window's proof (all of them
// merged) and the times update sets. A proof that cannot be written leaves
// the stored one in place, and so does a calendar's stored proof that could
// not be read, was not in the window's proof either, and has not been
// replaced by a new answer. The times are stored either way, so that a
// window is not asked about again at once.
func (a *Anchorer) save(ctx context.Context, w *Window, states []*calendarState, update func(*Window)) error {
	merged := ots.New(w.Root)
	var rows []CalendarProof
	for _, s := range states {
		if s.unreadable && s.t == nil {
			continue
		}
		row := CalendarProof{Calendar: s.cal, SubmittedAt: s.submittedAt}
		if s.t != nil {
			b, err := s.t.Bytes()
			if err != nil {
				a.logger.ErrorContext(ctx, "anchoring: a calendar's proof cannot be written; keeping the stored one", "window", w.ID, "calendar", s.cal, "error", err)
				continue
			}
			row.Proof = b
			if err := merged.Merge(s.t); err != nil {
				return err
			}
		}
		rows = append(rows, row)
	}
	if len(merged.Attestations) > 0 || len(merged.Branches) > 0 {
		b, err := merged.Bytes()
		if err != nil {
			a.logger.ErrorContext(ctx, "anchoring: the window's proof cannot be written; keeping the stored one", "window", w.ID, "error", err)
		} else {
			w.Proof = b
		}
	}
	update(w)
	return a.store.SaveProgress(ctx, *w, rows)
}
