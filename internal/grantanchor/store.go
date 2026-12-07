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
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/ots"
	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

// StoreFile is the name of the store in the data directory.
const StoreFile = "grant-anchors.db"

// ErrNotFound is returned for a request that has no kept approval.
var ErrNotFound = errors.New("grantanchor: no signed approval kept for this request")

// Store keeps the records of signed approvals and the windows they are
// anchored in, in SQLite. It deletes nothing: the records are the evidence.
type Store struct {
	db *sql.DB
}

// Window is a span of time whose records are anchored together: the root of
// the merkle tree over their digests, and the OpenTimestamps proof of the
// root as far as the calendars have given it.
type Window struct {
	ID int64
	// OpenedAt and ClosedAt are when the first and the last of its records
	// were kept.
	OpenedAt, ClosedAt time.Time
	Entries            int
	Root               []byte
	// Proof is the serialized proof that starts at Root; nil until a
	// calendar has taken the root.
	Proof []byte
	// SubmittedAt is when calendars first took the root, CheckedAt when they
	// were last asked for the rest of the proof, BitcoinAt when the proof
	// first reached Bitcoin, CompleteAt when ToolMesh stopped asking.
	SubmittedAt, CheckedAt, BitcoinAt, CompleteAt time.Time
}

// Entry is a kept record and where it is anchored.
type Entry struct {
	ID       int64
	GrantID  string
	Record   []byte
	Digest   []byte
	AddedAt  time.Time
	WindowID int64 // 0 while the record waits for a window
	Position int
}

// OpenStore opens the store at path and creates it if it does not exist,
// readable by its owner only: it holds who approved what for whom.
func OpenStore(path string) (*Store, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the path is the data directory of the configuration
	switch {
	case err == nil:
		_ = f.Close()
	case !errors.Is(err, fs.ErrExist):
		return nil, fmt.Errorf("grantanchor: create %s: %w", path, err)
	}
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_txlock=immediate")
	if err != nil {
		return nil, fmt.Errorf("grantanchor: open %s: %w", path, err)
	}
	// One connection: writes from approvals and from the anchoring loop
	// take turns instead of failing with SQLITE_BUSY.
	db.SetMaxOpenConns(1)
	if err := createSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("grantanchor: create schema in %s: %w", path, err)
	}
	return &Store{db: db}, nil
}

func createSchema(db *sql.DB) error {
	_, err := db.ExecContext(context.Background(), `
		CREATE TABLE IF NOT EXISTS windows (
			id           INTEGER PRIMARY KEY AUTOINCREMENT,
			opened_at    TEXT NOT NULL,
			closed_at    TEXT NOT NULL,
			entries      INTEGER NOT NULL,
			root         BLOB NOT NULL,
			proof        BLOB,
			submitted_at TEXT NOT NULL DEFAULT '',
			checked_at   TEXT NOT NULL DEFAULT '',
			bitcoin_at   TEXT NOT NULL DEFAULT '',
			complete_at  TEXT NOT NULL DEFAULT ''
		);
		CREATE TABLE IF NOT EXISTS entries (
			id               INTEGER PRIMARY KEY AUTOINCREMENT,
			grant_id         TEXT NOT NULL,
			statement_sha256 TEXT NOT NULL UNIQUE,
			record           BLOB NOT NULL,
			digest           BLOB NOT NULL,
			added_at         TEXT NOT NULL,
			window_id        INTEGER REFERENCES windows(id),
			position         INTEGER NOT NULL DEFAULT 0
		);
		CREATE INDEX IF NOT EXISTS idx_entries_grant ON entries(grant_id);
		CREATE INDEX IF NOT EXISTS idx_entries_window ON entries(window_id);
		CREATE TABLE IF NOT EXISTS calendar_proofs (
			window_id    INTEGER NOT NULL REFERENCES windows(id),
			calendar     TEXT NOT NULL,
			proof        BLOB,
			submitted_at TEXT NOT NULL DEFAULT '',
			PRIMARY KEY (window_id, calendar)
		);
	`)
	return err
}

// CalendarProof is what one calendar has given for a window: its proof,
// which starts at the window's root, and when the root was last submitted
// to it. The proof of the window is all of them merged.
type CalendarProof struct {
	Calendar string
	// Proof is nil while the calendar holds no promise for the window.
	Proof       []byte
	SubmittedAt time.Time
}

// CalendarProofs returns what the calendars have given for a window.
func (s *Store) CalendarProofs(ctx context.Context, windowID int64) ([]CalendarProof, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT calendar, proof, submitted_at FROM calendar_proofs WHERE window_id = ? ORDER BY calendar`, windowID)
	if err != nil {
		return nil, fmt.Errorf("grantanchor: read calendar proofs of window %d: %w", windowID, err)
	}
	defer func() { _ = rows.Close() }()
	var out []CalendarProof
	for rows.Next() {
		var c CalendarProof
		var submitted string
		if err := rows.Scan(&c.Calendar, &c.Proof, &submitted); err != nil {
			return nil, fmt.Errorf("grantanchor: read calendar proofs of window %d: %w", windowID, err)
		}
		c.SubmittedAt = parseTime(submitted)
		out = append(out, c)
	}
	return out, rows.Err()
}

// Close closes the store.
func (s *Store) Close() error { return s.db.Close() }

// Add keeps a record. It reports false, and keeps nothing, when a record of
// the same statement is kept already.
func (s *Store) Add(ctx context.Context, r Record, now time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, `INSERT OR IGNORE INTO entries (grant_id, statement_sha256, record, digest, added_at) VALUES (?, ?, ?, ?, ?)`,
		r.GrantID(), hex.EncodeToString(r.StatementDigest()), r.Bytes(), r.Digest(), formatTime(now))
	if err != nil {
		return false, fmt.Errorf("grantanchor: keep record: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, fmt.Errorf("grantanchor: keep record: %w", err)
	}
	return n == 1, nil
}

// FormWindows puts the records that wait for a window into windows of at
// most perWindow records each, oldest first, and returns how many windows it
// formed. It forms at most maxWindows.
func (s *Store) FormWindows(ctx context.Context, perWindow, maxWindows int) (int, error) {
	formed := 0
	for formed < maxWindows {
		ok, err := s.formWindow(ctx, perWindow)
		if err != nil || !ok {
			return formed, err
		}
		formed++
	}
	return formed, nil
}

func (s *Store) formWindow(ctx context.Context, perWindow int) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("grantanchor: form window: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, `SELECT id, digest, added_at FROM entries WHERE window_id IS NULL ORDER BY id LIMIT ?`, perWindow)
	if err != nil {
		return false, fmt.Errorf("grantanchor: form window: %w", err)
	}
	var ids []int64
	var leaves [][]byte
	var first, last time.Time
	for rows.Next() {
		var id int64
		var digest []byte
		var added string
		if err := rows.Scan(&id, &digest, &added); err != nil {
			_ = rows.Close()
			return false, fmt.Errorf("grantanchor: form window: %w", err)
		}
		at := parseTime(added)
		if first.IsZero() {
			first = at
		}
		last = at
		ids = append(ids, id)
		leaves = append(leaves, digest)
	}
	if err := rows.Close(); err != nil {
		return false, fmt.Errorf("grantanchor: form window: %w", err)
	}
	if len(ids) == 0 {
		return false, nil
	}
	root, err := ots.MerkleRoot(leaves)
	if err != nil {
		return false, err
	}
	res, err := tx.ExecContext(ctx, `INSERT INTO windows (opened_at, closed_at, entries, root) VALUES (?, ?, ?, ?)`,
		formatTime(first), formatTime(last), len(ids), root)
	if err != nil {
		return false, fmt.Errorf("grantanchor: form window: %w", err)
	}
	wid, err := res.LastInsertId()
	if err != nil {
		return false, fmt.Errorf("grantanchor: form window: %w", err)
	}
	for i, id := range ids {
		if _, err := tx.ExecContext(ctx, `UPDATE entries SET window_id = ?, position = ? WHERE id = ?`, wid, i, id); err != nil {
			return false, fmt.Errorf("grantanchor: form window: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("grantanchor: form window: %w", err)
	}
	return true, nil
}

const windowColumns = `id, opened_at, closed_at, entries, root, proof, submitted_at, checked_at, bitcoin_at, complete_at`

// Unanchored returns the windows no calendar has taken yet, oldest first, at
// most limit.
func (s *Store) Unanchored(ctx context.Context, limit int) ([]Window, error) {
	return s.windows(ctx, `SELECT `+windowColumns+` FROM windows WHERE proof IS NULL ORDER BY id LIMIT ?`, limit)
}

// Due returns the windows calendars have taken whose proof ToolMesh still
// completes and that were last asked about at or before askedBy, the
// longest unasked first, at most limit. Windows that are not due take no
// place in the limit.
func (s *Store) Due(ctx context.Context, askedBy time.Time, limit int) ([]Window, error) {
	return s.windows(ctx, `SELECT `+windowColumns+` FROM windows WHERE proof IS NOT NULL AND complete_at = '' AND checked_at <= ? ORDER BY checked_at, id LIMIT ?`,
		formatTime(askedBy), limit)
}

// Window returns the window with the id.
func (s *Store) Window(ctx context.Context, id int64) (Window, error) {
	ws, err := s.windows(ctx, `SELECT `+windowColumns+` FROM windows WHERE id = ?`, id)
	if err != nil {
		return Window{}, err
	}
	if len(ws) == 0 {
		return Window{}, fmt.Errorf("grantanchor: no window %d", id)
	}
	return ws[0], nil
}

func (s *Store) windows(ctx context.Context, query string, args ...any) ([]Window, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("grantanchor: read windows: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Window
	for rows.Next() {
		var w Window
		var opened, closed, submitted, checked, bitcoin, complete string
		if err := rows.Scan(&w.ID, &opened, &closed, &w.Entries, &w.Root, &w.Proof, &submitted, &checked, &bitcoin, &complete); err != nil {
			return nil, fmt.Errorf("grantanchor: read windows: %w", err)
		}
		w.OpenedAt, w.ClosedAt = parseTime(opened), parseTime(closed)
		w.SubmittedAt, w.CheckedAt = parseTime(submitted), parseTime(checked)
		w.BitcoinAt, w.CompleteAt = parseTime(bitcoin), parseTime(complete)
		out = append(out, w)
	}
	return out, rows.Err()
}

// SaveProgress stores the proof of a window, when what happened, and what
// the calendars have given for it, in one transaction.
func (s *Store) SaveProgress(ctx context.Context, w Window, cals []CalendarProof) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("grantanchor: save window %d: %w", w.ID, err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE windows SET proof = ?, submitted_at = ?, checked_at = ?, bitcoin_at = ?, complete_at = ? WHERE id = ?`,
		w.Proof, formatTime(w.SubmittedAt), formatTime(w.CheckedAt), formatTime(w.BitcoinAt), formatTime(w.CompleteAt), w.ID); err != nil {
		return fmt.Errorf("grantanchor: save window %d: %w", w.ID, err)
	}
	for _, c := range cals {
		if _, err := tx.ExecContext(ctx, `INSERT INTO calendar_proofs (window_id, calendar, proof, submitted_at) VALUES (?, ?, ?, ?)
			ON CONFLICT (window_id, calendar) DO UPDATE SET proof = excluded.proof, submitted_at = excluded.submitted_at`,
			w.ID, c.Calendar, c.Proof, formatTime(c.SubmittedAt)); err != nil {
			return fmt.Errorf("grantanchor: save window %d: %w", w.ID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("grantanchor: save window %d: %w", w.ID, err)
	}
	return nil
}

// Leaves returns the digests of a window's records in their order.
func (s *Store) Leaves(ctx context.Context, windowID int64) ([][]byte, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT digest FROM entries WHERE window_id = ? ORDER BY position`, windowID)
	if err != nil {
		return nil, fmt.Errorf("grantanchor: read window %d: %w", windowID, err)
	}
	defer func() { _ = rows.Close() }()
	var out [][]byte
	for rows.Next() {
		var d []byte
		if err := rows.Scan(&d); err != nil {
			return nil, fmt.Errorf("grantanchor: read window %d: %w", windowID, err)
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

const entryColumns = `id, grant_id, record, digest, added_at, COALESCE(window_id, 0), position`

// EntryFor returns the kept record of the request with the id.
func (s *Store) EntryFor(ctx context.Context, grantID string) (Entry, error) {
	es, err := s.entries(ctx, `SELECT `+entryColumns+` FROM entries WHERE grant_id = ? ORDER BY id LIMIT 1`, grantID)
	if err != nil {
		return Entry{}, err
	}
	if len(es) == 0 {
		return Entry{}, ErrNotFound
	}
	return es[0], nil
}

// Entries returns every kept record, the newest first, at most limit.
func (s *Store) Entries(ctx context.Context, limit int) ([]Entry, error) {
	return s.entries(ctx, `SELECT `+entryColumns+` FROM entries ORDER BY id DESC LIMIT ?`, limit)
}

func (s *Store) entries(ctx context.Context, query string, args ...any) ([]Entry, error) {
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("grantanchor: read records: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []Entry
	for rows.Next() {
		var e Entry
		var added string
		if err := rows.Scan(&e.ID, &e.GrantID, &e.Record, &e.Digest, &added, &e.WindowID, &e.Position); err != nil {
			return nil, fmt.Errorf("grantanchor: read records: %w", err)
		}
		e.AddedAt = parseTime(added)
		out = append(out, e)
	}
	return out, rows.Err()
}

// timeLayout writes times in UTC with a fixed width, so that they sort as
// text in SQL.
const timeLayout = "2006-01-02T15:04:05.000000000Z"

func formatTime(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(timeLayout)
}

func parseTime(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}
