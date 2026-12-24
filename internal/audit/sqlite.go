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
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // pure-Go SQLite driver
)

const (
	defaultRetentionDays = 90
	cleanupInterval      = 24 * time.Hour
	// recordTimeout bounds the write of one entry, the wait for the entries
	// before it included.
	recordTimeout = 10 * time.Second
)

func init() {
	Register(StoreSQLite, func(config map[string]string) (AuditStore, error) {
		dataDir := config[ConfigDataDir]
		if dataDir == "" {
			dataDir = "/app/data"
		}
		retentionDays := defaultRetentionDays
		if v, ok := config["retention_days"]; ok {
			if n, err := strconv.Atoi(v); err == nil && n > 0 {
				retentionDays = n
			}
		}
		return NewSQLiteStore(dataDir, retentionDays)
	})
}

// DBFileName is the database a SQLiteStore keeps in the data directory.
const DBFileName = "audit.db"

// SQLiteStore implements AuditStore using an append-only SQLite database.
type SQLiteStore struct {
	db            *sql.DB
	retentionDays int
	done          chan struct{}
	// writing holds one token: SQLite takes one writer at a time, and
	// writers that wait in the database instead of here give up with
	// "database is locked" when there are many.
	writing chan struct{}
}

// NewSQLiteStore creates a new SQLiteStore, initializes the schema, and starts
// background cleanup of expired entries.
func NewSQLiteStore(dataDir string, retentionDays int) (*SQLiteStore, error) {
	dbPath := filepath.Join(dataDir, DBFileName)
	db, err := sql.Open("sqlite", dbPath+"?_journal_mode=WAL&_busy_timeout=5000")
	if err != nil {
		return nil, fmt.Errorf("audit sqlite: open %s: %w", dbPath, err)
	}

	if err := createSchema(db); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("audit sqlite: create schema: %w", err)
	}

	s := &SQLiteStore{
		db:            db,
		retentionDays: retentionDays,
		done:          make(chan struct{}),
		writing:       make(chan struct{}, 1),
	}

	// Run initial cleanup and start background goroutine.
	if err := s.cleanup(context.Background()); err != nil {
		slog.Warn("audit sqlite: initial cleanup failed", "error", err)
	}
	go s.cleanupLoop()

	return s, nil
}

func createSchema(db *sql.DB) error {
	if _, err := db.ExecContext(context.Background(), `
		CREATE TABLE IF NOT EXISTS audit_events (
			id            INTEGER PRIMARY KEY AUTOINCREMENT,
			trace_id      TEXT NOT NULL,
			timestamp     DATETIME NOT NULL,
			user_id       TEXT NOT NULL DEFAULT '',
			company_id    TEXT NOT NULL DEFAULT '',
			caller_id     TEXT NOT NULL DEFAULT '',
			caller_name   TEXT NOT NULL DEFAULT '',
			caller_class  TEXT NOT NULL DEFAULT '',
			tool          TEXT NOT NULL,
			tool_access   TEXT NOT NULL DEFAULT '',
			params        TEXT,
			duration_ms   INTEGER NOT NULL DEFAULT 0,
			status        TEXT NOT NULL,
			error         TEXT,
			backend       TEXT NOT NULL DEFAULT '',
			is_composite  INTEGER NOT NULL DEFAULT 0,
			child_events  TEXT,
			metadata      TEXT,
			modifications TEXT
		);

		CREATE INDEX IF NOT EXISTS idx_audit_user_id ON audit_events(user_id);
		CREATE INDEX IF NOT EXISTS idx_audit_company_id ON audit_events(company_id);
		CREATE INDEX IF NOT EXISTS idx_audit_caller_id ON audit_events(caller_id);
		CREATE INDEX IF NOT EXISTS idx_audit_tool ON audit_events(tool);
		CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
		CREATE INDEX IF NOT EXISTS idx_audit_status ON audit_events(status);
	`); err != nil {
		return err
	}

	// Migrations: SQLite has no "ADD COLUMN IF NOT EXISTS", so we probe
	// pragma_table_info for each column added after the initial schema.
	if err := ensureColumn(db, "tool_access", `TEXT NOT NULL DEFAULT ''`); err != nil {
		return err
	}
	return ensureColumn(db, "modifications", `TEXT`)
}

// ensureColumn adds a column to the audit_events table if it does not yet
// exist. Used for backward-compatible migrations against databases created
// by earlier ToolMesh versions.
func ensureColumn(db *sql.DB, column, definition string) error {
	row := db.QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM pragma_table_info('audit_events') WHERE name = ?`, column)
	var count int
	if err := row.Scan(&count); err != nil {
		return fmt.Errorf("audit sqlite: probe %s column: %w", column, err)
	}
	if count > 0 {
		return nil
	}
	stmt := fmt.Sprintf(`ALTER TABLE audit_events ADD COLUMN %s %s`, column, definition) //nolint:gosec // G202: column and definition are package-internal literals
	if _, err := db.ExecContext(context.Background(), stmt); err != nil {
		return fmt.Errorf("audit sqlite: add %s column: %w", column, err)
	}
	return nil
}

// Record persists a single audit entry to SQLite. A field without a JSON
// encoding as it stands, such as a NaN number among the parameters, is
// written lossy (see lossyJSON) instead of failing the entry.
//
// The entry is written also when ctx has ended: a caller that closes the
// connection after its call reached the API does not keep the call out of
// the audit trail. recordTimeout bounds the write instead.
func (s *SQLiteStore) Record(ctx context.Context, entry AuditEntry) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	entry = entry.bounded()
	var paramsJSON, childJSON, metaJSON, modsJSON []byte

	if len(entry.Params) > 0 {
		paramsJSON = lossyJSON(entry.Params)
	}
	if len(entry.ChildEvents) > 0 {
		childJSON = lossyJSON(entry.ChildEvents)
	}
	if len(entry.Metadata) > 0 {
		metaJSON = lossyJSON(entry.Metadata)
	}
	if len(entry.Modifications) > 0 {
		modsJSON = lossyJSON(entry.Modifications)
	}

	select {
	case s.writing <- struct{}{}:
		defer func() { <-s.writing }()
	case <-ctx.Done():
		return fmt.Errorf("audit sqlite: insert: waiting for the entries before it: %w", ctx.Err())
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO audit_events (
			trace_id, timestamp, user_id, company_id, caller_id, caller_name, caller_class,
			tool, tool_access, params, duration_ms, status, error, backend,
			is_composite, child_events, metadata, modifications
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.TraceID, entry.Timestamp.UTC().Format(time.RFC3339Nano), entry.UserID, entry.CompanyID,
		entry.CallerID, entry.CallerName, entry.CallerClass, entry.Tool, entry.ToolAccess,
		nullableBytes(paramsJSON), entry.DurationMs, entry.Status,
		nullableString(entry.Error), entry.Backend,
		boolToInt(entry.IsComposite), nullableBytes(childJSON), nullableBytes(metaJSON),
		nullableBytes(modsJSON),
	)
	if err != nil {
		return fmt.Errorf("audit sqlite: insert: %w", err)
	}
	return nil
}

// Query returns audit entries matching the given filter.
func (s *SQLiteStore) Query(ctx context.Context, filter AuditFilter) ([]AuditEntry, error) {
	var conditions []string
	var args []any

	if filter.UserID != "" {
		conditions = append(conditions, "user_id = ?")
		args = append(args, filter.UserID)
	}
	if filter.CompanyID != "" {
		conditions = append(conditions, "company_id = ?")
		args = append(args, filter.CompanyID)
	}
	if filter.CallerID != "" {
		conditions = append(conditions, "caller_id = ?")
		args = append(args, filter.CallerID)
	}
	if filter.CallerClass != "" {
		conditions = append(conditions, "caller_class = ?")
		args = append(args, filter.CallerClass)
	}
	if filter.Tool != "" {
		conditions = append(conditions, "tool = ?")
		args = append(args, filter.Tool)
	}
	if !filter.Since.IsZero() {
		conditions = append(conditions, "timestamp >= ?")
		args = append(args, filter.Since.UTC().Format(time.RFC3339Nano))
	}
	if !filter.Until.IsZero() {
		conditions = append(conditions, "timestamp <= ?")
		args = append(args, filter.Until.UTC().Format(time.RFC3339Nano))
	}
	if filter.Status != "" {
		conditions = append(conditions, "status = ?")
		args = append(args, filter.Status)
	}

	query := "SELECT trace_id, timestamp, user_id, company_id, caller_id, caller_name, caller_class, tool, tool_access, params, duration_ms, status, error, backend, is_composite, child_events, metadata, modifications FROM audit_events"
	if len(conditions) > 0 {
		query += " WHERE " + strings.Join(conditions, " AND ")
	}
	query += " ORDER BY timestamp DESC"

	limit := filter.Limit
	if limit <= 0 {
		limit = 100
	}
	query += fmt.Sprintf(" LIMIT %d", limit) //nolint:gosec // G202: limit is a validated integer, not user input

	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("audit sqlite: query: %w", err)
	}
	defer func() { _ = rows.Close() }()

	var entries []AuditEntry
	for rows.Next() {
		var e AuditEntry
		var paramsJSON, childJSON, metaJSON, modsJSON sql.NullString
		var errStr sql.NullString
		var isComposite int
		var ts string

		if err := rows.Scan(
			&e.TraceID, &ts, &e.UserID, &e.CompanyID,
			&e.CallerID, &e.CallerName, &e.CallerClass, &e.Tool, &e.ToolAccess,
			&paramsJSON, &e.DurationMs, &e.Status,
			&errStr, &e.Backend, &isComposite,
			&childJSON, &metaJSON, &modsJSON,
		); err != nil {
			return nil, fmt.Errorf("audit sqlite: scan: %w", err)
		}

		e.Timestamp, _ = time.Parse(time.RFC3339Nano, ts)
		e.IsComposite = isComposite != 0
		if errStr.Valid {
			e.Error = errStr.String
		}
		if paramsJSON.Valid && paramsJSON.String != "" {
			_ = json.Unmarshal([]byte(paramsJSON.String), &e.Params)
		}
		if childJSON.Valid && childJSON.String != "" {
			_ = json.Unmarshal([]byte(childJSON.String), &e.ChildEvents)
		}
		if metaJSON.Valid && metaJSON.String != "" {
			_ = json.Unmarshal([]byte(metaJSON.String), &e.Metadata)
		}
		if modsJSON.Valid && modsJSON.String != "" {
			_ = json.Unmarshal([]byte(modsJSON.String), &e.Modifications)
		}

		entries = append(entries, e)
	}
	return entries, rows.Err()
}

// Healthy checks whether the SQLite database is accessible.
func (s *SQLiteStore) Healthy(ctx context.Context) error {
	return s.db.PingContext(ctx)
}

func (s *SQLiteStore) cleanup(ctx context.Context) error {
	s.writing <- struct{}{}
	defer func() { <-s.writing }()
	cutoff := time.Now().AddDate(0, 0, -s.retentionDays).UTC().Format(time.RFC3339Nano)
	_, err := s.db.ExecContext(ctx, "DELETE FROM audit_events WHERE timestamp < ?", cutoff)
	if err != nil {
		return fmt.Errorf("audit sqlite: cleanup: %w", err)
	}
	return nil
}

// Close stops the background cleanup goroutine and closes the database.
func (s *SQLiteStore) Close() error {
	close(s.done)
	return s.db.Close()
}

func (s *SQLiteStore) cleanupLoop() {
	ticker := time.NewTicker(cleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case <-ticker.C:
			if err := s.cleanup(context.Background()); err != nil {
				slog.Warn("audit sqlite: periodic cleanup failed", "error", err)
			}
		}
	}
}

func nullableString(s string) sql.NullString {
	if s == "" {
		return sql.NullString{}
	}
	return sql.NullString{String: s, Valid: true}
}

func nullableBytes(b []byte) sql.NullString {
	if len(b) == 0 {
		return sql.NullString{}
	}
	return sql.NullString{String: string(b), Valid: true}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
