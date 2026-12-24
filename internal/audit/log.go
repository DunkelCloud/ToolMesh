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
	"errors"
	"fmt"
	"log/slog"
	"time"
)

func init() {
	Register(StoreLog, func(_ map[string]string) (AuditStore, error) {
		return NewLogStore(), nil
	})
}

// Names of the stores this package registers, and the configuration key
// of the data directory.
const (
	StoreLog      = "log"
	StoreSQLite   = "sqlite"
	ConfigDataDir = "data_dir"
)

// logKeyTool is the attribute of a log line that names the tool.
const logKeyTool = "tool"

// LogStore implements AuditStore by writing structured log entries to the
// handler of the default logger. It is the default store — zero
// dependencies, write-only. The lines have the level INFO and are written at
// every LOG_LEVEL: the level chooses what the program says about itself, not
// whether calls are recorded.
type LogStore struct{}

// NewLogStore creates a new LogStore.
func NewLogStore() *LogStore {
	return &LogStore{}
}

// Record writes an audit entry as structured log lines.
func (s *LogStore) Record(_ context.Context, entry AuditEntry) error {
	entry = entry.bounded()
	// Not the context of the request: the handler of ToolMesh adds the
	// trace ID of the request to a line, and the entry has its own.
	w := lineWriter{ctx: context.Background(), handler: slog.Default().Handler()}
	attrs := []any{
		"trace_id", entry.TraceID,
		"timestamp", entry.Timestamp,
		"user_id", entry.UserID,
		"company_id", entry.CompanyID,
		"caller_id", entry.CallerID,
		"caller_name", entry.CallerName,
		"caller_class", entry.CallerClass,
		logKeyTool, entry.Tool,
		"duration_ms", entry.DurationMs,
		"status", entry.Status,
		"backend", entry.Backend,
	}

	// Only emit tool_access when present so log lines stay clean for
	// upstream MCP backends that do not provide a classification.
	if entry.ToolAccess != "" {
		attrs = append(attrs, "tool_access", entry.ToolAccess)
	}

	if entry.Error != "" {
		attrs = append(attrs, "error", entry.Error)
	}
	if entry.IsComposite {
		attrs = append(attrs, "is_composite", true, "child_count", len(entry.ChildEvents))
	}
	// Metadata says what the fixed fields cannot: who approved a kit grant
	// and which, the kits a call held or a denial named, why authorization
	// was off. Its keys are few and its values short.
	if len(entry.Metadata) > 0 {
		attrs = append(attrs, "metadata", entry.Metadata)
	}

	w.write("audit", attrs...)

	// Log child events for composite tools.
	for _, child := range entry.ChildEvents {
		childAttrs := []any{
			"parent_trace_id", entry.TraceID,
			logKeyTool, child.Tool,
			"duration_ms", child.DurationMs,
			"status", child.Status,
		}
		if child.Error != "" {
			childAttrs = append(childAttrs, "error", child.Error)
		}
		w.write("audit.child", childAttrs...)
	}

	// Emit one dedicated audit.policy_modification line per recorded
	// modification. Done only when the policy actually changed the
	// data — an unchanged tool call produces zero modification events,
	// so the presence of "audit.policy_modification" in the log stream
	// is itself the proof that a mutation occurred.
	for _, mod := range entry.Modifications {
		modAttrs := []any{
			"trace_id", entry.TraceID,
			logKeyTool, entry.Tool,
			"user_id", entry.UserID,
			"caller_id", entry.CallerID,
			"policy", mod.Policy,
			"phase", mod.Phase,
			"target", mod.Target,
		}
		if mod.AfterSHA256 != "" {
			modAttrs = append(modAttrs, "before_bytes", mod.BeforeBytes, "after_bytes", mod.AfterBytes, "after_sha256", mod.AfterSHA256)
		}
		if len(mod.Before) > 0 || len(mod.After) > 0 {
			modAttrs = append(modAttrs, "before", string(mod.Before), "after", string(mod.After))
		}
		w.write("audit.policy_modification", modAttrs...)
	}

	return errors.Join(w.errs...)
}

// lineWriter hands log lines to a handler without asking it for the level.
type lineWriter struct {
	ctx     context.Context
	handler slog.Handler
	errs    []error
}

// write writes one line and keeps the error of a line that was not written.
func (w *lineWriter) write(msg string, attrs ...any) {
	rec := slog.NewRecord(time.Now(), slog.LevelInfo, msg, 0)
	rec.Add(attrs...)
	if err := w.handler.Handle(w.ctx, rec); err != nil {
		w.errs = append(w.errs, fmt.Errorf("audit log: write the line %q: %w", msg, err))
	}
}

// Query is not supported by the log store — it is write-only.
func (s *LogStore) Query(_ context.Context, _ AuditFilter) ([]AuditEntry, error) {
	return nil, ErrQueryNotSupported
}

// Healthy always returns nil for LogStore since slog is always available.
func (s *LogStore) Healthy(_ context.Context) error {
	return nil
}
