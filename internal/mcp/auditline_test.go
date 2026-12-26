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

package mcp

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
)

// TestLogStore_OneTraceID pins that the audit lines carry the ID of the call
// they are about, the one a script gets with an error, and not that of the
// HTTP request as well: a parser keeps one of two keys with the same name.
func TestLogStore_OneTraceID(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	defer slog.SetDefault(prev)
	slog.SetDefault(slog.New(NewContextHandler(slog.NewJSONHandler(&buf, nil))))
	entry := audit.AuditEntry{TraceID: "id-of-the-call", Modifications: []audit.PolicyModification{{Policy: "p.js"}}}
	if err := audit.NewLogStore().Record(WithTraceID(t.Context(), "id-of-the-request"), entry); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("%d lines:\n%s", len(lines), buf.String())
	}
	for _, line := range lines {
		if strings.Count(line, `"trace_id"`) != 1 || !strings.Contains(line, `"trace_id":"id-of-the-call"`) {
			t.Errorf("line %s", line)
		}
	}
}
