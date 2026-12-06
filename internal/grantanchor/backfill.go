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
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/grants"
)

// backfillPage is how many audit entries are read at a time, backfillPages
// how many pages at most.
const (
	backfillPage  = 500
	backfillPages = 1000
)

// What the audit entry of a signed approval holds (see grants.AuditApprove).
const (
	auditSuccess   = "success"
	mdApprovedWith = "approved_with"
	mdAddress      = "address"
	mdSignature    = "signature"
	mdStatement    = "statement"
)

// Backfill keeps the signed approvals in the audit trail that are not kept
// yet: those made before anchoring was on, or while the store could not be
// written. Each must still verify. Their anchor proves when they existed
// from the time they are anchored, not from when they were approved. It
// returns how many it kept.
func (a *Anchorer) Backfill(ctx context.Context) int {
	if a.audit == nil {
		return 0
	}
	kept, refused := 0, 0
	var until time.Time
	for range backfillPages {
		entries, err := a.audit.Query(ctx, audit.AuditFilter{Tool: grants.AuditApprove, Status: auditSuccess, Until: until, Limit: backfillPage})
		if errors.Is(err, audit.ErrQueryNotSupported) {
			a.logger.InfoContext(ctx, "anchoring: the audit store keeps no history to read; approvals made before anchoring was on are not anchored")
			return 0
		}
		if err != nil {
			a.logger.ErrorContext(ctx, "anchoring: cannot read the audit trail", "error", err)
			break
		}
		for _, e := range entries {
			md := e.Metadata
			if md[mdApprovedWith] != grants.ApprovedWithSignature {
				continue
			}
			rec := Record{ApprovedAt: e.Timestamp, From: FromAuditTrail, Address: md[mdAddress], Signature: md[mdSignature], Statement: md[mdStatement]}
			if err := rec.Verify(); err != nil {
				refused++
				a.logger.WarnContext(ctx, "anchoring: a signed approval in the audit trail does not verify; not anchored", "trace_id", e.TraceID, "error", err)
				continue
			}
			added, err := a.store.Add(ctx, rec, a.now())
			if err != nil {
				a.logger.ErrorContext(ctx, "anchoring: cannot keep an approval from the audit trail", "trace_id", e.TraceID, "error", err)
				continue
			}
			if added {
				kept++
			}
		}
		if len(entries) < backfillPage {
			break
		}
		// The next page ends at the oldest entry of this one; entries of
		// that same instant come again and are kept once.
		oldest := entries[len(entries)-1].Timestamp
		if !until.IsZero() && !oldest.Before(until) {
			break
		}
		until = oldest
	}
	if kept > 0 || refused > 0 {
		a.logger.InfoContext(ctx, "anchoring: signed approvals from the audit trail kept for anchoring", "kept", kept, "refused", refused)
	}
	return kept
}
