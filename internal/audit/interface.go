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

// Package audit provides a pluggable audit trail for tool executions.
package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// Modification targets emitted in PolicyModification.Target. The set is
// closed: policies may only mutate params (pre-execution) or response
// content (post-execution). Anything else is a bug in the gate evaluator.
const (
	// ModificationTargetParams marks a mutation of request parameters
	// performed by a pre-execution policy.
	ModificationTargetParams = "params"
	// ModificationTargetResponseContent marks a mutation of the response
	// content blocks performed by a post-execution policy.
	ModificationTargetResponseContent = "response.content"
)

// StatusAuthzDisabled is the status of the entry ToolMesh records at startup
// when authorization is disabled (TOOLMESH_AUTHZ_MODE=disabled). The entry is
// not a tool call: it marks from when on calls went unchecked.
const StatusAuthzDisabled = "authz_disabled"

// StatusConfigReloaded is the status of the entry ToolMesh records when it
// puts a changed users.yaml or apikeys.yaml in force while it runs. Like
// StatusAuthzDisabled it is not a tool call; the metadata name the file and
// what changed.
const StatusConfigReloaded = "config_reloaded"

// StatusConfigReloadRefused is the status of the entry ToolMesh records when
// it does not put a changed users.yaml or apikeys.yaml in force and keeps the
// one in force; the error says why.
const StatusConfigReloadRefused = "config_reload_refused"

// PolicyModification proves that a policy mutated the tool call. Recorded
// only when the bytes actually differ: a no-op policy run produces no
// PolicyModification.
//
// A change of the arguments is recorded with the arguments before and after
// it, shown as in the rest of the entry (see ShownParams).
//
// What a policy masks in a response must not reappear in the audit trail, so
// a change of the response is recorded with the sizes before and after it
// and the SHA-256 digest of the content after it, which shows whether a given
// text is the one that was passed on. There is no digest of the content
// before: a masked phone or card number could be found from it by trying.
// The content itself, as raw JSON, is recorded only on the operator's
// request (AUDIT_POLICY_SNAPSHOTS).
type PolicyModification struct {
	Policy      string          `json:"policy"`
	Phase       string          `json:"phase"`  // "pre" or "post"
	Target      string          `json:"target"` // ModificationTarget* constant
	BeforeBytes int             `json:"before_bytes,omitempty"`
	AfterBytes  int             `json:"after_bytes,omitempty"`
	AfterSHA256 string          `json:"after_sha256,omitempty"`
	Before      json.RawMessage `json:"before,omitempty"`
	After       json.RawMessage `json:"after,omitempty"`
}

// Recorded is the modification as an audit entry holds it; with snapshots
// set, a change of the response keeps the content before and after it.
func (m PolicyModification) Recorded(snapshots bool) PolicyModification {
	if m.Target == ModificationTargetParams {
		m.Before, m.After = shownRaw(m.Before), shownRaw(m.After)
		return m
	}
	sum := sha256.Sum256(m.After)
	m.BeforeBytes, m.AfterBytes, m.AfterSHA256 = len(m.Before), len(m.After), hex.EncodeToString(sum[:])
	if !snapshots {
		m.Before, m.After = nil, nil
	}
	return m
}

// shownRaw is ShownParams for arguments given as JSON. Arguments that cannot
// be read are left out.
func shownRaw(raw json.RawMessage) json.RawMessage {
	var params map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&params); err != nil {
		return nil
	}
	out, err := json.Marshal(ShownParams(params, EntryParams))
	if err != nil {
		return nil
	}
	return out
}

// AuditEntry represents a single tool execution record.
type AuditEntry struct {
	TraceID     string    `json:"trace_id"`
	Timestamp   time.Time `json:"timestamp"`
	UserID      string    `json:"user_id"`
	CompanyID   string    `json:"company_id"`
	CallerID    string    `json:"caller_id"`
	CallerName  string    `json:"caller_name,omitempty"`
	CallerClass string    `json:"caller_class"`
	Tool        string    `json:"tool"`
	// ToolAccess is the DADL-declared access classification of the tool
	// at execution time (e.g. "read", "write", "admin", "dangerous"). Empty
	// when the backend did not provide a value (typical for upstream MCP
	// servers). Recorded so operators can audit and aggregate by
	// classification without re-resolving the DADL after the fact.
	ToolAccess  string            `json:"tool_access,omitempty"`
	Params      map[string]any    `json:"params,omitempty"`
	DurationMs  int64             `json:"duration_ms"`
	Status      string            `json:"status"` // "success" | "error" | "denied" | StatusAuthzDisabled | StatusConfigReloaded | StatusConfigReloadRefused
	Error       string            `json:"error,omitempty"`
	Backend     string            `json:"backend"`
	IsComposite bool              `json:"is_composite,omitempty"`
	ChildEvents []AuditEntry      `json:"child_events,omitempty"`
	Metadata    map[string]string `json:"metadata,omitempty"`
	// Modifications lists policy-driven mutations of params or response
	// content. Populated only when at least one policy actually changed the
	// data; an unchanged tool call leaves this nil so audit consumers can
	// filter on existence.
	Modifications []PolicyModification `json:"modifications,omitempty"`
}

// AuditFilter defines query parameters for audit searches.
type AuditFilter struct {
	UserID      string
	CompanyID   string
	CallerID    string
	CallerClass string
	Tool        string
	Since       time.Time
	Until       time.Time
	Status      string
	Limit       int
}

// AuditStore persists audit entries for tool executions.
type AuditStore interface {
	// Record persists a single audit entry.
	Record(ctx context.Context, entry AuditEntry) error

	// Query returns audit entries matching the given filter.
	// Filter syntax is store-specific (SQL WHERE for sqlite, noop for log).
	Query(ctx context.Context, filter AuditFilter) ([]AuditEntry, error)

	// Healthy returns nil if the store is operational.
	Healthy(ctx context.Context) error
}

// ErrQueryNotSupported is returned by stores that do not support queries (e.g. log store).
var ErrQueryNotSupported = errors.New("audit: query not supported by this store")
