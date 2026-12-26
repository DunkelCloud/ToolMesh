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

package gate

import (
	"sync"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// Phase represents the evaluation phase in the gate pipeline.
type Phase string

const (
	// PhasePre runs before backend execution to validate input parameters.
	PhasePre Phase = "pre"
	// PhasePost runs after backend execution to filter/mask output.
	PhasePost Phase = "post"
)

// GateContext is the context passed to gate policies for evaluation.
type GateContext struct {
	User userctx.UserContext `json:"user"`
	Tool string              `json:"tool"`
	// ToolAccess is the DADL-declared access classification for the tool
	// (e.g. "read", "write", "admin", "dangerous", or any custom string).
	// Empty when the underlying backend does not provide a value, e.g. for
	// upstream MCP servers without an access tag. Exposed to policies as
	// ctx.toolAccess — see config/policies/examples/readonly_gate.js for
	// a reference policy that turns this into a read-only enforcement rule.
	ToolAccess string              `json:"toolAccess"`
	Params     map[string]any      `json:"params"`
	Phase      Phase               `json:"phase"`
	Response   *backend.ToolResult `json:"response"`
	// Kits names the kits the caller holds at the time of the call, whole
	// or in part. Exposed to policies as ctx.kits, always an array.
	Kits []string `json:"kits"`
	// KitCovered is set when a kit the caller holds covers the tool: an
	// approver granted the call. In the pre-execution phase only policies
	// that declare "// toolmesh: enforce-with-kit" then run; every other
	// policy yields to the kit and is skipped. The post-execution phase
	// runs every policy regardless. Exposed to policies as ctx.kitCovered.
	KitCovered bool `json:"kitCovered"`
	// Preflight is set when ToolMesh asks the policies whether a call would
	// pass without making it: for the verdicts of tell_me_my_rights, where
	// Params is empty, and to name the kits that would lift a refusal.
	// Nothing is executed or recorded, and changes to Params are discarded.
	// Exposed to policies as ctx.preflight.
	Preflight bool `json:"preflight"`
}

// RateLimiter tracks per-user request counts with a sliding window.
type RateLimiter struct {
	mu      sync.Mutex
	windows map[string][]time.Time
}

// NewRateLimiter creates a new RateLimiter.
func NewRateLimiter() *RateLimiter {
	return &RateLimiter{
		windows: make(map[string][]time.Time),
	}
}

// Check returns true if the user has exceeded the given limit per hour.
// This is a read-only check that does not record a request.
func (rl *RateLimiter) Check(userID string, limit int) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-time.Hour)

	// Prune expired entries
	entries := rl.windows[userID]
	pruned := entries[:0]
	for _, t := range entries {
		if t.After(cutoff) {
			pruned = append(pruned, t)
		}
	}
	rl.windows[userID] = pruned

	return len(pruned) > limit
}

// Record adds a request timestamp for the given user.
// Call this once per actual request, separate from Check to prevent
// policy scripts from inflating the counter by calling Check in a loop.
func (rl *RateLimiter) Record(userID string) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-time.Hour)
	// Drop what no check counts anymore: Check does so too, but only a
	// policy that limits calls ever asks it.
	window := rl.windows[userID]
	stale := 0
	for stale < len(window) && !window[stale].After(cutoff) {
		stale++
	}
	rl.windows[userID] = append(window[stale:], now)

	// Remove stale users to prevent unbounded memory growth
	if len(rl.windows) > 1000 {
		for uid, w := range rl.windows {
			if len(w) == 0 || w[len(w)-1].Before(cutoff) {
				delete(rl.windows, uid)
			}
		}
	}
}
