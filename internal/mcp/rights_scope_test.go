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
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// countingEvaluator allows every call, records the tools it is asked about,
// and, when cancel is set, cancels a context at its first evaluation.
type countingEvaluator struct {
	cancel context.CancelFunc
	tools  []string
}

func (c *countingEvaluator) Name() string { return "counting" }

func (c *countingEvaluator) Evaluate(gctx gate.GateContext) (*gate.EvalResult, error) {
	c.tools = append(c.tools, gctx.Tool)
	if c.cancel != nil {
		c.cancel()
	}
	return &gate.EvalResult{Allowed: true}, nil
}

// TestTellMeMyRights_BackendAsksOnlyItsTools: backend:"…" asks the policies
// about the tools of that backend only, and answers as when every tool was
// assessed and the others were left out.
func TestTellMeMyRights_BackendAsksOnlyItsTools(t *testing.T) {
	ev := &countingEvaluator{}
	s := newKitSetupWithGate(t, nil, gate.NewPipeline([]gate.Evaluator{ev}))
	for _, user := range []string{testKitUserOwner, testKitUserBob} {
		ev.tools = nil
		a := askRights(t, s.handler, user, map[string]any{argNameBackend: testBackendGraylog})
		for _, tool := range ev.tools {
			if !strings.HasPrefix(tool, testBackendGraylog+"_") {
				t.Errorf("%s: policies asked about %s, a tool of another backend", user, tool)
			}
		}

		// The answer of assessing every tool and leaving out the others.
		ctx := kitCaller(user)
		all, err := s.handler.backend.ListTools(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var want []rightsTool
		for _, r := range s.exec.AssessTools(ctx, userctx.FromContext(ctx), s.handler.sandboxTools(all), true) {
			if r.Backend == testBackendGraylog && visible(r) {
				want = append(want, toRightsTool(sanitizeName(r.Tool), r))
			}
		}
		if len(want) == 0 || !slices.EqualFunc(a.Tools, want, func(x, y rightsTool) bool {
			return x.Tool == y.Tool && x.Verdict == y.Verdict && x.Reason == y.Reason && slices.Equal(x.Kits, y.Kits)
		}) {
			t.Errorf("%s: answer = %+v, want %+v", user, a.Tools, want)
		}
	}
}

// TestTellMeMyRights_ContextEndsNoAnswer: when the caller's context ends
// while the policies are asked, the policies stop and the call fails, and
// the audit records the failure; an incomplete answer is never given.
func TestTellMeMyRights_ContextEndsNoAnswer(t *testing.T) {
	ev := &countingEvaluator{}
	s := newKitSetupWithGate(t, nil, gate.NewPipeline([]gate.Evaluator{ev}))
	ctx, cancel := context.WithCancel(kitCaller(testKitUserOwner))
	defer cancel()
	ev.cancel = cancel
	res, err := s.handler.HandleToolCall(ctx, toolTellMeMyRights, map[string]any{})
	if err != nil {
		t.Fatalf("HandleToolCall: %v", err)
	}
	if !res.IsError || !strings.Contains(resultText(t, res), context.Canceled.Error()) {
		t.Errorf("result = %q (error %v), want a failure naming %q", resultText(t, res), res.IsError, context.Canceled)
	}
	if len(ev.tools) != 1 {
		t.Errorf("policies asked about %v, want one tool before they stop", ev.tools)
	}
	if n := len(s.audit.entries); n == 0 || s.audit.entries[n-1].Status != outcomeError {
		t.Errorf("audit = %+v, want the call recorded as failed", s.audit.entries)
	}
}

// ctxAudit is an audit store that, like the SQLite store, refuses to write
// with a context that has ended.
type ctxAudit struct {
	rightsAudit
}

func (a *ctxAudit) Record(ctx context.Context, e audit.AuditEntry) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return a.rightsAudit.Record(ctx, e)
}

// newWebHandler builds a handler without authorization on the backends web
// (tool fetch) and web_search (tool pages), whose tool web_search_pages a
// split at the first underscore would give to web.
func newWebHandler(ev gate.Evaluator, store audit.AuditStore) *Handler {
	composite := backend.NewCompositeBackend(map[string]backend.ToolBackend{
		"web":        &kitTestBackend{access: map[string]string{"fetch": testAccessRead}},
		"web_search": &kitTestBackend{access: map[string]string{"pages": testAccessRead}},
	})
	exec := executor.New(nil, nil, composite, gate.NewPipeline([]gate.Evaluator{ev}), store, 5*time.Second, newQuietMCPLogger(), nil, nil)
	return NewHandler(exec, composite, nil, "", nil, newQuietMCPLogger(), false)
}

// TestTellMeMyRights_BackendFollowsRouting: backend:"…" takes the tools a
// call is routed to, not those whose name starts with the backend's.
func TestTellMeMyRights_BackendFollowsRouting(t *testing.T) {
	for backendName, want := range map[string]string{"web": "web_fetch", "web_search": "web_search_pages"} {
		ev := &countingEvaluator{}
		a := askRights(t, newWebHandler(ev, &rightsAudit{}), testKitUserOwner, map[string]any{argNameBackend: backendName})
		if len(a.Tools) != 1 || a.Tools[0].Tool != want || a.Tools[0].Verdict != executor.VerdictAllowed {
			t.Errorf("backend %s = %+v, want only %s, allowed", backendName, a.Tools, want)
		}
		if !slices.Equal(ev.tools, []string{want}) {
			t.Errorf("backend %s: policies asked about %v, want only %s", backendName, ev.tools, want)
		}
	}
}

// TestTellMeMyRights_ContextEndsStillAudited: a query whose caller gave up
// is recorded by a store that refuses an ended context, too.
func TestTellMeMyRights_ContextEndsStillAudited(t *testing.T) {
	ev := &countingEvaluator{}
	store := &ctxAudit{}
	h := newWebHandler(ev, store)
	ctx, cancel := context.WithCancel(kitCaller(testKitUserOwner))
	defer cancel()
	ev.cancel = cancel
	res, err := h.HandleToolCall(ctx, toolTellMeMyRights, map[string]any{})
	if err != nil || !res.IsError {
		t.Fatalf("result = %+v, %v; want a failure", res, err)
	}
	if n := len(store.entries); n != 1 || store.entries[0].Status != outcomeError || !strings.Contains(store.entries[0].Error, context.Canceled.Error()) {
		t.Errorf("audit = %+v, want the call recorded as failed", store.entries)
	}
}
