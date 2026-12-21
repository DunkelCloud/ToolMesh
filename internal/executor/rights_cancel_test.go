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

package executor

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/gate"
)

// cancelingEvaluator allows every call, records the tools it is asked
// about, and cancels a context at its n-th evaluation (never when n is 0).
type cancelingEvaluator struct {
	n      int
	cancel context.CancelFunc
	tools  []string
}

func (c *cancelingEvaluator) Name() string { return "canceling" }

func (c *cancelingEvaluator) Evaluate(gctx gate.GateContext) (*gate.EvalResult, error) {
	c.tools = append(c.tools, gctx.Tool)
	if len(c.tools) == c.n {
		c.cancel()
	}
	return &gate.EvalResult{Allowed: true}, nil
}

// TestAssessTools_StopsAskingPoliciesWhenContextEnds: the policies are
// asked about one tool after the other until the caller's context ends; a
// tool they were not asked about is denied without kits, never allowed or
// escalatable on the authorizer's word alone.
func TestAssessTools_StopsAskingPoliciesWhenContextEnds(t *testing.T) {
	dave := kitCaller(testUserDave, prodClassRestricted)
	tools := descriptors(testGraylogSearch, testGraylogDelete, testUnifiClients)

	t.Run("context stays", func(t *testing.T) {
		ev := &cancelingEvaluator{}
		exec, _ := newKitPipelineExecutor(t, gate.NewPipeline([]gate.Evaluator{ev}))
		rights := exec.AssessTools(context.Background(), dave, tools, true)
		want := []string{VerdictAllowed, VerdictAllowed, VerdictEscalatable}
		for i, r := range rights {
			if r.Verdict != want[i] {
				t.Errorf("%s = %+v, want %s", r.Tool, r, want[i])
			}
		}
		if !slices.Equal(rights[2].Kits, []string{testKitNetDiag}) {
			t.Errorf("%s kits = %v, want %s", testUnifiClients, rights[2].Kits, testKitNetDiag)
		}
		if len(ev.tools) != 3 {
			t.Errorf("policies asked about %v, want each tool once", ev.tools)
		}
	})

	t.Run("context ends while asking", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		ev := &cancelingEvaluator{n: 1, cancel: cancel}
		exec, _ := newKitPipelineExecutor(t, gate.NewPipeline([]gate.Evaluator{ev}))
		rights := exec.AssessTools(ctx, dave, tools, true)
		if r := rights[0]; r.Verdict != VerdictAllowed {
			t.Errorf("%s, asked before the end = %+v, want allowed", r.Tool, r)
		}
		for _, r := range rights[1:] {
			if r.Verdict != VerdictDenied || len(r.Kits) != 0 || r.PolicyRefusal != "" || r.Blocked {
				t.Errorf("%s, not asked = %+v, want denied without kits", r.Tool, r)
			}
		}
		if !slices.Equal(ev.tools, []string{testGraylogSearch}) {
			t.Errorf("policies asked about %v, want only %s", ev.tools, testGraylogSearch)
		}
	})

	// Without authorization no check fails with the context: only the gate
	// stands between an ended context and an answer of allowed.
	t.Run("context ended before, authorization disabled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		ev := &cancelingEvaluator{}
		exec := New(nil, nil, kitTestComposite(), gate.NewPipeline([]gate.Evaluator{ev}), &recordingAudit{}, time.Second, newTestLogger(), nil, nil)
		for _, r := range exec.AssessTools(ctx, dave, tools, true) {
			if r.Verdict != VerdictDenied || len(r.Kits) != 0 {
				t.Errorf("%s = %+v, want denied without kits", r.Tool, r)
			}
		}
		if len(ev.tools) != 0 {
			t.Errorf("policies asked about %v, want none", ev.tools)
		}
	})
}
