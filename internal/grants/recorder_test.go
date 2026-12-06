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

package grants

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/bip322"
)

// fakeRecorder keeps what it is given, and the state of the context at the
// call, and fails when told to.
type fakeRecorder struct {
	mu        sync.Mutex
	got       []RecordedApproval
	ctxErrs   []error
	deadlines []time.Duration
	err       error
}

func (r *fakeRecorder) RecordApproval(ctx context.Context, a RecordedApproval) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, a)
	r.ctxErrs = append(r.ctxErrs, ctx.Err())
	var left time.Duration
	if d, ok := ctx.Deadline(); ok {
		left = time.Until(d)
	}
	r.deadlines = append(r.deadlines, left)
	return r.err
}

func TestApproveSigned_Recorder(t *testing.T) {
	env := newSigningEnv(t)
	rec := &fakeRecorder{}
	env.svc.recorder = rec

	// A refused signature is not kept.
	res := env.request(t, testKitNetDiag, "")
	if _, _, err := env.signed(t, res.Grant.ID, testOtherKey, Approval{TTL: time.Hour}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("wrong key: %v", err)
	}
	if len(rec.got) != 0 {
		t.Fatalf("a refused approval was kept: %+v", rec.got)
	}

	// A signed approval is kept as it was signed, even when the caller's
	// context ends right after.
	ctx, cancel := context.WithCancel(context.Background())
	st, err := env.svc.Statement(ctx, res.Grant.ID, testSigner, Approval{TTL: time.Hour}, testAudience)
	if err != nil {
		t.Fatal(err)
	}
	sig := env.js.sign(testSignerKey, st.Text)
	g, err := env.svc.ApproveSigned(ctx, res.Grant.ID, SignedApproval{Approver: testSigner, Approval: Approval{TTL: time.Hour}, Audience: testAudience, Signature: " " + sig + "\n"})
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.got) != 1 {
		t.Fatalf("kept %d approvals, want 1", len(rec.got))
	}
	got := rec.got[0]
	if got.Statement != st.Text || got.Signature != sig || !got.ApprovedAt.Equal(g.ApprovedAt) || got.ApprovedAt.IsZero() {
		t.Errorf("kept %+v", got)
	}
	addr, err := bip322.ParseAddress(got.Address)
	if err != nil {
		t.Fatal(err)
	}
	if err := bip322.Verify(addr, []byte(got.Statement), got.Signature); err != nil {
		t.Errorf("the kept approval does not verify: %v", err)
	}
	if rec.ctxErrs[0] != nil {
		t.Errorf("the recorder got an ended context: %v", rec.ctxErrs[0])
	}
	// Keeping the approval cannot hold up the answer for long.
	if d := rec.deadlines[0]; d <= 0 || d > recordTimeout {
		t.Errorf("the recorder's deadline is %v away, want at most %v", d, recordTimeout)
	}

	// A recorder that fails does not undo the approval.
	rec.err = errors.New("disk full")
	res = env.request(t, testKitAdmin, "")
	g, _, err = env.signed(t, res.Grant.ID, testSignerKey, Approval{TTL: 10 * time.Minute})
	if err != nil || g.State != StateActive {
		t.Fatalf("approval with a failing recorder: %+v, %v", g, err)
	}

	// Approvals with an approver key carry no signature and are not kept.
	n := len(rec.got)
	res = env.request(t, testKitNetDiag, "")
	if _, err := env.svc.Approve(context.Background(), testApprover, res.Grant.ID, time.Hour); err != nil {
		t.Fatal(err)
	}
	if len(rec.got) != n {
		t.Error("an approval by key was kept")
	}
}
