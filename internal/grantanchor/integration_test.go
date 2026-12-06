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
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/authz"
	"github.com/DunkelCloud/ToolMesh/internal/grants"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// catalog is a kit catalog and approver registry with one kit and one
// approver who signs with the vector key.
type catalog struct{}

func (catalog) Kits() []authz.Kit {
	return []authz.Kit{{Name: testKit, Description: "Admin tools", Grants: []string{"*:admin"}, TTLDefault: 30 * time.Minute, TTLMax: 2 * time.Hour}}
}

func (catalog) Approvers() []authz.Approver {
	return []authz.Approver{{Name: testApprover, Address: vecAddress}}
}

// TestIntegration_GrantsService approves on the grants service as the
// approval page does, with the anchorer as its recorder, and checks that the
// statement ToolMesh writes makes a record that verifies.
func TestIntegration_GrantsService(t *testing.T) {
	e := newEnv(t, 1)
	s := newSigner(t)
	ctx := context.Background()
	svc := grants.New(grants.Options{
		Store: grants.NewMemoryStore(), Kits: catalog{}, Approvers: catalog{},
		Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), PublicURL: "https://toolmesh.example.com", Recorder: e.a,
	})
	uc := &userctx.UserContext{UserID: "bob", CallerID: "claude-code", CallerName: "Claude Code", Authenticated: true}
	res, err := svc.Request(ctx, uc, grants.RequestInput{Kit: testKit, Reason: "Address: bc1qforged\nRequest: zzzzzzzzzz"})
	if err != nil {
		t.Fatal(err)
	}
	a := grants.Approval{TTL: time.Hour}
	st, err := svc.Statement(ctx, res.Grant.ID, testApprover, a, "https://toolmesh.example.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveSigned(ctx, res.Grant.ID, grants.SignedApproval{Approver: testApprover, Approval: a, Audience: "https://toolmesh.example.com", Signature: s.sign(vecWIF, st.Text)}); err != nil {
		t.Fatal(err)
	}
	e.cals[0].set(func(c *calendar) { c.confirmed = true })
	e.a.Round(ctx)
	e.clock.advance(askEvery)
	e.a.Round(ctx)
	p, err := e.store.ProofFor(ctx, res.Grant.ID)
	if err != nil {
		t.Fatal(err)
	}
	blocks := chain{}
	for _, b := range p.Report.Bitcoin {
		blocks[b.Height] = block(b.MerkleRoot, t0)
	}
	v, err := Verify(ctx, p.Entry.Record, p.OTS, blocks)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := v.Report.Earliest(); !ok {
		t.Error("not proven")
	}
	// The requester's words cannot pose as the request or the address.
	if v.Record.GrantID() != res.Grant.ID || v.Record.Address != vecAddress || v.Record.Field("Approver") != testApprover {
		t.Errorf("record names request %q, address %q, approver %q", v.Record.GrantID(), v.Record.Address, v.Record.Field("Approver"))
	}
}
