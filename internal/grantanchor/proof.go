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
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"

	"github.com/DunkelCloud/ToolMesh/internal/ots"
)

// Proof is the evidence of one signed approval: the record and the
// OpenTimestamps proof file that runs from its digest into Bitcoin, as far
// as the calendars have given it.
type Proof struct {
	Entry  Entry
	Window Window
	// OTS is the detached proof file of the record; nil while no calendar
	// has taken the record's window.
	OTS []byte
	// Report lists the calendars still pending and the Bitcoin blocks
	// reached, unchecked.
	Report ots.Report
}

// ProofFor returns the evidence of the request's signed approval.
func (s *Store) ProofFor(ctx context.Context, grantID string) (Proof, error) {
	e, err := s.EntryFor(ctx, grantID)
	if err != nil {
		return Proof{}, err
	}
	p := Proof{Entry: e}
	if e.WindowID == 0 {
		return p, nil
	}
	if p.Window, err = s.Window(ctx, e.WindowID); err != nil {
		return Proof{}, err
	}
	if len(p.Window.Proof) == 0 {
		return p, nil
	}
	leaves, err := s.Leaves(ctx, e.WindowID)
	if err != nil {
		return Proof{}, err
	}
	if e.Position >= len(leaves) || !bytes.Equal(leaves[e.Position], e.Digest) {
		return Proof{}, fmt.Errorf("grantanchor: window %d does not hold the record of request %s at its place", e.WindowID, grantID)
	}
	path, err := ots.MerklePath(leaves, e.Position)
	if err != nil {
		return Proof{}, err
	}
	root, err := ots.Parse(p.Window.Proof, p.Window.Root)
	if err != nil {
		return Proof{}, fmt.Errorf("grantanchor: proof of window %d: %w", e.WindowID, err)
	}
	t, err := ots.Chain(e.Digest, path, root)
	if err != nil {
		return Proof{}, fmt.Errorf("grantanchor: record of request %s: %w", grantID, err)
	}
	f, err := ots.NewFile(e.Record, t)
	if err != nil {
		return Proof{}, err
	}
	if p.OTS, err = f.Bytes(); err != nil {
		return Proof{}, err
	}
	p.Report = ots.Inspect(t)
	return p, nil
}

// Verification is what a record and its proof file show.
type Verification struct {
	Record Record
	Report ots.Report
}

// Verify checks a record and its proof file: the record must be a signed
// ToolMesh approval whose signature holds, and the proof must start at the
// record's digest. With a header source it also checks every Bitcoin block
// the proof reaches; without one the blocks stay unchecked.
func Verify(ctx context.Context, record, proof []byte, src ots.HeaderSource) (Verification, error) {
	rec, err := ParseRecord(record)
	if err != nil {
		return Verification{}, err
	}
	if err := rec.Verify(); err != nil {
		return Verification{Record: rec}, err
	}
	f, err := ots.ReadFile(proof)
	if err != nil {
		return Verification{Record: rec}, err
	}
	sum := sha256.Sum256(record)
	if !bytes.Equal(f.Digest(), sum[:]) {
		return Verification{Record: rec}, fmt.Errorf("grantanchor: the proof is for another file (digest %x, the record has %x)", f.Digest(), sum)
	}
	v := Verification{Record: rec, Report: ots.Inspect(f.Timestamp)}
	if src != nil {
		v.Report.Check(ctx, src)
	}
	return v, nil
}
