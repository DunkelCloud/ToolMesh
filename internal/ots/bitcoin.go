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

package ots

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

// BlockHeader is a serialized Bitcoin block header.
type BlockHeader [80]byte

// ParseBlockHeader reads a block header given as hex.
func ParseBlockHeader(s string) (BlockHeader, error) {
	var h BlockHeader
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != len(h) {
		return h, fmt.Errorf("ots: a block header is %d bytes of hex", len(h))
	}
	copy(h[:], b)
	return h, nil
}

// Hash returns the block hash as block explorers show it.
func (h BlockHeader) Hash() string {
	first := sha256.Sum256(h[:])
	second := sha256.Sum256(first[:])
	slices.Reverse(second[:])
	return hex.EncodeToString(second[:])
}

// MerkleRoot returns the merkle root as the header holds it, the form a
// Bitcoin attestation commits to.
func (h BlockHeader) MerkleRoot() []byte { return slices.Clone(h[36:68]) }

// Time returns the block time.
func (h BlockHeader) Time() time.Time {
	return time.Unix(int64(binary.LittleEndian.Uint32(h[68:72])), 0).UTC()
}

// HeaderSource gives the header of the Bitcoin block at a height.
type HeaderSource interface {
	HeaderAt(ctx context.Context, height uint64) (BlockHeader, error)
}

// Esplora gives block headers from an Esplora API, such as the ones of
// Blockstream or mempool.space. It trusts the server for the header at a
// height; the header must hash to the block hash the server names.
type Esplora struct {
	Base   string
	Client *Client
}

// HeaderAt returns the header of the block at height.
func (e Esplora) HeaderAt(ctx context.Context, height uint64) (BlockHeader, error) {
	base := strings.TrimRight(e.Base, "/")
	hash, err := e.get(ctx, base+"/block-height/"+strconv.FormatUint(height, 10))
	if err != nil {
		return BlockHeader{}, err
	}
	if b, err := hex.DecodeString(hash); err != nil || len(b) != sha256.Size {
		return BlockHeader{}, fmt.Errorf("ots: %s names no block hash for height %d", e.Base, height)
	}
	raw, err := e.get(ctx, base+"/block/"+hash+"/header")
	if err != nil {
		return BlockHeader{}, err
	}
	h, err := ParseBlockHeader(raw)
	if err != nil {
		return BlockHeader{}, err
	}
	if h.Hash() != strings.ToLower(hash) {
		return BlockHeader{}, fmt.Errorf("ots: the header from %s does not hash to block %s", e.Base, hash)
	}
	return h, nil
}

func (e Esplora) get(ctx context.Context, u string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, http.NoBody)
	if err != nil {
		return "", fmt.Errorf("ots: %w", err)
	}
	body, status, err := e.Client.do(req)
	if err != nil {
		return "", fmt.Errorf("ots: %s: %w", e.Base, err)
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("ots: %s: status %d", e.Base, status)
	}
	return strings.TrimSpace(string(body)), nil
}

// Report is what a proof attests.
type Report struct {
	// Pending are the calendars that promised to put the commitment into
	// Bitcoin and have not yet been asked again.
	Pending []string
	// Bitcoin are the Bitcoin blocks the proof arrives at.
	Bitcoin []BlockCheck
}

// BlockCheck is one Bitcoin attestation of a proof.
type BlockCheck struct {
	Height uint64
	// MerkleRoot is the message the proof arrives at: the merkle root the
	// block must have.
	MerkleRoot []byte
	// Checked is set when the block header was compared; then Err is nil
	// when the merkle roots match, and Time is the block time.
	Checked bool
	Err     error
	Time    time.Time
}

// Inspect collects the attestations of a proof without checking them.
func Inspect(t *Timestamp) Report {
	var r Report
	t.Walk(func(n *Timestamp) {
		for _, a := range n.Attestations {
			if uri, ok := a.PendingURI(); ok && !slices.Contains(r.Pending, uri) {
				r.Pending = append(r.Pending, uri)
			}
			if h, ok := a.BitcoinHeight(); ok {
				r.Bitcoin = append(r.Bitcoin, BlockCheck{Height: h, MerkleRoot: slices.Clone(n.Msg)})
			}
		}
	})
	return r
}

// MaxChecks is how many Bitcoin attestations of one proof Check compares
// with a block header; a proof from calendars has one per calendar.
const MaxChecks = 16

// Check compares the Bitcoin attestations with the header of their block,
// at most MaxChecks of them, and asks src once per height.
func (r *Report) Check(ctx context.Context, src HeaderSource) {
	type fetched struct {
		h   BlockHeader
		err error
	}
	cache := map[uint64]fetched{}
	for i := range r.Bitcoin {
		b := &r.Bitcoin[i]
		if i >= MaxChecks {
			b.Err = fmt.Errorf("ots: not checked; a proof is checked against at most %d blocks", MaxChecks)
			continue
		}
		f, ok := cache[b.Height]
		if !ok {
			f.h, f.err = src.HeaderAt(ctx, b.Height)
			cache[b.Height] = f
		}
		if f.err != nil {
			b.Err = f.err
			continue
		}
		b.Checked = true
		b.Time, b.Err = VerifyBitcoin(b.MerkleRoot, f.h)
	}
}

// Earliest returns the earliest block time among the attestations that
// checked out.
func (r Report) Earliest() (time.Time, bool) {
	var t time.Time
	for _, b := range r.Bitcoin {
		if b.Checked && b.Err == nil && (t.IsZero() || b.Time.Before(t)) {
			t = b.Time
		}
	}
	return t, !t.IsZero()
}

// VerifyBitcoin checks that msg, the message at a Bitcoin attestation, is
// the merkle root of the block, and returns the block time.
func VerifyBitcoin(msg []byte, h BlockHeader) (time.Time, error) {
	if len(msg) != sha256.Size {
		return time.Time{}, fmt.Errorf("ots: a Bitcoin attestation is at a message of %d bytes, not %d", len(msg), sha256.Size)
	}
	if !bytes.Equal(msg, h.MerkleRoot()) {
		return time.Time{}, fmt.Errorf("ots: the proof does not arrive at the merkle root of block %s", h.Hash())
	}
	return h.Time(), nil
}
