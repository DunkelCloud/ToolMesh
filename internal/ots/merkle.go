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
	"crypto/sha256"
	"errors"
)

// What is anchored is the root of a window: a merkle tree over the SHA-256
// digests of the entries made in a span of time. The tree follows RFC 6962
// (Certificate Transparency): an entry is hashed as SHA-256(0x00 || digest)
// and a node as SHA-256(0x01 || left || right), so that no entry can pass
// for a node. The path from an entry to the root is a list of OpenTimestamps
// operations, so that the detached proof of one entry runs from its digest
// through the tree into the proof of the root, and any client that follows
// operations checks it. A window of one entry is the entry's hash itself;
// its path is two operations.

var errNoLeaves = errors.New("ots: a window needs at least one entry")

// MerkleRoot returns the root of the tree over the entry digests.
func MerkleRoot(leaves [][]byte) ([]byte, error) {
	if len(leaves) == 0 {
		return nil, errNoLeaves
	}
	return mth(leaves), nil
}

// MerklePath returns the operations that lead from the digest leaves[i] to
// the root of the tree over leaves.
func MerklePath(leaves [][]byte, i int) ([]Op, error) {
	if len(leaves) == 0 {
		return nil, errNoLeaves
	}
	if i < 0 || i >= len(leaves) {
		return nil, errors.New("ots: entry index out of range")
	}
	return path(leaves, i), nil
}

func mth(leaves [][]byte) []byte {
	if len(leaves) == 1 {
		sum := sha256.Sum256(append([]byte{0x00}, leaves[0]...))
		return sum[:]
	}
	k := split(len(leaves))
	l, r := mth(leaves[:k]), mth(leaves[k:])
	b := make([]byte, 0, 1+len(l)+len(r))
	b = append(append(append(b, 0x01), l...), r...)
	sum := sha256.Sum256(b)
	return sum[:]
}

func path(leaves [][]byte, i int) []Op {
	if len(leaves) == 1 {
		return []Op{Prepend([]byte{0x00}), SHA256()}
	}
	k := split(len(leaves))
	if i < k {
		return append(path(leaves[:k], i), Append(mth(leaves[k:])), Prepend([]byte{0x01}), SHA256())
	}
	return append(path(leaves[k:], i-k), Prepend(append([]byte{0x01}, mth(leaves[:k])...)), SHA256())
}

// split returns the largest power of two smaller than n (n > 1).
func split(n int) int {
	k := 1
	for k*2 < n {
		k *= 2
	}
	return k
}
