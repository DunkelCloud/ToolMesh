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
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func digests(n int) [][]byte {
	out := make([][]byte, n)
	for i := range out {
		sum := sha256.Sum256([]byte{byte(i), byte(i >> 8)})
		out[i] = sum[:]
	}
	return out
}

func TestMerkle_PathsLeadToRoot(t *testing.T) {
	for n := 1; n <= 33; n++ {
		leaves := digests(n)
		root, err := MerkleRoot(leaves)
		if err != nil {
			t.Fatal(err)
		}
		for i := range leaves {
			ops, err := MerklePath(leaves, i)
			if err != nil {
				t.Fatal(err)
			}
			msg := leaves[i]
			for _, op := range ops {
				if msg, err = op.Apply(msg); err != nil {
					t.Fatal(err)
				}
			}
			if !bytes.Equal(msg, root) {
				t.Fatalf("n=%d i=%d: path arrives at %x, root %x", n, i, msg, root)
			}
		}
	}
}

func TestMerkle_RFC6962(t *testing.T) {
	// One entry: the root is the entry hash, SHA-256(0x00 || digest), and
	// the path is the two operations that compute it.
	d := digests(1)
	root, _ := MerkleRoot(d)
	want := sha256.Sum256(append([]byte{0x00}, d[0]...))
	if !bytes.Equal(root, want[:]) {
		t.Errorf("one entry: root %x, want %x", root, want)
	}
	ops, _ := MerklePath(d, 0)
	if len(ops) != 2 || ops[0].String() != "prepend 00" || ops[1].String() != "sha256" {
		t.Errorf("one entry: path %v", ops)
	}
	// Three entries: ((0,1),2).
	d = digests(3)
	h := func(b ...[]byte) []byte {
		s := sha256.Sum256(bytes.Join(b, nil))
		return s[:]
	}
	l0, l1, l2 := h([]byte{0}, d[0]), h([]byte{0}, d[1]), h([]byte{0}, d[2])
	want3 := h([]byte{1}, h([]byte{1}, l0, l1), l2)
	if root, _ := MerkleRoot(d); !bytes.Equal(root, want3) {
		t.Errorf("three entries: root %x, want %x", root, want3)
	}
	// No entry can pass for a node: the root of two entries differs from
	// the root of the one entry that is their concatenation.
	two, _ := MerkleRoot(digests(2))
	one, _ := MerkleRoot([][]byte{append(append([]byte{}, l0...), h([]byte{0}, digests(2)[1])...)})
	if bytes.Equal(two, one) {
		t.Error("an entry passes for a node")
	}
	if hex.EncodeToString(two) == "" {
		t.Error("empty root")
	}
}

func TestMerkle_Refuses(t *testing.T) {
	if _, err := MerkleRoot(nil); err == nil {
		t.Error("root of no entries")
	}
	if _, err := MerklePath(nil, 0); err == nil {
		t.Error("path in no entries")
	}
	if _, err := MerklePath(digests(2), 2); err == nil {
		t.Error("path of an entry out of range")
	}
	if _, err := MerklePath(digests(2), -1); err == nil {
		t.Error("path of a negative index")
	}
}
