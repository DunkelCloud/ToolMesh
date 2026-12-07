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
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
)

// Example proofs of the reference client (opentimestamps-client, examples/),
// with the files they are for.
const (
	// "Hello World!\n", anchored in Bitcoin block 358391 in 2015 by way of
	// a RIPEMD-160 operation, which this package refuses.
	vecHelloOTS = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294010803ba204e50d126e4674c005e04d82e84c21366780af1f43bd54a37816b6ab34003f1c8010100000001e482f9d32ecc3ba657b69d898010857b54457a90497982ff56f97c4ec58e6f98010000006b483045022100b253add1d1cf90844338a475a04ff13fc9e7bd242b07762dea07f5608b2de367022000b268ca9c3342b3769cdd062891317cdcef87aac310b6855e9d93898ebbe8ec0121020d8e4d107d2b339b0050efdd4b4a09245aa056048f125396374ea6a2ab0709c6ffffffff026533e605000000001976a9140bf057d40fbba6744862515f5b55a2310de5772f88aca0860100000000001976a914f00688ac000000000808f120a987f716c533913c314c78e35d35884cac943fa42cac49d2b2c69f4003f85f880808f120dec55b3487e1e3f722a49b55a7783215862785f4a3acb392846019f71dc64a9d0808f120b2ca18f485e080478e025dab3d464b416c0e1ecb6629c9aefce8c8214d0424320808f02011b0e90661196ff4b0813c3eda141bab5e91604837bdf7a0c9df37db0e3a11980808f020c34bc1a4a1093ffd148c016b1e664742914e939efabe4d3d356515914b26d9e20808f020c3e6e7c38c69f6af24c2be34ebac48257ede61ec0a21b9535e4443277be306460808f1200798bf8606e00024e5d5d54bf0c960f629dfb9dad69157455b6f2652c0e8de810808f0203f9ada6d60baa244006bb0aad51448ad2fafb9d4b6487a0999cff26b91f0f5360808f120c703019e959a8dd3faef7489bb328ba485574758e7091f01464eb65872c975c80808f020cbfefff513ff84b915e3fed6f9d799676630f8364ea2a6c7557fad94a5b5d7880808f1200be23709859913babd4460bbddf8ed213e7c8773a4b1face30f8acfdf093b7050808000588960d73d7190103f7ef15"

	// A document of 2025 anchored in Bitcoin block 912095, by SHA-256 only
	// (gdp2q25-2nd.pdf.ots; the document itself is not needed here).
	vecGDPOTS    = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108c70972a12908b73c2407d9cc6842ba2a02203a690f3090cd29f30c45f0cfd93df163020000000235313bd4981d66791a3c5b95fb6bf143f44dfe1f1ccc3bd84ba92fe737603f160000000000fdffffff37a768130a5606a66b1c097cd62254cc125983e2daa1401bc991f683689e45aa0000000000fdffffff020000000000000000226a20f023d25a0000000000001600144397729a7c13aa93436efb892c318c3b6f0716bcddea0d000808f020cf3c3c388af663193dff233c343c631b553ed110844d09dcb5edfd227eb59ec30808f020ebc6f0710c90510b986ac8c60792f5e1cc5db0094739b7108733bebf6d4ab1b00808f020b525e690ce5dadcc52281df4ab9e6dc1cb96b2a17ad05c13b3674d0ddaa783740808f0205b552b0e85fa0c49446a6fb5ffac97573d76f074683b71bb03de754b5aa2a62b0808f1204b69c51e5fcde3d3505e74118a08df5f7ffeafd62f645f61f102a482e8a8c96a0808f1205f8d4aa339cc64f53c55f423256e3684db22286404e5cd7d0ce5c4ab7e3b41550808f020bdf6edd41ded014d47e3d6f54a6e5e7c984dff5c233de06d230070ceeb3ec9830808f120e5daa667dadad1197fadcc772d99b0b3610eacb13ab3421bd8d8bfd624eea0a40808f120f9f1559cdff0a03e857987024158305b4bddc19cbcaade76ade22400540fcd570808f020c905a8eaadcecdcbac36d17377f89abdd2f80ab739839a5e4c087cf6bee20faa0808f02085ddd3180d8dc34c26b5f7a47915e4fcbc22af82c02da37308fffc9e2fcfc8e60808f020b83aceee59189f210df3c553a8a584467728e0ae8b0b2a61be3803b88b6f32640808000588960d73d7190103dfd537"
	vecGDPDigest = "c70972a12908b73c2407d9cc6842ba2a02203a690f3090cd29f30c45f0cfd93d"
	// The header of block 912095, as Blockstream and mempool.space give it.
	vecGDPBlock  = "0040072027d5ece5d7440d91fcad537678e1400b1f58778e5c3100000000000000000000ae390025e12b85acb0cf0472c8e42ad40f78a9c6c1d832198e982941993161936e55b068912b0217d32176de"
	vecGDPHash   = "000000000000000000007f0753c6209263c7072e51b725e89e75a0c708b90345"
	vecGDPHeight = 912095

	// A proof pending at one calendar.
	vecIncompleteFile = "5468652074696d657374616d70206f6e20746869732066696c6520697320696e636f6d706c6574652c20616e642063616e2062652075706772616465642e0a"
	vecIncompleteOTS  = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294010805c4f616a8e5310d19d938cfd769864d7f4ccdc2ca8b479b10af83564b097af9f010e754bf93806a7ebaa680ef7bd0114bf408f010b573e8850cfd9e63d1f043fbb6fc250e08f10457cfa5c4f0086fb1ac8d4e4eb0e70083dfe30d2ef90c8e2e2d68747470733a2f2f616c6963652e6274632e63616c656e6461722e6f70656e74696d657374616d70732e6f7267"

	// A proof pending at two calendars: the tree forks.
	vecTwoFile = "546869732066696c652068617320616e2028696e636f6d706c657465292074696d657374616d7020776974682074776f20646966666572656e742063616c656e646172732e0a"
	vecTwoOTS  = "004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e892940108efaa174f68e59705757460f4f7d204bd2b535cfd194d9d945418732129404ddbf010839037eef449dec6dac322ca97347c4508fff0106b4023b6edd3a0eeeb09e5d718723b9e08f10457d46515f008eadd66b1688d55740083dfe30d2ef90c8e2e2d68747470733a2f2f616c6963652e6274632e63616c656e6461722e6f70656e74696d657374616d70732e6f7267f010a3ad701ef9f10535a84968b5a99d858008f10457d46516f008647b90ea1b270a970083dfe30d2ef90c8e2c2b68747470733a2f2f626f622e6274632e63616c656e6461722e6f70656e74696d657374616d70732e6f7267"
)

const (
	alice = "https://alice.btc.calendar.opentimestamps.org"
	bob   = "https://bob.btc.calendar.opentimestamps.org"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// headers is a header source from a fixed list.
type headers map[uint64]BlockHeader

func (h headers) HeaderAt(_ context.Context, height uint64) (BlockHeader, error) {
	if hdr, ok := h[height]; ok {
		return hdr, nil
	}
	return BlockHeader{}, fmt.Errorf("no header for block %d", height)
}

func TestReadFile_Vectors(t *testing.T) {
	cases := []struct {
		name, file, proof string
		pending           []string
		bitcoin           []uint64
	}{
		{"incomplete", vecIncompleteFile, vecIncompleteOTS, []string{alice}, nil},
		{"two calendars", vecTwoFile, vecTwoOTS, []string{alice, bob}, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			raw := mustHex(t, c.proof)
			f, err := ReadFile(raw)
			if err != nil {
				t.Fatal(err)
			}
			sum := sha256.Sum256(mustHex(t, c.file))
			if !bytes.Equal(f.Digest(), sum[:]) {
				t.Fatalf("digest %x, want %x", f.Digest(), sum)
			}
			r := Inspect(f.Timestamp)
			if fmt.Sprint(r.Pending) != fmt.Sprint(c.pending) {
				t.Errorf("pending %v, want %v", r.Pending, c.pending)
			}
			var heights []uint64
			for _, b := range r.Bitcoin {
				heights = append(heights, b.Height)
			}
			if fmt.Sprint(heights) != fmt.Sprint(c.bitcoin) {
				t.Errorf("bitcoin %v, want %v", heights, c.bitcoin)
			}
			// The file is written back byte for byte as the reference
			// client wrote it.
			out, err := f.Bytes()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(out, raw) {
				t.Errorf("written back:\n%x\nwant\n%x", out, raw)
			}
		})
	}
}

func TestCheck_Anchored(t *testing.T) {
	raw := mustHex(t, vecGDPOTS)
	f, err := ReadFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(f.Digest()) != vecGDPDigest {
		t.Fatalf("digest %x", f.Digest())
	}
	if out, err := f.Bytes(); err != nil || !bytes.Equal(out, raw) {
		t.Fatalf("written back: %v\n%x", err, out)
	}
	hdr, err := ParseBlockHeader(vecGDPBlock)
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Hash() != vecGDPHash {
		t.Fatalf("header hash %s, want %s", hdr.Hash(), vecGDPHash)
	}
	r := Inspect(f.Timestamp)
	if len(r.Pending) != 0 {
		t.Errorf("pending %v", r.Pending)
	}
	r.Check(context.Background(), headers{vecGDPHeight: hdr})
	if len(r.Bitcoin) != 1 || r.Bitcoin[0].Height != vecGDPHeight || !r.Bitcoin[0].Checked || r.Bitcoin[0].Err != nil {
		t.Fatalf("check = %+v", r.Bitcoin)
	}
	when, ok := r.Earliest()
	if !ok || !when.Equal(hdr.Time()) || when.Year() != 2025 {
		t.Errorf("earliest = %v, %v; block time %v", when, ok, hdr.Time())
	}

	// Another block's header does not match.
	other := hdr
	other[40] ^= 1
	r = Inspect(f.Timestamp)
	r.Check(context.Background(), headers{vecGDPHeight: other})
	if r.Bitcoin[0].Err == nil {
		t.Error("a header with another merkle root was accepted")
	}
	if _, ok := r.Earliest(); ok {
		t.Error("Earliest reports a time for a failed check")
	}
	// A header that cannot be had leaves the attestation unchecked.
	r = Inspect(f.Timestamp)
	r.Check(context.Background(), headers{})
	if r.Bitcoin[0].Checked || r.Bitcoin[0].Err == nil {
		t.Errorf("missing header: %+v", r.Bitcoin[0])
	}
}

// countingHeaders counts the lookups and has no block.
type countingHeaders struct{ n int }

func (c *countingHeaders) HeaderAt(context.Context, uint64) (BlockHeader, error) {
	c.n++
	return BlockHeader{}, errors.New("no block")
}

// A crafted proof with many Bitcoin attestations costs at most MaxChecks
// lookups, and one per height.
func TestCheck_Limits(t *testing.T) {
	root := New(make([]byte, 32))
	n, _ := root.Then(SHA256())
	for i := range 40 {
		n.Attest(BitcoinAttestation(uint64(1000 + i%3))) //nolint:gosec // G115: small test numbers
	}
	for i := range 40 {
		m, _ := n.Then(Append([]byte{byte(i)}))
		m.Attest(BitcoinAttestation(2000))
	}
	r := Inspect(root)
	src := &countingHeaders{}
	r.Check(context.Background(), src)
	if src.n > 4 {
		t.Errorf("%d lookups for 4 heights", src.n)
	}
	unchecked := 0
	for _, b := range r.Bitcoin {
		if b.Checked {
			t.Error("a block without header checked")
		}
		if b.Err != nil && strings.Contains(b.Err.Error(), "at most") {
			unchecked++
		}
	}
	if unchecked != len(r.Bitcoin)-MaxChecks {
		t.Errorf("%d of %d past the limit, want %d", unchecked, len(r.Bitcoin), len(r.Bitcoin)-MaxChecks)
	}
}

func TestReadFile_Refuses(t *testing.T) {
	good := mustHex(t, vecIncompleteOTS)
	magic := len(fileMagic)
	cases := map[string][]byte{
		"empty":            {},
		"no magic":         good[1:],
		"version 2":        replaceAt(good, magic, 0x02),
		"sha1 digest":      replaceAt(good, magic+1, 0x02),
		"truncated":        good[:len(good)-3],
		"trailing garbage": append(append([]byte{}, good...), 0x00),
		"too large":        bytes.Repeat([]byte{0}, MaxFileSize+1),
	}
	// A real proof whose path runs through RIPEMD-160.
	cases["ripemd160 path"] = mustHex(t, vecHelloOTS)
	// An operation other than SHA-256, append and prepend (ripemd160).
	body := magic + 2 + 32
	cases["ripemd160 op"] = append(append(append([]byte{}, good[:body]...), 0x03), good[body:]...)
	// A pending attestation whose URI has a character the format forbids.
	cases["bad uri"] = bytes.Replace(good, []byte("alice."), []byte("alice?"), 1)
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := ReadFile(data); !errors.Is(err, ErrFormat) {
				t.Errorf("err = %v, want ErrFormat", err)
			}
		})
	}
}

func replaceAt(b []byte, i int, v byte) []byte {
	out := append([]byte{}, b...)
	out[i] = v
	return out
}

func TestParse_Limits(t *testing.T) {
	msg := make([]byte, 32)
	// Deeper than the limit: sha256 256 times, then an attestation.
	deep := bytes.Repeat([]byte{tagSHA256}, maxDepth)
	deep = append(deep, tagAttestation)
	deep = BitcoinAttestation(1).write(deep)
	if _, err := Parse(deep, msg); !errors.Is(err, ErrFormat) {
		t.Errorf("deep proof: err = %v", err)
	}
	// One level less is fine.
	ok := append(bytes.Repeat([]byte{tagSHA256}, maxDepth-1), tagAttestation)
	ok = BitcoinAttestation(1).write(ok)
	if _, err := Parse(ok, msg); err != nil {
		t.Errorf("proof at the limit: %v", err)
	}
	// A result longer than MaxMsgLength.
	long := Append(bytes.Repeat([]byte{1}, MaxMsgLength)).write(nil)
	long = append(long, tagAttestation)
	long = BitcoinAttestation(1).write(long)
	if _, err := Parse(long, msg); !errors.Is(err, ErrFormat) {
		t.Errorf("long result: err = %v", err)
	}
	// An empty argument.
	empty := []byte{tagAppend, 0x00, tagAttestation}
	empty = BitcoinAttestation(1).write(empty)
	if _, err := Parse(empty, msg); !errors.Is(err, ErrFormat) {
		t.Errorf("empty argument: err = %v", err)
	}
	// The same operation twice at one node.
	twice := []byte{tagFork, tagSHA256, tagAttestation}
	twice = BitcoinAttestation(1).write(twice)
	twice = append(twice, tagSHA256, tagAttestation)
	twice = BitcoinAttestation(2).write(twice)
	if _, err := Parse(twice, msg); !errors.Is(err, ErrFormat) {
		t.Errorf("repeated op: err = %v", err)
	}
	// A varuint longer than 9 bytes.
	if _, err := (&reader{b: bytes.Repeat([]byte{0xff}, 10)}).varuint(); !errors.Is(err, ErrFormat) {
		t.Errorf("long varuint: err = %v", err)
	}
	// A height above 2^32-1.
	high := append([]byte{tagAttestation}, BitcoinAttestation(1<<32).write(nil)...)
	if _, err := Parse(high, msg); !errors.Is(err, ErrFormat) {
		t.Errorf("height too large: err = %v", err)
	}
}

func TestMergeAndChain(t *testing.T) {
	digest := sha256.Sum256([]byte("record"))
	// Two calendars answer for the same digest.
	a, err := Chain(digest[:], []Op{Append([]byte{1}), SHA256()}, nil0(t, digest[:], Append([]byte{1}), SHA256()))
	if err != nil {
		t.Fatal(err)
	}
	commitA := a.Branches[0].Next.Branches[0].Next
	commitA.Attest(PendingAttestation(alice))

	b := New(digest[:])
	nb, _ := b.Then(Prepend([]byte{2}))
	nb, _ = nb.Then(SHA256())
	nb.Attest(PendingAttestation(bob))

	root := New(digest[:])
	if err := root.Merge(a); err != nil {
		t.Fatal(err)
	}
	if err := root.Merge(b); err != nil {
		t.Fatal(err)
	}
	if got := Inspect(root).Pending; fmt.Sprint(got) != fmt.Sprint([]string{alice, bob}) {
		t.Fatalf("pending %v", got)
	}
	// Alice's calendar later answers with the Bitcoin part.
	up := New(commitA.Msg)
	n, _ := up.Then(SHA256())
	n.Attest(BitcoinAttestation(900000))
	node := root.Find(commitA.Msg)
	if node == nil {
		t.Fatal("commitment not found")
	}
	if err := node.Merge(up); err != nil {
		t.Fatal(err)
	}
	if !node.HasBitcoin() || !root.HasBitcoin() {
		t.Error("the Bitcoin attestation is not in the proof")
	}
	if root.Find(nb.Msg).HasBitcoin() {
		t.Error("bob's branch has a Bitcoin attestation")
	}
	// The merged proof survives a round trip through the file format.
	f, err := NewFile([]byte("record"), root)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := f.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	back, err := ReadFile(raw)
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := back.Bytes(); !bytes.Equal(again, raw) {
		t.Error("round trip changed the file")
	}
	if len(Inspect(back.Timestamp).Bitcoin) != 1 {
		t.Error("round trip lost the Bitcoin attestation")
	}
	// Merging a proof for another message fails.
	if err := root.Merge(New([]byte("other"))); err == nil {
		t.Error("merge of different messages accepted")
	}
	// A proof file for other data is refused.
	if _, err := NewFile([]byte("other"), root); err == nil {
		t.Error("NewFile accepted a proof for other data")
	}
	// A node without anything cannot be written.
	if _, err := New(digest[:]).Bytes(); !errors.Is(err, ErrFormat) {
		t.Errorf("empty proof: err = %v", err)
	}
}

// nil0 returns the node the ops lead to from msg, with nothing attached.
func nil0(t *testing.T, msg []byte, ops ...Op) *Timestamp {
	t.Helper()
	for _, op := range ops {
		var err error
		if msg, err = op.Apply(msg); err != nil {
			t.Fatal(err)
		}
	}
	return New(msg)
}

func TestChain_Refuses(t *testing.T) {
	end := New([]byte("end"))
	if _, err := Chain([]byte("start"), []Op{SHA256()}, end); err == nil {
		t.Error("chain that misses its end accepted")
	}
	if _, err := Chain([]byte("start"), nil, end); err == nil {
		t.Error("empty chain between different messages accepted")
	}
	if got, err := Chain([]byte("end"), nil, end); err != nil || got != end {
		t.Errorf("empty chain to itself = %v, %v", got, err)
	}
}

func TestAttestationStrings(t *testing.T) {
	if s := PendingAttestation(alice).String(); !strings.Contains(s, alice) {
		t.Errorf("pending: %s", s)
	}
	if s := BitcoinAttestation(5).String(); s != "Bitcoin block 5" {
		t.Errorf("bitcoin: %s", s)
	}
	if h, ok := PendingAttestation(alice).BitcoinHeight(); ok || h != 0 {
		t.Error("a pending attestation has a height")
	}
	if u, ok := BitcoinAttestation(5).PendingURI(); ok || u != "" {
		t.Error("a Bitcoin attestation has a URI")
	}
}
