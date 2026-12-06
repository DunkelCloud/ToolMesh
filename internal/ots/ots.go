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

// Package ots reads, writes and extends OpenTimestamps proofs.
//
// A proof is a tree of operations that starts at a message, the digest of
// what is timestamped. Every path through it ends in an attestation: a
// calendar's promise to put the commitment into Bitcoin (pending) or the
// Bitcoin block whose merkle root the path arrives at. A proof that reaches a
// block proves that the message existed before the block was mined, and it
// rests on SHA-256 and Bitcoin's proof of work alone, not on any signature.
//
// The package speaks the format of the reference implementation
// (python-opentimestamps), so its files can be checked with the official
// client, but it knows only the operations OpenTimestamps calendars use:
// SHA-256, append and prepend. A proof with any other operation is refused.
package ots

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Limits of the format, as in the reference implementation.
const (
	// MaxMsgLength is the longest message an operation takes or returns.
	MaxMsgLength = 4096
	// maxDepth is the deepest a proof may nest.
	maxDepth = 256
	// maxURILength is the longest URI of a pending attestation.
	maxURILength = 1000
	// maxPayload is the largest payload of an attestation.
	maxPayload = 8192
	// maxHeight is the highest block height an attestation may name.
	maxHeight = 1<<32 - 1
	// maxVaruintBytes limits a varuint to 63 bits.
	maxVaruintBytes = 9
)

// Tags of the serialized form.
const (
	tagAttestation byte = 0x00
	tagSHA256      byte = 0x08
	tagAppend      byte = 0xf0
	tagPrepend     byte = 0xf1
	tagFork        byte = 0xff
)

// Tags of the attestations this package knows.
var (
	tagPending = [8]byte{0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e}
	tagBitcoin = [8]byte{0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01}
)

// ErrFormat is the error of a proof that cannot be read.
var ErrFormat = errors.New("ots: invalid proof")

func formatf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrFormat, fmt.Sprintf(format, args...))
}

// Op is one operation of a proof: the SHA-256 of the message, or the
// message with bytes appended or prepended.
type Op struct {
	tag byte
	arg []byte
}

// SHA256 returns the operation that hashes the message with SHA-256.
func SHA256() Op { return Op{tag: tagSHA256} }

// Append returns the operation that appends b to the message.
func Append(b []byte) Op { return Op{tag: tagAppend, arg: slices.Clone(b)} }

// Prepend returns the operation that prepends b to the message.
func Prepend(b []byte) Op { return Op{tag: tagPrepend, arg: slices.Clone(b)} }

// Apply returns the result of the operation on msg.
func (o Op) Apply(msg []byte) ([]byte, error) {
	if len(msg) > MaxMsgLength {
		return nil, formatf("message of %d bytes is longer than %d", len(msg), MaxMsgLength)
	}
	var out []byte
	switch o.tag {
	case tagSHA256:
		sum := sha256.Sum256(msg)
		return sum[:], nil
	case tagAppend:
		out = append(slices.Clone(msg), o.arg...)
	case tagPrepend:
		out = append(slices.Clone(o.arg), msg...)
	default:
		return nil, formatf("unsupported operation 0x%02x", o.tag)
	}
	if len(out) > MaxMsgLength {
		return nil, formatf("result of %d bytes is longer than %d", len(out), MaxMsgLength)
	}
	return out, nil
}

// String names the operation as the reference client does.
func (o Op) String() string {
	switch o.tag {
	case tagSHA256:
		return "sha256"
	case tagAppend:
		return fmt.Sprintf("append %x", o.arg)
	case tagPrepend:
		return fmt.Sprintf("prepend %x", o.arg)
	}
	return fmt.Sprintf("op 0x%02x", o.tag)
}

func (o Op) equal(p Op) bool { return o.tag == p.tag && bytes.Equal(o.arg, p.arg) }

func (o Op) compare(p Op) int {
	if o.tag != p.tag {
		return int(o.tag) - int(p.tag)
	}
	return bytes.Compare(o.arg, p.arg)
}

func (o Op) write(b []byte) []byte {
	b = append(b, o.tag)
	if o.tag == tagAppend || o.tag == tagPrepend {
		b = appendVarbytes(b, o.arg)
	}
	return b
}

// Attestation is where a path of a proof ends.
type Attestation struct {
	tag     [8]byte
	payload []byte
}

// PendingAttestation returns the attestation of a calendar at uri that
// promises to put the commitment into Bitcoin.
func PendingAttestation(uri string) Attestation {
	return Attestation{tag: tagPending, payload: appendVarbytes(nil, []byte(uri))}
}

// BitcoinAttestation returns the attestation that the commitment is the
// merkle root of the Bitcoin block at height.
func BitcoinAttestation(height uint64) Attestation {
	return Attestation{tag: tagBitcoin, payload: appendVaruint(nil, height)}
}

// PendingURI returns the URI of a pending attestation.
func (a Attestation) PendingURI() (string, bool) {
	if a.tag != tagPending {
		return "", false
	}
	r := &reader{b: a.payload}
	uri, err := r.varbytes(maxURILength, 0)
	if err != nil {
		return "", false
	}
	return string(uri), true
}

// BitcoinHeight returns the block height of a Bitcoin attestation.
func (a Attestation) BitcoinHeight() (uint64, bool) {
	if a.tag != tagBitcoin {
		return 0, false
	}
	r := &reader{b: a.payload}
	h, err := r.varuint()
	if err != nil {
		return 0, false
	}
	return h, true
}

// String describes the attestation.
func (a Attestation) String() string {
	if uri, ok := a.PendingURI(); ok {
		return "pending at " + uri
	}
	if h, ok := a.BitcoinHeight(); ok {
		return fmt.Sprintf("Bitcoin block %d", h)
	}
	return fmt.Sprintf("unknown attestation %x", a.tag)
}

func (a Attestation) equal(b Attestation) bool {
	return a.tag == b.tag && bytes.Equal(a.payload, b.payload)
}

// compare orders attestations as the reference implementation does: by
// tag, then pending ones by URI and Bitcoin ones by height.
func (a Attestation) compare(b Attestation) int {
	if c := bytes.Compare(a.tag[:], b.tag[:]); c != 0 {
		return c
	}
	if ua, ok := a.PendingURI(); ok {
		ub, _ := b.PendingURI()
		return strings.Compare(ua, ub)
	}
	if ha, ok := a.BitcoinHeight(); ok {
		hb, _ := b.BitcoinHeight()
		return cmp.Compare(ha, hb)
	}
	return bytes.Compare(a.payload, b.payload)
}

func (a Attestation) write(b []byte) []byte {
	b = append(b, a.tag[:]...)
	return appendVarbytes(b, a.payload)
}

// Timestamp is a node of a proof: a message, the attestations that end at it
// and the operations that lead on from it.
type Timestamp struct {
	Msg          []byte
	Attestations []Attestation
	Branches     []Branch
}

// Branch is an operation and the node its result is.
type Branch struct {
	Op   Op
	Next *Timestamp
}

// New returns a node for msg with nothing attached.
func New(msg []byte) *Timestamp { return &Timestamp{Msg: slices.Clone(msg)} }

// Attest adds an attestation to the node, unless it is there already.
func (t *Timestamp) Attest(a Attestation) {
	for _, x := range t.Attestations {
		if x.equal(a) {
			return
		}
	}
	t.Attestations = append(t.Attestations, a)
}

// Then adds an operation to the node, or finds the one that is there, and
// returns the node of its result.
func (t *Timestamp) Then(op Op) (*Timestamp, error) {
	for _, br := range t.Branches {
		if br.Op.equal(op) {
			return br.Next, nil
		}
	}
	res, err := op.Apply(t.Msg)
	if err != nil {
		return nil, err
	}
	next := &Timestamp{Msg: res}
	t.Branches = append(t.Branches, Branch{Op: op, Next: next})
	return next, nil
}

// Merge adds everything of o to t. Both must be for the same message.
func (t *Timestamp) Merge(o *Timestamp) error {
	if !bytes.Equal(t.Msg, o.Msg) {
		return fmt.Errorf("ots: merge of proofs for different messages %x and %x", t.Msg, o.Msg)
	}
	for _, a := range o.Attestations {
		t.Attest(a)
	}
	for _, br := range o.Branches {
		next, err := t.Then(br.Op)
		if err != nil {
			return err
		}
		if err := next.Merge(br.Next); err != nil {
			return err
		}
	}
	return nil
}

// Walk calls f for every node, the root first.
func (t *Timestamp) Walk(f func(*Timestamp)) {
	f(t)
	for _, br := range t.Branches {
		br.Next.Walk(f)
	}
}

// Find returns the first node whose message is msg, or nil.
func (t *Timestamp) Find(msg []byte) *Timestamp {
	if bytes.Equal(t.Msg, msg) {
		return t
	}
	for _, br := range t.Branches {
		if n := br.Next.Find(msg); n != nil {
			return n
		}
	}
	return nil
}

// Depth returns the number of operations on the longest path from the node.
func (t *Timestamp) Depth() int {
	d := 0
	for _, br := range t.Branches {
		d = max(d, 1+br.Next.Depth())
	}
	return d
}

// AllAttestations returns every attestation below the node, the node's own
// included.
func (t *Timestamp) AllAttestations() []Attestation {
	var out []Attestation
	t.Walk(func(n *Timestamp) { out = append(out, n.Attestations...) })
	return out
}

// HasBitcoin reports whether any path from the node ends in a Bitcoin
// attestation.
func (t *Timestamp) HasBitcoin() bool {
	found := false
	t.Walk(func(n *Timestamp) {
		for _, a := range n.Attestations {
			if _, ok := a.BitcoinHeight(); ok {
				found = true
			}
		}
	})
	return found
}

// Chain returns a node for msg from which ops lead to end: the node of the
// last result is end itself. It fails when the results do not arrive at
// end's message.
func Chain(msg []byte, ops []Op, end *Timestamp) (*Timestamp, error) {
	root := New(msg)
	node := root
	for i, op := range ops {
		res, err := op.Apply(node.Msg)
		if err != nil {
			return nil, err
		}
		if i == len(ops)-1 {
			if !bytes.Equal(res, end.Msg) {
				return nil, fmt.Errorf("ots: the operations arrive at %x, not at %x", res, end.Msg)
			}
			node.Branches = append(node.Branches, Branch{Op: op, Next: end})
			return root, nil
		}
		next := &Timestamp{Msg: res}
		node.Branches = append(node.Branches, Branch{Op: op, Next: next})
		node = next
	}
	if !bytes.Equal(msg, end.Msg) {
		return nil, fmt.Errorf("ots: no operations lead from %x to %x", msg, end.Msg)
	}
	return end, nil
}

// Bytes returns the serialized proof, without the message it starts at.
func (t *Timestamp) Bytes() ([]byte, error) {
	return t.write(nil, 0)
}

func (t *Timestamp) write(b []byte, depth int) ([]byte, error) {
	if depth >= maxDepth {
		return nil, formatf("proof nests deeper than %d", maxDepth)
	}
	atts := slices.Clone(t.Attestations)
	slices.SortFunc(atts, Attestation.compare)
	brs := slices.Clone(t.Branches)
	slices.SortFunc(brs, func(x, y Branch) int { return x.Op.compare(y.Op) })
	n := len(atts) + len(brs)
	if n == 0 {
		return nil, formatf("a node of the proof has neither an attestation nor an operation")
	}
	i := 0
	for _, a := range atts {
		if i < n-1 {
			b = append(b, tagFork)
		}
		b = append(b, tagAttestation)
		b = a.write(b)
		i++
	}
	for _, br := range brs {
		if i < n-1 {
			b = append(b, tagFork)
		}
		b = br.Op.write(b)
		var err error
		if b, err = br.Next.write(b, depth+1); err != nil {
			return nil, err
		}
		i++
	}
	return b, nil
}

// Parse reads a serialized proof that starts at msg. All of data must be
// the proof.
func Parse(data, msg []byte) (*Timestamp, error) {
	if len(msg) > MaxMsgLength {
		return nil, formatf("message of %d bytes is longer than %d", len(msg), MaxMsgLength)
	}
	r := &reader{b: data}
	t, err := parseTimestamp(r, slices.Clone(msg), 0)
	if err != nil {
		return nil, err
	}
	if !r.eof() {
		return nil, formatf("%d bytes after the end of the proof", len(r.b)-r.pos)
	}
	return t, nil
}

func parseTimestamp(r *reader, msg []byte, depth int) (*Timestamp, error) {
	if depth >= maxDepth {
		return nil, formatf("proof nests deeper than %d", maxDepth)
	}
	t := &Timestamp{Msg: msg}
	tag, err := r.byte()
	if err != nil {
		return nil, err
	}
	for tag == tagFork {
		item, err := r.byte()
		if err != nil {
			return nil, err
		}
		if err := t.parseItem(r, item, depth); err != nil {
			return nil, err
		}
		if tag, err = r.byte(); err != nil {
			return nil, err
		}
	}
	if err := t.parseItem(r, tag, depth); err != nil {
		return nil, err
	}
	return t, nil
}

func (t *Timestamp) parseItem(r *reader, tag byte, depth int) error {
	if tag == tagAttestation {
		a, err := parseAttestation(r)
		if err != nil {
			return err
		}
		t.Attest(a)
		return nil
	}
	op, err := parseOp(r, tag)
	if err != nil {
		return err
	}
	for _, br := range t.Branches {
		if br.Op.equal(op) {
			return formatf("operation %s repeated", op)
		}
	}
	res, err := op.Apply(t.Msg)
	if err != nil {
		return err
	}
	next, err := parseTimestamp(r, res, depth+1)
	if err != nil {
		return err
	}
	t.Branches = append(t.Branches, Branch{Op: op, Next: next})
	return nil
}

func parseOp(r *reader, tag byte) (Op, error) {
	switch tag {
	case tagSHA256:
		return Op{tag: tag}, nil
	case tagAppend, tagPrepend:
		arg, err := r.varbytes(MaxMsgLength, 1)
		if err != nil {
			return Op{}, err
		}
		return Op{tag: tag, arg: arg}, nil
	}
	return Op{}, formatf("unsupported operation 0x%02x", tag)
}

func parseAttestation(r *reader) (Attestation, error) {
	tag, err := r.bytes(8)
	if err != nil {
		return Attestation{}, err
	}
	payload, err := r.varbytes(maxPayload, 0)
	if err != nil {
		return Attestation{}, err
	}
	a := Attestation{payload: payload}
	copy(a.tag[:], tag)
	pr := &reader{b: payload}
	switch a.tag {
	case tagPending:
		uri, err := pr.varbytes(maxURILength, 0)
		if err != nil {
			return Attestation{}, err
		}
		if err := checkURI(uri); err != nil {
			return Attestation{}, err
		}
	case tagBitcoin:
		h, err := pr.varuint()
		if err != nil {
			return Attestation{}, err
		}
		if h > maxHeight {
			return Attestation{}, formatf("block height %d is too large", h)
		}
	default:
		// An attestation of another kind is kept as it is; nothing here
		// checks it.
		return a, nil
	}
	if !pr.eof() {
		return Attestation{}, formatf("attestation payload has %d bytes too many", len(pr.b)-pr.pos)
	}
	return a, nil
}

// checkURI admits the characters the reference implementation admits: no
// query, fragment, user info, percent-encoding or IPv6 literal.
func checkURI(uri []byte) error {
	for _, c := range uri {
		ok := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '-' || c == '.' || c == '_' || c == '/' || c == ':'
		if !ok {
			return formatf("calendar URI contains the character %q", c)
		}
	}
	return nil
}

// reader reads the serialized form.
type reader struct {
	b   []byte
	pos int
}

func (r *reader) eof() bool { return r.pos == len(r.b) }

func (r *reader) byte() (byte, error) {
	if r.pos >= len(r.b) {
		return 0, formatf("proof ends early")
	}
	c := r.b[r.pos]
	r.pos++
	return c, nil
}

func (r *reader) bytes(n int) ([]byte, error) {
	if n < 0 || len(r.b)-r.pos < n {
		return nil, formatf("proof ends early")
	}
	out := slices.Clone(r.b[r.pos : r.pos+n])
	r.pos += n
	return out, nil
}

func (r *reader) varuint() (uint64, error) {
	var v uint64
	for i := range maxVaruintBytes {
		c, err := r.byte()
		if err != nil {
			return 0, err
		}
		v |= uint64(c&0x7f) << (7 * i)
		if c&0x80 == 0 {
			return v, nil
		}
	}
	return 0, formatf("varuint longer than %d bytes", maxVaruintBytes)
}

func (r *reader) varbytes(maxLen, minLen int) ([]byte, error) {
	n, err := r.varuint()
	if err != nil {
		return nil, err
	}
	if n > uint64(maxLen) { //nolint:gosec // maxLen is a small positive constant
		return nil, formatf("%d bytes where at most %d are allowed", n, maxLen)
	}
	if n < uint64(minLen) { //nolint:gosec // minLen is a small non-negative constant
		return nil, formatf("%d bytes where at least %d are required", n, minLen)
	}
	return r.bytes(int(n)) //nolint:gosec // n is at most maxLen
}

func appendVaruint(b []byte, v uint64) []byte {
	for v > 0x7f {
		b = append(b, byte(v&0x7f)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func appendVarbytes(b, v []byte) []byte {
	b = appendVaruint(b, uint64(len(v)))
	return append(b, v...)
}
