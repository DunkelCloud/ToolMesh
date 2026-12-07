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

// Package grantanchor keeps every signed approval of a kit and anchors it
// with OpenTimestamps, so that it remains provable after the signature
// scheme fails.
//
// A signed approval proves what an approver approved only as long as nobody
// can forge the signature. Should secp256k1 be broken, by classical means or
// a quantum computer, an approval made before would be indistinguishable
// from one forged after. An anchor that rests on hash functions alone tells
// them apart: it proves that the approval existed before a Bitcoin block was
// mined, and a forgery made after a break cannot have.
//
// Each approval is written as a record (the statement, the signature, the
// address and when it was approved) and anchored as a window: the root of a
// merkle tree over the records of a span of time. Today every window holds
// one record and starts and ends with it; the format and the verifier take
// windows of any size. The proof of a record is a detached OpenTimestamps
// file that runs from the record's digest through the window into Bitcoin,
// which `toolmesh proof verify` and the official OpenTimestamps client check
// without a running ToolMesh.
package grantanchor

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/bip322"
)

// RecordHeader is the first line of every record.
const RecordHeader = "ToolMesh signed approval, record version 1"

// statementPrefix starts every statement an approver signs, whatever its
// version.
const statementPrefix = "ToolMesh grant approval, version "

// Where a record was made from (Record.From).
const (
	// FromApproval: when the approver approved.
	FromApproval = "the approval"
	// FromAuditTrail: later, from the approval's entry in the audit trail.
	FromAuditTrail = "the audit trail"
)

// MaxRecordSize is the largest record ParseRecord reads.
const MaxRecordSize = 1 << 20

// statementMarker ends the last fact of a record and separates the facts
// from the statement by an empty line.
const statementMarker = "\n\nStatement:\n"

// ErrRecord is the error of a record that cannot be read or whose signature
// does not hold.
var ErrRecord = errors.New("grantanchor: invalid record")

func recordf(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRecord, fmt.Sprintf(format, args...))
}

// Record is what is anchored of a signed approval.
type Record struct {
	// ApprovedAt is when ToolMesh says it approved; only the anchor proves
	// a time, and only an upper bound.
	ApprovedAt time.Time
	// From is FromApproval or FromAuditTrail.
	From      string
	Address   string
	Signature string
	// Statement is the text the approver signed, byte for byte.
	Statement string
}

// NewRecord returns the record of a signed approval with its signature
// written without white space, and checks that it reads back as written and
// that its signature holds. A record that would not is refused: it could
// not be proven later.
func NewRecord(approvedAt time.Time, from, address, signature, statement string) (Record, error) {
	r := Record{
		ApprovedAt: approvedAt, From: from,
		Address:   strings.TrimSpace(address),
		Signature: strings.Join(strings.Fields(signature), ""),
		Statement: statement,
	}
	back, err := ParseRecord(r.Bytes())
	if err != nil {
		return Record{}, err
	}
	if !bytes.Equal(back.Bytes(), r.Bytes()) {
		return Record{}, recordf("the record does not read back as written")
	}
	if err := back.Verify(); err != nil {
		return Record{}, err
	}
	return back, nil
}

// Bytes returns the record as it is anchored: a header, one fact per line,
// an empty line, then the statement as it was signed. LF line ends, UTF-8.
func (r Record) Bytes() []byte {
	var b strings.Builder
	b.WriteString(RecordHeader + "\n\n")
	b.WriteString("Approved at: " + r.ApprovedAt.UTC().Format(time.RFC3339Nano) + "\n")
	b.WriteString("Recorded from: " + r.From + "\n")
	b.WriteString("Address: " + r.Address + "\n")
	b.WriteString("Signature: " + r.Signature)
	b.WriteString(statementMarker)
	b.WriteString(r.Statement)
	return []byte(b.String())
}

// Digest returns the SHA-256 digest of the record, the entry anchored.
func (r Record) Digest() []byte {
	sum := sha256.Sum256(r.Bytes())
	return sum[:]
}

// StatementDigest returns the SHA-256 digest of the statement. A statement
// names its request and nonce, so it identifies one approval.
func (r Record) StatementDigest() []byte {
	sum := sha256.Sum256([]byte(r.Statement))
	return sum[:]
}

// ParseRecord reads a record. It checks the form only; Verify checks the
// signature.
func ParseRecord(data []byte) (Record, error) {
	if len(data) > MaxRecordSize {
		return Record{}, recordf("%d bytes, more than %d", len(data), MaxRecordSize)
	}
	if !utf8.Valid(data) {
		return Record{}, recordf("not UTF-8")
	}
	// ToolMesh reduces every value of a statement to plain text, so a record
	// has no control or format character but the line feed. Refusing them
	// keeps a crafted record from writing terminal escapes.
	if i := strings.IndexFunc(string(data), func(r rune) bool {
		return r != '\n' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r))
	}); i >= 0 {
		return Record{}, recordf("a control or format character at byte %d", i)
	}
	head, statement, ok := strings.Cut(string(data), statementMarker)
	if !ok {
		return Record{}, recordf("no statement")
	}
	lines := strings.Split(head, "\n")
	want := []string{RecordHeader, "", "Approved at: ", "Recorded from: ", "Address: ", "Signature: "}
	if len(lines) != len(want) {
		return Record{}, recordf("expected %d lines before the statement, found %d", len(want), len(lines))
	}
	if lines[0] != RecordHeader || lines[1] != "" {
		return Record{}, recordf("not a record of version 1")
	}
	values := make([]string, len(want))
	for i := 2; i < len(want); i++ {
		v, ok := strings.CutPrefix(lines[i], want[i])
		if !ok || v == "" || strings.ContainsAny(v, "\r\t") {
			return Record{}, recordf("line %d should be %q followed by a value", i+1, strings.TrimSpace(want[i]))
		}
		values[i] = v
	}
	at, err := time.Parse(time.RFC3339Nano, values[2])
	if err != nil {
		return Record{}, recordf("approved at: %v", err)
	}
	if values[3] != FromApproval && values[3] != FromAuditTrail {
		return Record{}, recordf("recorded from %q", values[3])
	}
	return Record{ApprovedAt: at, From: values[3], Address: values[4], Signature: values[5], Statement: statement}, nil
}

// Field returns the value of the first "Name: value" line of the statement.
// The facts ToolMesh states come before the requester's own words, which
// are reduced to one line each, so the first line of a name is ToolMesh's.
func (r Record) Field(name string) string {
	for line := range strings.SplitSeq(r.Statement, "\n") {
		if v, ok := strings.CutPrefix(line, name+": "); ok {
			return v
		}
	}
	return ""
}

// GrantID returns the id of the request the statement approves.
func (r Record) GrantID() string { return r.Field("Request") }

// Verify checks that the statement is a ToolMesh approval, that it names the
// record's address, and that the signature is the BIP-322 signature of the
// statement by the key of that address.
func (r Record) Verify() error {
	if !strings.HasPrefix(r.Statement, statementPrefix) {
		return recordf("the statement is not a ToolMesh grant approval")
	}
	if r.Field("Address") != r.Address {
		return recordf("the statement names the address %q, the record %q", r.Field("Address"), r.Address)
	}
	if r.GrantID() == "" {
		return recordf("the statement names no request")
	}
	addr, err := bip322.ParseAddress(r.Address)
	if err != nil {
		return recordf("address: %v", err)
	}
	if err := bip322.Verify(addr, []byte(r.Statement), r.Signature); err != nil {
		return recordf("signature: %v", err)
	}
	return nil
}
