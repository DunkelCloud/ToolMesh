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
	"fmt"
)

// fileMagic starts every detached proof file (.ots).
var fileMagic = []byte("\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94")

// fileVersion is the major version of the file format.
const fileVersion = 1

// MaxFileSize is the largest proof file Read accepts. Proofs from calendars
// are a few kilobytes.
const MaxFileSize = 64 << 10

// File is a detached proof: the SHA-256 digest of a file and the proof that
// starts at it.
type File struct {
	Timestamp *Timestamp
}

// NewFile returns a proof file for the data whose proof is t: t must start
// at the SHA-256 of data.
func NewFile(data []byte, t *Timestamp) (File, error) {
	sum := sha256.Sum256(data)
	if !bytes.Equal(sum[:], t.Msg) {
		return File{}, fmt.Errorf("ots: the proof starts at %x, not at the digest %x of the file", t.Msg, sum)
	}
	return File{Timestamp: t}, nil
}

// Digest returns the SHA-256 digest of the file the proof is for.
func (f File) Digest() []byte { return f.Timestamp.Msg }

// Bytes returns the file in the format of the reference client.
func (f File) Bytes() ([]byte, error) {
	if len(f.Timestamp.Msg) != sha256.Size {
		return nil, fmt.Errorf("ots: a file digest has %d bytes, not %d", len(f.Timestamp.Msg), sha256.Size)
	}
	b := append([]byte{}, fileMagic...)
	b = append(b, fileVersion, tagSHA256)
	b = append(b, f.Timestamp.Msg...)
	t, err := f.Timestamp.Bytes()
	if err != nil {
		return nil, err
	}
	return append(b, t...), nil
}

// ReadFile reads a proof file. It accepts files whose digest is SHA-256
// only.
func ReadFile(data []byte) (File, error) {
	if len(data) > MaxFileSize {
		return File{}, formatf("file of %d bytes is larger than %d", len(data), MaxFileSize)
	}
	if !bytes.HasPrefix(data, fileMagic) {
		return File{}, formatf("not an OpenTimestamps proof file")
	}
	r := &reader{b: data, pos: len(fileMagic)}
	v, err := r.byte()
	if err != nil {
		return File{}, err
	}
	if v != fileVersion {
		return File{}, formatf("file format version %d is not supported", v)
	}
	op, err := r.byte()
	if err != nil {
		return File{}, err
	}
	if op != tagSHA256 {
		return File{}, formatf("file digest by operation 0x%02x; only SHA-256 is supported", op)
	}
	digest, err := r.bytes(sha256.Size)
	if err != nil {
		return File{}, err
	}
	t, err := Parse(data[r.pos:], digest)
	if err != nil {
		return File{}, err
	}
	return File{Timestamp: t}, nil
}
