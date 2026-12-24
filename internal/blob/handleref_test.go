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

package blob

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

// TestHandleRef_RoundTrip pins that a described handle names the blob, the
// format, the size and the digest, and is read back as it was written.
func TestHandleRef_RoundTrip(t *testing.T) {
	digest := strings.Repeat("ab", sha256.Size)
	for _, tc := range []struct {
		ref  HandleRef
		want string
	}{
		{HandleRef{ID: "0011"}, "tm-blob://0011"},
		{HandleRef{ID: "0011", Fragment: FragmentURL}, "tm-blob://0011#url"},
		{HandleRef{ID: "0011", Fragment: FragmentBase64, Size: 12, SHA256: digest}, "tm-blob://0011#base64;size=12;sha256=" + digest},
		{HandleRef{ID: "0011", Fragment: FragmentDataURL, Size: 12, SHA256: digest, Type: "image/svg+xml"}, "tm-blob://0011#dataurl;size=12;sha256=" + digest + ";type=image/svg+xml"},
	} {
		if got := tc.ref.String(); got != tc.want {
			t.Errorf("String() = %q, want %q", got, tc.want)
		}
		if got, err := ParseHandleRef(tc.want); err != nil || got != tc.ref {
			t.Errorf("ParseHandleRef(%q) = %+v, %v, want %+v", tc.want, got, err, tc.ref)
		}
	}
}

// TestParseHandleRef_Malformed pins that a handle with a broken description
// is an error, and never read as the handle without it.
func TestParseHandleRef_Malformed(t *testing.T) {
	digest := strings.Repeat("ab", sha256.Size)
	for _, s := range []string{
		"https://example.com/x",
		"tm-blob://",
		"tm-blob://0011#hex",
		"tm-blob://0011;size=1;sha256=" + digest,
		"tm-blob://0011#base64;sha256=" + digest,
		"tm-blob://0011#base64;size=1",
		"tm-blob://0011#base64;size=-1;sha256=" + digest,
		"tm-blob://0011#base64;size=x;sha256=" + digest,
		"tm-blob://0011#base64;size=1;sha256=" + digest[2:],
		"tm-blob://0011#base64;size=1;sha256=" + digest + "zz",
		"tm-blob://0011#base64;size=1;sha256=" + digest + ";type=image/gif",
		"tm-blob://0011#dataurl;size=1;sha256=" + digest,
		"tm-blob://0011#dataurl;size=1;sha256=" + digest + ";type=some text",
	} {
		if ref, err := ParseHandleRef(s); err == nil {
			t.Errorf("ParseHandleRef(%q) = %+v, want an error", s, ref)
		}
	}
}

// TestStore_Digest pins the digest of a blob, that a blob that is gone has
// none, and that a canceled call does not read a blob to the end.
func TestStore_Digest(t *testing.T) {
	s := newTestStore(t)
	const content = "some content"
	id, _, err := s.Put(strings.NewReader(content), "text/plain", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := s.Digest(canceled, id); !errors.Is(err, context.Canceled) {
		t.Errorf("Digest with a canceled context: %v, want context.Canceled", err)
	}

	sum := sha256.Sum256([]byte(content))
	for range 2 { // the second answer is the remembered one
		if got, err := s.Digest(t.Context(), id); err != nil || got != hex.EncodeToString(sum[:]) {
			t.Errorf("Digest = %q, %v, want %x", got, err, sum)
		}
	}
	if err := s.Delete(id); err != nil {
		t.Fatal(err)
	}
	if got, err := s.Digest(t.Context(), id); err == nil {
		t.Errorf("Digest of a deleted blob = %q, want an error", got)
	}
}

// TestMediaType pins that a content type, which whoever stores a file writes,
// is taken for a request without parameters and only in its usual form.
func TestMediaType(t *testing.T) {
	for in, want := range map[string]string{
		"image/gif":                 "image/gif",
		"Text/Plain; charset=utf-8": "text/plain",
		"application/vnd.openxmlformats-officedocument.wordprocessingml.document": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
		"":                                 defaultContentType,
		"any text":                         defaultContentType,
		"a/b c":                            defaultContentType,
		"text/plain,x":                     defaultContentType,
		"text/" + strings.Repeat("a", 200): defaultContentType,
	} {
		if got := MediaType(in); got != want {
			t.Errorf("MediaType(%q) = %q, want %q", in, got, want)
		}
	}
}
