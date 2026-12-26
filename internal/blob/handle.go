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
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// HandleScheme is the URL scheme of blob handles (DADL spec §6.2.4).
const HandleScheme = "tm-blob"

const handlePrefix = HandleScheme + "://"

// Format fragments accepted on a blob handle. They select how the blob is
// materialized when substituted into a plain string parameter.
const (
	FragmentNone    = ""        // file_url parameters only: raw content
	FragmentBase64  = "base64"  // raw Base64, no prefix
	FragmentDataURL = "dataurl" // data:<content-type>;base64,<data>
	FragmentURL     = "url"     // the blob's HTTP download URL
)

// Handle returns the tm-blob:// handle for a blob ID.
func Handle(id string) string {
	return handlePrefix + id
}

// IsHandle reports whether s starts with the tm-blob:// prefix. It does not
// validate the remainder — use ParseHandle for that.
func IsHandle(s string) bool {
	return strings.HasPrefix(s, handlePrefix)
}

// ParseHandle splits a tm-blob:// handle into blob ID and format fragment.
// ok is false when s does not carry the tm-blob:// prefix at all. A string
// that is a handle but malformed (empty ID, path separators, unknown
// fragment) returns ok=true together with an error, so callers can
// distinguish "not a handle" from "broken handle" — the latter must fail the
// tool call rather than pass through as a literal string (DADL spec §6.2.4).
func ParseHandle(s string) (id, fragment string, ok bool, err error) {
	if !strings.HasPrefix(s, handlePrefix) {
		return "", "", false, nil
	}
	rest := strings.TrimPrefix(s, handlePrefix)
	id = rest
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		id, fragment = rest[:i], rest[i+1:]
	}
	if id == "" || strings.ContainsAny(id, "/\\?#%") {
		return "", "", true, fmt.Errorf("malformed blob handle %q: invalid blob ID", s)
	}
	switch fragment {
	case FragmentNone, FragmentBase64, FragmentDataURL, FragmentURL:
	default:
		return "", "", true, fmt.Errorf("malformed blob handle %q: unknown fragment %q (use #base64, #dataurl, or #url)", s, fragment)
	}
	return id, fragment, true, nil
}

// HandleRef is a tm-blob:// handle taken apart: the blob, the format
// fragment and, for a described handle, the size and digest of the blob.
type HandleRef struct {
	ID       string
	Fragment string
	// Size and SHA256 describe the content the handle was looked up for, and
	// Type is the media type a data URL gives it. They are set only on a
	// described handle (see [HandleRef.String]), Type only for #dataurl.
	Size   int64
	SHA256 string
	Type   string
}

// Keys of the description that follows the format fragment.
const (
	handleSizeKey   = ";size="
	handleDigestKey = ";sha256="
	handleTypeKey   = ";type="
)

// String writes the reference as a handle. With a digest it is a described
// handle, "tm-blob://<id>#base64;size=<bytes>;sha256=<hex>": what stands in
// the arguments of a call for content too large to show there, so that a
// policy and the audit trail say which content went out.
func (r HandleRef) String() string {
	s := Handle(r.ID)
	if r.Fragment != FragmentNone {
		s += "#" + r.Fragment
	}
	if r.SHA256 != "" {
		s += handleSizeKey + strconv.FormatInt(r.Size, 10) + handleDigestKey + r.SHA256
		if r.Type != "" {
			s += handleTypeKey + r.Type
		}
	}
	return s
}

// ParseHandleRef is [ParseHandle] for a handle that may be a described one.
// s must start with the tm-blob:// prefix.
func ParseHandleRef(s string) (HandleRef, error) {
	plain, description, described := strings.Cut(s, handleSizeKey)
	id, fragment, ok, err := ParseHandle(plain)
	if err != nil {
		return HandleRef{}, err
	}
	if !ok {
		return HandleRef{}, fmt.Errorf("%q is no blob handle", s)
	}
	ref := HandleRef{ID: id, Fragment: fragment}
	if !described {
		return ref, nil
	}
	size, digest, _ := strings.Cut(description, handleDigestKey)
	digest, mediaType, typed := strings.Cut(digest, handleTypeKey)
	n, err := strconv.ParseInt(size, 10, 64)
	if raw, hexErr := hex.DecodeString(digest); err != nil || n < 0 || hexErr != nil || len(raw) != 32 || fragment == FragmentNone ||
		typed != (fragment == FragmentDataURL) || typed && MediaType(mediaType) != mediaType {
		return HandleRef{}, fmt.Errorf("malformed blob handle %q: invalid description after the format fragment", s)
	}
	ref.Size, ref.SHA256, ref.Type = n, strings.ToLower(digest), mediaType
	return ref, nil
}

// plainMediaType is a type and subtype as they are registered.
var plainMediaType = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,126}$`)

// MediaType is the type and subtype of a content type, without parameters,
// or application/octet-stream when it has none of the usual form. Whoever
// stores a file names its content type, so more of it is not written into a
// request.
func MediaType(contentType string) string {
	plain, _, _ := strings.Cut(contentType, ";")
	plain = strings.ToLower(strings.TrimSpace(plain))
	if !plainMediaType.MatchString(plain) {
		return defaultContentType
	}
	return plain
}
