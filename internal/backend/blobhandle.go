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

package backend

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"maps"
	"slices"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// maxInlineBlobBytes caps blobs materialized inline via #base64 / #dataurl.
// Base64 inflates the payload by ~33% and the request body is buffered in
// memory, so the inline ceiling is deliberately far below the general
// file-fetch limit. Larger blobs should use #url or a file_url parameter,
// both of which stream.
const maxInlineBlobBytes = maxResponseBytes // 10 MB

// maxInlineTotalBytes caps what the handles of one call may expand to
// together, counted per occurrence and in the form they are sent in. A tool
// with a smaller max_body_size has that as its cap.
const maxInlineTotalBytes = 50 * 1024 * 1024 // 50 MB

// maxShownBlobValue is the length up to which the value of a handle is put
// into the arguments before the pre-execution gate runs, so that policies
// and the audit trail see the value itself. For a longer one they see the
// handle with the size and the SHA-256 of the content.
const maxShownBlobValue = 4 * 1024

// blobParams puts the content of blobs into the arguments of one call. A
// string value that is, in its entirety, a tm-blob:// handle with a format
// fragment (DADL spec section 6.2.4) is replaced:
//
//	#base64  → raw Base64 of the blob content
//	#dataurl → data:<content-type>;base64,<data>
//	#url     → the blob's HTTP download URL
//
// Handles embedded inside longer strings are left untouched (whole-value
// match only). Malformed, unknown, or expired handles fail the call; they
// are never passed to the backend as literal strings.
//
// It runs twice. Before the pre-execution gate (show) every value of up to
// maxShownBlobValue is put in, and a longer one becomes a described handle
// (blob.HandleRef): policies, approvers and the audit trail thus see what
// the call sends, or which content it is by its digest. The adapter then
// puts in the rest while it builds the request, and refuses content that
// is not the described one.
type blobParams struct {
	store *blob.Store
	// show is set before the gate: long values stay described handles.
	show bool
	// left is what the handles may still expand to together.
	left int64
	// values holds what a handle was replaced with, by the handle: one that
	// occurs again is not read again.
	values map[string]string
}

func newBlobParams(store *blob.Store, show bool, limit int64) *blobParams {
	return &blobParams{store: store, show: show, left: min(limit, maxInlineTotalBytes), values: map[string]string{}}
}

// blobUse is what a parameter takes in the place of a handle.
type blobUse struct {
	// inline allows #base64 and #dataurl. Only body parameters carry file
	// content; in a path, a query or a header such a value would only be a
	// way to write an ordinary one that no caller needs.
	inline bool
	// bare leaves a handle without a format fragment as it is, for the
	// arguments of a composite or unit tool, whose script may hand it on to
	// a file_url parameter.
	bare bool
}

// ResolveBlobParams puts the content of tm-blob:// handles into the
// arguments of a tool that hands them on to other tools from a script, such
// as a unit tool, before the pre-execution gate runs: a value of up to 4 KiB
// as itself, a longer one as a handle that carries its size and digest.
// Handles without a format fragment stay. With a nil store, params is
// returned as it is.
func ResolveBlobParams(ctx context.Context, store *blob.Store, params map[string]any) (map[string]any, error) {
	if store == nil {
		return params, nil
	}
	bp := newBlobParams(store, true, maxInlineTotalBytes)
	return bp.resolve(ctx, params, func(string) (blobUse, bool) { return blobUse{inline: true, bare: true}, true })
}

// showBlobParams resolves the handles in the arguments of a tool or
// composite for the pre-execution gate (see blobParams).
func (a *RESTAdapter) showBlobParams(ctx context.Context, toolName string, params map[string]any) (map[string]any, error) {
	if _, ok := a.spec.Backend.Composites[toolName]; ok {
		return ResolveBlobParams(ctx, a.blobStore, params)
	}
	tool, ok := a.spec.Backend.Tools[toolName]
	if !ok {
		return params, nil
	}
	return a.resolveToolBlobs(ctx, &tool, params, true)
}

// substituteBlobHandles puts the content of the handles that are left into
// the arguments of a tool while its request is built (see blobParams).
func (a *RESTAdapter) substituteBlobHandles(ctx context.Context, tool *dadl.ToolDef, params map[string]any) (map[string]any, error) {
	return a.resolveToolBlobs(ctx, tool, params, false)
}

// resolveToolBlobs resolves the handles in the declared parameters of a
// tool. Top-level file_url parameters are skipped: the file_url pipeline
// accepts bare handles natively and streams them (see openBlobHandle). An
// argument the tool does not declare is left to the parameter check.
func (a *RESTAdapter) resolveToolBlobs(ctx context.Context, tool *dadl.ToolDef, params map[string]any, show bool) (map[string]any, error) {
	bp := newBlobParams(a.blobStore, show, a.effectiveMaxBodySize(tool))
	return bp.resolve(ctx, params, func(name string) (blobUse, bool) {
		def, ok := tool.Params[name]
		if !ok || def.Type == dadl.ParamTypeFileURL {
			return blobUse{}, false
		}
		return blobUse{inline: def.In == paramInBody}, true
	})
}

// resolve replaces the handles in the parameters use names, and returns
// params itself when there are none. params is not changed.
func (bp *blobParams) resolve(ctx context.Context, params map[string]any, use func(name string) (blobUse, bool)) (map[string]any, error) {
	out := params
	copied := false
	for name, value := range params {
		u, ok := use(name)
		if !ok {
			continue
		}
		replaced, changed, err := bp.value(ctx, value, u)
		if err != nil {
			return nil, fmt.Errorf("parameter %q: %w", name, err)
		}
		if changed {
			if !copied {
				out = maps.Clone(params)
				copied = true
			}
			out[name] = replaced
		}
	}
	return out, nil
}

// value resolves handles inside a single parameter value, recursing through
// nested objects and arrays.
func (bp *blobParams) value(ctx context.Context, v any, use blobUse) (result any, changed bool, err error) {
	switch val := v.(type) {
	case string:
		if !blob.IsHandle(val) {
			return v, false, nil
		}
		replaced, err := bp.handle(ctx, val, use)
		if err != nil {
			return nil, false, err
		}
		return replaced, replaced != val, nil
	case map[string]any:
		out := val
		copied := false
		for k, elem := range val {
			replaced, elemChanged, err := bp.value(ctx, elem, use)
			if err != nil {
				return nil, false, err
			}
			if elemChanged {
				if !copied {
					out = maps.Clone(val)
					copied = true
				}
				out[k] = replaced
			}
		}
		return out, copied, nil
	case []any:
		out := val
		copied := false
		for i, elem := range val {
			replaced, elemChanged, err := bp.value(ctx, elem, use)
			if err != nil {
				return nil, false, err
			}
			if elemChanged {
				if !copied {
					out = slices.Clone(val)
					copied = true
				}
				out[i] = replaced
			}
		}
		return out, copied, nil
	default:
		return v, false, nil
	}
}

// handle returns what stands for a whole-string handle in the arguments:
// its value, or before the gate a described handle for a long one.
func (bp *blobParams) handle(ctx context.Context, handle string, use blobUse) (string, error) {
	ref, err := blob.ParseHandleRef(handle)
	if err != nil {
		return "", err
	}
	switch {
	case ref.Fragment == blob.FragmentNone && use.bare:
		return handle, nil
	case ref.Fragment == blob.FragmentNone:
		return "", fmt.Errorf("blob handle %q needs an explicit format fragment in this position — append #base64, #dataurl, or #url (bare handles are only valid in file_url parameters)", handle)
	case ref.Fragment != blob.FragmentURL && !use.inline:
		return "", fmt.Errorf("blob handle %q: #%s is only for parameters in the request body; pass the value itself", handle, ref.Fragment)
	case bp.store == nil:
		return "", fmt.Errorf("blob handle %q: this server has no file broker configured", handle)
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}

	info, err := bp.store.Stat(ref.ID)
	if err != nil {
		return "", err
	}
	if ref.Fragment == blob.FragmentURL {
		// Existence check only: the backend fetches the URL itself.
		u := bp.store.URL(ref.ID)
		return u, bp.take(int64(len(u)))
	}
	if info.Size > maxInlineBlobBytes {
		return "", fmt.Errorf("blob %q is %d bytes — too large for inline %s substitution (limit %d); use #url instead", ref.ID, info.Size, "#"+ref.Fragment, maxInlineBlobBytes)
	}
	// Counted before anything is read, and for each occurrence: a repeated
	// handle takes its place in the request body again.
	prefix := ""
	if ref.Fragment == blob.FragmentDataURL {
		prefix = "data:" + info.ContentType + ";base64,"
	}
	length := int64(len(prefix) + base64.StdEncoding.EncodedLen(int(info.Size)))
	if err := bp.take(length); err != nil {
		return "", err
	}
	if known, ok := bp.values[handle]; ok {
		return known, nil
	}

	var shown string
	if bp.show && length > maxShownBlobValue {
		digest, err := bp.store.Digest(ctx, ref.ID)
		if err != nil {
			return "", err
		}
		if err := checkDescribed(ref, info.Size, digest); err != nil {
			return "", err
		}
		shown = blob.HandleRef{ID: ref.ID, Fragment: ref.Fragment, Size: info.Size, SHA256: digest}.String()
	} else {
		data, err := bp.read(ref)
		if err != nil {
			return "", err
		}
		shown = prefix + base64.StdEncoding.EncodeToString(data)
	}
	bp.values[handle] = shown
	return shown, nil
}

// take counts n bytes against what the handles of the call may expand to.
func (bp *blobParams) take(n int64) error {
	if n > bp.left {
		return fmt.Errorf("the blob handles of this call expand to more than the call may send inline (limit %s, or the tool's max_body_size); pass fewer or smaller blobs, or use #url", dadl.FormatByteSize(maxInlineTotalBytes))
	}
	bp.left -= n
	return nil
}

// read returns the content of a blob, which is the described one if ref
// describes it.
func (bp *blobParams) read(ref blob.HandleRef) ([]byte, error) {
	rc, info, err := bp.store.Open(ref.ID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	data, err := io.ReadAll(io.LimitReader(rc, info.Size+1))
	if err != nil {
		return nil, fmt.Errorf("read blob %q: %w", ref.ID, err)
	}
	if ref.SHA256 != "" {
		sum := sha256.Sum256(data)
		if err := checkDescribed(ref, int64(len(data)), hex.EncodeToString(sum[:])); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// checkDescribed refuses content that is not what a described handle says.
func checkDescribed(ref blob.HandleRef, size int64, digest string) error {
	if ref.SHA256 == "" || (ref.Size == size && ref.SHA256 == digest) {
		return nil
	}
	return fmt.Errorf("blob handle %q: the stored file is not the one the handle describes", ref)
}

// openBlobHandle resolves a bare tm-blob:// handle in a file_url parameter by
// reading the embedded blob store directly — no HTTP fetch, no network
// reachability requirement (DADL spec §6.2.1).
func (a *RESTAdapter) openBlobHandle(paramName, rawURL string, maxBody int64) (*fetchedFile, error) {
	if a.blobStore == nil {
		return nil, fmt.Errorf("file parameter %q: %s requires the built-in file broker, which is not configured on this server", paramName, rawURL)
	}
	id, fragment, _, err := blob.ParseHandle(rawURL)
	if err != nil {
		return nil, fmt.Errorf("file parameter %q: %w", paramName, err)
	}
	if fragment != blob.FragmentNone {
		return nil, fmt.Errorf("file parameter %q: blob handle %q must not carry a format fragment — file_url parameters take the bare handle", paramName, rawURL)
	}
	rc, info, err := a.blobStore.Open(id)
	if err != nil {
		return nil, fmt.Errorf("file parameter %q: %w", paramName, err)
	}
	if info.Size > maxBody {
		_ = rc.Close()
		return nil, fmt.Errorf("file parameter %q: blob is %s, exceeding the %s limit for this tool", paramName, dadl.FormatByteSize(info.Size), dadl.FormatByteSize(maxBody))
	}
	return &fetchedFile{
		Body:        rc,
		ContentType: info.ContentType,
		Filename:    info.Filename,
		Size:        info.Size,
	}, nil
}
