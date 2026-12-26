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
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/userlimit"
)

// maxInlineBlobBytes caps blobs materialized inline via #base64 / #dataurl.
// Base64 inflates the payload by ~33% and the request body is buffered in
// memory, so the inline ceiling is deliberately far below the general
// file-fetch limit. Larger blobs should use #url or a file_url parameter,
// which streams the file unless the tool sends it as multipart/form-data.
const maxInlineBlobBytes = maxResponseBytes // 10 MB

// maxInlineTotalBytes caps what the handles of one call may expand to
// together, counted per occurrence and in the form they are sent in. A tool
// with a smaller max_body_size has that as its cap.
const maxInlineTotalBytes = 50 * 1024 * 1024 // 50 MB

// maxInlineInFlight caps what the handles of all calls that are being sent
// may expand to together, half of it for the calls of one user. Each such
// value is in memory several times over until its call has ended, so a call
// for which there is no room waits. One that expands to freeInlineBytes or
// less does not count.
const (
	maxInlineInFlight = 2 * maxInlineTotalBytes
	freeInlineBytes   = 1024 * 1024
)

var inlineInFlight = userlimit.New(maxInlineTotalBytes, maxInlineInFlight, 0)

// filesInFlight caps in the same way what the multipart requests that carry
// files take, whose bodies are built in memory: one user may have the largest
// request there is, and all users two of them. It is a limit of its own: a
// call may hold room for its handles while it waits for that of its files,
// and never the other way round.
var filesInFlight = userlimit.New(maxUploadBytes, 2*maxUploadBytes, 0)

type filesRoomKey struct{}

// withFilesRoom returns the context for the requests of one call of a tool.
// The room its multipart requests take is given back by release, after the
// call has ended: until then the client may still send the body again.
func withFilesRoom(ctx context.Context) (room context.Context, release func()) {
	held := func() {}
	return context.WithValue(ctx, filesRoomKey{}, &held), func() { held() }
}

// takeFilesRoom waits for room for the files of a request, n bytes. An
// earlier request of the call gives its room back first.
func takeFilesRoom(ctx context.Context, n int64) error {
	held, ok := ctx.Value(filesRoomKey{}).(*func())
	if !ok {
		return errors.New("a multipart request outside a call of a tool")
	}
	(*held)()
	*held = func() {}
	if n <= freeInlineBytes {
		return nil
	}
	release, err := filesInFlight.Acquire(ctx, n)
	if err != nil {
		return fmt.Errorf("the files of this call have %s, and other calls that send files left no room for them in time: %w", dadl.FormatByteSize(n), err)
	}
	*held = release
	return nil
}

// maxShownBlobTotal is how much the values put in before the gate may take
// together; the handles after that stay described ones.
const maxShownBlobTotal = 256 * 1024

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
//	#dataurl → data:<type>/<subtype>;base64,<data>
//	#url     → the blob's HTTP download URL
//
// Handles embedded inside longer strings are left untouched (whole-value
// match only). Malformed, unknown, or expired handles fail the call; they
// are never passed to the backend as literal strings.
//
// It runs twice. Before the pre-execution gate (show) every value of up to
// maxShownBlobValue is put in, and a longer one becomes a described handle
// (blob.HandleRef), as does every #url, behind which the API finds more than
// the URL says: policies, approvers and the audit trail thus see what the
// call sends, or which content it is by its digest. The adapter then puts in
// the rest while it builds the request, and refuses content that is not the
// described one.
type blobParams struct {
	store *blob.Store
	// show is set before the gate: long values stay described handles.
	show bool
	// left is what the handles may still expand to together, taken what they
	// expand to so far, and shownLeft what of it may still be shown before
	// the gate.
	left, taken, shownLeft int64
	// release gives back the room the values take (see maxInlineInFlight),
	// nil when they take none.
	release func()
	// counting is set while the handles are only counted: a call that takes
	// too much is refused by the sizes, before a file is read.
	counting bool
	// values holds what a handle was replaced with, by the handle: one that
	// occurs again is not read again. A described handle and the value it
	// stands for are different entries.
	values map[blobValue]string
}

// blobValue is a handle as it stands in the arguments, and whether it was
// replaced with a described one.
type blobValue struct {
	handle    string
	described bool
}

func newBlobParams(store *blob.Store, show bool, limit int64) *blobParams {
	return &blobParams{store: store, show: show, left: min(limit, maxInlineTotalBytes), shownLeft: maxShownBlobTotal, values: map[blobValue]string{}}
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

// SendBlobParams puts the content of the handles that ResolveBlobParams left
// described into arguments that a script passes to a tool which knows no
// handles, such as the tool of an MCP server in a unit. Handles without a
// format fragment stay. done is to be called when the call has ended.
func SendBlobParams(ctx context.Context, store *blob.Store, params map[string]any) (sent map[string]any, done func(), err error) {
	if store == nil {
		return params, func() {}, nil
	}
	bp := newBlobParams(store, false, maxInlineTotalBytes)
	sent, err = bp.resolve(ctx, params, func(string) (blobUse, bool) { return blobUse{inline: true, bare: true}, true })
	return sent, bp.done, err
}

// done gives back the room the values of the call took.
func (bp *blobParams) done() {
	if bp.release != nil {
		bp.release()
		bp.release = nil
	}
}

// scriptBlobs says which files the script of a composite or unit tool may
// send.
type scriptBlobs struct {
	// since is when the call began.
	since time.Time
	// named holds the handles among the arguments: file and form.
	named map[namedBlob]bool
}

// namedBlob is a file an argument names, with the format fragment the handle
// has.
type namedBlob struct{ id, fragment string }

type scriptBlobsKey struct{}

// WithScriptBlobs returns the context for the calls the script of a
// composite or unit tool makes. The policies ran for the arguments of the
// tool; a script that trims, splits or parses a text could turn a part of it
// into a handle they did not see as one. The calls therefore take the files
// that a handle among the arguments names, as a whole value and in this
// form, and those stored since the tool was called, such as the answer of a
// call before. A bare handle names its file in every form.
//
// A tool that such a script calls gets its arguments from the script, so
// what the outermost tool may send holds for all of them.
func WithScriptBlobs(ctx context.Context, params map[string]any) context.Context {
	if _, ok := ctx.Value(scriptBlobsKey{}).(scriptBlobs); ok {
		return ctx
	}
	blobs := scriptBlobs{since: time.Now(), named: map[namedBlob]bool{}}
	var name func(v any)
	name = func(v any) {
		switch val := v.(type) {
		case string:
			if blob.IsHandle(val) {
				if ref, err := blob.ParseHandleRef(val); err == nil {
					blobs.named[namedBlob{ref.ID, ref.Fragment}] = true
				}
			}
		case map[string]any:
			for _, elem := range val {
				name(elem)
			}
		case []any:
			for _, elem := range val {
				name(elem)
			}
		}
	}
	name(params)
	return context.WithValue(ctx, scriptBlobsKey{}, blobs)
}

// checkScriptBlob refuses a file that the script of ctx may not send in the
// form fragment says. A file that arrived over an upload URL has no time at
// which it was stored: its handle was known before, so that the time says
// nothing about it, and only an argument that names it counts.
func checkScriptBlob(ctx context.Context, info *blob.BlobInfo, fragment string) error {
	blobs, ok := ctx.Value(scriptBlobsKey{}).(scriptBlobs)
	if !ok || !info.StoredAt.Before(blobs.since) ||
		blobs.named[namedBlob{info.ID, blob.FragmentNone}] || blobs.named[namedBlob{info.ID, fragment}] {
		return nil
	}
	return fmt.Errorf("blob handle %q: the file was not among the arguments of the tool; pass its handle as an argument of its own, not as a part of a text", blob.Handle(info.ID))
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
	seen, _, err := a.resolveToolBlobs(ctx, &tool, params, true)
	return seen, err
}

// substituteBlobHandles puts the content of the handles that are left into
// the arguments of a tool while its request is built (see blobParams). done
// is to be called when the call has ended.
func (a *RESTAdapter) substituteBlobHandles(ctx context.Context, tool *dadl.ToolDef, params map[string]any) (sent map[string]any, done func(), err error) {
	return a.resolveToolBlobs(ctx, tool, params, false)
}

// resolveToolBlobs resolves the handles in the declared parameters of a
// tool. Top-level file_url parameters are skipped: the file_url pipeline
// accepts bare handles natively and streams them (see openBlobHandle). An
// argument the tool does not declare is left to the parameter check.
func (a *RESTAdapter) resolveToolBlobs(ctx context.Context, tool *dadl.ToolDef, params map[string]any, show bool) (out map[string]any, done func(), err error) {
	bp := newBlobParams(a.blobStore, show, a.effectiveMaxBodySize(tool))
	out, err = bp.resolve(ctx, params, func(name string) (blobUse, bool) {
		def, ok := tool.Params[name]
		if !ok || def.Type == dadl.ParamTypeFileURL {
			return blobUse{}, false
		}
		return blobUse{inline: def.In == paramInBody}, true
	})
	return out, bp.done, err
}

// resolve replaces the handles in the parameters use names, and returns
// params itself when there are none. params is not changed. When the values
// are to be sent, the caller has to call done, also after an error.
func (bp *blobParams) resolve(ctx context.Context, params map[string]any, use func(name string) (blobUse, bool)) (map[string]any, error) {
	bp.counting = true
	if _, err := bp.walk(ctx, params, use); err != nil {
		return nil, err
	}
	bp.counting = false
	if !bp.show && bp.taken > freeInlineBytes {
		release, err := inlineInFlight.Acquire(ctx, bp.taken)
		if err != nil {
			return nil, fmt.Errorf("the blob handles of this call expand to %s, and other calls that send large files left no room for them in time: %w", dadl.FormatByteSize(bp.taken), err)
		}
		bp.release = release
	}
	return bp.walk(ctx, params, use)
}

// walk is one pass of resolve over the parameters, in the order of their
// names.
func (bp *blobParams) walk(ctx context.Context, params map[string]any, use func(name string) (blobUse, bool)) (map[string]any, error) {
	out := params
	copied := false
	for _, name := range slices.Sorted(maps.Keys(params)) {
		value := params[name]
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
		for _, k := range slices.Sorted(maps.Keys(val)) {
			replaced, elemChanged, err := bp.value(ctx, val[k], use)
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
	if err := checkScriptBlob(ctx, info, ref.Fragment); err != nil {
		return "", err
	}
	prefix := ""
	if ref.Fragment == blob.FragmentDataURL {
		prefix = "data:" + blob.MediaType(info.ContentType) + ";base64,"
	}
	length := int64(len(prefix) + base64.StdEncoding.EncodedLen(int(info.Size)))
	if ref.Fragment == blob.FragmentURL {
		length = int64(len(bp.store.URL(ref.ID)))
	} else if info.Size > maxInlineBlobBytes {
		return "", fmt.Errorf("blob %q is %d bytes — too large for inline %s substitution (limit %d); use #url instead", ref.ID, info.Size, "#"+ref.Fragment, maxInlineBlobBytes)
	}
	if bp.counting {
		// Counted for each occurrence: a repeated handle takes its place in
		// the request body again.
		return handle, bp.take(length)
	}

	key := blobValue{handle: handle, described: bp.show && (ref.Fragment == blob.FragmentURL || length > min(maxShownBlobValue, bp.shownLeft))}
	if bp.show && !key.described {
		bp.shownLeft -= length
	}
	if known, ok := bp.values[key]; ok {
		return known, nil
	}
	value, err := bp.resolved(ctx, ref, info, prefix, key.described)
	if err != nil {
		return "", err
	}
	bp.values[key] = value
	return value, nil
}

// resolved is what a handle is replaced with: a described handle, or what
// the handle stands for.
func (bp *blobParams) resolved(ctx context.Context, ref blob.HandleRef, info *blob.BlobInfo, prefix string, described bool) (string, error) {
	if !described && ref.Fragment != blob.FragmentURL {
		data, err := bp.read(ref)
		if err != nil {
			return "", err
		}
		return prefix + base64.StdEncoding.EncodeToString(data), nil
	}
	digest, err := bp.store.Digest(ctx, ref.ID)
	if err != nil {
		return "", err
	}
	found := describe(ref, info, info.Size, digest)
	if err := checkDescribed(ref, found); err != nil {
		return "", err
	}
	if !described {
		return bp.store.URL(ref.ID), nil
	}
	return found.String(), nil
}

// describe is ref with the description of the content that was found.
func describe(ref blob.HandleRef, info *blob.BlobInfo, size int64, digest string) blob.HandleRef {
	found := blob.HandleRef{ID: ref.ID, Fragment: ref.Fragment, Size: size, SHA256: digest}
	if ref.Fragment == blob.FragmentDataURL {
		found.Type = blob.MediaType(info.ContentType)
	}
	return found
}

// take counts n bytes against what the handles of the call may expand to.
func (bp *blobParams) take(n int64) error {
	if n > bp.left {
		return fmt.Errorf("the blob handles of this call expand to more than the call may send inline (limit %s, or the tool's max_body_size); pass fewer or smaller blobs, or use #url", dadl.FormatByteSize(maxInlineTotalBytes))
	}
	bp.left -= n
	bp.taken += n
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
		if err := checkDescribed(ref, describe(ref, info, int64(len(data)), hex.EncodeToString(sum[:]))); err != nil {
			return nil, err
		}
	}
	return data, nil
}

// checkDescribed refuses content that is not what a described handle says.
func checkDescribed(ref, found blob.HandleRef) error {
	if ref.SHA256 == "" || ref == found {
		return nil
	}
	return fmt.Errorf("blob handle %q: the stored file is not the one the handle describes", ref)
}

// openBlobHandle resolves a bare tm-blob:// handle in a file_url parameter by
// reading the embedded blob store directly — no HTTP fetch, no network
// reachability requirement (DADL spec §6.2.1).
func (a *RESTAdapter) openBlobHandle(ctx context.Context, paramName, rawURL string, maxBody int64) (*fetchedFile, error) {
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
	if err := checkScriptBlob(ctx, info, fragment); err != nil {
		_ = rc.Close()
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
