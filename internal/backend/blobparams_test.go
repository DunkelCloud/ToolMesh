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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// putBlobValue stores the file whose base64 text is value and returns the
// handle that stands for that text.
func putBlobValue(t *testing.T, store *blob.Store, value string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	id, _, err := store.Put(bytes.NewReader(raw), "application/octet-stream", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	return blob.Handle(id) + "#base64"
}

// TestValidateToolParams_BlobValueShown pins that the arguments the
// pre-execution gate and the audit trail get hold what a tm-blob handle
// stands for: the value itself up to 4 KiB, a handle with size and digest
// above that and for #url, behind which the API finds more than the URL.
func TestValidateToolParams_BlobValueShown(t *testing.T) {
	var got map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	a, store, id := newBlobTestAdapter(t, srv.URL)

	const short = "main"
	atLimit := strings.Repeat("QUJD", maxShownBlobValue/4)
	long := atLimit + "QUJD"
	longHandle := putBlobValue(t, store, long)
	args := map[string]any{
		testParamModel: putBlobValue(t, store, short),
		testParamInput: map[string]any{"parts": []any{putBlobValue(t, store, atLimit), longHandle}, "link": blob.Handle(id) + "#url"},
	}
	seen, err := a.ValidateToolParams(t.Context(), "describe_image", args)
	if err != nil {
		t.Fatal(err)
	}
	if seen[testParamModel] != short {
		t.Errorf("model = %v, want %q", seen[testParamModel], short)
	}
	input := seen[testParamInput].(map[string]any)
	list := input["parts"].([]any)
	if list[0] != atLimit {
		t.Errorf("a value of %d bytes is not shown: %.80v", len(atLimit), list[0])
	}
	described, err := blob.ParseHandleRef(list[1].(string))
	if err != nil {
		t.Fatalf("a value of %d bytes: %v", len(long), err)
	}
	digest, err := store.Digest(t.Context(), described.ID)
	if err != nil {
		t.Fatal(err)
	}
	if described.Size != int64(len(long)/4*3) || described.SHA256 != digest || !strings.HasPrefix(list[1].(string), longHandle+";") {
		t.Errorf("described handle = %v, want size and digest of the blob after %q", list[1], longHandle)
	}
	linkDigest, err := store.Digest(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	if want := (blob.HandleRef{ID: id, Fragment: blob.FragmentURL, Size: int64(len(jpegContent)), SHA256: linkDigest}).String(); input["link"] != want {
		t.Errorf("link = %v, want %v", input["link"], want)
	}
	if args[testParamModel] == short {
		t.Error("the arguments of the caller were changed in place")
	}

	res, err := a.Execute(t.Context(), "describe_image", seen)
	if err != nil || res.IsError {
		t.Fatalf("Execute: %v %+v", err, res)
	}
	sent := got[testParamInput].(map[string]any)
	if got[testParamModel] != short || sent["parts"].([]any)[0] != atLimit || sent["parts"].([]any)[1] != long || sent["link"] != store.URL(id) {
		t.Errorf("the API got model %v and input %.200v, want the values the gate saw", got[testParamModel], sent)
	}
}

// TestBlobParams_DescribedContentIsChecked pins that a described handle
// stands only for the content it describes, before the gate as well as in
// the request.
func TestBlobParams_DescribedContentIsChecked(t *testing.T) {
	a, store, id := newBlobTestAdapter(t, testBaseURLExample)
	tool := a.spec.Backend.Tools["describe_image"]
	digest, err := store.Digest(t.Context(), id)
	if err != nil {
		t.Fatal(err)
	}
	right := blob.HandleRef{ID: id, Fragment: blob.FragmentBase64, Size: int64(len(jpegContent)), SHA256: digest}
	if out, err := a.substituteBlobHandles(t.Context(), &tool, map[string]any{testParamModel: right.String()}); err != nil || out[testParamModel] != base64.StdEncoding.EncodeToString([]byte(jpegContent)) {
		t.Fatalf("the content the handle describes: %v, %v", out, err)
	}
	otherDigest, otherSize := right, right
	otherDigest.SHA256 = strings.Repeat("0", len(digest))
	otherSize.Size++
	for _, ref := range []blob.HandleRef{otherDigest, otherSize} {
		args := map[string]any{testParamModel: ref.String()}
		if _, err := a.substituteBlobHandles(t.Context(), &tool, args); err == nil || !strings.Contains(err.Error(), "not the one the handle describes") {
			t.Errorf("request for %s: err = %v, want the refusal", ref, err)
		}
		if _, err := a.ValidateToolParams(t.Context(), "describe_image", args); err == nil || !strings.Contains(err.Error(), "not the one the handle describes") {
			t.Errorf("arguments with %s: err = %v, want the refusal", ref, err)
		}
	}
}

// TestBlobParams_ContentOnlyInBody pins that a path, query or header
// parameter takes no file content: a handle there only hides an ordinary
// value.
func TestBlobParams_ContentOnlyInBody(t *testing.T) {
	const argRepo = "repo"
	str := func(in string) dadl.ParamDef { return dadl.ParamDef{Type: schemaTypeString, In: in} }
	spec := &dadl.Spec{Spec: testDADLSpecURL, Backend: dadl.BackendDef{
		Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: testBaseURLExample,
		Tools: map[string]dadl.ToolDef{"merge": {Method: testMethodPOST, Path: "/repos/{repo}/merges", Params: map[string]dadl.ParamDef{
			argRepo: str("path"), "mode": str("query"), "X-Target": str("header"),
		}}},
	}}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.New(slog.DiscardHandler), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	store, err := blob.NewStore(t.TempDir(), "http://broker.local", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	a.SetBlobStore(store)
	handle := putBlobValue(t, store, "prod")
	tool := spec.Backend.Tools["merge"]
	for _, name := range []string{argRepo, "mode", "X-Target"} {
		args := map[string]any{argRepo: "test"}
		args[name] = handle
		if _, err := a.ValidateToolParams(t.Context(), "merge", args); err == nil || !strings.Contains(err.Error(), "only for parameters in the request body") {
			t.Errorf("%s before the gate: err = %v, want the refusal", name, err)
		}
		if _, err := a.substituteBlobHandles(t.Context(), &tool, args); err == nil || !strings.Contains(err.Error(), "only for parameters in the request body") {
			t.Errorf("%s in the request: err = %v, want the refusal", name, err)
		}
	}
}

// TestBlobParams_TotalIsBounded pins that the handles of one call are
// counted by occurrence against one limit.
func TestBlobParams_TotalIsBounded(t *testing.T) {
	a, store, _ := newBlobTestAdapter(t, testBaseURLExample)
	id, _, err := store.Put(io.LimitReader(zeros{}, maxInlineBlobBytes), "application/octet-stream", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tool := a.spec.Backend.Tools["describe_image"]
	args := func(n int) map[string]any {
		list := make([]any, n)
		for i := range list {
			list[i] = blob.Handle(id) + "#base64"
		}
		return map[string]any{testParamInput: map[string]any{"images": list}}
	}
	fits := maxInlineTotalBytes / base64.StdEncoding.EncodedLen(maxInlineBlobBytes)
	out, err := a.substituteBlobHandles(t.Context(), &tool, args(fits))
	if err != nil {
		t.Fatalf("%d handles within the limit: %v", fits, err)
	}
	if n := len(out[testParamInput].(map[string]any)["images"].([]any)[fits-1].(string)); n != base64.StdEncoding.EncodedLen(maxInlineBlobBytes) {
		t.Errorf("the last handle became %d bytes", n)
	}
	const refusal = "expand to more than the call may send inline"
	if _, err := a.substituteBlobHandles(t.Context(), &tool, args(fits+1)); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("%d handles: err = %v, want the refusal", fits+1, err)
	}
	if _, err := a.ValidateToolParams(t.Context(), "describe_image", args(fits+1)); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("%d handles before the gate: err = %v, want the refusal", fits+1, err)
	}

	// A tool that caps its body lower has that as its limit.
	tool.MaxBodySize = "1MB"
	a.maxBodySizes = map[string]int64{"1MB": 1 << 20}
	if _, err := a.substituteBlobHandles(t.Context(), &tool, args(1)); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("one handle over max_body_size: err = %v, want the refusal", err)
	}
}

// TestBlobParams_RefusedBeforeReading pins that a call with too many bytes is
// refused by the sizes: its files are gone from the disk, and nobody notices.
func TestBlobParams_RefusedBeforeReading(t *testing.T) {
	dir := t.TempDir()
	store, err := blob.NewStore(dir, "http://broker.local", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	list := make([]any, 0, 5)
	for range 5 {
		id, _, err := store.Put(io.LimitReader(zeros{}, maxInlineBlobBytes), "application/octet-stream", time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		list = append(list, blob.Handle(id)+"#base64")
	}
	files, err := filepath.Glob(filepath.Join(dir, "*"))
	if err != nil || len(files) != 5 {
		t.Fatalf("files = %v, %v", files, err)
	}
	for _, f := range files {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	for _, resolve := range []func(context.Context, *blob.Store, map[string]any) (map[string]any, error){ResolveBlobParams, SendBlobParams} {
		if _, err := resolve(t.Context(), store, map[string]any{testParamInput: list}); err == nil || !strings.Contains(err.Error(), "expand to more than") {
			t.Errorf("err = %v, want the refusal by size", err)
		}
	}
}

// TestBlobParams_ReadOnce pins that a file named many times is read once, and
// that the values shown before the gate are bounded together: the rest stay
// described handles.
func TestBlobParams_ReadOnce(t *testing.T) {
	dir := t.TempDir()
	store, err := blob.NewStore(dir, "http://broker.local", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	value := strings.Repeat("QUJD", 1000)
	handle := putBlobValue(t, store, value)
	const n = 100
	list := make([]any, n)
	for i := range list {
		list[i] = handle
	}
	seen, err := ResolveBlobParams(t.Context(), store, map[string]any{testParamInput: list})
	if err != nil {
		t.Fatal(err)
	}
	shown := 0
	for _, v := range seen[testParamInput].([]any) {
		if v == value {
			shown++
		} else if ref, err := blob.ParseHandleRef(v.(string)); err != nil || ref.SHA256 == "" {
			t.Fatalf("value = %.80v, want a described handle", v)
		}
	}
	if want := maxShownBlobTotal / len(value); shown != want {
		t.Errorf("%d of %d values shown, want %d", shown, n, want)
	}

	// The value is known after the first use: the file may be gone.
	bp := newBlobParams(store, false, maxInlineTotalBytes)
	if _, err := bp.handle(t.Context(), handle, blobUse{inline: true}); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	for _, f := range files {
		if err := os.Remove(f); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := bp.handle(t.Context(), handle, blobUse{inline: true}); err != nil || got != value {
		t.Errorf("the second use: %.40q, %v, want the value read before", got, err)
	}
}

// TestBlobParams_DataURLType pins that a data URL carries the media type of
// the file and nothing else of the content type, which the caller wrote, and
// that a described handle names it.
func TestBlobParams_DataURLType(t *testing.T) {
	a, store, _ := newBlobTestAdapter(t, testBaseURLExample)
	for contentType, want := range map[string]string{"image/gif; name=secret": "image/gif", "a text of the caller": "application/octet-stream"} {
		for _, size := range []int{3, 2 * maxShownBlobValue} {
			id, _, err := store.Put(strings.NewReader(strings.Repeat("A", size)), contentType, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			seen, err := a.ValidateToolParams(t.Context(), "describe_image", map[string]any{testParamModel: blob.Handle(id) + "#dataurl"})
			if err != nil {
				t.Fatal(err)
			}
			got := seen[testParamModel].(string)
			if short := strings.HasPrefix(got, "data:"+want+";base64,QUFB"); short != (size == 3) || !short && !strings.HasSuffix(got, ";type="+want) {
				t.Errorf("%q, %d bytes: the gate sees %.200s", contentType, size, got)
			}
			tool := a.spec.Backend.Tools["describe_image"]
			if sent, err := a.substituteBlobHandles(t.Context(), &tool, seen); err != nil || !strings.HasPrefix(sent[testParamModel].(string), "data:"+want+";base64,QUFB") {
				t.Errorf("%q, %d bytes: sent %.80v, %v", contentType, size, sent, err)
			}
		}
	}
}

// TestWithScriptBlobs pins which files the script of a composite or unit
// tool may send: those named by an argument as a whole, and those stored
// while it ran, but none whose handle was hidden in a text.
func TestWithScriptBlobs(t *testing.T) {
	a, store, named := newBlobTestAdapter(t, testBaseURLExample)
	hidden := putBlobValue(t, store, "main")
	hiddenID := strings.TrimSuffix(strings.TrimPrefix(hidden, "tm-blob://"), "#base64")
	time.Sleep(20 * time.Millisecond) // the clock of Windows is coarse
	ctx := WithScriptBlobs(t.Context(), map[string]any{"a": " " + hidden, "b": []any{map[string]any{"c": blob.Handle(named)}}})
	made := putBlobValue(t, store, "work")
	tool := a.spec.Backend.Tools["describe_image"]
	for handle, ok := range map[string]bool{hidden: false, blob.Handle(hiddenID) + "#url": false, made: true, blob.Handle(named) + "#base64": true} {
		args := map[string]any{testParamModel: handle}
		_, sendErr := a.substituteBlobHandles(ctx, &tool, args)
		_, checkErr := a.ValidateToolParams(ctx, "describe_image", args)
		if (sendErr == nil) != ok || (checkErr == nil) != ok {
			t.Errorf("%s: %v, %v, want allowed = %v", handle, sendErr, checkErr, ok)
		}
	}
	for id, ok := range map[string]bool{hiddenID: false, named: true} {
		file, err := a.fetchFileURL(ctx, paramTypeFile, blob.Handle(id), maxUploadBytes)
		if (err == nil) != ok {
			t.Errorf("file %s: %v, want allowed = %v", id, err, ok)
		}
		if err == nil {
			_ = file.Body.Close()
		}
	}
	// The script of a composite works under this limit.
	a.SetChildGuard(AllowAllChildGuard{})
	a.spec.Backend.Composites = map[string]dadl.CompositeDef{"trim": {
		Params: map[string]dadl.ParamDef{testParamModel: {Type: schemaTypeString}},
		Code:   "await api.describe_image({model: params.model.trim()});", Timeout: "5s",
	}}
	res, err := a.Execute(t.Context(), "trim", map[string]any{testParamModel: " " + hidden})
	if err != nil || !res.IsError || !strings.Contains(fmt.Sprint(res.Content), "not among the arguments") {
		t.Errorf("a composite that trims a text to a handle: %+v, %v, want a refusal", res, err)
	}
	// A tool of a tool: what the outer one named stays allowed.
	inner := WithScriptBlobs(ctx, map[string]any{})
	if _, err := a.substituteBlobHandles(inner, &tool, map[string]any{testParamModel: blob.Handle(named) + "#base64"}); err != nil {
		t.Errorf("a file the outer tool was given: %v", err)
	}
}

// zeros is an endless stream of zero bytes.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

// TestValidateToolParams_CompositeBlobArgs pins the arguments of a
// composite: its script may hand them on to any tool, so a handle with a
// format becomes its value and a bare one stays.
func TestValidateToolParams_CompositeBlobArgs(t *testing.T) {
	a, store, id := newBlobTestAdapter(t, testBaseURLExample)
	a.spec.Backend.Composites = map[string]dadl.CompositeDef{"both": {Params: map[string]dadl.ParamDef{
		contentTypeText: {Type: schemaTypeString}, paramTypeFile: {Type: schemaTypeString},
	}}}
	seen, err := a.ValidateToolParams(t.Context(), "both", map[string]any{contentTypeText: putBlobValue(t, store, "main"), paramTypeFile: blob.Handle(id)})
	if err != nil {
		t.Fatal(err)
	}
	if seen[contentTypeText] != "main" || seen[paramTypeFile] != blob.Handle(id) {
		t.Errorf("arguments = %v, want the value of the handle with a format and the bare handle", seen)
	}
}
