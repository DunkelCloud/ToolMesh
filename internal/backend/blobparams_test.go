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
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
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
	if out, err := sendBlobs(t.Context(), a, &tool, map[string]any{testParamModel: right.String()}); err != nil || out[testParamModel] != base64.StdEncoding.EncodeToString([]byte(jpegContent)) {
		t.Fatalf("the content the handle describes: %v, %v", out, err)
	}
	otherDigest, otherSize := right, right
	otherDigest.SHA256 = strings.Repeat("0", len(digest))
	otherSize.Size++
	for _, ref := range []blob.HandleRef{otherDigest, otherSize} {
		args := map[string]any{testParamModel: ref.String()}
		if _, err := sendBlobs(t.Context(), a, &tool, args); err == nil || !strings.Contains(err.Error(), "not the one the handle describes") {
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
		if _, err := sendBlobs(t.Context(), a, &tool, args); err == nil || !strings.Contains(err.Error(), "only for parameters in the request body") {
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
	out, err := sendBlobs(t.Context(), a, &tool, args(fits))
	if err != nil {
		t.Fatalf("%d handles within the limit: %v", fits, err)
	}
	if n := len(out[testParamInput].(map[string]any)["images"].([]any)[fits-1].(string)); n != base64.StdEncoding.EncodedLen(maxInlineBlobBytes) {
		t.Errorf("the last handle became %d bytes", n)
	}
	const refusal = "expand to more than the call may send inline"
	if _, err := sendBlobs(t.Context(), a, &tool, args(fits+1)); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("%d handles: err = %v, want the refusal", fits+1, err)
	}
	if _, err := a.ValidateToolParams(t.Context(), "describe_image", args(fits+1)); err == nil || !strings.Contains(err.Error(), refusal) {
		t.Errorf("%d handles before the gate: err = %v, want the refusal", fits+1, err)
	}

	// A tool that caps its body lower has that as its limit.
	tool.MaxBodySize = "1MB"
	a.maxBodySizes = map[string]int64{"1MB": 1 << 20}
	if _, err := sendBlobs(t.Context(), a, &tool, args(1)); err == nil || !strings.Contains(err.Error(), refusal) {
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
	for _, resolve := range []func(context.Context, *blob.Store, map[string]any) (map[string]any, error){ResolveBlobParams, sendScriptBlobs} {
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
			if sent, err := sendBlobs(t.Context(), a, &tool, seen); err != nil || !strings.HasPrefix(sent[testParamModel].(string), "data:"+want+";base64,QUFB") {
				t.Errorf("%q, %d bytes: sent %.80v, %v", contentType, size, sent, err)
			}
		}
	}
}

// sendBlobs puts the content of handles into the arguments of a tool, for a
// call that has ended when it returns.
func sendBlobs(ctx context.Context, a *RESTAdapter, tool *dadl.ToolDef, params map[string]any) (map[string]any, error) {
	sent, done, err := a.substituteBlobHandles(ctx, tool, params)
	done()
	return sent, err
}

// sendScriptBlobs is sendBlobs for a tool that knows no handles.
func sendScriptBlobs(ctx context.Context, store *blob.Store, params map[string]any) (map[string]any, error) {
	sent, done, err := SendBlobParams(ctx, store, params)
	done()
	return sent, err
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
		_, sendErr := sendBlobs(ctx, a, &tool, args)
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
	// A tool of a tool: what the outer one named stays allowed, and what its
	// script names for the inner one does not become allowed by that.
	inner := WithScriptBlobs(ctx, map[string]any{testParamModel: hidden})
	if _, err := sendBlobs(inner, a, &tool, map[string]any{testParamModel: blob.Handle(named) + "#base64"}); err != nil {
		t.Errorf("a file the outer tool was given: %v", err)
	}
	if _, err := sendBlobs(inner, a, &tool, map[string]any{testParamModel: hidden}); err == nil {
		t.Error("a file only the outer script named was sent")
	}
	// An argument names the file in one form, not in every one.
	formed := WithScriptBlobs(t.Context(), map[string]any{"a": blob.Handle(named) + "#url"})
	for form, ok := range map[string]bool{"#url": true, "#base64": false} {
		if _, err := sendBlobs(formed, a, &tool, map[string]any{testParamModel: blob.Handle(named) + form}); (err == nil) != ok {
			t.Errorf("named as #url, sent as %s: %v", form, err)
		}
	}
}

// TestWithScriptBlobs_UploadTool pins the same for a tool that sends a file
// in chunks.
func TestWithScriptBlobs_UploadTool(t *testing.T) {
	fx := newUploadFixture(t)
	handle, data := fx.file(t, 300)
	time.Sleep(20 * time.Millisecond) // the clock of Windows is coarse
	args := map[string]any{upParamTitle: upTitle, upParamFile: handle}
	// In this order: a finished upload answers the same call from its record.
	for i, text := range []string{" " + handle, handle} {
		ok := i == 1
		ctx, cancel := context.WithTimeout(WithScriptBlobs(t.Context(), map[string]any{"note": text}), 10*time.Second)
		res, err := fx.a.Execute(ctx, upTool, args)
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		if sent := len(fx.srv.received()) == len(data); sent != ok || res.IsError == ok {
			t.Errorf("argument %q: file sent = %v, result %+v", text, sent, res.Content)
		}
	}
}

// TestWithScriptBlobs_UploadURL pins that a file which arrives over an upload
// URL while the script runs does not count as stored by the script: whoever
// made the URL knew the handle before.
func TestWithScriptBlobs_UploadURL(t *testing.T) {
	a, store, _ := newBlobTestAdapter(t, testBaseURLExample)
	limits := blob.UploadLimits{MaxBytes: 1 << 10, DefaultTTL: time.Hour, MaxTTL: time.Hour}
	up, err := store.NewUploadURL(blob.UploadURLRequest{Owner: "u"}, limits)
	if err != nil {
		t.Fatal(err)
	}
	handle := blob.Handle(up.BlobID) + "#base64"
	hidden := WithScriptBlobs(t.Context(), map[string]any{"a": " " + handle})
	named := WithScriptBlobs(t.Context(), map[string]any{"a": handle})
	u, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	store.HandleUploadURL(rec, httptest.NewRequestWithContext(t.Context(), http.MethodPut, u.Path, strings.NewReader("content")), limits)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body)
	}
	tool := a.spec.Backend.Tools["describe_image"]
	if _, err := sendBlobs(hidden, a, &tool, map[string]any{testParamModel: handle}); err == nil {
		t.Error("a file whose handle was hidden in a text was sent")
	}
	if _, err := sendBlobs(named, a, &tool, map[string]any{testParamModel: handle}); err != nil {
		t.Errorf("a file that an argument names: %v", err)
	}
}

// TestInlineInFlight pins that the calls which send large files as text wait
// for each other, so that they do not take any amount of memory together, and
// that those of one user keep no other user waiting.
func TestInlineInFlight(t *testing.T) {
	arrived, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		arrived <- struct{}{}
		<-release
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	a, store, small := newBlobTestAdapter(t, srv.URL)
	id, _, err := store.Put(io.LimitReader(zeros{}, freeInlineBytes), contentTypeOctetStream, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	large := map[string]any{testParamModel: blob.Handle(id) + "#base64"}
	short := func(ctx context.Context) context.Context {
		ctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	other := userctx.WithUserContext(t.Context(), &userctx.UserContext{UserID: "somebody else"})
	// Other calls of the user hold all of their room.
	give, err := inlineInFlight.Acquire(t.Context(), maxInlineTotalBytes)
	if err != nil {
		t.Fatal(err)
	}
	res, err := a.Execute(short(t.Context()), "describe_image", large)
	if err != nil || !res.IsError || !strings.Contains(fmt.Sprint(res.Content), "left no room") || res.FailureClass != toolerr.ClassTimeout {
		t.Fatalf("without room: %+v, %v", res, err)
	}
	call := func(ctx context.Context, args map[string]any) chan bool {
		done := make(chan bool, 1)
		go func() {
			res, err := a.Execute(ctx, "describe_image", args)
			done <- err == nil && !res.IsError
		}()
		return done
	}
	passes := func(what string, done chan bool) {
		t.Helper()
		<-arrived
		release <- struct{}{}
		if !<-done {
			t.Errorf("%s: the call failed", what)
		}
	}
	passes("small file", call(t.Context(), map[string]any{testParamModel: blob.Handle(small) + "#base64"}))
	passes("another user", call(other, large))
	give()
	done := call(t.Context(), large)
	<-arrived
	if _, err := inlineInFlight.Acquire(short(t.Context()), maxInlineTotalBytes); err == nil {
		t.Fatal("a call that waits for its API takes no room")
	}
	release <- struct{}{}
	if !<-done {
		t.Error("the call with a large file failed")
	}
	if give, err = inlineInFlight.Acquire(short(t.Context()), maxInlineTotalBytes); err != nil {
		t.Fatal("a call that ended still takes room")
	}
	give()
}

// TestFilesInFlight pins the same for the files of multipart requests, which
// are in memory while the request is sent, and that the room is given back
// when a request is sent again and when the call has ended.
func TestFilesInFlight(t *testing.T) {
	requests := make(chan chan int) // each takes the status of its answer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		status := make(chan int)
		requests <- status
		w.WriteHeader(<-status)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	file := dadl.ParamDef{Type: dadl.ParamTypeFileURL, In: paramInBody}
	a, err := NewRESTAdapter(&dadl.Spec{Spec: testDADLSpecURL, Backend: dadl.BackendDef{Name: testBackendNameTestAPI, Type: transportTypeREST, BaseURL: srv.URL,
		Tools: map[string]dadl.ToolDef{upTool: {Method: http.MethodPut, Path: "/up", ContentType: dadl.ContentTypeMultipartForm,
			Params: map[string]dadl.ParamDef{"a": file, "b": file},
			Errors: &dadl.ErrorConfig{RetryOn: []int{http.StatusServiceUnavailable}, RetryStrategy: &dadl.RetryStrategyConfig{MaxRetries: 1, InitialDelay: testDelay1ms}}}}}},
		&testCredStore{}, slog.New(slog.DiscardHandler), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	store, err := blob.NewStore(t.TempDir(), "http://broker.local", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	a.SetBlobStore(store)
	handle := func(size int64) string {
		id, _, err := store.Put(io.LimitReader(zeros{}, size), contentTypeOctetStream, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return blob.Handle(id)
	}
	half := handle(maxUploadBytes/2 + 1)
	call := func(ctx context.Context, args map[string]any) chan *ToolResult {
		done := make(chan *ToolResult, 1)
		go func() {
			res, err := a.Execute(ctx, upTool, args)
			if err != nil {
				res = errorToolResult(err)
			}
			done <- res
		}()
		return done
	}
	// Each file is within the limit of the tool, both together are not.
	if res := <-call(t.Context(), map[string]any{"a": half, "b": half}); !res.IsError || !strings.Contains(fmt.Sprint(res.Content), "max_body_size") {
		t.Errorf("two files over the limit together: %+v", res)
	}
	free := func() bool {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		defer cancel()
		give, err := filesInFlight.Acquire(ctx, maxUploadBytes)
		if err == nil {
			give()
		}
		return err == nil
	}
	if !free() {
		t.Fatal("a refused call still takes room")
	}
	first := call(t.Context(), map[string]any{"a": half})
	request := <-requests
	short, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if res := <-call(short, map[string]any{"a": half}); !strings.Contains(fmt.Sprint(res.Content), "left no room") || res.FailureClass != toolerr.ClassTimeout {
		t.Errorf("without room: %+v", res)
	}
	for what, args := range map[string]map[string]any{"small file": {"a": handle(10)}, "another user": {"a": half}} {
		ctx := t.Context()
		if what == "another user" {
			ctx = userctx.WithUserContext(ctx, &userctx.UserContext{UserID: "somebody else"})
		}
		done := call(ctx, args)
		<-requests <- http.StatusOK
		if res := <-done; res.IsError {
			t.Errorf("%s: %+v", what, res)
		}
	}
	request <- http.StatusServiceUnavailable
	request = <-requests // sent again
	if free() {
		t.Error("a call that waits for its API takes no room")
	}
	request <- http.StatusOK
	if res := <-first; res.IsError {
		t.Errorf("the call sent twice: %+v", res)
	}
	if !free() {
		t.Error("a call that ended still takes room")
	}
}

// A file whose host closes the connection while the call waits for room fails
// the call with an error that says so.
func TestFilesInFlight_HostOfTheFileDoesNotWait(t *testing.T) {
	files := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Length", strconv.Itoa(2*freeInlineBytes))
		_, _ = io.WriteString(w, "the beginning")
		_ = http.NewResponseController(w).Flush()
	}))
	defer files.Close()
	a, err := NewRESTAdapter(&dadl.Spec{Spec: testDADLSpecURL, Backend: dadl.BackendDef{Name: testBackendNameTestAPI, Type: transportTypeREST, BaseURL: files.URL,
		Tools: map[string]dadl.ToolDef{upTool: {Method: http.MethodPut, Path: "/up", ContentType: dadl.ContentTypeMultipartForm,
			Params: map[string]dadl.ParamDef{"a": {Type: dadl.ParamTypeFileURL, In: paramInBody}}}}}},
		&testCredStore{}, slog.New(slog.DiscardHandler), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	for _, wait := range []bool{false, true} {
		if wait {
			give, err := filesInFlight.Acquire(t.Context(), maxUploadBytes)
			if err != nil {
				t.Fatal(err)
			}
			time.AfterFunc(1100*time.Millisecond, give)
		}
		res, err := a.Execute(t.Context(), upTool, map[string]any{"a": files.URL})
		if err != nil {
			res = errorToolResult(err)
		}
		if text := fmt.Sprint(res.Content); !res.IsError || strings.Contains(text, "had waited 1s") != wait {
			t.Errorf("wait = %v: %s", wait, text)
		}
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
