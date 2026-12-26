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
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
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
// above that, and the broker URL for #url.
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
	if input["link"] != store.URL(id) {
		t.Errorf("link = %v, want the broker URL", input["link"])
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
// counted by occurrence against one limit, and that the call is refused by
// their sizes, before any of them is read.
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
