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
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Fixtures of the tests of an array query param on the other paths a
// query takes: auth, signing, the tool path's own query, pagination and
// the upload session.
const (
	aqToolDelete  = "delete_records"
	aqKeyParam    = "key"
	aqKeyCred     = "array_api_key"               //nolint:gosec // credential name, not a credential
	aqKeySecret   = "s3cr3t-array-key-0123456789" //nolint:gosec // test fixture, not a credential
	aqSigV4       = "sigv4"
	aqSigV4Region = "us-east-1"
	aqSigV4Secret = "secret-of-the-array-test" //nolint:gosec // test fixture, not a credential
	aqCursorParam = "cursor"
	aqOffsetParam = "offset"
	aqLimitParam  = "limit"
	aqWantCodesBA = "codes%5B%5D=y2&codes%5B%5D=x1"
)

// TestExecute_RequiredArrayQueryParamEmpty pins that a required array in a
// query needs an element that is not null. [] and [null] send no pair, so
// a DELETE filtered by it would reach the API without its filter; the call
// is refused before the gate as a missing parameter, as null is.
func TestExecute_RequiredArrayQueryParamEmpty(t *testing.T) {
	var srv arrayQueryServer
	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: srv.start(t),
			Tools: map[string]dadl.ToolDef{aqToolDelete: {
				Method: http.MethodDelete, Path: testPathItems,
				Params: map[string]dadl.ParamDef{
					aqParamCodes: {Type: aqTypeArray, In: paramInQuery, Required: true},
				},
			}},
		},
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.New(slog.NewTextHandler(io.Discard, nil)), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}

	for name, val := range map[string]any{
		"empty array":       []any{},
		"array of null":     []any{nil},
		"array of nulls":    []any{nil, nil},
		"typed empty slice": []string{},
		"null value":        nil,
	} {
		t.Run(name, func(t *testing.T) {
			args := map[string]any{aqParamCodes: val}
			if _, err := a.ValidateToolParams(t.Context(), aqToolDelete, args); err == nil {
				t.Error("ValidateToolParams passed the call to the gate, want a refusal")
			}
			result, err := a.Execute(context.Background(), aqToolDelete, args)
			if err != nil {
				t.Fatal(err)
			}
			if !result.IsError || result.Metadata[metadataKeyErrorCode] != dadl.ErrCodeInvalidInput {
				t.Fatalf("result = %v, want an invalid_input error", result.Content)
			}
			if text := resultText(t, result); !strings.Contains(text, `missing required parameter "codes[]"`) {
				t.Errorf("message = %s, want the missing parameter", text)
			}
		})
	}
	if got := srv.seen(); len(got) != 0 {
		t.Fatalf("the API got %q, want no request", got)
	}

	result, err := a.Execute(context.Background(), aqToolDelete, map[string]any{aqParamCodes: []any{nil, aqCodeA}})
	if err != nil || result.IsError {
		t.Fatalf("Execute with one element: %v %v", err, result)
	}
	if got := srv.seen(); !slices.Equal(got, []string{aqWantCodeA}) {
		t.Errorf("queries = %q, want the one element", got)
	}

	// An empty string is an element, as "" is a value of a required
	// string: the pair goes out with an empty value, and a gate policy
	// sees the [""] the caller sent.
	for _, val := range [][]any{{""}, {"", nil}} {
		normalized, err := a.ValidateToolParams(t.Context(), aqToolDelete, map[string]any{aqParamCodes: val})
		if err != nil {
			t.Fatalf("ValidateToolParams(%q): %v", val, err)
		}
		result, err := a.Execute(context.Background(), aqToolDelete, normalized)
		if err != nil || result.IsError {
			t.Fatalf("Execute(%q): %v %v", val, err, result)
		}
	}
	if got, want := srv.seen(), []string{aqWantCodeA, "codes%5B%5D=", "codes%5B%5D="}; !slices.Equal(got, want) {
		t.Errorf("queries = %q, want %q", got, want)
	}
}

// TestExecute_UnparsedQueryArrayDefaultRefused pins the request builder's
// backstop for an array default of a spec built without the parser, which
// refuses such a declaration when it loads a DADL (see dadl's
// TestParse_QueryArrayDefaults): a required array whose default sends no
// pair, a nested element and an element without a query form (a date)
// fail the call, whether it comes through the gate with the default filled
// in or straight to Execute, and no request is sent.
func TestExecute_UnparsedQueryArrayDefaultRefused(t *testing.T) {
	const (
		toolEmpty  = "delete_with_empty_default"
		toolNested = "list_with_nested_default"
		toolDate   = "list_with_date_default"
	)
	date := time.Date(2026, 1, 31, 0, 0, 0, 0, time.UTC)
	withDefault := func(method string, required bool, def []any) dadl.ToolDef {
		return dadl.ToolDef{Method: method, Path: testPathItems, Params: map[string]dadl.ParamDef{
			aqParamCodes: {Type: aqTypeArray, In: paramInQuery, Required: required, Default: def},
		}}
	}
	var srv arrayQueryServer
	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: srv.start(t),
			Tools: map[string]dadl.ToolDef{
				toolEmpty:  withDefault(http.MethodDelete, true, []any{nil}),
				toolNested: withDefault(testMethodGET, false, []any{aqCodeA, []any{aqCodeB}}),
				toolDate:   withDefault(testMethodGET, false, []any{date}),
			},
		},
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.New(slog.NewTextHandler(io.Discard, nil)), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}

	for _, tool := range []string{toolEmpty, toolNested, toolDate} {
		t.Run(tool, func(t *testing.T) {
			calls := map[string]map[string]any{"without the gate": {}}
			if normalized, err := a.ValidateToolParams(t.Context(), tool, map[string]any{}); err == nil {
				calls["through the gate"] = normalized
			}
			// Through the gate the default arrives as an argument and the
			// argument check answers with an error result; without it the
			// request builder fails the call.
			for how, args := range calls {
				result, err := a.Execute(context.Background(), tool, args)
				if err == nil && !result.IsError {
					t.Errorf("%s: result = %s, want the call to fail", how, resultText(t, result))
				}
			}
		})
	}
	if got := srv.seen(); len(got) != 0 {
		t.Fatalf("the API got %q, want no request", got)
	}
}

// TestExecute_BlobHandleInArrayQueryParam pins that a tm-blob handle as an
// element of a query array is resolved as it is for a scalar query
// parameter: an element with #url goes out as the broker URL, and one that
// asks for the content of the file, or for no format at all, fails the call
// without a request.
func TestExecute_BlobHandleInArrayQueryParam(t *testing.T) {
	var srv arrayQueryServer
	a := newArrayQueryAdapter(t, srv.start(t), false)
	store, err := blob.NewStore(t.TempDir(), "http://broker.local", slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	a.SetBlobStore(store)
	id, _, err := store.PutNamed(strings.NewReader(jpegContent), "image/jpeg", "scan.jpg", time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	result, err := a.Execute(context.Background(), aqToolList, map[string]any{
		aqParamCodes: []any{blob.Handle(id) + "#url", aqCodeA},
	})
	if err != nil || result.IsError {
		t.Fatalf("Execute: %v %v", err, result)
	}
	want := url.Values{aqParamCodes: {store.URL(id), aqCodeA}}
	if got := srv.seen(); len(got) != 1 || got[0] != want.Encode() {
		t.Errorf("queries = %q, want [%q]", got, want.Encode())
	}

	for _, tc := range []struct{ fragment, want string }{
		{"", "explicit format fragment"},
		{"#base64", "only for parameters in the request body"},
		{"#dataurl", "only for parameters in the request body"},
	} {
		result, err = a.Execute(context.Background(), aqToolList, map[string]any{aqParamCodes: []any{aqCodeA, blob.Handle(id) + tc.fragment}})
		if err != nil {
			t.Fatal(err)
		}
		if !result.IsError || !strings.Contains(resultText(t, result), tc.want) {
			t.Errorf("handle with %q: result = %s, want an error with %q", tc.fragment, resultText(t, result), tc.want)
		}
	}
	if got := srv.seen(); len(got) != 1 {
		t.Errorf("the API got %q, want only the first request", got)
	}
}

// TestExecute_ArrayQueryParamWithQueryKey pins an array beside an API key
// the backend sends in the query (auth.inject_into: query): the elements
// keep their order, the key goes out once, an array declared under the
// key's own name cannot add values to it, and the debug log shows the
// elements but not the key.
func TestExecute_ArrayQueryParamWithQueryKey(t *testing.T) {
	var srv arrayQueryServer
	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: srv.start(t),
			Auth: dadl.AuthConfig{Type: "apikey", Credential: aqKeyCred, InjectInto: authInjectQuery, QueryParam: aqKeyParam},
			Tools: map[string]dadl.ToolDef{aqToolList: {
				Method: testMethodGET, Path: testPathItems,
				Params: map[string]dadl.ParamDef{
					aqParamCodes: {Type: aqTypeArray, In: paramInQuery},
					aqKeyParam:   {Type: aqTypeArray, In: paramInQuery},
				},
			}},
		},
	}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	a, err := NewRESTAdapter(spec, &testCredStore{creds: map[string]string{aqKeyCred: aqKeySecret}}, logger, testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}

	result, err := a.Execute(context.Background(), aqToolList, map[string]any{
		aqParamCodes: []any{aqCodeB, aqCodeA},
		aqKeyParam:   []any{"smuggled-1", "smuggled-2"},
	})
	if err != nil || result.IsError {
		t.Fatalf("Execute: %v %v", err, result)
	}
	want := aqWantCodesBA + "&" + aqKeyParam + "=" + aqKeySecret
	if got := srv.seen(); !slices.Equal(got, []string{want}) {
		t.Errorf("queries = %q, want [%q]", got, want)
	}

	out := logs.String()
	if strings.Contains(out, aqKeySecret) {
		t.Errorf("the debug log carries the API key:\n%s", out)
	}
	if wantLog := aqWantCodesBA + "&" + aqKeyParam + "=%5BREDACTED%5D"; !strings.Contains(out, wantLog) {
		t.Errorf("the debug log lacks %q:\n%s", wantLog, out)
	}
}

// TestExecute_ArrayQueryParamSigV4 pins the one place where the elements
// of an array do not keep the caller's order: the sigv4 signer sends the
// query in its canonical form, sorted by name and then by value, as SigV4
// servers sort it to check the signature.
func TestExecute_ArrayQueryParamSigV4(t *testing.T) {
	var srv arrayQueryServer
	spec := &dadl.Spec{Backend: dadl.BackendDef{
		Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: srv.start(t),
		Auth: dadl.AuthConfig{
			Type:                aqSigV4,
			AccessKeyCredential: glAccessKey,
			SecretKeyCredential: glSecretKey,
			Region:              aqSigV4Region,
			Service:             "s3",
		},
		Tools: map[string]dadl.ToolDef{aqToolList: {
			Method: testMethodGET, Path: "/bkt",
			Params: map[string]dadl.ParamDef{aqParamCodes: {Type: aqTypeArray, In: paramInQuery}},
		}},
	}}
	creds := &testCredStore{creds: map[string]string{glAccessKey: "AKIDARRAYEXAMPLE", glSecretKey: aqSigV4Secret}}
	a, err := NewRESTAdapter(spec, creds, slog.New(slog.NewTextHandler(io.Discard, nil)), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.Execute(context.Background(), aqToolList, map[string]any{aqParamCodes: []any{aqCodeB, aqCodeA, aqCodeB}})
	if err != nil || result.IsError {
		t.Fatalf("Execute: %v %v", err, result)
	}
	const want = "codes%5B%5D=x1&codes%5B%5D=y2&codes%5B%5D=y2"
	if got := srv.seen(); !slices.Equal(got, []string{want}) {
		t.Errorf("queries = %q, want [%q]", got, want)
	}
}

// TestBuildToolURL_ArrayAfterPathQuery pins that the pairs of an array
// follow the tool path's own query, which stays first and unchanged, also
// when the array has the name of one of its keys.
func TestBuildToolURL_ArrayAfterPathQuery(t *testing.T) {
	a := &RESTAdapter{spec: &dadl.Spec{Backend: dadl.BackendDef{BaseURL: testBaseURLExample}}}
	tool := &dadl.ToolDef{
		Path:   "/search?ids=0&kind=issue",
		Params: map[string]dadl.ParamDef{aqParamIDs: {Type: aqTypeArray, In: paramInQuery}},
	}
	got, err := a.buildToolURL(tool, map[string]any{aqParamIDs: []any{aqCodeB, aqCodeA}})
	if err != nil {
		t.Fatal(err)
	}
	if want := testBaseURLExample + "/search?ids=0&kind=issue&ids=y2&ids=x1"; got != want {
		t.Errorf("URL = %q, want %q", got, want)
	}
}

// TestPaginate_ArrayQueryParamCursorAndOffset pins for the cursor and the
// offset strategy what TestPaginate_ArrayQueryParamOnEveryPage pins for
// pages: the page after the first carries the array as the first did,
// beside the values the paginator advanced.
func TestPaginate_ArrayQueryParamCursorAndOffset(t *testing.T) {
	tests := []struct {
		name   string
		config *dadl.PaginationConfig
		extra  map[string]dadl.ParamDef
		second func(url.Values) bool
		want   []string
	}{
		{
			name: "cursor",
			config: &dadl.PaginationConfig{
				Strategy: aqCursorParam,
				Request:  dadl.PaginationRequest{CursorParam: aqCursorParam},
				Response: dadl.PaginationResponse{NextCursor: "$[-1].next"},
				Behavior: testPaginationAuto, MaxPages: 5,
			},
			extra:  map[string]dadl.ParamDef{aqCursorParam: {Type: schemaTypeString, In: paramInQuery}},
			second: func(q url.Values) bool { return q.Get(aqCursorParam) == "c2" },
			want:   []string{aqWantCodesBA, aqWantCodesBA + "&cursor=c2"},
		},
		{
			name: "offset",
			config: &dadl.PaginationConfig{
				Strategy: aqOffsetParam,
				Request:  dadl.PaginationRequest{OffsetParam: aqOffsetParam, LimitParam: aqLimitParam, LimitDefault: 2},
				Behavior: testPaginationAuto, MaxPages: 5,
			},
			extra: map[string]dadl.ParamDef{
				aqOffsetParam: {Type: schemaTypeInteger, In: paramInQuery},
				aqLimitParam:  {Type: schemaTypeInteger, In: paramInQuery},
			},
			second: func(q url.Values) bool { return q.Get(aqOffsetParam) == "2" },
			want:   []string{aqWantCodesBA, aqWantCodesBA + "&limit=2&offset=2"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := arrayQueryServer{second: tt.second}
			a := newArrayQueryAdapterWith(t, srv.start(t), tt.config, tt.extra)
			result, err := a.Execute(context.Background(), aqToolList, map[string]any{aqParamCodes: []any{aqCodeB, aqCodeA}})
			if err != nil || result.IsError {
				t.Fatalf("Execute: %v %v", err, result)
			}
			if got := srv.seen(); !slices.Equal(got, tt.want) {
				t.Errorf("queries = %q, want %q", got, tt.want)
			}
			if text := resultText(t, result); !strings.Contains(text, `"id":3`) {
				t.Errorf("result = %s, want the items of both pages", text)
			}
		})
	}
}

// TestUpload_SessionURLKeepsArrayQuery pins that the session request of a
// resumable upload, whose query is parsed and encoded again to add
// uploadType, keeps the elements of an array query param in their order.
func TestUpload_SessionURLKeepsArrayQuery(t *testing.T) {
	a := &RESTAdapter{spec: &dadl.Spec{Backend: dadl.BackendDef{BaseURL: testBaseURLExample}}}
	tool := &dadl.ToolDef{
		Path:   "/upload",
		Params: map[string]dadl.ParamDef{aqParamCodes: {Type: aqTypeArray, In: paramInQuery}},
	}
	u := &uploadRun{a: a, tool: tool, params: map[string]any{aqParamCodes: []any{aqCodeB, aqCodeA, aqCodeB}}}
	got, err := u.sessionRequestURL()
	if err != nil {
		t.Fatal(err)
	}
	if want := aqWantCodesBA + "&codes%5B%5D=y2&uploadType=resumable"; got.RawQuery != want {
		t.Errorf("query = %q, want %q", got.RawQuery, want)
	}
}
