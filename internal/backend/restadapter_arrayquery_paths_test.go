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
			if _, err := a.ValidateToolParams(aqToolDelete, args); err == nil {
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
	if got := srv.seen(); !slices.Equal(got, []string{"codes%5B%5D=x1"}) {
		t.Errorf("queries = %q, want the one element", got)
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
	creds := &testCredStore{creds: map[string]string{glAccessKey: "AKIDEXAMPLE", glSecretKey: aqSigV4Secret}}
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
