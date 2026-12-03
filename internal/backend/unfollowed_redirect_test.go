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
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// unfollowedLanding is the path a followed redirect of redirectServer leads
// to.
const unfollowedLanding = "/landing"

// redirectServer answers a request for unfollowedLanding with a result and
// every other request with status, carrying location as its Location header
// when it is not empty and an error message as its body (which the HTTP
// server drops for a 304).
func redirectServer(t *testing.T, status int, location string) (baseURL string, requests *atomic.Int32) {
	t.Helper()
	requests = &atomic.Int32{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		if r.URL.Path == unfollowedLanding {
			_, _ = w.Write([]byte(sequenceResult))
			return
		}
		if location != "" {
			w.Header().Set(headerLocation, location)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"message": "` + sequenceMessage(status) + `"}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL, requests
}

// TestRESTAdapter_UnfollowedRedirectIsAnError pins DADL spec §8 for a 3xx the
// HTTP client hands back instead of following: it fails the call with the
// code unexpected_status, with and without an errors block, and its body is
// never passed on as the result. A redirect the client follows still leads
// to the result.
func TestRESTAdapter_UnfollowedRedirectIsAnError(t *testing.T) {
	tests := []struct {
		name         string
		status       int
		location     string
		wantRequests int32
		wantError    bool
	}{
		{name: "304 Not Modified", status: http.StatusNotModified, wantRequests: 1, wantError: true},
		{name: "300 Multiple Choices", status: http.StatusMultipleChoices, wantRequests: 1, wantError: true},
		{name: "302 without Location", status: http.StatusFound, wantRequests: 1, wantError: true},
		{name: "followed 302", status: http.StatusFound, location: unfollowedLanding, wantRequests: 2},
	}
	errorBlocks := []struct {
		name string
		errs func() *dadl.ErrorConfig
	}{
		{name: "no errors block", errs: func() *dadl.ErrorConfig { return nil }},
		{name: "errors block", errs: func() *dadl.ErrorConfig { return fastRetries(2) }},
	}
	for _, tt := range tests {
		for _, eb := range errorBlocks {
			t.Run(tt.name+", "+eb.name, func(t *testing.T) {
				baseURL, requests := redirectServer(t, tt.status, tt.location)
				a := statsAdapter(t, baseURL, nil, eb.errs())

				result, err := a.Execute(context.Background(), testToolStats, nil)
				if err != nil {
					t.Fatal(err)
				}
				text := resultText(t, result)
				if got := requests.Load(); got != tt.wantRequests {
					t.Errorf("backend saw %d request(s), want %d", got, tt.wantRequests)
				}
				if !tt.wantError {
					if result.IsError || !strings.Contains(text, sequenceResult) {
						t.Errorf("result = %q (error %v), want the result behind the redirect", text, result.IsError)
					}
					return
				}
				assertUnexpectedStatus(t, result, tt.status)
			})
		}
	}
}

// TestRESTAdapter_UnfollowedRedirectIsNotStreamed checks the streamed binary
// path: the body of a 3xx the client did not follow is no file, so it is not
// handed to the file broker, and the call fails.
func TestRESTAdapter_UnfollowedRedirectIsNotStreamed(t *testing.T) {
	baseURL, requests := redirectServer(t, http.StatusFound, "")

	var uploads atomic.Int32
	broker := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		uploads.Add(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"file_id":"f-1","url":"https://files.example.com/f-1"}`))
	}))
	t.Cleanup(broker.Close)

	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: baseURL,
			Tools: map[string]dadl.ToolDef{
				testToolStats: {Method: testMethodGET, Path: "/", Response: &dadl.ResponseConfig{
					Binary: true, Streaming: true, StreamHandling: glCollect, ContentType: testContentTypeAudioMPEG,
				}},
			},
		},
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	a.SetFileBroker(&FileBrokerClient{BaseURL: broker.URL, HTTPClient: http.DefaultClient})

	result, err := a.Execute(context.Background(), testToolStats, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := resultText(t, result)
	if !result.IsError {
		t.Fatalf("expected an error result, got %q", text)
	}
	assertUnexpectedStatus(t, result, http.StatusFound)
	if got := uploads.Load(); got != 0 {
		t.Errorf("file broker received %d upload(s), want none", got)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("backend saw %d request(s), want 1", got)
	}
}

// assertUnexpectedStatus fails the test unless result is the error of a call
// that ended on an unfollowed status: the code unexpected_status and the
// status, in the metadata and in the text.
func assertUnexpectedStatus(t *testing.T, result *ToolResult, status int) {
	t.Helper()
	text := resultText(t, result)
	if !result.IsError {
		t.Fatalf("expected an error result, got %q", text)
	}
	if got := result.Metadata[metadataKeyErrorCode]; got != dadl.ErrCodeUnexpectedStatus {
		t.Errorf("error code = %v, want %q", got, dadl.ErrCodeUnexpectedStatus)
	}
	if got := result.Metadata[metadataKeyStatusCode]; got != status {
		t.Errorf("status = %v, want %d", got, status)
	}
	if want := fmt.Sprintf("[%s] HTTP %d", dadl.ErrCodeUnexpectedStatus, status); !strings.Contains(text, want) {
		t.Errorf("result text = %q, want it to contain %q", text, want)
	}
}

// TestRESTAdapter_UnreplayableRedirectIsAnError covers a 307 that the HTTP
// client hands back because the request body, a streamed file_url, cannot be
// sent again: the call fails, and the target of the redirect sees nothing.
func TestRESTAdapter_UnreplayableRedirectIsAnError(t *testing.T) {
	fileSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(testHeaderContentType, testContentTypePDF)
		_, _ = w.Write([]byte("%PDF-1.7 payload of the redirect test"))
	}))
	t.Cleanup(fileSrv.Close)

	var requests, landed atomic.Int32
	backendSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.URL.Path == unfollowedLanding {
			landed.Add(1)
			_, _ = w.Write([]byte(sequenceResult))
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set(headerLocation, unfollowedLanding)
		w.WriteHeader(http.StatusTemporaryRedirect)
		_, _ = w.Write([]byte(sequenceResult))
	}))
	t.Cleanup(backendSrv.Close)

	a := newFileURLAdapter(t, tikaLikeSpec(backendSrv.URL))
	result, err := a.Execute(context.Background(), testToolExtractText, map[string]any{
		paramTypeFile: fileSrv.URL + "/report.pdf",
	})
	if err != nil {
		t.Fatal(err)
	}
	assertUnexpectedStatus(t, result, http.StatusTemporaryRedirect)
	if got := requests.Load(); got != 1 {
		t.Errorf("backend saw %d request(s), want 1", got)
	}
	if got := landed.Load(); got != 0 {
		t.Errorf("the target of the redirect saw %d request(s), want none", got)
	}
}

// TestRESTAdapter_RedirectAfterNotReadyIsAnError covers a tool without an
// errors block whose not_ready_on retry is answered with a 3xx the client
// does not follow: the call ends on that answer, as an error.
func TestRESTAdapter_RedirectAfterNotReadyIsAnError(t *testing.T) {
	baseURL, requests := sequenceServer(t, http.StatusAccepted, http.StatusFound)
	a := statsAdapter(t, baseURL, []int{http.StatusAccepted}, nil)

	result, err := a.Execute(context.Background(), testToolStats, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertUnexpectedStatus(t, result, http.StatusFound)
	if got := requests.Load(); got != 2 {
		t.Errorf("backend saw %d request(s), want 2", got)
	}
}

// TestRESTAdapter_RedirectFromForeignHostIsAnError covers a 3xx that a host
// on another origin, reached by a followed redirect, answers without a
// Location: the call fails, and that host's body is not the result.
func TestRESTAdapter_RedirectFromForeignHostIsAnError(t *testing.T) {
	var foreignHits atomic.Int32
	foreign := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		foreignHits.Add(1)
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write([]byte(sequenceResult))
	}))
	t.Cleanup(foreign.Close)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, foreign.URL+unfollowedLanding, http.StatusFound)
	}))
	t.Cleanup(origin.Close)

	auth := dadl.AuthConfig{Type: redirectTestAuthType, Credential: redirectTestCredential, HeaderName: redirectTestHeader}
	a := redirectTestAdapter(t, origin.URL, auth, foreign.URL)
	result, err := a.Execute(context.Background(), redirectTestTool, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertUnexpectedStatus(t, result, http.StatusFound)
	if got := foreignHits.Load(); got != 1 {
		t.Errorf("foreign host saw %d request(s), want 1", got)
	}
}

// errorBodySecret is the value that the error answers of the redaction test
// carry in their redacted field.
const errorBodySecret = "s3cr3t-value" //nolint:gosec // test fixture, not a credential

// errorBodyRedactPath is the redact path of the error body tests, which
// names the field token, and errorBodyKept is a field of their answers that
// is not redacted.
const (
	errorBodyRedactPath = "$.token"
	errorBodyKept       = `"x":1`
)

// errorBodyAdapter builds an adapter whose one tool, testToolStats, has the
// response config rc and no errors block, against a server that answers
// every request with status and body.
func errorBodyAdapter(t *testing.T, status int, body []byte, rc *dadl.ResponseConfig) *RESTAdapter {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: srv.URL,
			Tools: map[string]dadl.ToolDef{
				testToolStats: {Method: testMethodGET, Path: "/", Response: rc},
			},
		},
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// paddedErrorBody returns a JSON object of size bytes that carries
// errorBodySecret in its field token, followed by "x":1 and a field zpad that
// fills it up, so that the redacted and re-encoded object (which sorts its
// keys) starts with the placeholder and "x":1.
func paddedErrorBody(t *testing.T, size int) []byte {
	t.Helper()
	head := `{"token":"` + errorBodySecret + `",` + errorBodyKept + `,"zpad":"`
	tail := `"}`
	if size < len(head)+len(tail) {
		t.Fatalf("size %d is too small for the padded body", size)
	}
	return []byte(head + strings.Repeat("p", size-len(head)-len(tail)) + tail)
}

// TestRESTAdapter_ErrorBodyHonorsRedact pins DADL spec §9.3 for the error
// text of a tool without an errors block, which quotes the API's answer: on a
// tool with response.redact the quote is redacted, or left out when the
// redaction cannot be applied to it, for an unfollowed 3xx as for a 4xx. An
// answer over errorBodyRedactLimit is left out without being parsed.
func TestRESTAdapter_ErrorBodyHonorsRedact(t *testing.T) {
	redact := []string{errorBodyRedactPath}
	jsonBody := []byte(`{"token":"` + errorBodySecret + `",` + errorBodyKept + `}`)
	tests := []struct {
		name      string
		status    int
		body      []byte
		rc        *dadl.ResponseConfig
		wantCode  string
		wantQuote string // "" = the body is left out
	}{
		{name: "3xx, redact", status: http.StatusMultipleChoices, body: jsonBody,
			rc: &dadl.ResponseConfig{Redact: redact}, wantCode: dadl.ErrCodeUnexpectedStatus, wantQuote: errorBodyKept},
		{name: "4xx, redact", status: http.StatusNotFound, body: jsonBody,
			rc: &dadl.ResponseConfig{Redact: redact}, wantCode: dadl.ErrCodeNotFound, wantQuote: errorBodyKept},
		{name: "redact after a transform", status: http.StatusFound, body: jsonBody,
			rc: &dadl.ResponseConfig{Transform: "{token: .token}", Redact: redact}, wantCode: dadl.ErrCodeUnexpectedStatus},
		{name: "redact after a result_path", status: http.StatusFound, body: jsonBody,
			rc: &dadl.ResponseConfig{ResultPath: "$.payload", Redact: redact}, wantCode: dadl.ErrCodeUnexpectedStatus},
		{name: "redact on a body that is not JSON", status: http.StatusFound, body: []byte("token=" + errorBodySecret),
			rc: &dadl.ResponseConfig{Redact: redact}, wantCode: dadl.ErrCodeUnexpectedStatus},
		{name: "redact on a JSON body at the parse limit", status: http.StatusNotFound,
			body: paddedErrorBody(t, errorBodyRedactLimit),
			rc:   &dadl.ResponseConfig{Redact: redact}, wantCode: dadl.ErrCodeNotFound, wantQuote: errorBodyKept},
		{name: "redact on a JSON body over the parse limit", status: http.StatusNotFound,
			body: paddedErrorBody(t, errorBodyRedactLimit+1),
			rc:   &dadl.ResponseConfig{Redact: redact}, wantCode: dadl.ErrCodeNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := errorBodyAdapter(t, tt.status, tt.body, tt.rc)
			result, err := a.Execute(context.Background(), testToolStats, nil)
			if err != nil {
				t.Fatal(err)
			}
			text := resultText(t, result)
			if !result.IsError {
				t.Fatalf("expected an error result, got %q", text)
			}
			if got := result.Metadata[metadataKeyErrorCode]; got != tt.wantCode {
				t.Errorf("error code = %v, want %q", got, tt.wantCode)
			}
			if strings.Contains(text, errorBodySecret) {
				t.Errorf("result text = %q carries the redacted value", text)
			}
			wantQuote := tt.wantQuote
			if wantQuote == "" {
				wantQuote = errorBodyWithheld
			} else if !strings.Contains(text, dadl.RedactedPlaceholder) {
				t.Errorf("result text = %q, want the placeholder of the redacted value", text)
			}
			if !strings.Contains(text, wantQuote) {
				t.Errorf("result text = %q, want it to contain %q", text, wantQuote)
			}
		})
	}

	// Without response.redact the answer is quoted as it came.
	a := errorBodyAdapter(t, http.StatusMultipleChoices, jsonBody, nil)
	result, err := a.Execute(context.Background(), testToolStats, nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, result); !result.IsError || !strings.Contains(text, string(jsonBody)) {
		t.Errorf("result = %q (error %v), want an error that quotes the answer", text, result.IsError)
	}
}

// TestRESTAdapter_LargeErrorBodyOfBinaryRedactTool pins that the error
// answer of a binary tool, which may be up to maxStreamingBytes large, is not
// parsed for a response.redact that the tool takes from the defaults: the
// quote is left out. Parsing a large JSON array costs many times its size in
// memory, and the quote would keep only its first few KiB.
func TestRESTAdapter_LargeErrorBodyOfBinaryRedactTool(t *testing.T) {
	body := append([]byte("["), bytes.Repeat([]byte("0,"), 2<<20)...)
	body = append(body, []byte("0]")...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		w.WriteHeader(http.StatusFound)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: srv.URL,
			Defaults: dadl.DefaultsConfig{
				Response: &dadl.ResponseConfig{Redact: []string{errorBodyRedactPath}},
			},
			Tools: map[string]dadl.ToolDef{
				testToolStats: {Method: testMethodGET, Path: "/",
					Response: &dadl.ResponseConfig{Binary: true, ContentType: testContentTypeAudioMPEG}},
			},
		},
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.Execute(context.Background(), testToolStats, nil)
	if err != nil {
		t.Fatal(err)
	}
	text := resultText(t, result)
	if !result.IsError {
		t.Fatalf("expected an error result, got %d bytes", len(text))
	}
	assertUnexpectedStatus(t, result, http.StatusFound)
	if !strings.Contains(text, errorBodyWithheld) || strings.Contains(text, "[0,0") {
		t.Errorf("result text = %.200q, want the answer left out", text)
	}
}

// TestRESTAdapter_ErrorBodyIsCut pins that the error text of a tool without
// an errors block quotes at most errorBodyLimit bytes of the answer, also the
// large body of a binary tool, and cuts it between characters. An answer
// that is no UTF-8 text is cut at the limit and still quoted.
func TestRESTAdapter_ErrorBodyIsCut(t *testing.T) {
	tests := []struct {
		name    string
		status  int
		body    []byte
		rc      *dadl.ResponseConfig
		notUTF8 bool
	}{
		{name: "binary tool, 3xx", status: http.StatusFound, body: bytes.Repeat([]byte("A"), 1<<20),
			rc: &dadl.ResponseConfig{Binary: true, ContentType: testContentTypeAudioMPEG}},
		{name: "5xx", status: http.StatusInternalServerError, body: bytes.Repeat([]byte("B"), 64<<10)},
		{name: "multi-byte characters across the cut", status: http.StatusBadRequest,
			body: []byte("x" + strings.Repeat("é", errorBodyLimit))},
		{name: "continuation bytes only", status: http.StatusInternalServerError,
			body: bytes.Repeat([]byte{0x80}, 10000), notUTF8: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := errorBodyAdapter(t, tt.status, tt.body, tt.rc)
			result, err := a.Execute(context.Background(), testToolStats, nil)
			if err != nil {
				t.Fatal(err)
			}
			text := resultText(t, result)
			if !result.IsError {
				t.Fatalf("expected an error result, got %d bytes", len(text))
			}
			if len(text) > errorBodyLimit+100 {
				t.Errorf("error text is %d bytes long, want at most about %d", len(text), errorBodyLimit)
			}
			if len(text) < errorBodyLimit-(utf8.UTFMax-1) {
				t.Errorf("error text is %d bytes long, want the first %d bytes of the answer in it", len(text), errorBodyLimit-(utf8.UTFMax-1))
			}
			if !strings.HasSuffix(text, "(truncated)") {
				t.Errorf("error text ends in %q, want a mark of the cut", text[max(0, len(text)-40):])
			}
			if !tt.notUTF8 && !utf8.ValidString(text) {
				t.Error("error text is cut inside a character")
			}
		})
	}
}

// TestRESTAdapter_RedirectOnLaterPageIsNoPage pins that a later page of an
// auto pagination that is answered with a 3xx the client does not follow
// ends the pagination like a 4xx, without its body in the result.
func TestRESTAdapter_RedirectOnLaterPageIsNoPage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		switch r.URL.Query().Get(testParamPage) {
		case "", "1":
			_, _ = w.Write([]byte(`[{"id":1},{"id":2}]`))
		case "2":
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write([]byte(`[{"id":99}]`))
		default:
			_, _ = w.Write([]byte(`[]`))
		}
	}))
	t.Cleanup(srv.Close)

	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name: testBackendNameAPI, Type: transportTypeREST, BaseURL: srv.URL,
			Defaults: dadl.DefaultsConfig{
				Pagination: &dadl.PaginationConfig{
					Strategy: testParamPage,
					Request:  dadl.PaginationRequest{PageParam: testParamPage},
					Behavior: testPaginationAuto,
					MaxPages: 5,
				},
			},
			Tools: map[string]dadl.ToolDef{
				testToolStats: {
					Method: testMethodGET, Path: "/",
					Params: map[string]dadl.ParamDef{
						testParamPage: {Type: schemaTypeInteger, In: paramInQuery},
					},
				},
			},
		},
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.Execute(context.Background(), testToolStats, map[string]any{testParamPage: 1})
	if err != nil {
		t.Fatal(err)
	}
	text := resultText(t, result)
	if result.IsError || !strings.Contains(text, `"id":2`) {
		t.Fatalf("result = %q (error %v), want the first page", text, result.IsError)
	}
	if strings.Contains(text, `"id":99`) {
		t.Errorf("result = %q carries the body of the 3xx page", text)
	}
}
