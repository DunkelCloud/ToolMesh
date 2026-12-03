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
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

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
				if !result.IsError {
					t.Fatalf("expected an error result, got %q", text)
				}
				if got := result.Metadata[metadataKeyErrorCode]; got != dadl.ErrCodeUnexpectedStatus {
					t.Errorf("error code = %v, want %q", got, dadl.ErrCodeUnexpectedStatus)
				}
				if got := result.Metadata[metadataKeyStatusCode]; got != tt.status {
					t.Errorf("status = %v, want %d", got, tt.status)
				}
				if want := fmt.Sprintf("[%s] HTTP %d", dadl.ErrCodeUnexpectedStatus, tt.status); !strings.Contains(text, want) {
					t.Errorf("result text = %q, want it to contain %q", text, want)
				}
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
	if want := fmt.Sprintf("HTTP %d", http.StatusFound); !strings.Contains(text, want) {
		t.Errorf("result text = %q, want it to contain %q", text, want)
	}
	if got := uploads.Load(); got != 0 {
		t.Errorf("file broker received %d upload(s), want none", got)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("backend saw %d request(s), want 1", got)
	}
}
