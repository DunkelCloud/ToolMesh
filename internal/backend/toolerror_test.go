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
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// Values of the failures the tests below build.
const (
	teSlowDown = "slow down"
	teTraceID  = "trace-7"
	teBackend  = "inventory"
)

func TestToolErrorOf(t *testing.T) {
	if ToolErrorOf(nil) != nil {
		t.Error("ToolErrorOf(nil) must be nil")
	}
	if ToolErrorOf(&ToolResult{Content: []any{textContent("fine")}}) != nil {
		t.Error("a result that is no error has no ToolError")
	}

	rateLimited := &dadl.APIError{
		Code: dadl.ErrCodeRateLimited, HTTPStatus: http.StatusTooManyRequests,
		Message: teSlowDown, ProviderCode: "throttled", Retryable: true,
	}
	fromAPI := errorToolResult(fmt.Errorf("max retries (3) exceeded: %w", rateLimited))
	fromAPI.Metadata[MetadataKeyTraceID] = teTraceID
	fromAPI.Metadata[metadataKeyBackend] = teBackend

	cases := []struct {
		name   string
		result *ToolResult
		want   toolerr.Error
	}{
		{
			name:   "API error with its metadata",
			result: fromAPI,
			want: toolerr.Error{
				Message: "max retries (3) exceeded: [rate_limited] HTTP 429: " + teSlowDown + " (provider_code=throttled)",
				Code:    dadl.ErrCodeRateLimited, HTTPStatus: http.StatusTooManyRequests,
				ProviderCode: "throttled", APIMessage: teSlowDown, Retryable: true,
				TraceID: teTraceID, Backend: teBackend,
			},
		},
		{
			name:   "refusal",
			result: RefusalResult(toolerr.CodeDenied, "t-2", "User u1 is not authorized to execute tool shop_delete_item."),
			want: toolerr.Error{
				Message: "User u1 is not authorized to execute tool shop_delete_item.",
				Code:    toolerr.CodeDenied, TraceID: "t-2",
			},
		},
		{
			name: "no semantic code, several text blocks",
			result: &ToolResult{IsError: true, Content: []any{
				textContent("upstream lookup failed"),
				map[string]any{schemaKeyType: "image", "data": "..."},
				textContent("no record 42"),
			}},
			want: toolerr.Error{Message: "upstream lookup failed\nno record 42", Code: toolerr.CodeToolError},
		},
		{
			// A result that went through JSON carries its numbers as float64.
			name: "status as float64",
			result: &ToolResult{IsError: true, Content: []any{textContent("gone")}, Metadata: map[string]any{
				metadataKeyErrorCode:  dadl.ErrCodeNotFound,
				metadataKeyStatusCode: float64(http.StatusGone),
			}},
			want: toolerr.Error{Message: "gone", Code: dadl.ErrCodeNotFound, HTTPStatus: http.StatusGone},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ToolErrorOf(tc.result)
			if got == nil {
				t.Fatal("no ToolError for an error result")
			}
			if *got != tc.want {
				t.Errorf("\n got: %+v\nwant: %+v", *got, tc.want)
			}
		})
	}
}

// The retryable flag travels in the metadata, only when it is set, and
// comes back when the error is rebuilt from the result.
func TestErrorToolResult_Retryable(t *testing.T) {
	temporary := &dadl.APIError{Code: dadl.ErrCodeUnavailable, HTTPStatus: http.StatusServiceUnavailable, Message: "busy", Retryable: true}
	result := errorToolResult(temporary)
	if result.Metadata[metadataKeyRetryable] != true {
		t.Errorf("metadata = %v, want retryable", result.Metadata)
	}
	if rebuilt := apiErrorFromMetadata(result); rebuilt == nil || !rebuilt.Retryable {
		t.Errorf("rebuilt error lost the flag: %+v", rebuilt)
	}

	final := &dadl.APIError{Code: dadl.ErrCodeNotFound, HTTPStatus: http.StatusNotFound, Message: "gone"}
	if _, has := errorToolResult(final).Metadata[metadataKeyRetryable]; has {
		t.Error("a failure that is not temporary must not carry the key")
	}
}

// notRetryable clears the flag on a copy: the error it was given stays as
// it is, and an error that is not flagged is passed through.
func TestNotRetryable(t *testing.T) {
	temporary := &dadl.APIError{Code: dadl.ErrCodeRateLimited, HTTPStatus: http.StatusTooManyRequests, Message: teSlowDown, Retryable: true}
	cleared := notRetryable(temporary)
	var got *dadl.APIError
	if !errors.As(cleared, &got) || got.Retryable {
		t.Errorf("flag not cleared: %+v", got)
	}
	if !temporary.Retryable {
		t.Error("the original error was changed")
	}
	if got.Error() != temporary.Error() {
		t.Errorf("text changed: %q", got.Error())
	}

	plain := errors.New("connection refused")
	if notRetryable(plain) != plain { //nolint:errorlint // identity is the point: the error must be passed through
		t.Error("an error without the flag must be passed through")
	}
}

// TestMetadataAsChecked pins which part of the API's words the metadata of a
// failed call keeps after a policy changed the error text.
func TestMetadataAsChecked(t *testing.T) {
	const message, code = "jane is taken", "taken"
	result := func(text string) *ToolResult {
		return &ToolResult{IsError: true, Content: []any{textContent(text)}, Metadata: map[string]any{
			metadataKeyErrorMessage: message, metadataKeyProviderCode: code, metadataKeyStatusCode: 409,
			metadataKeyConsole: []string{"jane"}, metadataKeyEvents: []string{"jane"},
		}}
	}
	const text = "Error: [conflict] HTTP 409: jane is taken (provider_code=taken)"
	for _, tc := range []struct {
		name, before, after string
		message, code       any
	}{
		{"unchanged", text, text, message, code},
		{"masked", text, "Error: [conflict] HTTP 409: [NAME] is taken (provider_code=taken)", "[NAME] is taken", nil},
		{"taken out", text, "Error: [conflict] HTTP 409:  (provider_code=taken)", "", nil},
		{"rewritten", text, "no", nil, nil},
		{"shorter than what stood around it", text, "Error: [conflict] HTTP 409: ", nil, nil},
		{"never in the text", "Error: no", "Error: no", nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := result(tc.before)
			asChecked := MetadataAsChecked(r)
			r.Content = []any{textContent(tc.after)}
			asChecked()
			if r.Metadata[metadataKeyErrorMessage] != tc.message || r.Metadata[metadataKeyProviderCode] != tc.code || r.Metadata[metadataKeyStatusCode] != 409 {
				t.Errorf("metadata = %v, want message %v and code %v", r.Metadata, tc.message, tc.code)
			}
			if len(r.Metadata) > 3 {
				t.Errorf("metadata = %v, want no console output and no events", r.Metadata)
			}
		})
	}
	MetadataAsChecked(&ToolResult{})()
}
