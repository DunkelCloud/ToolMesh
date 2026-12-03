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

package toolerr_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// testTraceID is the trace ID of the failures the tests build.
const testTraceID = "trace-7"

// timeoutError is a net.Error that reports a timeout.
type timeoutError struct{}

func (timeoutError) Error() string   { return "i/o timeout" }
func (timeoutError) Timeout() bool   { return true }
func (timeoutError) Temporary() bool { return false }

func TestFrom(t *testing.T) {
	if toolerr.From(nil) != nil {
		t.Error("From(nil) must be nil")
	}

	apiErr := &dadl.APIError{
		Code: dadl.ErrCodeConflict, HTTPStatus: http.StatusConflict,
		Message: "already exists", ProviderCode: "dup", Retryable: true,
	}
	cases := []struct {
		name string
		err  error
		want toolerr.Error
	}{
		{
			name: "API error",
			err:  fmt.Errorf("max retries (3) exceeded: %w", apiErr),
			want: toolerr.Error{
				Message: "max retries (3) exceeded: [conflict] HTTP 409: already exists (provider_code=dup)",
				Code:    dadl.ErrCodeConflict, HTTPStatus: http.StatusConflict,
				ProviderCode: "dup", APIMessage: "already exists", Retryable: true,
			},
		},
		{
			name: "deadline",
			err:  fmt.Errorf("http request: %w", context.DeadlineExceeded),
			want: toolerr.Error{Message: "http request: context deadline exceeded", Code: dadl.ErrCodeTimeout},
		},
		{
			name: "network timeout",
			err:  fmt.Errorf("read: %w", timeoutError{}),
			want: toolerr.Error{Message: "read: i/o timeout", Code: dadl.ErrCodeTimeout},
		},
		{
			name: "anything else",
			err:  errors.New("connection refused"),
			want: toolerr.Error{Message: "connection refused", Code: toolerr.CodeToolError},
		},
		{
			name: "canceled is no timeout",
			err:  context.Canceled,
			want: toolerr.Error{Message: "context canceled", Code: toolerr.CodeToolError},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := toolerr.From(tc.err)
			if !errors.Is(got, tc.err) {
				t.Error("the result does not unwrap to the error it was built from")
			}
			if got.Error() != tc.want.Message {
				t.Errorf("Error() = %q, want %q", got.Error(), tc.want.Message)
			}
			if !reflect.DeepEqual(got.Fields(), tc.want.Fields()) {
				t.Errorf("fields\n got: %v\nwant: %v", got.Fields(), tc.want.Fields())
			}
		})
	}
}

// A structured error that is wrapped keeps its fields and takes the text of
// the wrapper; the result is a value of its own, so completing it leaves
// the wrapped error as it was.
func TestFrom_KeepsTheFieldsOfAWrappedError(t *testing.T) {
	inner := toolerr.New(toolerr.CodeDenied, "user u1 is not authorized")
	inner.TraceID = testTraceID

	got := toolerr.From(fmt.Errorf("child call refused: %w", inner))
	if got.Code != toolerr.CodeDenied || got.TraceID != testTraceID {
		t.Errorf("fields lost: %+v", got)
	}
	if got.Message != "child call refused: user u1 is not authorized" {
		t.Errorf("Message = %q", got.Message)
	}

	got.Tool = "shop_delete_item"
	got.TraceID = "t-2"
	if inner.Tool != "" || inner.TraceID != testTraceID || inner.Message != "user u1 is not authorized" {
		t.Errorf("completing the result changed the wrapped error: %+v", inner)
	}
}

func TestCoded(t *testing.T) {
	cause := errors.New("policy says no")
	got := toolerr.Coded(toolerr.CodeGateRejected, fmt.Errorf("gate rejected child tool x: %w", cause))
	if got.Code != toolerr.CodeGateRejected || got.Message != "gate rejected child tool x: policy says no" {
		t.Errorf("got %+v", got)
	}
	if !errors.Is(got, cause) {
		t.Error("the cause is no longer reachable")
	}
}

// The fields a script and a response see: the five every failure has, and
// the three of an API's answer only when the failure has them.
func TestFields(t *testing.T) {
	bare := toolerr.New(toolerr.CodeToolError, "it failed").Fields()
	want := map[string]any{
		toolerr.FieldName:      toolerr.Name,
		toolerr.FieldMessage:   "it failed",
		toolerr.FieldTool:      "",
		toolerr.FieldBackend:   "",
		toolerr.FieldTraceID:   "",
		toolerr.FieldCode:      toolerr.CodeToolError,
		toolerr.FieldRetryable: false,
	}
	if !reflect.DeepEqual(bare, want) {
		t.Errorf("fields of a bare failure\n got: %v\nwant: %v", bare, want)
	}

	full := (&toolerr.Error{
		Message: "m", Tool: "shop_get_item", Backend: "shop", TraceID: testTraceID,
		Code: dadl.ErrCodeNotFound, HTTPStatus: http.StatusNotFound,
		ProviderCode: "item_missing", APIMessage: "no such item", Retryable: true,
	}).Fields()
	for key, value := range map[string]any{
		toolerr.FieldTool:         "shop_get_item",
		toolerr.FieldBackend:      "shop",
		toolerr.FieldTraceID:      testTraceID,
		toolerr.FieldHTTPStatus:   http.StatusNotFound,
		toolerr.FieldProviderCode: "item_missing",
		toolerr.FieldAPIMessage:   "no such item",
		toolerr.FieldRetryable:    true,
	} {
		if full[key] != value {
			t.Errorf("%s = %v, want %v", key, full[key], value)
		}
	}
}

// A coded error without a cause is still an error with that code.
func TestCoded_WithoutACause(t *testing.T) {
	got := toolerr.Coded(toolerr.CodeDenied, nil)
	if got == nil || got.Code != toolerr.CodeDenied {
		t.Errorf("got %+v", got)
	}
}

// Fields is the form that leaves the gateway: a URL in a text has lost its
// query, where a credential can sit, and the message is bounded.
func TestFields_RedactsAndBounds(t *testing.T) {
	const secret = "s3cr3t-k3y"
	quoted := "see https://api.example.com/v1/items?api_key=" + secret + "#frag"
	fields := (&toolerr.Error{
		Message: "it failed, " + quoted, Code: toolerr.CodeToolError,
		APIMessage: quoted, ProviderCode: "https://user:" + secret + "@api.example.com/errors",
	}).Fields()
	for _, key := range []string{toolerr.FieldMessage, toolerr.FieldAPIMessage, toolerr.FieldProviderCode} {
		text, _ := fields[key].(string)
		if strings.Contains(text, secret) || !strings.Contains(text, "api.example.com") {
			t.Errorf("%s = %q", key, text)
		}
	}

	long := strings.Repeat("\U000000e4", toolerr.MaxMessageLen) // two bytes each
	message, _ := (&toolerr.Error{Message: long}).Fields()[toolerr.FieldMessage].(string)
	if len(message) > toolerr.MaxMessageLen+32 || !strings.HasSuffix(message, "(truncated)") {
		t.Errorf("message of %d bytes ends %q", len(message), message[len(message)-20:])
	}
	if !strings.HasPrefix(long, strings.TrimSuffix(message, "... (truncated)")) {
		t.Error("the cut went through a character")
	}
}

// Every name Fields can return has its place in FieldOrder; a field that is
// missing there would not reach a script.
func TestFieldOrder_CoversFields(t *testing.T) {
	full := (&toolerr.Error{
		Message: "m", Code: "c", HTTPStatus: http.StatusNotFound, ProviderCode: "p", APIMessage: "a",
	}).Fields()
	if len(full) != len(toolerr.FieldOrder) {
		t.Errorf("Fields has %d names, FieldOrder %d", len(full), len(toolerr.FieldOrder))
	}
	for name := range full {
		if !slices.Contains(toolerr.FieldOrder, name) {
			t.Errorf("FieldOrder lacks %q", name)
		}
	}
}

func TestTraceID(t *testing.T) {
	if got := toolerr.TraceID(context.Background()); got != "" {
		t.Errorf("TraceID of a bare context = %q", got)
	}
	ctx := toolerr.WithTraceID(context.Background(), testTraceID)
	if got := toolerr.TraceID(ctx); got != testTraceID {
		t.Errorf("TraceID = %q, want %q", got, testTraceID)
	}
}
