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
	"strings"

	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// Result metadata keys that describe a failed call beyond its text. A
// sandbox builds the error it throws from them (see ToolErrorOf).
const (
	// MetadataKeyErrorCode carries the semantic code of an error result.
	MetadataKeyErrorCode = metadataKeyErrorCode
	// MetadataKeyTraceID carries the trace ID of the call, which the log
	// and the audit trail record it under.
	MetadataKeyTraceID = "traceId"
)

// errorTextPrefix starts the text of an error result built from a Go error.
const errorTextPrefix = "Error: "

// RefusalResult builds the error result of a call that was turned down
// before or after its backend ran, such as a denied authorization or a
// rejected gate check: the text for the caller and, in the metadata, the
// semantic code and the trace ID of the call.
func RefusalResult(code, traceID, text string) *ToolResult {
	return &ToolResult{
		IsError: true,
		Content: []any{textContent(text)},
		Metadata: map[string]any{
			MetadataKeyErrorCode: code,
			MetadataKeyTraceID:   traceID,
		},
	}
}

// ToolErrorOf returns the structured error of an error result, or nil for
// a result that is none. The message is the text of the result without the
// "Error: " prefix; code, HTTP status, provider code, API message, trace ID
// and backend come from the metadata. A result without a semantic code is a
// toolerr.CodeToolError: it failed, and the backend said no more.
func ToolErrorOf(result *ToolResult) *toolerr.Error {
	if result == nil || !result.IsError {
		return nil
	}
	e := &toolerr.Error{
		Message: strings.TrimPrefix(errorResultText(result), errorTextPrefix),
		Code:    toolerr.CodeToolError,
	}
	if e.Message == "" {
		e.Message = "the tool returned an error without a text"
	}
	meta := result.Metadata
	if code, ok := meta[metadataKeyErrorCode].(string); ok && code != "" {
		e.Code = code
	}
	e.HTTPStatus = metadataInt(meta[metadataKeyStatusCode])
	e.ProviderCode, _ = meta[metadataKeyProviderCode].(string)
	e.APIMessage, _ = meta[metadataKeyErrorMessage].(string)
	e.Retryable, _ = meta[metadataKeyRetryable].(bool)
	e.TraceID, _ = meta[MetadataKeyTraceID].(string)
	e.Backend, _ = meta[metadataKeyBackend].(string)
	return e
}

// MetadataAsChecked returns what to call after the output policies have run
// on result: it brings the metadata in line with the content they checked.
// The policies change the content only, but a script reads the metadata too.
//
// The message and the code of the API are parts of the error text. They
// become what the policies left between the text before and after them, or go
// when that text changed. The console output of a composite and the list of
// its API calls are no part of the content, so they go.
func MetadataAsChecked(result *ToolResult) func() {
	before := errorResultText(result)
	return func() {
		delete(result.Metadata, metadataKeyConsole)
		delete(result.Metadata, metadataKeyEvents)
		after := errorResultText(result)
		for _, key := range []string{metadataKeyErrorMessage, metadataKeyProviderCode} {
			value, _ := result.Metadata[key].(string)
			if value == "" {
				continue
			}
			start, end, found := strings.Cut(before, value)
			rest, sameStart := strings.CutPrefix(after, start)
			checked, sameEnd := strings.CutSuffix(rest, end)
			if !found || !sameStart || !sameEnd {
				delete(result.Metadata, key)
				continue
			}
			result.Metadata[key] = checked
		}
	}
}

// failureCode returns the semantic code an error carries: that of a
// dadl.APIError or of a structured error in its chain, or timeout for a
// deadline that passed. It is "" for an error that says no more than that
// the call failed.
func failureCode(err error) string {
	if err == nil {
		return ""
	}
	if code := toolerr.From(err).Code; code != toolerr.CodeToolError {
		return code
	}
	return ""
}

// withFailureCode puts the semantic code err carries into the metadata of
// the error result built for it, unless the result has one already, and
// notes the class of the failure.
func withFailureCode(result *ToolResult, err error) *ToolResult {
	result.FailureClass = ErrorClass(err)
	code := failureCode(err)
	if code == "" {
		return result
	}
	if result.Metadata == nil {
		result.Metadata = make(map[string]any)
	}
	if _, has := result.Metadata[metadataKeyErrorCode]; !has {
		result.Metadata[metadataKeyErrorCode] = code
	}
	return result
}

// errorResultText joins the text blocks of a result, one per line.
func errorResultText(result *ToolResult) string {
	var parts []string
	for _, block := range result.Content {
		m, ok := block.(map[string]any)
		if !ok || m[schemaKeyType] != contentTypeText {
			continue
		}
		if text, ok := m[contentTypeText].(string); ok {
			parts = append(parts, text)
		}
	}
	return strings.Join(parts, "\n")
}

// metadataInt reads a number of the result metadata. A backend sets an int;
// a result that went through JSON carries a float64.
func metadataInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return 0
}
