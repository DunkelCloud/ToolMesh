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

// Package toolerr defines the structured error of a failed tool call as a
// script sees it: the ToolError that execute_code and DADL composites throw
// (docs/adr/0008-tool-errors-in-execute-code.md). It sits below the packages
// that produce such failures (executor, backend) and the two sandboxes that
// throw them (mcp, composite), so that all of them agree on one set of
// fields and codes.
package toolerr

import (
	"context"
	"errors"
	"net"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/urlredact"
)

// Name is the name property of the error a script catches.
const Name = "ToolError"

// Codes of failures that no API answered with. A failure an API answered
// with carries the semantic code of the DADL spec §8.2 (not_found,
// rate_limited, ...), see the dadl.ErrCode constants; these codes stand
// next to them and never overlap.
const (
	// CodeDenied: the caller is not authorized to call the tool.
	CodeDenied = "denied"
	// CodeGateRejected: a gate policy rejected the call before it ran, or
	// its response afterwards.
	CodeGateRejected = "gate_rejected"
	// CodeToolError: the call failed and nothing more specific is known,
	// such as an MCP server's isError result or a transport failure.
	CodeToolError = "tool_error"
)

// Error is a failed tool call. Its fields are the properties of the
// ToolError a script catches and of the toolError entry in an execute_code
// response.
type Error struct {
	// Message is the full text of the failure.
	Message string
	// Tool is the canonical name of the tool, "<backend>_<tool>".
	Tool string
	// Backend is the name of the backend that owns the tool; "" when no
	// backend claims it.
	Backend string
	// TraceID identifies the call in the log and the audit trail; "" when
	// the failure happened before a call was recorded.
	TraceID string
	// Code is the semantic code a script branches on. Never empty once the
	// error went through From.
	Code string
	// HTTPStatus is the status the API answered with; 0 when the failure
	// is not an HTTP response.
	HTTPStatus int
	// ProviderCode is the API's own error code; "" when it gave none.
	ProviderCode string
	// APIMessage is the message the API gave; "" when it gave none.
	APIMessage string
	// Retryable says that the failure is temporary and the same call can
	// be made again without doing anything twice.
	Retryable bool
	// Result is the content of the error result the backend answered with,
	// when that content is a JSON object or array, such as the exit code
	// and the output of a command that failed; nil otherwise. The sandbox
	// that throws the error sets it, as a value of its own runtime, and
	// the script has it as the property result; anything else is not
	// handed to a script. It is no part of Fields: an execute_code
	// response lists the result itself.
	Result any
	// SetupHelp tells the operator of the installation where to get help
	// with a failure that looks like an unfinished setup; "" for none. It is
	// no part of Fields: a script has no use for it.
	SetupHelp string

	cause error
}

// Error returns the message.
func (e *Error) Error() string { return e.Message }

// Unwrap returns the error this one was built from, if any.
func (e *Error) Unwrap() error { return e.cause }

// New returns the error of a failure with the given code and message.
func New(code, message string) *Error {
	return &Error{Code: code, Message: message}
}

// From returns the structured form of err, as a new value the caller may
// complete. Its fields are those of an *Error in err's chain when there is
// one. Otherwise they come from a dadl.APIError in the chain; an error that
// carries neither is a timeout when a deadline passed and a CodeToolError
// for the rest. The message is err's own text, and errors.Is and errors.As
// still see err through the result.
func From(err error) *Error {
	if err == nil {
		return nil
	}
	var te *Error
	if errors.As(err, &te) {
		out := *te
		out.Message = err.Error()
		out.cause = err
		return &out
	}
	out := &Error{Message: err.Error(), Code: CodeToolError, cause: err}
	var apiErr *dadl.APIError
	switch {
	case errors.As(err, &apiErr):
		out.Code = apiErr.Code
		out.HTTPStatus = apiErr.HTTPStatus
		out.ProviderCode = apiErr.ProviderCode
		out.APIMessage = apiErr.Message
		out.Retryable = apiErr.Retryable
	case isTimeout(err):
		out.Code = dadl.ErrCodeTimeout
	}
	return out
}

// Coded returns the structured form of err with the given code, for a
// failure whose kind the caller knows.
func Coded(code string, err error) *Error {
	out := From(err)
	if out == nil {
		return New(code, "")
	}
	out.Code = code
	return out
}

// isTimeout reports whether err says that a deadline passed.
func isTimeout(err error) bool {
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// Property names of a ToolError, in a script and in an execute_code
// response. FieldResult exists in a script only (see Error.Result).
const (
	FieldName         = "name"
	FieldMessage      = "message"
	FieldTool         = "tool"
	FieldBackend      = "backend"
	FieldTraceID      = "trace_id"
	FieldCode         = "code"
	FieldHTTPStatus   = "http_status"
	FieldProviderCode = "provider_code"
	FieldAPIMessage   = "api_message"
	FieldRetryable    = "retryable"
	FieldResult       = "result"
)

// FieldOrder lists the names Fields can return, in the order a sandbox
// defines them on the error a script catches, so that Object.keys(e) is the
// same on every run. The message comes first: an Error has it from the
// start.
var FieldOrder = []string{
	FieldMessage, FieldName, FieldCode, FieldTool, FieldBackend, FieldTraceID,
	FieldHTTPStatus, FieldProviderCode, FieldAPIMessage, FieldRetryable,
}

// MaxMessageLen bounds the message of an error that leaves the gateway, in
// bytes. A backend chooses the text of its error result, up to the whole
// body of an API's answer; the execute_code response lists that result in
// full next to the error, so nothing is lost by cutting the copy.
const MaxMessageLen = 4096

// truncatedNote ends a message that was cut at MaxMessageLen.
const truncatedNote = "... (truncated)"

// Fields returns the properties of the error by name, the message included,
// in the form that leaves the gateway: every URL in a text has lost its
// userinfo, query and fragment, where a credential can sit, and the message
// is at most MaxMessageLen long. tool, backend, trace_id, code and
// retryable are always present; http_status, provider_code and api_message
// only when the failure has them.
func (e *Error) Fields() map[string]any {
	fields := map[string]any{
		FieldName:      Name,
		FieldMessage:   outwardText(e.Message),
		FieldTool:      e.Tool,
		FieldBackend:   e.Backend,
		FieldTraceID:   e.TraceID,
		FieldCode:      e.Code,
		FieldRetryable: e.Retryable,
	}
	if e.HTTPStatus != 0 {
		fields[FieldHTTPStatus] = e.HTTPStatus
	}
	if e.ProviderCode != "" {
		fields[FieldProviderCode] = outwardText(e.ProviderCode)
	}
	if e.APIMessage != "" {
		fields[FieldAPIMessage] = outwardText(e.APIMessage)
	}
	return fields
}

// outwardText is a text of the error as it leaves the gateway.
func outwardText(text string) string {
	text = urlredact.Text(text)
	if len(text) <= MaxMessageLen {
		return text
	}
	cut := MaxMessageLen
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + truncatedNote
}

type traceIDKey struct{}

// WithTraceID returns a context that carries the trace ID of the tool call
// in progress, for failures raised further down that belong to this call.
func WithTraceID(ctx context.Context, traceID string) context.Context {
	return context.WithValue(ctx, traceIDKey{}, traceID)
}

// TraceID returns the trace ID of the tool call in progress, or "".
func TraceID(ctx context.Context) string {
	id, _ := ctx.Value(traceIDKey{}).(string)
	return id
}
