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

package dadl

import (
	"context"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"time"
)

// APIError is the structured error a failed REST call produces (DADL spec
// §8.2): a stable semantic code for branching, the raw HTTP status, the
// extracted message, and the API's own error code when errors.code_path
// names one.
type APIError struct {
	// Code is the semantic error code from errors.map, falling back to the
	// spec §8.2 default mapping. Never empty.
	Code string
	// HTTPStatus is the raw HTTP status code.
	HTTPStatus int
	// Message is the human-readable message extracted via errors.message_path.
	Message string
	// ProviderCode is the API's own error code extracted via errors.code_path
	// (e.g. Stripe's "resource_missing"). Empty when undeclared or absent.
	ProviderCode string
	// Retryable says that the API answered with a status its description
	// marks as temporary (listed in retry_on or not_ready_on): the same
	// request may succeed later. Whether sending it again is safe depends
	// on the tool; a backend clears the flag for a write it must not repeat.
	Retryable bool
}

// Error renders the stable text form: "[<code>] HTTP <status>: <message>",
// with the provider code appended when present.
func (e *APIError) Error() string {
	if e.ProviderCode != "" {
		return fmt.Sprintf("[%s] HTTP %d: %s (provider_code=%s)", e.Code, e.HTTPStatus, e.Message, e.ProviderCode)
	}
	return fmt.Sprintf("[%s] HTTP %d: %s", e.Code, e.HTTPStatus, e.Message)
}

// Well-known semantic error codes (DADL spec §8.2). errors.map values are
// opaque strings and may go beyond this set; these are the defaults every
// non-2xx status resolves to.
const (
	ErrCodeInvalidInput     = "invalid_input"
	ErrCodeUnauthorized     = "unauthorized"
	ErrCodeForbidden        = "forbidden"
	ErrCodeNotFound         = "not_found"
	ErrCodeConflict         = "conflict"
	ErrCodeTimeout          = "timeout"
	ErrCodeRateLimited      = "rate_limited"
	ErrCodeInternal         = "internal"
	ErrCodeUnavailable      = "unavailable"
	ErrCodeClientError      = "client_error"
	ErrCodeServerError      = "server_error"
	ErrCodeUnexpectedStatus = "unexpected_status"
)

// ErrCodeNotReady is the semantic code of a call whose result the API was
// still preparing when the retries ran out: every response carried a status
// the tool lists in not_ready_on. It stands outside the spec §8.2 default
// mapping, which covers non-2xx statuses only.
const ErrCodeNotReady = "not_ready"

// ErrCodeResponseTooLarge is the semantic code of a call whose response body
// is larger than the size limit of its backend. The body is not passed on: a
// body cut off at the limit is not the API's answer, and parsed as JSON it
// is not even valid. Like ErrCodeNotReady it stands outside the spec §8.2
// default mapping; the HTTP status is the one the API answered with.
const ErrCodeResponseTooLarge = "response_too_large"

// ErrCodeInvalidTransform is the semantic code of a call whose tool declares
// a response.result_path or response.transform that cannot be parsed or
// compiled. That is a defect of the DADL, not of the response: the tool can
// never produce the result it declares. The request itself was carried out,
// and the HTTP status is the one the API answered with.
const ErrCodeInvalidTransform = "invalid_transform"

// ErrCodeUploadIncomplete is the semantic code of a resumable upload (tool
// key upload) that stopped before the API had the whole file: the call ran
// out of time, or the transfer kept failing. The upload session is kept, so
// the same call again continues where this one stopped.
const ErrCodeUploadIncomplete = "upload_incomplete"

// ErrCodeUploadInProgress is the semantic code of a resumable upload refused
// because another call with the same arguments is sending the same file
// right now.
const ErrCodeUploadInProgress = "upload_in_progress"

// ErrCodeUploadOutcomeUnknown is the semantic code of a resumable upload
// whose session the API no longer knows after file bytes were sent. Whether
// the API created the resource is unknown; the caller has to look before it
// calls again, because the next call starts a new upload.
const ErrCodeUploadOutcomeUnknown = "upload_outcome_unknown"

// NotReadyError returns the error a response with the given status stands
// for when the tool lists that status in not_ready_on, and nil for every
// other status. Such a response says the API has not finished preparing the
// result: its body is not the result, and the request may be sent again.
func (t *ToolDef) NotReadyError(status int) *APIError {
	for _, s := range t.NotReadyOn {
		if s == status {
			return &APIError{
				Code:       ErrCodeNotReady,
				HTTPStatus: status,
				Message:    "the API is still preparing the result; call the tool again later",
				Retryable:  true,
			}
		}
	}
	return nil
}

// DefaultSemanticCode returns the spec §8.2 well-known semantic code for an
// HTTP status. The catch-alls client_error / server_error / unexpected_status
// guarantee every non-2xx status maps to some code.
func DefaultSemanticCode(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return ErrCodeInvalidInput
	case http.StatusUnauthorized:
		return ErrCodeUnauthorized
	case http.StatusForbidden:
		return ErrCodeForbidden
	case http.StatusNotFound, http.StatusGone:
		return ErrCodeNotFound
	case http.StatusConflict:
		return ErrCodeConflict
	case http.StatusRequestTimeout:
		return ErrCodeTimeout
	case http.StatusTooManyRequests:
		return ErrCodeRateLimited
	case http.StatusInternalServerError:
		return ErrCodeInternal
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return ErrCodeUnavailable
	}
	switch {
	case status >= 400 && status < 500:
		return ErrCodeClientError
	case status >= 500 && status < 600:
		return ErrCodeServerError
	default:
		return ErrCodeUnexpectedStatus
	}
}

// ErrorMapper checks HTTP responses against error configuration and extracts error messages.
type ErrorMapper struct {
	config ErrorConfig
	// xml, when set, converts an XML error answer to JSON before
	// message_path and code_path read it (see ErrorXMLOptions).
	xml *XMLOptions
}

// NewErrorMapper creates an ErrorMapper from an ErrorConfig.
func NewErrorMapper(config ErrorConfig) *ErrorMapper {
	return &ErrorMapper{config: config}
}

// ReadXML makes the mapper read error answers of an API that answers in XML:
// message_path and code_path are applied to the JSON form XMLToJSON makes of
// the answer (S3: $.Error.Code, $.Error.Message). An answer that is not
// XML, such as a proxy's HTML page, is read as before. It returns m.
func (m *ErrorMapper) ReadXML(opts XMLOptions) *ErrorMapper {
	m.xml = &opts
	return m
}

// semanticCode resolves the §8.2 semantic code for a status: errors.map
// wins, the well-known default mapping fills the rest.
func (m *ErrorMapper) semanticCode(statusCode int) string {
	if code, ok := m.config.Map[statusCode]; ok {
		return code
	}
	return DefaultSemanticCode(statusCode)
}

// CheckResponse examines the HTTP status code and returns:
// - (nil, false) if the response is successful (2xx)
// - (*APIError, true) if the error is retryable (status in retry_on)
// - (*APIError, false) for every other status: listed in terminal, or listed
// in neither retry_on nor terminal (DADL spec §8 — this includes any 5xx the
// DADL left out of retry_on and a 3xx that surfaces from the transport)
func (m *ErrorMapper) CheckResponse(statusCode int, body []byte) (err error, retryable bool) {
	if statusCode >= 200 && statusCode < 300 {
		return nil, false
	}

	pathBody := body
	if m.xml != nil {
		if converted, convErr := XMLToJSON(body, *m.xml); convErr == nil {
			pathBody = converted
		}
	}
	apiErr := &APIError{
		Code:         m.semanticCode(statusCode),
		HTTPStatus:   statusCode,
		Message:      m.extractMessage(pathBody, body),
		ProviderCode: m.extractProviderCode(pathBody),
	}

	// Only statuses the DADL lists in retry_on are retried.
	for _, code := range m.config.RetryOn {
		if statusCode == code {
			apiErr.Retryable = true
			return apiErr, true
		}
	}

	// Everything else is terminal: statuses in terminal, and (spec §8) every
	// status listed in neither list, whatever its class — a 5xx the DADL left
	// out of retry_on is not retried.
	return apiErr, false
}

// maxErrorMessageLen is the maximum length of error messages passed to clients (M-16).
const maxErrorMessageLen = 1024

// extractMessage pulls the message via errors.message_path from pathBody,
// the answer in the form the paths read. When the path does not match, the
// message is the answer as the API sent it, raw.
func (m *ErrorMapper) extractMessage(pathBody, raw []byte) string {
	if len(raw) == 0 || m.config.MessagePath == "" {
		return "(no message)"
	}
	val, ok := extractPathValue(pathBody, m.config.MessagePath)
	if !ok {
		return truncateMessage(string(raw))
	}
	return truncateMessage(fmt.Sprintf("%v", val))
}

// extractProviderCode pulls the API's own error code via errors.code_path
// (spec §8.2). Absent path or non-matching data yields "".
func (m *ErrorMapper) extractProviderCode(body []byte) string {
	if len(body) == 0 || m.config.CodePath == "" {
		return ""
	}
	val, ok := extractPathValue(body, m.config.CodePath)
	if !ok || val == nil {
		return ""
	}
	return truncateMessage(fmt.Sprintf("%v", val))
}

// extractPathValue applies a JSONPath to a JSON body, reporting ok=false
// when the path does not parse, the body is not JSON, or nothing matches.
func extractPathValue(body []byte, path string) (any, bool) {
	jp, err := NewJSONPath(path)
	if err != nil {
		return nil, false
	}
	var data any
	if err := jsonUnmarshal(body, &data); err != nil {
		return nil, false
	}
	val, err := jp.Extract(data)
	if err != nil {
		return nil, false
	}
	return val, true
}

func truncateMessage(s string) string {
	if len(s) > maxErrorMessageLen {
		return s[:maxErrorMessageLen] + "... (truncated)"
	}
	return s
}

// Retryer executes HTTP requests with retry logic.
type Retryer struct {
	strategy RetryStrategyConfig
	logger   *slog.Logger
}

// NewRetryer creates a Retryer from a RetryStrategyConfig.
func NewRetryer(strategy RetryStrategyConfig, logger *slog.Logger) *Retryer {
	return &Retryer{strategy: strategy, logger: logger}
}

// Do calls fn and, while it fails, calls it again: at most max_retries times
// after the first call, with the backoff wait before each retry. It returns
// the first success, or the last error once the retries are used up.
func (r *Retryer) Do(ctx context.Context, fn func() (*http.Response, error)) (*http.Response, error) {
	resp, err := fn()
	if err == nil {
		return resp, nil
	}
	return r.Retry(ctx, err, fn)
}

// MaxRetries returns how many retries the strategy allows: max_retries, or
// 3 when it is not set.
func (r *Retryer) MaxRetries() int {
	if r.strategy.MaxRetries <= 0 {
		return 3
	}
	return r.strategy.MaxRetries
}

// Delay returns the wait before retry number attempt (counted from 1) under
// the strategy's backoff and initial_delay (1s when not set).
func (r *Retryer) Delay(attempt int) time.Duration {
	return r.calcDelay(attempt, parseDelayOrDefault(r.strategy.InitialDelay, time.Second))
}

// Retry runs fn again after a first attempt that the caller has already made
// and that failed with firstErr. It waits before every attempt, the first
// one included, and makes at most max_retries of them, so the caller's
// attempt and these retries together are the sequence Do runs.
func (r *Retryer) Retry(ctx context.Context, firstErr error, fn func() (*http.Response, error)) (*http.Response, error) {
	maxRetries := r.MaxRetries()

	lastErr := firstErr
	for attempt := 1; attempt <= maxRetries; attempt++ {
		delay := r.Delay(attempt)
		r.logger.Info("retrying request", "attempt", attempt, "delay", delay)

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}

		resp, err := fn()
		if err != nil {
			lastErr = err
			continue
		}
		return resp, nil
	}

	return nil, fmt.Errorf("max retries (%d) exceeded: %w", maxRetries, lastErr)
}

// Retry backoff strategy values used in DADL error_handling specs.
const (
	backoffExponential = "exponential"
	backoffLinear      = "linear"
	backoffFixed       = "fixed"
)

func (r *Retryer) calcDelay(attempt int, initial time.Duration) time.Duration {
	switch r.strategy.Backoff {
	case backoffExponential:
		return initial * time.Duration(math.Pow(2, float64(attempt-1)))
	case backoffLinear:
		return initial * time.Duration(attempt)
	case backoffFixed:
		return initial
	default:
		return initial * time.Duration(math.Pow(2, float64(attempt-1)))
	}
}

func parseDelayOrDefault(s string, fallback time.Duration) time.Duration {
	if s == "" {
		return fallback
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return fallback
	}
	return d
}
