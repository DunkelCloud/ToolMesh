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

package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/auth"
	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/dop251/goja"
)

// loggedPath is the path of a request as it goes into the log, cut off when
// it is long: anyone who reaches the server chooses it. The token of an
// upload URL is a credential, so it is replaced, also in a path that is not
// clean yet (the mux redirects such a request to the clean path). The ID of
// a blob is one too and is cut to what the other lines about the blob show.
func loggedPath(p string) string {
	clean := path.Clean(p)
	if strings.HasPrefix(clean, blob.UploadURLPathPrefix) {
		return blob.UploadURLPathPrefix + redactedMark
	}
	if id, ok := strings.CutPrefix(clean, blob.PathPrefix); ok {
		return blob.PathPrefix + blob.LogID(id)
	}
	return truncateForLog(redactUploadURLs(p))
}

// redactedMark stands for a value kept out of the log.
const redactedMark = "[REDACTED]"

// uploadURLToken matches the token of an upload URL in any text.
var uploadURLToken = regexp.MustCompile(regexp.QuoteMeta(blob.UploadURLPathPrefix) + `[A-Za-z0-9_-]+`)

// redactUploadURLs replaces the tokens of upload URLs in text, such as the
// result of create_upload_url, before it goes into a debug log line.
func redactUploadURLs(text string) string {
	return uploadURLToken.ReplaceAllString(text, blob.UploadURLPathPrefix+redactedMark)
}

// redactedForLog wraps a value for a debug log line: rendered as JSON with
// the tokens of upload URLs replaced, and only when the line is written.
type redactedForLog struct{ v any }

// LogValue implements slog.LogValuer.
func (r redactedForLog) LogValue() slog.Value {
	b, err := json.Marshal(r.v)
	if err != nil {
		return slog.StringValue(redactUploadURLs(fmt.Sprint(r.v)))
	}
	return slog.StringValue(redactUploadURLs(string(b)))
}

// SecurityHeaders sets standard security response headers on all responses (M-4).
func SecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

// PanicRecovery returns HTTP middleware that catches panics in handlers,
// logs them, and returns a 500 Internal Server Error instead of crashing (H-10).
func PanicRecovery(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					logger.ErrorContext(r.Context(), "panic recovered in HTTP handler",
						"panic", panicText(rec),
						"method", r.Method,
						"path", loggedPath(r.URL.Path),
					)
					http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

// panicText is a recovered panic for the log. A value of the JavaScript
// engine is named by its type only: its text is made by code of the script
// that raised it, which must not run here, where nothing bounds it.
func panicText(rec any) string {
	switch rec.(type) {
	case *goja.Exception, goja.Value:
		return fmt.Sprintf("%T raised by a script", rec)
	}
	return fmt.Sprintf("%v", rec)
}

// RequestLogging returns HTTP middleware that logs every request with
// method, path, status, duration, and a generated trace ID.
// The trace ID is stored in the request context so downstream handlers
// and slog *Context methods can access it automatically.
func RequestLogging(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			traceID := generateTraceID()
			start := time.Now()

			// Store trace ID in context for downstream use.
			ctx := WithTraceID(r.Context(), traceID)
			r = r.WithContext(ctx)

			// Set trace ID response header for client-side correlation.
			w.Header().Set("X-Trace-Id", traceID)

			// Wrap ResponseWriter to capture status code.
			rw := &statusWriter{ResponseWriter: w, status: http.StatusOK}

			logger.InfoContext(ctx, "http request start",
				"method", r.Method,
				"path", loggedPath(r.URL.Path),
				"remote", auth.ClientIP(r),
			)

			next.ServeHTTP(rw, r)

			logger.InfoContext(ctx, "http request done",
				"method", r.Method,
				"path", loggedPath(r.URL.Path),
				"status", rw.status,
				"duration_ms", time.Since(start).Milliseconds(),
				"remote", auth.ClientIP(r),
			)
		})
	}
}

// statusWriter wraps http.ResponseWriter to capture the status code.
type statusWriter struct {
	http.ResponseWriter
	status      int
	wroteHeader bool
}

// WriteHeader captures the status code before delegating.
func (w *statusWriter) WriteHeader(code int) {
	if !w.wroteHeader {
		w.status = code
		w.wroteHeader = true
	}
	w.ResponseWriter.WriteHeader(code)
}

// Write ensures a default 200 status is recorded if WriteHeader was not called.
func (w *statusWriter) Write(b []byte) (int, error) {
	if !w.wroteHeader {
		w.wroteHeader = true
		// status stays at default 200
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap allows http.ResponseController and middleware to access the
// underlying ResponseWriter (e.g. for http.Flusher support).
func (w *statusWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

// generateTraceID produces a 16-byte hex trace ID (32 chars).
func generateTraceID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// Extremely unlikely; degrade gracefully.
		return "0000000000000000"
	}
	return hex.EncodeToString(b)
}
