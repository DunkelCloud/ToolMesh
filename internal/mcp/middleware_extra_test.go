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
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dop251/goja"
)

func TestSecurityHeaders(t *testing.T) {
	handler := SecurityHeaders(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("X-Content-Type-Options = %q, want nosniff", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Errorf("X-Frame-Options = %q, want DENY", got)
	}
}

func TestPanicRecovery(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelError}))

	handler := PanicRecovery(logger)(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		panic("boom")
	}))

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()

	// Must not propagate.
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want 500", rec.Code)
	}
	if !bytes.Contains(buf.Bytes(), []byte("panic")) {
		t.Errorf("expected panic to be logged, got %s", buf.String())
	}
}

// TestPanicText_ScriptValueIsNotRead: a value of the JavaScript engine is
// logged by its type. Its text would be made by code of the script, here a
// toString that throws.
func TestPanicText_ScriptValueIsNotRead(t *testing.T) {
	rt := goja.New()
	_, err := rt.RunString(`throw {toString() { throw new Error("must not run") }}`)
	var exception *goja.Exception
	if !errors.As(err, &exception) {
		t.Fatalf("RunString error = %v, want an exception", err)
	}
	for _, rec := range []any{exception, exception.Value()} {
		got := panicText(rec)
		if !strings.Contains(got, "raised by a script") || strings.Contains(got, "must not run") {
			t.Errorf("panicText(%T) = %q", rec, got)
		}
	}
	const text = "disk full"
	if got := panicText(errors.New(text)); got != text {
		t.Errorf("panicText of an error = %q, want its text", got)
	}
}

func TestPanicRecovery_NoPanic(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	handler := PanicRecovery(logger)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTeapot {
		t.Errorf("status = %d, want 418", rec.Code)
	}
}

func TestStatusWriter_Write(t *testing.T) {
	rec := httptest.NewRecorder()
	sw := &statusWriter{ResponseWriter: rec, status: http.StatusOK}
	n, err := sw.Write([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if n != 5 {
		t.Errorf("n = %d, want 5", n)
	}
	if !sw.wroteHeader {
		t.Error("expected wroteHeader=true after Write")
	}
	// Second write should also work.
	if _, err := sw.Write([]byte(" world")); err != nil {
		t.Errorf("second write: %v", err)
	}

	// Unwrap returns the inner ResponseWriter.
	if sw.Unwrap() != rec {
		t.Error("Unwrap did not return inner ResponseWriter")
	}
}
