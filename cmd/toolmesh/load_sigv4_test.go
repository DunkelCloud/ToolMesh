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

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// sigV4TestToken is the session token of the test.
const sigV4TestToken = "session-token-of-the-test" //nolint:gosec // test fixture

// sigV4TestDADL is an object store DADL with sigv4 auth for region
// us-east-1.
const sigV4TestDADL = `spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [greedy_path]
backend:
  name: objects
  type: rest
  base_url: "https://objects.example.com"
  description: "Object store"
  auth:
    type: sigv4
    access_key_credential: objects_access_key
    secret_key_credential: objects_secret_key
    session_token_credential: objects_session_token
    region: us-east-1
    service: s3
  tools:
    list_buckets:
      method: GET
      path: /
      description: "List buckets"
    expired:
      method: GET
      path: /expired
      description: "Answers as S3 does to an expired token"
    put_object:
      method: PUT
      path: /{bucket}/{key+}
      description: "Store an object"
      idempotency:
        header: X-Amz-Client-Token
      params:
        bucket: {type: string, in: path, required: true}
        key: {type: string, in: path, required: true}
        note: {type: string, in: body}
`

// sigV4Recorder keeps the last request an API got.
type sigV4Recorder struct {
	mu     sync.Mutex
	path   string
	header http.Header
	body   []byte
}

func (r *sigV4Recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.URL.Path == "/expired" {
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusBadRequest)
		// Echoes the token as S3 does; a test server, no browser reads it.
		_, _ = w.Write([]byte("<Error><Code>ExpiredToken</Code><Token-0>" + req.Header.Get("X-Amz-Security-Token") + "</Token-0></Error>")) //nolint:gosec // G705: test server
		return
	}
	body, _ := io.ReadAll(req.Body)
	r.mu.Lock()
	r.path = req.URL.EscapedPath()
	r.header = req.Header.Clone()
	r.body = body
	r.mu.Unlock()
	w.Header().Set("Content-Type", "application/xml")
	_, _ = w.Write([]byte("<ok/>"))
}

// loadSigV4Backend loads sigV4TestDADL, or dadlContent when set, with the
// given extra lines of the backends.yaml entry and returns the backend, if
// it was loaded, and the load log.
func loadSigV4Backend(t *testing.T, url, dadlContent, entryLines string) (backend.ToolBackend, string) {
	t.Helper()
	if dadlContent == "" {
		dadlContent = sigV4TestDADL
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "objects.dadl"), []byte(dadlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	backendsPath := filepath.Join(dir, "backends.yaml")
	yaml := "backends:\n  - name: objects\n    transport: rest\n    dadl: objects.dadl\n    url: \"" + url + "\"\n" + entryLines
	if err := os.WriteFile(backendsPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	var logBuf bytes.Buffer
	named := make(map[string]backend.ToolBackend)
	loadRESTBackendsInto(named, readBackendsFile(t, backendsPath), dir, nil, credentials.NewEmbeddedStore(), nil, nil, slog.New(slog.NewTextHandler(&logBuf, nil)), nil, nil, nil, nil)
	return named["objects"], logBuf.String()
}

// TestLoadRESTBackends_SigV4 pins that a sigv4 backend signs its requests
// for the region options.sigv4_region sets, sends the "/" of an object key
// as "/" and declares the hash of the body it sends.
func TestLoadRESTBackends_SigV4(t *testing.T) {
	t.Setenv("CREDENTIAL_OBJECTS_ACCESS_KEY", "AKIDEXAMPLE")
	t.Setenv("CREDENTIAL_OBJECTS_SECRET_KEY", "secret-for-the-test")
	t.Setenv("CREDENTIAL_OBJECTS_SESSION_TOKEN", sigV4TestToken)
	rec := &sigV4Recorder{}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	b, log := loadSigV4Backend(t, srv.URL, "", "    options:\n      sigv4_region: eu-central-2\n")
	if b == nil {
		t.Fatalf("backend not loaded; log:\n%s", log)
	}
	result, err := b.Execute(t.Context(), "put_object", map[string]any{"bucket": "bkt", "key": "dir/a b.txt", "note": "hi"})
	if err != nil {
		t.Fatal(err)
	}
	if result.IsError {
		t.Fatalf("put_object failed: %v", result.Content)
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	if rec.path != "/bkt/dir/a%20b.txt" {
		t.Errorf("path = %q, want /bkt/dir/a%%20b.txt", rec.path)
	}
	authz := rec.header.Get("Authorization")
	if !strings.HasPrefix(authz, "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") || !strings.Contains(authz, "/eu-central-2/s3/aws4_request,") {
		t.Errorf("Authorization = %q, want a signature for eu-central-2", authz)
	}
	if strings.Contains(authz, "secret-for-the-test") {
		t.Error("the secret key went out")
	}
	sum := sha256.Sum256(rec.body)
	if got := rec.header.Get("X-Amz-Content-Sha256"); got != hex.EncodeToString(sum[:]) {
		t.Errorf("X-Amz-Content-Sha256 = %q, want the hash of the body %q", got, rec.body)
	}
	if rec.header.Get("X-Amz-Date") == "" {
		t.Error("no X-Amz-Date")
	}
	_, rest, _ := strings.Cut(authz, "SignedHeaders=")
	signed, _, _ := strings.Cut(rest, ",")
	for _, h := range []string{"x-amz-client-token", "x-amz-security-token"} {
		if !strings.Contains(signed, h) {
			t.Errorf("SignedHeaders = %q, want %s among them", signed, h)
		}
	}
	if rec.header.Get("X-Amz-Client-Token") == "" {
		t.Error("no idempotency key")
	}
	rec.mu.Unlock()

	// The token that S3 quotes in an error answer does not reach the caller.
	result, err = b.Execute(t.Context(), "expired", nil)
	rec.mu.Lock()
	if err != nil {
		t.Fatal(err)
	}
	text := fmt.Sprint(result.Content)
	if !result.IsError || strings.Contains(text, sigV4TestToken) || !strings.Contains(text, dadl.RedactedPlaceholder) {
		t.Errorf("result of the expired call = %s, want an error with the token redacted", text)
	}
}

// TestLoadRESTBackends_SigV4RegionRefused pins that options.sigv4_region
// keeps a backend from loading when it cannot take effect.
func TestLoadRESTBackends_SigV4RegionRefused(t *testing.T) {
	tests := []struct {
		name, dadl, region, want string
	}{
		{"malformed region", "", "eu/central", "not a region"},
		{"backend without sigv4", strings.Replace(testDADLContent, "name: testapi", "name: objects", 1), "eu-central-2", "auth.type"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, log := loadSigV4Backend(t, "https://objects.example.com", tt.dadl, "    options:\n      sigv4_region: \""+tt.region+"\"\n")
			if b != nil {
				t.Fatal("backend loaded")
			}
			if !strings.Contains(log, tt.want) {
				t.Errorf("log does not say %q:\n%s", tt.want, log)
			}
		})
	}
}
