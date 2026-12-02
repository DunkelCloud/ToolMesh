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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Fixtures of the greedy label and sigv4 binding tests.
const (
	glBucket    = "bucket"
	glKey       = "key"
	glAccessKey = "objects_access_key"
	glSecretKey = "objects_secret_key" //nolint:gosec // credential name, not a credential
	glBkt       = "bkt"
	glSegment   = "segment"
	glCollect   = "collect"
)

// TestBuildPath_GreedyLabel checks that a greedy label ({name+}) keeps the
// "/" of its value as a separator while an ordinary placeholder encodes it,
// and that no value walks up the path.
func TestBuildPath_GreedyLabel(t *testing.T) {
	a := &RESTAdapter{}
	tool := &dadl.ToolDef{
		Path: "/{bucket}/{key+}",
		Params: map[string]dadl.ParamDef{
			glBucket: {Type: schemaTypeString, In: paramInPath, Required: true},
			glKey:    {Type: schemaTypeString, In: paramInPath, Required: true},
		},
	}
	tests := []struct {
		name, bucket, key, want, wantErr string
	}{
		{name: "slashes stay", bucket: glBkt, key: "dir/sub/file name.txt", want: "/bkt/dir/sub/file%20name.txt"},
		{name: "empty segments stay", bucket: glBkt, key: "a//b", want: "/bkt/a//b"},
		{name: "dots inside a segment", bucket: glBkt, key: "a..b/.hidden", want: "/bkt/a..b/.hidden"},
		{name: "ordinary placeholder encodes the slash", bucket: "a/b", key: "k", want: "/a%2Fb/k"},
		{name: "dot-dot segment", bucket: glBkt, key: "a/../other", wantErr: glSegment},
		{name: "dot segment", bucket: glBkt, key: "./a", wantErr: glSegment},
		{name: "padded dot-dot segment", bucket: glBkt, key: "a/ .. /b", wantErr: glSegment},
		{name: "whole value dot-dot", bucket: glBkt, key: "..", wantErr: "cannot be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := a.buildPath(tool, map[string]any{glBucket: tt.bucket, glKey: tt.key})
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("buildPath = %q, %v; want an error with %q", got, err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("buildPath = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestBindUserCredentials_SigV4KeyPair checks that the access key and the
// secret key of a sigv4 backend come both from the users or both from the
// instance.
func TestBindUserCredentials_SigV4KeyPair(t *testing.T) {
	spec := &dadl.Spec{}
	spec.Backend.Name = "objects"
	spec.Backend.Auth = dadl.AuthConfig{
		Type:                "sigv4",
		AccessKeyCredential: glAccessKey,
		SecretKeyCredential: glSecretKey,
		Region:              "us-east-1",
		Service:             "s3",
	}
	users := ucUserStore(t)
	bind := func(names ...string) error {
		b := &UserCredentialBinding{Store: users}
		for _, n := range names {
			b.Credentials = append(b.Credentials, UserCredential{Name: n, Format: UserCredentialFormatSecret})
		}
		_, _, err := bindUserCredentials(spec, &testCredStore{}, b, nil)
		return err
	}
	if err := bind(glAccessKey); err == nil || !strings.Contains(err.Error(), "key pair") {
		t.Errorf("access key alone: err = %v, want a refusal", err)
	}
	if err := bind(glSecretKey); err == nil || !strings.Contains(err.Error(), "key pair") {
		t.Errorf("secret key alone: err = %v, want a refusal", err)
	}
	if err := bind(glAccessKey, glSecretKey); err != nil {
		t.Errorf("both keys: %v", err)
	}
}

// TestStreamingError_SigV4TokenAcrossCut checks that a session token the API
// quotes across the cut of a streamed call's error answer is not returned
// in part.
func TestStreamingError_SigV4TokenAcrossCut(t *testing.T) {
	const token = "session-token-of-the-streaming-test" //nolint:gosec // test fixture
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		pad := strings.Repeat("x", streamErrorBodyLimit-10)
		_, _ = w.Write([]byte(pad + r.Header.Get("X-Amz-Security-Token") + "</Error>")) //nolint:gosec // G705: test server
	}))
	defer srv.Close()

	spec := &dadl.Spec{Backend: dadl.BackendDef{
		Name:    "objects",
		Type:    transportTypeREST,
		BaseURL: srv.URL,
		Auth: dadl.AuthConfig{
			Type:                   "sigv4",
			AccessKeyCredential:    glAccessKey,
			SecretKeyCredential:    glSecretKey,
			SessionTokenCredential: "objects_session_token",
			Region:                 "us-east-1",
			Service:                "s3",
		},
		Tools: map[string]dadl.ToolDef{
			"download": {
				Method:   "GET",
				Path:     "/bkt/obj",
				Response: &dadl.ResponseConfig{Binary: true, Streaming: true, StreamHandling: glCollect},
			},
		},
	}}
	creds := &testCredStore{creds: map[string]string{glAccessKey: "AKIDEXAMPLE", glSecretKey: "secret", "objects_session_token": token}}
	adapter, err := NewRESTAdapter(spec, creds, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	adapter.SetFileBroker(&FileBrokerClient{BaseURL: srv.URL, HTTPClient: http.DefaultClient})
	result, err := adapter.Execute(context.Background(), "download", nil)
	if err != nil {
		t.Fatal(err)
	}
	text := extractText(t, result)
	if !result.IsError || strings.Contains(text, token[:10]) {
		t.Errorf("result = %q, want an error without any part of the token", text[max(0, len(text)-80):])
	}
}
