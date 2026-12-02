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
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
)

// sigV4TestToken is a session token with the characters that encodings
// change: "+", "/" and "=".
const sigV4TestToken = "FQoGtoken+of/the==trial12345" //nolint:gosec // test fixture, not a credential

func sigV4TokenRequest(t *testing.T, store sigV4Store) *http.Request {
	t.Helper()
	auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, store, slog.Default())
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, svBucketHost+"/", nil)
	if err := auth.InjectAuth(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	return req
}

// TestRestAuth_SigV4TokenWhiteSpace checks that a token stored with white
// space around it is sent, signed and searched for in one form, and that
// one with white space inside is refused.
func TestRestAuth_SigV4TokenWhiteSpace(t *testing.T) {
	keys := func(token string) sigV4Store {
		return sigV4Store{svAccessKeyName: svDocsAccessKey, svSecretKeyName: svDocsSecretKey, svTokenName: token}
	}
	req := sigV4TokenRequest(t, keys(" "+sigV4TestToken+" \n"))
	if got := req.Header.Get(headerAmzSecurityToken); got != sigV4TestToken {
		t.Errorf("X-Amz-Security-Token = %q, want the trimmed token", got)
	}
	auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, sigV4Store{}, slog.Default())
	body := "<Error><Token-0>" + sigV4TestToken + "</Token-0></Error>"
	got := string(auth.RedactEchoedCredentials(&http.Response{StatusCode: http.StatusBadRequest, Request: req}, []byte(body)))
	if strings.Contains(got, "trial12345") {
		t.Errorf("token left in %q", got)
	}

	inner := NewRestAuth(sigV4AuthConfig(), svBucketHost, keys("FQoG  token"), slog.Default())
	req2, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, svBucketHost+"/", nil)
	err := inner.InjectAuth(context.Background(), req2)
	if err == nil || strings.Contains(err.Error(), "FQoG") {
		t.Errorf("token with inner white space: err = %v, want a refusal that does not quote it", err)
	}
}

// TestRestAuth_RedactEchoedCredentialsEncodings checks the encodings of
// the token beyond the plain one.
func TestRestAuth_RedactEchoedCredentialsEncodings(t *testing.T) {
	req := sigV4TokenRequest(t, sigV4Store{svAccessKeyName: svDocsAccessKey, svSecretKeyName: svDocsSecretKey, svTokenName: sigV4TestToken})
	auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, sigV4Store{}, slog.Default())
	for _, form := range []string{
		url.PathEscape(sigV4TestToken),
		sigV4LowerPercent(url.QueryEscape(sigV4TestToken)),
		sigV4LowerPercent(sigV4Escape(sigV4TestToken)),
	} {
		got := string(auth.RedactEchoedCredentials(&http.Response{StatusCode: http.StatusForbidden, Request: req}, []byte("<x>"+form+"</x>")))
		if strings.Contains(got, "trial12345") {
			t.Errorf("form %q left in %q", form, got)
		}
	}
	if sigV4LowerPercent("a%2Fb%3D") != "a%2fb%3d" {
		t.Errorf("sigV4LowerPercent = %q", sigV4LowerPercent("a%2Fb%3D"))
	}
}

// TestSignSigV4_DropsAcceptEncoding checks that a DADL's Accept-Encoding
// does not go out, so the transport decompresses answers before they are
// searched for credentials.
func TestSignSigV4_DropsAcceptEncoding(t *testing.T) {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, svBucketHost+"/", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	if err := signSigV4(req, sigV4Keys{accessKey: svDocsAccessKey, secretKey: svDocsSecretKey}, svRegion, sigV4ServiceS3, time.Now(), true); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get("Accept-Encoding") != "" {
		t.Error("Accept-Encoding left on the request")
	}
	if strings.Contains(signedHeadersOf(t, req.Header.Get(headerAuthorization)), "accept-encoding") {
		t.Error("Accept-Encoding signed")
	}
}

// TestSigV4IsS3 checks that the variants of S3 follow the s3 rules.
func TestSigV4IsS3(t *testing.T) {
	for service, want := range map[string]bool{"s3": true, "s3express": true, "s3-outposts": true, "s3-object-lambda": true, "iam": false, "sts": false} {
		if got := sigV4IsS3(service); got != want {
			t.Errorf("sigV4IsS3(%q) = %v", service, got)
		}
	}
	cfg := sigV4AuthConfig()
	cfg.Service = "s3express"
	auth := NewRestAuth(cfg, svBucketHost, sigV4Store{}, slog.Default())
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, svBucketHost+"/data%2Freport.csv", nil)
	if err := auth.InjectAuth(context.Background(), req); err == nil {
		t.Error("s3express request with an encoded slash was let through")
	}
}

// sigV4UserAccounts declares the access key and the secret key per user.
type sigV4UserAccounts struct{}

func (sigV4UserAccounts) PerUser(name string) bool {
	return name == svAccessKeyName || name == svSecretKeyName
}

func (sigV4UserAccounts) ResolveAccount(context.Context, credentials.TenantInfo) (string, error) {
	return "", nil
}

func (sigV4UserAccounts) JSONValue(string) bool { return false }

// TestRestAuth_SigV4UserKeysInstanceToken checks that the instance's
// session token does not travel with a user's key pair.
func TestRestAuth_SigV4UserKeysInstanceToken(t *testing.T) {
	store := sigV4Store{svAccessKeyName: svDocsAccessKey, svSecretKeyName: svDocsSecretKey, svTokenName: sigV4TestToken}
	auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, store, slog.Default())
	auth.SetPerUser("objects", sigV4UserAccounts{})
	if !auth.PerUser() {
		t.Fatal("backend not per user")
	}
	ctx := userctx.WithUserContext(context.Background(), &userctx.UserContext{UserID: testUserAlice, Authenticated: true})
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, svBucketHost+"/", nil)
	if err := auth.InjectAuth(ctx, req); err != nil {
		t.Fatal(err)
	}
	if req.Header.Get(headerAuthorization) == "" {
		t.Fatal("request not signed")
	}
	if got := req.Header.Get(headerAmzSecurityToken); got != "" {
		t.Errorf("X-Amz-Security-Token = %q, want none with the user's keys", got)
	}
}
