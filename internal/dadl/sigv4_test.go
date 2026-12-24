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
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
)

// Fixtures of the sigv4 tests. The keys are the example keys of the AWS
// documentation, not credentials.
const (
	svAccessKeyName = "s3_access_key"
	svSecretKeyName = "s3_secret_key" //nolint:gosec // credential name, not a credential
	svTokenName     = "s3_session_token"
	svRegion        = "us-east-1"
	svServiceIAM    = "iam"

	svDocsAccessKey  = "AKIAIOSFODNN7EXAMPLE"                     //nolint:gosec // AWS documentation example key
	svDocsSecretKey  = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" //nolint:gosec // AWS documentation example key
	svSuiteAccessKey = "AKIDEXAMPLE"                              //nolint:gosec // AWS test suite example key
	svSuiteSecretKey = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY" //nolint:gosec // AWS test suite example key
	svBucketHost     = "https://examplebucket.s3.amazonaws.com"
	svTokenValue     = "token-of-temporary-credentials" //nolint:gosec // test fixture
	svHeaderRange    = "Range"
	svKeyParam       = "key"
)

// sigNamed returns the Signature part of an Authorization header.
func sigNamed(t *testing.T, authz string) string {
	t.Helper()
	_, sig, ok := strings.Cut(authz, "Signature=")
	if !ok {
		t.Fatalf("Authorization %q has no signature", authz)
	}
	return sig
}

// signedHeadersOf returns the SignedHeaders part of an Authorization header.
func signedHeadersOf(t *testing.T, authz string) string {
	t.Helper()
	_, rest, ok := strings.Cut(authz, "SignedHeaders=")
	if !ok {
		t.Fatalf("Authorization %q has no SignedHeaders", authz)
	}
	signed, _, _ := strings.Cut(rest, ",")
	return signed
}

// TestSignSigV4_DocumentedExamples signs the requests of the AWS
// documentation and its test suite and compares with the signatures
// published there.
func TestSignSigV4_DocumentedExamples(t *testing.T) {
	suiteTime := time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC)
	s3Time := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name    string
		method  string
		url     string
		body    string
		headers map[string]string
		keys    sigV4Keys
		service string
		now     time.Time
		signed  string
		want    string
	}{
		{
			name:    "test suite get-vanilla",
			method:  http.MethodGet,
			url:     "https://example.amazonaws.com/",
			keys:    sigV4Keys{accessKey: svSuiteAccessKey, secretKey: svSuiteSecretKey},
			service: "service",
			now:     suiteTime,
			signed:  "host;x-amz-date",
			want:    "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31",
		},
		{
			name:    "IAM ListUsers",
			method:  http.MethodGet,
			url:     "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
			headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"},
			keys:    sigV4Keys{accessKey: svSuiteAccessKey, secretKey: svSuiteSecretKey},
			service: svServiceIAM,
			now:     suiteTime,
			signed:  "content-type;host;x-amz-date",
			want:    "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
		},
		{
			name:    "S3 GET object with range",
			method:  http.MethodGet,
			url:     svBucketHost + "/test.txt",
			headers: map[string]string{svHeaderRange: "bytes=0-9"},
			keys:    sigV4Keys{accessKey: svDocsAccessKey, secretKey: svDocsSecretKey},
			service: sigV4ServiceS3,
			now:     s3Time,
			signed:  "host;range;x-amz-content-sha256;x-amz-date",
			want:    "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41",
		},
		{
			name:   "S3 PUT object",
			method: http.MethodPut,
			url:    svBucketHost + "/test$file.text",
			body:   "Welcome to Amazon S3.",
			headers: map[string]string{
				"Date":                "Fri, 24 May 2013 00:00:00 GMT",
				"X-Amz-Storage-Class": "REDUCED_REDUNDANCY",
			},
			keys:    sigV4Keys{accessKey: svDocsAccessKey, secretKey: svDocsSecretKey},
			service: sigV4ServiceS3,
			now:     s3Time,
			signed:  "date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class",
			want:    "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd",
		},
		{
			name:    "S3 GET bucket lifecycle",
			method:  http.MethodGet,
			url:     svBucketHost + "/?lifecycle",
			keys:    sigV4Keys{accessKey: svDocsAccessKey, secretKey: svDocsSecretKey},
			service: sigV4ServiceS3,
			now:     s3Time,
			signed:  "host;x-amz-content-sha256;x-amz-date",
			want:    "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543",
		},
		{
			name:    "S3 list objects",
			method:  http.MethodGet,
			url:     svBucketHost + "/?max-keys=2&prefix=J",
			keys:    sigV4Keys{accessKey: svDocsAccessKey, secretKey: svDocsSecretKey},
			service: sigV4ServiceS3,
			now:     s3Time,
			signed:  "host;x-amz-content-sha256;x-amz-date",
			want:    "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var body io.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			}
			req, err := http.NewRequestWithContext(context.Background(), tt.method, tt.url, body)
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			// The published vectors of other services carry no
			// X-Amz-Content-Sha256.
			if err := signSigV4(req, tt.keys, svRegion, tt.service, tt.now, false); err != nil {
				t.Fatalf("signSigV4: %v", err)
			}
			authz := req.Header.Get(headerAuthorization)
			if got := signedHeadersOf(t, authz); got != tt.signed {
				t.Errorf("SignedHeaders = %q, want %q", got, tt.signed)
			}
			if got := sigNamed(t, authz); got != tt.want {
				t.Errorf("Signature = %s, want %s", got, tt.want)
			}
			wantPrefix := sigV4Algorithm + " Credential=" + tt.keys.accessKey + "/" + tt.now.Format(sigV4DateFormat) + "/" + svRegion + "/" + tt.service + "/aws4_request, "
			if !strings.HasPrefix(authz, wantPrefix) {
				t.Errorf("Authorization = %q, want prefix %q", authz, wantPrefix)
			}
			if got := req.Header.Get(headerAmzDate); got != tt.now.Format(sigV4TimeFormat) {
				t.Errorf("X-Amz-Date = %q", got)
			}
		})
	}
}

// TestSignSigV4_BodyStaysReadable checks that hashing the payload leaves
// the body for the transport.
func TestSignSigV4_BodyStaysReadable(t *testing.T) {
	const payload = `{"name":"x"}`
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://sts.amazonaws.com/", bytes.NewReader([]byte(payload)))
	if err := signSigV4(req, sigV4Keys{accessKey: svSuiteAccessKey, secretKey: svSuiteSecretKey}, svRegion, "sts", time.Now(), true); err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(req.Body)
	if string(got) != payload {
		t.Errorf("body after signing = %q, want %q", got, payload)
	}
	sum := sha256.Sum256([]byte(payload))
	if req.Header.Get(headerAmzContentSHA256) != hex.EncodeToString(sum[:]) {
		t.Errorf("X-Amz-Content-Sha256 = %q, want the hash of the body", req.Header.Get(headerAmzContentSHA256))
	}
	if !strings.Contains(signedHeadersOf(t, req.Header.Get(headerAuthorization)), "x-amz-content-sha256") {
		t.Error("X-Amz-Content-Sha256 is not signed")
	}
}

// streamBody is a body without GetBody, as a file_url passed through is.
type streamBody struct{ io.Reader }

func (streamBody) Close() error { return nil }

func TestSignSigV4_StreamedBody(t *testing.T) {
	newReq := func() *http.Request {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPut, svBucketHost+"/big.bin", streamBody{strings.NewReader("data")})
		return req
	}
	keys := sigV4Keys{accessKey: svDocsAccessKey, secretKey: svDocsSecretKey}

	req := newReq()
	if req.GetBody != nil {
		t.Fatal("test body has GetBody")
	}
	if err := signSigV4(req, keys, svRegion, sigV4ServiceS3, time.Now(), true); err != nil {
		t.Fatalf("s3 with a streamed body: %v", err)
	}
	if got := req.Header.Get(headerAmzContentSHA256); got != sigV4Unsigned {
		t.Errorf("X-Amz-Content-Sha256 = %q, want %q", got, sigV4Unsigned)
	}

	req = newReq()
	err := signSigV4(req, keys, svRegion, svServiceIAM, time.Now(), true)
	if err == nil || !strings.Contains(err.Error(), "streamed") {
		t.Fatalf("iam with a streamed body: err = %v, want a refusal", err)
	}
	if req.Header.Get(headerAuthorization) != "" {
		t.Error("refused request carries an Authorization header")
	}
}

func TestSignSigV4_SessionToken(t *testing.T) {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, svBucketHost+"/", nil)
	keys := sigV4Keys{accessKey: svDocsAccessKey, secretKey: svDocsSecretKey, sessionToken: svTokenValue}
	if err := signSigV4(req, keys, svRegion, sigV4ServiceS3, time.Now(), true); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get(headerAmzSecurityToken); got != svTokenValue {
		t.Errorf("X-Amz-Security-Token = %q", got)
	}
	if got := signedHeadersOf(t, req.Header.Get(headerAuthorization)); !strings.Contains(got, "x-amz-security-token") {
		t.Errorf("SignedHeaders = %q, want the session token among them", got)
	}

	// Without a token, a token header a caller set does not go out.
	req, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, svBucketHost+"/", nil)
	req.Header.Set(headerAmzSecurityToken, "from-the-caller")
	keys.sessionToken = ""
	if err := signSigV4(req, keys, svRegion, sigV4ServiceS3, time.Now(), true); err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get(headerAmzSecurityToken); got != "" {
		t.Errorf("X-Amz-Security-Token = %q, want none", got)
	}
}

// TestSigV4CanonicalPath checks the path that goes out and the canonical
// URI that is signed.
func TestSigV4CanonicalPath(t *testing.T) {
	tests := []struct {
		name      string
		url       string
		service   string
		wantSent  string
		wantCanon string
	}{
		{"empty path", "https://h.example.com", sigV4ServiceS3, "", "/"},
		{"root", "https://h.example.com/", svServiceIAM, "/", "/"},
		{"s3 key with space and plus", "https://h.example.com/bkt/a%20b+c", sigV4ServiceS3, "/bkt/a%20b%2Bc", "/bkt/a%20b%2Bc"},
		{"iam double-encodes", "https://h.example.com/a%20b", svServiceIAM, "/a%20b", "/a%2520b"},
		{"s3 key of a greedy label", "https://h.example.com/bkt/dir/file", sigV4ServiceS3, "/bkt/dir/file", "/bkt/dir/file"},
		{"s3 key with empty segments", "https://h.example.com/bkt/a//b", sigV4ServiceS3, "/bkt/a//b", "/bkt/a//b"},
		{"encoded slash stays one segment elsewhere", "https://h.example.com/u/dir%2Ffile", svServiceIAM, "/u/dir%2Ffile", "/u/dir%252Ffile"},
		{"unreserved stay", "https://h.example.com/a-b_c.d~e", sigV4ServiceS3, "/a-b_c.d~e", "/a-b_c.d~e"},
		{"non-ASCII", "https://h.example.com/b/%C3%A4", sigV4ServiceS3, "/b/%C3%A4", "/b/%C3%A4"},
		{"sub-delims encoded", "https://h.example.com/b/k=v;x:y@z", sigV4ServiceS3, "/b/k%3Dv%3Bx%3Ay%40z", "/b/k%3Dv%3Bx%3Ay%40z"},
		{"sub-delims a path parameter sends as they are", "https://h.example.com/b/(1)*!',x", sigV4ServiceS3, "/b/%281%29%2A%21%27%2Cx", "/b/%281%29%2A%21%27%2Cx"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u, err := url.Parse(tt.url)
			if err != nil {
				t.Fatal(err)
			}
			path := u.Path
			canon, err := sigV4CanonicalPath(u, tt.service)
			if err != nil {
				t.Fatal(err)
			}
			if canon != tt.wantCanon {
				t.Errorf("canonical URI = %q, want %q", canon, tt.wantCanon)
			}
			if got := u.EscapedPath(); got != tt.wantSent {
				t.Errorf("sent path = %q, want %q", got, tt.wantSent)
			}
			if u.Path != path {
				t.Errorf("decoded path changed from %q to %q", path, u.Path)
			}
		})
	}
}

// TestSigV4CanonicalPath_S3Refusals checks that an s3 path neither carries
// an encoded "/", which would let the value of a bucket parameter name an
// object, nor a dot segment.
func TestSigV4CanonicalPath_S3Refusals(t *testing.T) {
	for _, raw := range []string{
		"https://h.example.com/prod-data%2Freports%2F2026.csv",
		"https://h.example.com/bkt/dir%2Ffile",
		"https://h.example.com/bkt/dir%2ffile",
		"https://h.example.com/bkt/a/../other",
		"https://h.example.com/bkt/%2E%2E/other",
		"https://h.example.com/bkt/./b",
		"https://h.example.com/bkt/%20..%20/b",
	} {
		u, err := url.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sigV4CanonicalPath(u, sigV4ServiceS3); err == nil {
			t.Errorf("%s: signed, want a refusal", raw)
		}
	}
	// Dots inside a segment are an ordinary key.
	u, _ := url.Parse("https://h.example.com/bkt/a..b/.hidden")
	if _, err := sigV4CanonicalPath(u, sigV4ServiceS3); err != nil {
		t.Errorf("key with dots refused: %v", err)
	}
}

func TestSigV4CanonicalQuery(t *testing.T) {
	tests := []struct {
		name string
		raw  string
		want string
	}{
		{"none", "", ""},
		{"sorted by name, not by pair", "a=2&a-b=1", "a=2&a-b=1"},
		{"same name sorted by value", "k=b&k=a", "k=a&k=b"},
		{"plus is a space", "prefix=a+b", "prefix=a%20b"},
		{"encoded plus stays a plus", "prefix=a%2Bb", "prefix=a%2Bb"},
		{"value-less name", "uploads", "uploads="},
		{"reserved characters encoded", "q=a/b*c~d", "q=a%2Fb%2Ac~d"},
		{"case sorts upper first", "b=1&B=2", "B=2&b=1"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := &url.URL{Scheme: "https", Host: "h.example.com", Path: "/", RawQuery: tt.raw}
			got, err := sigV4CanonicalQuery(u)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("canonical query = %q, want %q", got, tt.want)
			}
			if u.RawQuery != tt.want {
				t.Errorf("sent query = %q, want the canonical %q", u.RawQuery, tt.want)
			}
		})
	}

	u := &url.URL{Scheme: "https", Host: "h.example.com", Path: "/", RawQuery: "a=1;b=2"}
	if _, err := sigV4CanonicalQuery(u); err == nil {
		t.Error("a query with ';' was signed; Go's parser refuses it")
	}
}

func TestSigV4CanonicalHeaders(t *testing.T) {
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://H.Example.com:8443/", nil)
	req.Header.Set("User-Agent", "agent")
	req.Header.Set("X-Custom", "  a   b  ")
	req.Header.Add("X-Multi", "one")
	req.Header.Add("X-Multi", " two ")
	req.Header.Set("Connection", "close")
	canonical, signed, err := sigV4CanonicalHeaders(req)
	if err != nil {
		t.Fatal(err)
	}
	wantCanonical := "host:H.Example.com:8443\nx-custom:a b\nx-multi:one,two\n"
	if canonical != wantCanonical {
		t.Errorf("canonical headers = %q, want %q", canonical, wantCanonical)
	}
	if signed != "host;x-custom;x-multi" {
		t.Errorf("signed headers = %q", signed)
	}

	// White space that servers normalize differently is refused.
	for _, value := range []string{"a\tb", "a\u00a0b", "caf\u00e9", "a\x01b"} {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, svBucketHost+"/", nil)
		req.Header.Set("X-Amz-Meta-Note", value)
		if _, _, err := sigV4CanonicalHeaders(req); err == nil {
			t.Errorf("header value %q signed, want a refusal", value)
		}
	}
}

func TestRestAuth_RedactEchoedCredentials(t *testing.T) {
	const token = "session-token/of+the==test" //nolint:gosec // test fixture, not a credential
	auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, sigV4Store{}, slog.Default())
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, svBucketHost+"/", nil)
	ctx, sent := WithSentCredentials(context.Background())
	sent.addWithHex(token)
	req = req.WithContext(ctx)
	body := "<Error><Code>ExpiredToken</Code><Token-0>" + token + "</Token-0>" +
		"<CanonicalRequest>x-amz-security-token:" + token + "</CanonicalRequest>" +
		`{"t":"session-token\/of+the==test"}` + url.QueryEscape(token) + "</Error>"
	hexToken := hex.EncodeToString([]byte(token))
	var spaced []string
	for i := 0; i < len(hexToken); i += 2 {
		spaced = append(spaced, hexToken[i:i+2])
	}
	body += "<CanonicalRequestBytes>78 2d " + strings.Join(spaced, " ") + "</CanonicalRequestBytes>"
	resp := &http.Response{StatusCode: http.StatusForbidden, Request: req}
	got := string(auth.RedactEchoedCredentials(resp, []byte(body)))
	if strings.Contains(got, "of+the") || strings.Contains(got, strings.Join(spaced[:8], " ")) {
		t.Errorf("token left in %q", got)
	}
	if strings.Count(got, RedactedPlaceholder) != 5 {
		t.Errorf("redacted body %q, want five placeholders", got)
	}

	// A successful answer is searched as well, and an answer to a request
	// that carried no credential is not changed.
	if again := string(auth.RedactEchoedCredentials(&http.Response{StatusCode: http.StatusOK, Request: req}, []byte(body))); again != got {
		t.Errorf("a 200 answer: %q, want %q", again, got)
	}
	plain, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, svBucketHost+"/", nil)
	if got := string(auth.RedactEchoedCredentials(&http.Response{StatusCode: http.StatusForbidden, Request: plain}, []byte(body))); got != body {
		t.Error("the answer to a request without credentials was changed")
	}
	if access, secret := sigV4AuthConfig().SigV4KeyPair(); access != svAccessKeyName || secret != svSecretKeyName {
		t.Errorf("SigV4KeyPair = %q, %q", access, secret)
	}
}

// sigV4Store is a credential store whose missing names are
// credentials.ErrCredentialNotFound, as the real stores report them.
type sigV4Store map[string]string

func (s sigV4Store) Get(_ context.Context, name string, _ credentials.TenantInfo) (string, error) {
	if v, ok := s[name]; ok {
		return v, nil
	}
	return "", fmt.Errorf("%w: %s", credentials.ErrCredentialNotFound, name)
}

func (sigV4Store) Healthy(context.Context) error { return nil }

func sigV4AuthConfig() AuthConfig {
	return AuthConfig{
		Type:                   authTypeSigV4,
		AccessKeyCredential:    svAccessKeyName,
		SecretKeyCredential:    svSecretKeyName,
		SessionTokenCredential: svTokenName,
		Region:                 svRegion,
		Service:                sigV4ServiceS3,
	}
}

func TestRestAuth_SigV4(t *testing.T) {
	newReq := func() *http.Request {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, svBucketHost+"/", nil)
		return req
	}

	t.Run("long-term keys", func(t *testing.T) {
		store := sigV4Store{svAccessKeyName: svDocsAccessKey, svSecretKeyName: svDocsSecretKey}
		auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, store, slog.Default())
		req := newReq()
		if err := auth.InjectAuth(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(req.Header.Get(headerAuthorization), sigV4Algorithm+" Credential="+svDocsAccessKey+"/") {
			t.Errorf("Authorization = %q", req.Header.Get(headerAuthorization))
		}
		if req.Header.Get(headerAmzSecurityToken) != "" {
			t.Error("a session token went out without one in the store")
		}
		if strings.Contains(req.Header.Get(headerAuthorization), svDocsSecretKey) {
			t.Error("the secret key is in the Authorization header")
		}
	})

	t.Run("temporary credentials", func(t *testing.T) {
		store := sigV4Store{svAccessKeyName: svDocsAccessKey, svSecretKeyName: svDocsSecretKey, svTokenName: svTokenValue}
		auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, store, slog.Default())
		req := newReq()
		if err := auth.InjectAuth(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		if got := req.Header.Get(headerAmzSecurityToken); got != svTokenValue {
			t.Errorf("X-Amz-Security-Token = %q", got)
		}
	})

	t.Run("no access key", func(t *testing.T) {
		auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, sigV4Store{svSecretKeyName: svDocsSecretKey}, slog.Default())
		req := newReq()
		if err := auth.InjectAuth(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		if req.Header.Get(headerAuthorization) != "" {
			t.Error("request signed without an access key")
		}
	})

	t.Run("s3 path rules without keys", func(t *testing.T) {
		auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, sigV4Store{}, slog.Default())
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodDelete, svBucketHost+"/prod-data%2Freports", nil)
		if err := auth.InjectAuth(context.Background(), req); err == nil {
			t.Error("unsigned s3 request with an encoded slash was let through")
		}
	})

	t.Run("host outside the scope", func(t *testing.T) {
		store := sigV4Store{svAccessKeyName: svDocsAccessKey, svSecretKeyName: svDocsSecretKey}
		auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, store, slog.Default())
		hosts, err := NewHostScope(svBucketHost, nil)
		if err != nil {
			t.Fatal(err)
		}
		auth.SetScope(nil, hosts)
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://attacker.example.net/", nil)
		if err := auth.InjectAuth(context.Background(), req); err == nil {
			t.Fatal("request to another host was signed")
		}
		if req.Header.Get(headerAuthorization) != "" {
			t.Error("request to another host carries a signature")
		}
	})

	if auth := NewRestAuth(sigV4AuthConfig(), svBucketHost, sigV4Store{}, slog.Default()); auth.CanReauthenticate() {
		t.Error("CanReauthenticate = true for static keys")
	}
	want := []string{svAccessKeyName, svSecretKeyName, svTokenName}
	if got := sigV4AuthConfig().CredentialNames(); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("CredentialNames = %v, want %v", got, want)
	}
}

// sigV4DADL is a DADL with a sigv4 auth block; %s is the block's body.
const sigV4DADL = `spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
backend:
  name: objects
  type: rest
  base_url: https://s3.eu-central-2.wasabisys.com
  auth:
    type: sigv4
%s
  tools:
    list_buckets:
      method: GET
      path: /
      description: List the buckets.
`

func TestValidate_SigV4(t *testing.T) {
	full := "    access_key_credential: k\n    secret_key_credential: s\n    region: eu-central-2\n    service: s3\n"
	tests := []struct {
		name    string
		block   string
		wantErr string
	}{
		{"complete", full, ""},
		{"with session token", full + "    session_token_credential: t\n", ""},
		{"no access key", "    secret_key_credential: s\n    region: r\n    service: s3\n", "access_key_credential"},
		{"no secret key", "    access_key_credential: k\n    region: r\n    service: s3\n", "secret_key_credential"},
		{"no region", "    access_key_credential: k\n    secret_key_credential: s\n    service: s3\n", "auth.region"},
		{"no service", "    access_key_credential: k\n    secret_key_credential: s\n    region: r\n", "auth.service"},
		{"region with slash", "    access_key_credential: k\n    secret_key_credential: s\n    region: eu/1\n    service: s3\n", "not a region"},
		{"service upper case", "    access_key_credential: k\n    secret_key_credential: s\n    region: r\n    service: S3\n", "not a service name"},
		{"credential name with dash", "    access_key_credential: a-b\n    secret_key_credential: s\n    region: r\n    service: s3\n", "not a credential name"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := ParseBytes([]byte(fmt.Sprintf(sigV4DADL, tt.block)))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ParseBytes: %v", err)
				}
				for _, w := range spec.Warnings {
					if IsUnknownKeyWarning(w) {
						t.Errorf("unexpected warning: %s", w)
					}
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one naming %q", err, tt.wantErr)
			}
		})
	}
}

func TestSetSigV4Region(t *testing.T) {
	spec := &Spec{}
	spec.Backend.Auth = sigV4AuthConfig()
	if err := SetSigV4Region(spec, ""); err != nil || spec.Backend.Auth.Region != svRegion {
		t.Fatalf("empty region: err %v, region %q", err, spec.Backend.Auth.Region)
	}
	if err := SetSigV4Region(spec, "auto"); err != nil || spec.Backend.Auth.Region != "auto" {
		t.Fatalf("region auto: err %v, region %q", err, spec.Backend.Auth.Region)
	}
	if err := SetSigV4Region(spec, "eu central"); err == nil {
		t.Error("a region with a space was taken")
	}
	other := &Spec{}
	other.Backend.Auth = AuthConfig{Type: authTypeBearer, Credential: "c"}
	if err := SetSigV4Region(other, "auto"); err == nil || !strings.Contains(err.Error(), OptionSigV4Region) {
		t.Errorf("region for a bearer backend: err = %v", err)
	}
}

func TestCheckGreedyLabels(t *testing.T) {
	for path, ok := range map[string]bool{
		"/{bucket}/{key+}":                true,
		"/{bucket}/{key+}?uploads":        true,
		"/{bucket}/{key+}/tagging":        true,
		"/files/{path+}":                  true,
		"/{bucket}":                       true,
		"/{bucket+}/{key+}":               false,
		"/{bucket}/{key+}..":              false,
		"/{bucket}/x{key+}":               false,
		"{key+}":                          false,
		"https://h.example.com/b/{key+}":  true,
		"https://h.example.com/b{key+}/x": false,
	} {
		if err := CheckGreedyLabels(path); (err == nil) != ok {
			t.Errorf("CheckGreedyLabels(%q) = %v, want ok=%v", path, err, ok)
		}
	}
}

func TestValidate_GreedyLabels(t *testing.T) {
	const dadl = `spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
%s
backend:
  name: objects
  type: rest
  base_url: https://objects.example.com
  tools:
    get_object:
      method: GET
      path: /{bucket}/{%s+}
      description: Read an object.
      params:
        bucket: {type: string, in: path, required: true}
        key: {type: string, in: %s, required: true}
`
	const requires = "requires:\n  features: [greedy_path]"
	tests := []struct {
		name, requires, label, in, wantErr string
	}{
		{"declared", requires, svKeyParam, paramInPath, ""},
		{"without requires", "", svKeyParam, paramInPath, FeatureGreedyPath},
		{"undeclared name", requires, "other", paramInPath, "names no parameter"},
		{"query parameter", requires, svKeyParam, "query", "names no parameter"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseBytes([]byte(fmt.Sprintf(dadl, tt.requires, tt.label, tt.in)))
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("ParseBytes: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want one naming %q", err, tt.wantErr)
			}
		})
	}
}
