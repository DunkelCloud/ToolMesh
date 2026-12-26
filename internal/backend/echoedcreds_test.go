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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

const (
	echoSecret = "echo/Secret+0123="         //nolint:gosec // test fixture, not a credential; gitleaks:allow
	echoToken  = "echo-token-of-the-session" //nolint:gosec // test fixture, not a credential
	echoCookie = "echo-cookie-of-the-login"
)

// echoForms are the forms of the secrets that must not reach a caller.
func echoForms() []string {
	return []string{
		echoSecret, `echo\/Secret+0123=`, `echo/Secret\u002B0123`, url.QueryEscape(echoSecret), strings.ToLower(url.QueryEscape(echoSecret)),
		echoToken, echoCookie, base64.StdEncoding.EncodeToString([]byte("somebody:" + echoSecret)),
	}
}

// echoAPI answers with what the request held, in the form its path names,
// and hands out echoToken to a login and a token request.
func echoAPI(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent := r.RequestURI + " " + r.Header.Get(testHeaderAuth) + " " + r.Header.Get("X-API-Key") + " " + r.Header.Get("Cookie")
		link := "http://" + r.Host + r.RequestURI
		quote := func(v string) string {
			b, _ := json.Marshal(v)
			return string(b)
		}
		status, answer := http.StatusOK, ""
		switch r.URL.Path {
		case "/open":
			w.Header().Set("Set-Cookie", "sid="+echoCookie+"; Path=/")
			answer = `{"access_token":"` + echoToken + `","expires_in":3600}`
		case "/plain":
			answer = `{"sent":` + quote(sent) + `,"links":{"next":` + quote(link) + `}}`
		case "/slashes":
			answer = `{"link":` + strings.ReplaceAll(quote(link), "/", `\/`) + `}`
		case "/unicode":
			// The characters some JSON libraries escape.
			answer = `{"sent":"` + strings.NewReplacer("+", `\u002B`, "=", `\u003d`, "&", `\u0026`).Replace(sent) + `"}`
		case "/page":
			status, answer = http.StatusNotFound, "<p>"+html.EscapeString(r.RequestURI)+" was not found, sent: "+html.EscapeString(sent)+"</p>"
		case "/refused":
			status, answer = http.StatusForbidden, `{"error":{"message":`+quote("refused: "+sent)+`,"code":`+quote(sent)+`}}`
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer) //nolint:gosec // G705: the answer of a test API, not a page
	}))
	t.Cleanup(srv.Close)
	return srv
}

// echoAdapter returns the adapter of a backend with this auth block, in
// which BASE stands for the URL of the API.
func echoAdapter(t *testing.T, baseURL, auth string) *RESTAdapter {
	t.Helper()
	spec, err := dadl.ParseBytes([]byte(strings.ReplaceAll(`
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
backend:
  name: echo
  type: rest
  base_url: BASE
  description: "An API that echoes its requests"
  auth: `+auth+`
  tools:
    plain: {method: GET, path: /plain, description: x}
    next: {method: GET, path: /plain, description: x, response: {result_path: $.links.next}}
    encoded: {method: GET, path: /plain, description: x, response: {transform: ".sent | @base64"}}
    slashes: {method: GET, path: /slashes, description: x}
    unicode: {method: GET, path: /unicode, description: x}
    page: {method: GET, path: /page, description: x}
    refused: {method: GET, path: /refused, description: x}
    refused_mapped: {method: GET, path: /refused, description: x, errors: {format: json, message_path: $.error.message, code_path: $.error.code}}
    file: {method: GET, path: /plain, description: x, response: {binary: true}}
  composites:
    several:
      description: "calls two tools"
      code: |
        const r = await api.plain({});
        let e = "";
        try { await api.refused({}); } catch (x) { e = String(x); }
        return {r, e};
`, "BASE", baseURL)))
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewRESTAdapter(spec, &testCredStore{creds: map[string]string{"key": echoSecret, "who": "somebody"}}, slog.New(slog.DiscardHandler), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	a.SetChildGuard(AllowAllChildGuard{})
	return a
}

// TestRESTAdapter_EchoedCredentials pins that a credential of a request does
// not reach the caller when the API quotes it, for every auth type, in
// results and in errors, in the text and in the metadata.
func TestRESTAdapter_EchoedCredentials(t *testing.T) {
	for name, auth := range map[string]string{ //nolint:gosec // G101: names of credentials
		"key in the query":   `{type: apikey, credential: key, inject_into: query, query_param: key}`,
		"key in a header":    `{type: apikey, credential: key, inject_into: header}`,
		"token":              `{type: bearer, credential: key}`,
		"password":           `{type: basic, username_credential: who, password_credential: key}`,
		"key as a user name": `{type: basic, username_credential: key}`,
		"token request":      `{type: oauth2, flow: client_credentials, token_url: BASE/open, client_id_credential: who, client_secret_credential: key}`,
		"login": `{type: session, login: {method: POST, path: /open, body: {user: "credential:who", pass: "credential:key"}, extract: {t: $.access_token}},
      inject: [{header: Authorization, value: "Bearer {{t}}"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			a := echoAdapter(t, echoAPI(t).URL, auth)
			for _, tool := range strings.Fields("plain next slashes unicode page refused refused_mapped several") {
				res, err := a.Execute(t.Context(), tool, map[string]any{})
				if err != nil {
					t.Fatalf("%s: %v", tool, err)
				}
				shown := resultText(t, res) + fmt.Sprint(res.Content, res.Metadata)
				for _, form := range echoForms() {
					if strings.Contains(shown, form) {
						t.Errorf("%s: %q is in the answer: %s", tool, form, shown)
					}
				}
				if tool != "next" && tool != "slashes" && !strings.Contains(shown, dadl.RedactedPlaceholder) {
					t.Errorf("%s: nothing was redacted, the API did not echo the request: %s", tool, shown)
				}
			}
			// A transform may change what it reads beyond recognition: the
			// answer is searched before.
			res, err := a.Execute(t.Context(), "encoded", map[string]any{})
			if err != nil {
				t.Fatal(err)
			}
			plain, err := base64.StdEncoding.DecodeString(strings.Trim(strings.TrimSpace(resultText(t, res)), `"`))
			if err != nil {
				t.Fatalf("%v in %s", err, resultText(t, res))
			}
			for _, form := range echoForms() {
				if strings.Contains(string(plain), form) {
					t.Errorf("encoded: %q is in %s", form, plain)
				}
			}
		})
	}
}

// TestRESTAdapter_EchoedLoginSecret pins the same for a login and a token
// request that the API refuses with the secret in its answer.
func TestRESTAdapter_EchoedLoginSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "refused "+echoSecret)
	}))
	t.Cleanup(srv.Close)
	for _, auth := range []string{
		`{type: oauth2, flow: client_credentials, token_url: BASE/open, client_id_credential: who, client_secret_credential: key}`,
		`{type: session, login: {method: POST, path: /open, body: {pass: "credential:key"}, extract: {t: $.t}}, inject: [{header: X-T, value: "{{t}}"}]}`,
	} {
		_, err := echoAdapter(t, srv.URL, auth).Execute(t.Context(), "plain", map[string]any{})
		if err == nil || strings.Contains(err.Error(), echoSecret) || !strings.Contains(err.Error(), dadl.RedactedPlaceholder) {
			t.Errorf("%s: err = %v, want the refusal without the secret", auth, err)
		}
	}
}

// TestRESTAdapter_DownloadKeepsItsBytes pins the exception: a file is stored
// as the API sent it, so that it stays intact.
func TestRESTAdapter_DownloadKeepsItsBytes(t *testing.T) {
	a := echoAdapter(t, echoAPI(t).URL, `{type: bearer, credential: key}`)
	store, err := blob.NewStore(t.TempDir(), "http://localhost:8080", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	a.SetBlobStore(store)
	res, err := a.Execute(t.Context(), "file", map[string]any{})
	if err != nil || res.IsError {
		t.Fatalf("Execute = %+v, %v", res, err)
	}
	var file struct{ URL string }
	if err := json.Unmarshal([]byte(resultText(t, res)), &file); err != nil {
		t.Fatal(err)
	}
	rc, _, err := store.Open(path.Base(file.URL))
	if err != nil {
		t.Fatalf("%v in %s", err, resultText(t, res))
	}
	defer func() { _ = rc.Close() }()
	if data, err := io.ReadAll(rc); err != nil || !strings.Contains(string(data), echoSecret) {
		t.Errorf("stored file = %q, %v, want it as sent", data, err)
	}
}
