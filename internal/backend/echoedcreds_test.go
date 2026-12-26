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
	"sync/atomic"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	echoSecret      = "echo/Secret+0123="         //nolint:gosec // test fixture, not a credential; gitleaks:allow
	echoToken       = "echo-token-of-the-session" //nolint:gosec // test fixture, not a credential
	echoCookie      = "echo-cookie-of-the-login"
	echoMovedCookie = "moved-cookie-0123456789" //nolint:gosec // test fixture, not a credential
)

// echoForms are the forms of the secrets that must not reach a caller.
func echoForms() []string {
	return []string{
		echoSecret, `echo\/Secret+0123=`, `echo/Secret\u002B0123`, url.QueryEscape(echoSecret), strings.ToLower(url.QueryEscape(echoSecret)),
		echoToken, echoCookie, base64.StdEncoding.EncodeToString([]byte("somebody:" + echoSecret)),
		base64.StdEncoding.EncodeToString([]byte(echoSecret + ":x")),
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
		case "/moved":
			w.Header().Set("Set-Cookie", "sid="+echoMovedCookie+"; Path=/")
			w.Header().Set("Location", "/plain")
			status = http.StatusFound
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
    moved: {method: GET, path: /moved, description: x}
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
        console.log(r.sent);
        let e = "";
        try { await api.refused({}); } catch (x) { e = String(x); }
        return {r, e};
`, "BASE", baseURL)))
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewRESTAdapter(spec, &testCredStore{creds: map[string]string{glKey: echoSecret, "who": "somebody", "word": "x", "pair": "somebody " + echoSecret}}, slog.New(slog.DiscardHandler), testRESTOpts)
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
		"key and a word":     `{type: basic, username_credential: key, password_credential: word}`,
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

// TestRedactSentCredentials_Lists pins that the search reaches every text of
// a result, such as the console output of a composite.
func TestRedactSentCredentials_Lists(t *testing.T) {
	var sent dadl.SentCredentials
	sent.Add(echoSecret)
	res := &ToolResult{
		Content:  []any{map[string]any{testParamInput: []any{echoSecret, []string{echoSecret}}}},
		Metadata: map[string]any{"consoleOutput": []string{"log " + echoSecret}},
	}
	redactSentCredentials(res, &sent)
	if shown := fmt.Sprint(res.Content, res.Metadata); strings.Contains(shown, echoSecret) || strings.Count(shown, dadl.RedactedPlaceholder) != 3 {
		t.Errorf("the result is %s", shown)
	}
}

// TestRESTAdapter_EchoedPart pins that a secret is also found when the API
// quotes it without the rest of the header.
func TestRESTAdapter_EchoedPart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		words := strings.Fields(r.Header.Get(testHeaderAuth) + r.Header.Get("X-API-Key"))
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "refused "+words[len(words)-1]) //nolint:gosec // G705: the answer of a test API, not a page
	}))
	t.Cleanup(srv.Close)
	for _, auth := range []string{`{type: bearer, credential: pair}`, `{type: apikey, credential: pair, inject_into: header}`} {
		res, err := echoAdapter(t, srv.URL, auth).Execute(t.Context(), "plain", map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		if shown := resultText(t, res); strings.Contains(shown, echoSecret) || !strings.Contains(shown, "refused "+dadl.RedactedPlaceholder) {
			t.Errorf("%s: the caller sees %s", auth, shown)
		}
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

// TestRESTAdapter_EchoedCookieOfRedirect pins the same for a cookie that a
// redirect sets on the way to the answer.
func TestRESTAdapter_EchoedCookieOfRedirect(t *testing.T) {
	a := echoAdapter(t, echoAPI(t).URL, `{type: session, login: {method: POST, path: /open, body: {pass: "credential:key"}, extract: {t: $.access_token}}, inject: [{header: X-T, value: "{{t}}"}]}`)
	res, err := a.Execute(t.Context(), "moved", map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if shown := resultText(t, res); strings.Contains(shown, echoMovedCookie) || !strings.Contains(shown, "sid="+dadl.RedactedPlaceholder) {
		t.Errorf("the caller sees %s", shown)
	}
}

// TestMCPAdapter_EchoedKeyInListAndLog pins that the key is neither in the
// tool list, which every caller sees, nor in the log.
func TestMCPAdapter_EchoedKeyInListAndLog(t *testing.T) {
	const name, key = "quotes", "echoed-key-0123456789"
	var refuse atomic.Bool
	server := mcp.NewServer(&mcp.Implementation{Name: name, Version: "1"}, nil)
	server.AddTool(&mcp.Tool{
		Name: "say", Description: "called with " + key,
		InputSchema: map[string]any{schemaKeyType: schemaTypeObject, schemaKeyProperties: map[string]any{"a": map[string]any{schemaKeyDescription: key}}},
	}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "x", Meta: mcp.Meta{key: "x"}}}}, nil
	})
	serve := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			var call struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.NewDecoder(r.Body).Decode(&call)
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32001,"message":"refused %s"}}`, call.ID, key)
			return
		}
		serve.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	for _, refused := range []bool{false, true} {
		refuse.Store(refused)
		var log lockedBuffer
		a := NewMCPAdapterFromEntries([]BackendEntry{{Name: name, Transport: transportTypeHTTP, URL: srv.URL + "/mcp", APIKeyEnv: glKey}},
			&testCredStore{creds: map[string]string{glKey: key}}, slog.New(slog.NewTextHandler(&log, nil)))
		t.Cleanup(a.Close)
		err := a.Connect(t.Context())
		tools, listErr := a.ListTools(t.Context())
		if listErr != nil {
			t.Fatal(listErr)
		}
		shown, _ := json.Marshal(tools)
		if !refused {
			res, callErr := a.Execute(t.Context(), name+"_say", map[string]any{})
			shown = fmt.Appendf(shown, "%+v %v", res, callErr)
			if n := strings.Count(string(shown), dadl.RedactedPlaceholder); n < 3 {
				t.Errorf("%d places redacted, want the two of the list and the one of the result: %s", n, shown)
			}
		} else if !strings.Contains(log.String(), "refused "+dadl.RedactedPlaceholder) {
			t.Errorf("the log does not say why the server refused: %s", log.String())
		}
		if all := fmt.Sprintf("%s %v %s", shown, err, log.String()); strings.Contains(all, key) {
			t.Errorf("refused %v: the key is in %s", refused, all)
		}
	}
}

// TestMCPAdapter_EchoedKey pins the same for the key ToolMesh sends to an
// MCP server.
func TestMCPAdapter_EchoedKey(t *testing.T) {
	server := mcp.NewServer(&mcp.Implementation{Name: "repeat", Version: "1"}, nil)
	mcp.AddTool(server, &mcp.Tool{Name: "sent", Description: "x"}, func(_ context.Context, r *mcp.CallToolRequest, args struct {
		Fail bool `json:"fail,omitempty"`
	}) (*mcp.CallToolResult, any, error) {
		text := "sent " + r.Extra.Header.Get(testHeaderAuth)
		if args.Fail {
			return nil, nil, &jsonrpc.Error{Code: -32000, Message: text}
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, map[string]string{"sent": text}, nil
	})
	srv := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil))
	t.Cleanup(srv.Close)
	a := NewMCPAdapterFromEntries([]BackendEntry{{Name: "repeat", Transport: transportTypeHTTP, URL: srv.URL + "/mcp", APIKeyEnv: glKey}},
		&testCredStore{creds: map[string]string{glKey: echoSecret}}, slog.New(slog.DiscardHandler))
	t.Cleanup(a.Close)
	if err := a.Connect(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, fail := range []bool{false, true} {
		res, err := a.Execute(t.Context(), "repeat_sent", map[string]any{"fail": fail})
		shown := fmt.Sprintf("%v %+v", err, res)
		if strings.Contains(shown, echoSecret) || !strings.Contains(shown, "sent Bearer "+dadl.RedactedPlaceholder) {
			t.Errorf("fail %v: the caller sees %s", fail, shown)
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
