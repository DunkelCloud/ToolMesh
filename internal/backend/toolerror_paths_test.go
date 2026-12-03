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

// Tests of the code and the retryable flag a REST backend gives a failed
// call on the ways that are no plain error answer: the resend after
// re-authentication, a deadline during the wait between retries, and a
// composite that runs out of time.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Names of the fixture: the backend, and the composite that calls a slow
// tool.
const (
	tpBackend = "store"
	tpOuter   = "outer"
	// tpTool is the tool the composites tpCatching and tpPassing call as
	// api.probe: one reports what the call threw, the other lets it pass.
	tpTool     = "probe"
	tpCatching = "catching"
	tpPassing  = "passing"
)

// tpAdapter builds a REST adapter over the given API with the given tools
// and composites.
func tpAdapter(t *testing.T, url string, tools map[string]dadl.ToolDef, composites map[string]dadl.CompositeDef) *RESTAdapter {
	t.Helper()
	spec := &dadl.Spec{
		Spec:    "https://dadl.ai/spec/dadl-spec-v0.2.md",
		Backend: dadl.BackendDef{Name: tpBackend, Type: transportTypeREST, BaseURL: url, Tools: tools, Composites: composites},
	}
	a, err := NewRESTAdapter(spec, credentials.NewEmbeddedStore(), quietLogger(), RESTAdapterOptions{AllowPrivateURL: true, Unbound: true})
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}
	a.SetChildGuard(AllowAllChildGuard{})
	return a
}

// tpErrors is an errors config that calls 503 temporary.
func tpErrors() *dadl.ErrorConfig {
	return &dadl.ErrorConfig{Format: "json", MessagePath: "$.message", RetryOn: []int{http.StatusServiceUnavailable}}
}

// A request that is answered with 401 is sent once more after the
// re-authentication. When that second answer is a temporary status, the
// result must say "retryable" only for a call ToolMesh would repeat itself:
// a write without idempotency may have been carried out.
func TestExecute_RetryableAfterReauth(t *testing.T) {
	cases := []struct {
		name          string
		method        string
		wantRetryable bool
	}{
		{"a read", http.MethodGet, true},
		{"a write without idempotency", http.MethodPost, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				if requests.Add(1) == 1 {
					w.WriteHeader(http.StatusUnauthorized)
					_, _ = w.Write([]byte(`{"message": "token expired"}`))
					return
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"message": "busy"}`))
			}))
			defer srv.Close()

			a := tpAdapter(t, srv.URL, map[string]dadl.ToolDef{
				"charge": {Method: tc.method, Path: "/charge", Access: "write", Errors: tpErrors()},
			}, nil)
			res, err := a.Execute(context.Background(), "charge", map[string]any{})
			if err != nil {
				t.Fatalf("Execute: %v", err)
			}
			te := ToolErrorOf(res)
			if te == nil || te.Code != dadl.ErrCodeUnavailable || te.HTTPStatus != http.StatusServiceUnavailable {
				t.Fatalf("result = %+v, want the 503 of the resent request", te)
			}
			if te.Retryable != tc.wantRetryable {
				t.Errorf("retryable = %t, want %t", te.Retryable, tc.wantRetryable)
			}
			if got := requests.Load(); got != 2 {
				t.Errorf("the API received %d requests, want 2", got)
			}
		})
	}
}

// The deadline of a call passes while the adapter waits to send the request
// again. No answer of the API stands behind that result, but it is a
// timeout, and says so.
func TestExecute_DeadlineDuringRetryWaitIsATimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"message": "busy"}`))
	}))
	defer srv.Close()

	errs := tpErrors()
	errs.RetryStrategy = &dadl.RetryStrategyConfig{MaxRetries: 3, Backoff: testBackoffFixed, InitialDelay: "5s"}
	a := tpAdapter(t, srv.URL, map[string]dadl.ToolDef{
		"get_quota": {Method: http.MethodGet, Path: "/quota", Access: accessStubClassR, Errors: errs},
	}, nil)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res, err := a.Execute(ctx, "get_quota", map[string]any{})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	te := ToolErrorOf(res)
	if te == nil || te.Code != dadl.ErrCodeTimeout {
		t.Errorf("result = %+v, want code %q", te, dadl.ErrCodeTimeout)
	}
}

// A composite that runs out of its own time fails with code timeout, and so
// does one that lets the timeout of a child call pass: the child's failure
// keeps its code on the way into the composite.
func TestExecute_CompositeTimeoutCode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()

	a := tpAdapter(t, srv.URL,
		map[string]dadl.ToolDef{"slow": {Method: http.MethodGet, Path: "/slow", Access: accessStubClassR}},
		map[string]dadl.CompositeDef{
			tpOuter: {Description: "calls slow", Code: `return await api.slow({});`, Access: accessStubClassR, Timeout: "200ms"},
			"catch": {Description: "reports the code of the failed call", Code: `try { await api.slow({}); } catch (e) { return e.code; }`, Access: accessStubClassR, Timeout: "5s"},
		})

	res, err := a.Execute(context.Background(), tpOuter, map[string]any{})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if te := ToolErrorOf(res); te == nil || te.Code != dadl.ErrCodeTimeout {
		t.Errorf("composite over its own timeout: %+v, want code %q", te, dadl.ErrCodeTimeout)
	}

	a.SetHTTPTimeout(200 * time.Millisecond)
	res, err = a.Execute(context.Background(), "catch", map[string]any{})
	if err != nil || res.IsError {
		t.Fatalf("Execute: %v %+v", err, res)
	}
	if got := res.Content[0].(map[string]any)[contentTypeText]; got != `"`+dadl.ErrCodeTimeout+`"` {
		t.Errorf("the composite caught code %v, want %q", got, dadl.ErrCodeTimeout)
	}
}

// tpCaught is a composite that calls the tool "probe" and returns what it
// caught.
const tpCaught = `try { await api.probe({}); return "no error"; } catch (e) {
  return {code: e.code, http_status: e.http_status, api_message: e.api_message, message: e.message};
}`

// tpCatch runs the composite "caught" of an adapter whose tool "probe" is
// the given one and returns what the composite caught, and the result.
func tpCatch(t *testing.T, a *RESTAdapter) (map[string]any, *ToolResult) {
	t.Helper()
	res, err := a.Execute(context.Background(), tpCatching, map[string]any{})
	if err != nil || res.IsError {
		t.Fatalf("Execute: %v %+v", err, res)
	}
	var caught map[string]any
	text, _ := res.Content[0].(map[string]any)[contentTypeText].(string)
	if err := json.Unmarshal([]byte(text), &caught); err != nil {
		t.Fatalf("composite returned %s: %v", text, err)
	}
	return caught, res
}

// tpCaughtComposites are the composites of the tests below: one that
// catches the failure of the tool and one that lets it pass.
func tpCaughtComposites() map[string]dadl.CompositeDef {
	return map[string]dadl.CompositeDef{
		tpCatching: {Description: "reports what the call threw", Code: tpCaught, Access: accessStubClassR, Timeout: "10s"},
		tpPassing:  {Description: "lets the failure pass", Code: `return await api.probe({});`, Access: accessStubClassR, Timeout: "10s"},
	}
}

// An error result that carries a code but no answer of an API, here the
// timeout of the request that is sent again after re-authentication, keeps
// that code on its way into a composite.
func TestExecute_CompositeChildKeepsACodeWithoutAnAPIAnswer(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()

	a := tpAdapter(t, srv.URL, map[string]dadl.ToolDef{
		tpTool: {Method: http.MethodGet, Path: "/probe", Access: accessStubClassR, Errors: tpErrors()},
	}, tpCaughtComposites())
	a.SetHTTPTimeout(200 * time.Millisecond)

	caught, _ := tpCatch(t, a)
	if caught["code"] != dadl.ErrCodeTimeout {
		t.Errorf("the composite caught %v, want code %q", caught, dadl.ErrCodeTimeout)
	}
	if message, _ := caught["message"].(string); !strings.Contains(message, "after re-auth") {
		t.Errorf("message = %q, want the text of the result", message)
	}
}

// What an API says in its error reaches a composite's code as message and
// api_message, and the composite's result as audit events. A request URL
// the API quotes loses its query on all three ways; nothing else redacts
// these texts for a composite.
func TestExecute_CompositeChildTextsAreRedacted(t *testing.T) {
	const secret = "s3cr3t-k3y" //nolint:gosec // test fixture, not a credential
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"message": "no such item, see https://api.example.com/v1/items?api_key=` + secret + `"}`))
	}))
	defer srv.Close()

	a := tpAdapter(t, srv.URL, map[string]dadl.ToolDef{
		tpTool: {Method: http.MethodGet, Path: "/probe", Access: accessStubClassR, Errors: tpErrors()},
	}, tpCaughtComposites())

	caught, res := tpCatch(t, a)
	for _, key := range []string{"message", "api_message"} {
		text, _ := caught[key].(string)
		if strings.Contains(text, secret) || !strings.Contains(text, "https://api.example.com/v1/items") {
			t.Errorf("%s = %q", key, text)
		}
	}
	for _, name := range []string{tpCatching, tpPassing} {
		if name == tpPassing {
			var err error
			if res, err = a.Execute(context.Background(), name, map[string]any{}); err != nil {
				t.Fatalf("Execute: %v", err)
			}
		}
		all, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(all), secret) {
			t.Errorf("composite %s: the credential is in the result or its metadata: %s", name, all)
		}
		if !strings.Contains(string(all), "auditEvents") {
			t.Errorf("composite %s: the result carries no audit events to check", name)
		}
	}
}

// A streaming download that the API answers with an error status gives a
// result with code, status and the body as message, so that a composite
// that calls the tool can branch on the code and still read what the API
// said.
func TestExecute_StreamingDownloadErrorReachesAComposite(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("no file named report.pdf"))
	}))
	defer srv.Close()

	a := tpAdapter(t, srv.URL, map[string]dadl.ToolDef{
		tpTool: {
			Method: http.MethodGet, Path: "/file", Access: accessStubClassR,
			Response: &dadl.ResponseConfig{Binary: true, Streaming: true, StreamHandling: glCollect},
		},
	}, tpCaughtComposites())
	a.SetFileBroker(&FileBrokerClient{BaseURL: srv.URL, HTTPClient: http.DefaultClient})

	res, err := a.Execute(context.Background(), tpTool, map[string]any{})
	if err != nil {
		t.Fatalf("Execute: %v", err)
	}
	te := ToolErrorOf(res)
	if te == nil || te.Code != dadl.ErrCodeNotFound || te.HTTPStatus != http.StatusNotFound || te.APIMessage != "no file named report.pdf" {
		t.Fatalf("result = %+v", te)
	}

	caught, _ := tpCatch(t, a)
	message, _ := caught["message"].(string)
	if caught["code"] != dadl.ErrCodeNotFound || !strings.Contains(message, "no file named report.pdf") {
		t.Errorf("the composite caught %v, want the code and the API's text", caught)
	}
}
