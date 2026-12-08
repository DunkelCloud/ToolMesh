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

package openapi2dadl

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Values the execution test sends.
const (
	testAccount    = "acc1"
	paramAccountID = "account_id"
)

type fixedCreds map[string]string

func (f fixedCreds) Get(_ context.Context, name string, _ credentials.TenantInfo) (string, error) {
	if v, ok := f[name]; ok {
		return v, nil
	}
	return "", fmt.Errorf("credential %q not found", name)
}

func (fixedCreds) Healthy(context.Context) error { return nil }

// recorded is one request the fake API received.
type recorded struct {
	Method string
	Path   string
	Query  map[string][]string
	Header http.Header
	Body   map[string]any
}

// TestGeneratedToolsExecute runs generated tools through ToolMesh's REST
// adapter against a fake API and checks the requests that go out and the
// results that come back: what the parser accepts must also call the API
// the way the document describes it.
func TestGeneratedToolsExecute(t *testing.T) {
	const token = "fixture-token-value"
	var (
		mu   sync.Mutex
		last recorded
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		rec := recorded{Method: r.Method, Path: r.URL.Path, Query: r.URL.Query(), Header: r.Header.Clone()}
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &rec.Body); err != nil {
				t.Errorf("request body is not a JSON object: %s", raw)
			}
		}
		mu.Lock()
		last = rec
		mu.Unlock()
		switch {
		case strings.HasSuffix(r.URL.Path, "/script"):
			w.Header().Set("Content-Type", "application/javascript")
			_, _ = io.WriteString(w, "export default {}")
		case strings.HasSuffix(r.URL.Path, "/gadgets"):
			w.Header().Set("Content-Type", mediaJSON)
			_, _ = io.WriteString(w, `{"success":true,"result":[{"id":"g1"}],"result_info":{"cursor":"next-1"}}`)
		default:
			w.Header().Set("Content-Type", mediaJSON)
			_, _ = io.WriteString(w, `{"success":true,"result":{"id":"w1"}}`)
		}
	}))
	defer srv.Close()

	res := convertFixture(t)
	spec, err := dadl.ParseBytes(res.DADL)
	if err != nil {
		t.Fatal(err)
	}
	spec.Backend.BaseURL = srv.URL
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	a, err := backend.NewRESTAdapter(spec, fixedCreds{"mini_token": token}, logger,
		backend.RESTAdapterOptions{AllowPrivateURL: true, Unbound: true})
	if err != nil {
		t.Fatal(err)
	}
	call := func(tool string, params map[string]any) (string, recorded) {
		t.Helper()
		out, err := a.Execute(context.Background(), tool, params)
		if err != nil {
			t.Fatalf("%s: %v", tool, err)
		}
		if out.IsError {
			t.Fatalf("%s: error result %+v", tool, out.Content)
		}
		mu.Lock()
		defer mu.Unlock()
		b, _ := json.Marshal(out.Content)
		return string(b), last
	}

	// A JSON body, a query array sent as one string, a required enum, a
	// header parameter, and the bearer token from the auth block.
	text, req := call("create_widgets", map[string]any{
		paramAccountID: testAccount, "name": "w", "size": 2.5, "ids": "a,b", "kind": "small", "X-Trace": "t-1",
	})
	if req.Method != http.MethodPost || req.Path != "/accounts/acc1/widgets" {
		t.Errorf("request line: %s %s", req.Method, req.Path)
	}
	if got := req.Query["ids"]; len(got) != 1 || got[0] != "a,b" {
		t.Errorf("ids: %v", got)
	}
	if got := req.Query["kind"]; len(got) != 1 || got[0] != "small" {
		t.Errorf("kind: %v", got)
	}
	if req.Header.Get("X-Trace") != "t-1" {
		t.Errorf("X-Trace header: %q", req.Header.Get("X-Trace"))
	}
	if req.Header.Get("Authorization") != "Bearer "+token {
		t.Errorf("Authorization header: %q", req.Header.Get("Authorization"))
	}
	if len(req.Body) != 2 || req.Body["name"] != "w" || req.Body["size"] != 2.5 {
		t.Errorf("body must carry exactly the given fields, no defaults: %v", req.Body)
	}
	if !strings.Contains(text, "w1") || strings.Contains(text, "success") {
		t.Errorf("an envelope answer is unwrapped by the default result_path: %s", text)
	}

	// A cursor page keeps the envelope, so the next cursor is visible.
	text, req = call("list_gadgets", map[string]any{paramAccountID: testAccount, "cursor": "c0"})
	if got := req.Query["cursor"]; len(got) != 1 || got[0] != "c0" {
		t.Errorf("cursor: %v", got)
	}
	if !strings.Contains(text, "next-1") {
		t.Errorf("the next cursor must reach the caller: %s", text)
	}

	// A JSON answer without the envelope comes back whole.
	text, _ = call("get_zone_settings_a", map[string]any{"zone_id": "z1"})
	if !strings.Contains(text, "success") || !strings.Contains(text, "w1") {
		t.Errorf("result_path $ must return the whole body: %s", text)
	}

	// A text answer comes back as it is.
	text, _ = call("list_account_widgets_script", map[string]any{paramAccountID: testAccount, "widget_id": "w1"})
	if !strings.Contains(text, "export default") {
		t.Errorf("text answer: %s", text)
	}

	// A PATCH of a flattened body sends only what the caller gave.
	_, req = call("edit_widgets", map[string]any{paramAccountID: testAccount, "widget_id": "w1", "kind": "round", "radius": 1})
	if req.Method != http.MethodPatch || len(req.Body) != 2 {
		t.Errorf("edit_widgets: %s %v", req.Method, req.Body)
	}
}
