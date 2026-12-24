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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/gate"
)

const (
	testPerson     = "jane.doe@example.com"
	testBackendCRM = "crm"
)

// newPolicyRunner returns a runner for the REST backend crm behind g. The API
// refuses /taken with a message that names a person, /by with a code that
// does so too, and answers /user.
func newPolicyRunner(t *testing.T, g *gate.Pipeline) *CodeRunner {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/user" {
			w.WriteHeader(http.StatusConflict)
		}
		kind := "duplicate"
		if r.URL.Path == "/by" {
			kind = "by " + testPerson
		}
		_, _ = w.Write([]byte(`{"text":"` + testPerson + ` is taken","kind":"` + kind + `"}`))
	}))
	t.Cleanup(srv.Close)
	mapped := &dadl.ErrorConfig{MessagePath: "$.text", CodePath: "$.kind"}
	spec := &dadl.Spec{
		Spec: avSpecURL,
		Backend: dadl.BackendDef{
			Name: testBackendCRM, Type: avTypeREST, BaseURL: srv.URL,
			Tools: map[string]dadl.ToolDef{
				"create": {Method: http.MethodGet, Path: "/taken", Access: testAccessRead, Errors: mapped},
				"by":     {Method: http.MethodGet, Path: "/by", Access: testAccessRead, Errors: mapped},
				"quoted": {Method: http.MethodGet, Path: "/taken", Access: testAccessRead},
				"get":    {Method: http.MethodGet, Path: "/user", Access: testAccessRead},
			},
			Composites: map[string]dadl.CompositeDef{"show": {
				Description: "shows a user", Access: testAccessRead,
				Code: `const u = await api.get({}); console.log("fetched", JSON.stringify(u)); return "done";`,
			}},
		},
	}
	logger := newQuietMCPLogger()
	crm, err := backend.NewRESTAdapter(spec, credentials.NewEmbeddedStore(), logger, backend.RESTAdapterOptions{AllowPrivateURL: true, Unbound: true})
	if err != nil {
		t.Fatal(err)
	}
	cb := backend.NewCompositeBackend(map[string]backend.ToolBackend{testBackendCRM: crm})
	exec := executor.New(nil, nil, cb, g, nil, 10*time.Second, logger, nil, nil)
	cb.SetChildGuard(exec)
	tools, err := cb.ListTools(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return NewCodeRunner(tools, nil, exec, nil, logger)
}

// TestOutputPolicy_EverythingAScriptGets pins that what a policy masks in
// the error text reaches a script through no other field of the error, nor
// the caller through the listing of the calls, and that the console output
// of a composite, which no policy sees, is not listed.
func TestOutputPolicy_EverythingAScriptGets(t *testing.T) {
	source, err := os.ReadFile(filepath.Join(prodAccessPolicyDir, "pii_protection.js"))
	if err != nil {
		t.Fatal(err)
	}
	const fields = `try { await toolmesh.%s({}); } catch (e) { return {message: e.message, api_message: e.api_message, provider_code: e.provider_code}; }`
	for _, tc := range []struct {
		name, code string
		opts       ExecuteOptions
		want       string // in the answer with the policy
	}{
		{"mapped error", strings.Replace(fields, "%s", "crm_create", 1), ExecuteOptions{}, `"api_message":"[EMAIL] is taken"`},
		{"code of the API", strings.Replace(fields, "%s", "crm_by", 1), ExecuteOptions{}, `"message":"toolmesh.crm_by failed: [conflict] HTTP 409: [EMAIL] is taken (provider_code=by [EMAIL])"`},
		{"error page", strings.Replace(fields, "%s", "crm_quoted", 1), ExecuteOptions{}, `"api_message":"{\"text\":\"[EMAIL] is taken\"`},
		{"listing", `await toolmesh.crm_create({});`, ExecuteOptions{OnError: OnErrorReturn}, `[EMAIL]`},
		{"console output", `await toolmesh.crm_show({});`, ExecuteOptions{}, `done`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, masked := range []bool{true, false} {
				policy := `// no rules`
				if masked {
					policy = string(source)
				}
				res, err := newPolicyRunner(t, writeGate(t, policy)).ExecuteWithOptions(testCtx(), tc.code, tc.opts)
				if err != nil {
					t.Fatal(err)
				}
				text := strings.NewReplacer(`\\\"`, `\"`).Replace(extractText(t, res))
				if masked && (strings.Contains(text, testPerson) || !strings.Contains(text, tc.want)) {
					t.Errorf("answer = %s, want the person masked and %s", text, tc.want)
				}
				if !masked && tc.name != "console output" && !strings.Contains(text, testPerson) {
					t.Errorf("answer = %s, want what the API said", text)
				}
			}
			// Without any policy nothing is held back.
			res, err := newPolicyRunner(t, writeGate(t, "")).ExecuteWithOptions(testCtx(), tc.code, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			if text := extractText(t, res); !strings.Contains(text, testPerson) {
				t.Errorf("answer = %s, want what the API said", text)
			}
		})
	}
}
