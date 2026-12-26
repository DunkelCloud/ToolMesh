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
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	mcpsdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/DunkelCloud/ToolMesh/internal/config"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/guidance"
	"github.com/DunkelCloud/ToolMesh/internal/metrics"
)

const (
	guideInstructions = "Tasks are in the ticket system."
	guideSkillURI     = "skill://wiki-pages/SKILL.md"
	guideNamingURI    = "skill://wiki-pages/references/naming.md"
	guideSkillText    = "---\nname: wiki-pages\ndescription: How to write a wiki page.\nmetadata:\n  version: \"1.0\"\n---\n\nSee references/naming.md.\n"
	guideNamingText   = "Lowercase & short.\n"
)

// newGuidanceServer returns a server with the instructions and one skill.
func newGuidanceServer(t *testing.T) (*Server, *http.ServeMux) {
	t.Helper()
	dir := t.TempDir()
	skill := filepath.Join(dir, "skills", "wiki-pages")
	if err := os.MkdirAll(filepath.Join(skill, "references"), 0o750); err != nil {
		t.Fatal(err)
	}
	for file, text := range map[string]string{
		filepath.Join(dir, "instructions.md"):           guideInstructions + "\n",
		filepath.Join(skill, guidance.SkillFile):        guideSkillText,
		filepath.Join(skill, "references", "naming.md"): guideNamingText,
	} {
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set, problems := guidance.Source{
		InstructionsPath: filepath.Join(dir, "instructions.md"), SkillsDir: filepath.Join(dir, "skills"),
	}.Look().Load(nil)
	if len(problems) != 0 {
		t.Fatalf("problems = %+v", problems)
	}

	logger := newQuietMCPLogger()
	cb := &countingBackend{}
	exec := executor.New(nil, nil, cb, nil, nil, 30*time.Second, logger, nil, nil)
	srv := NewServer(NewHandler(exec, cb, nil, "", nil, logger, false), &config.Config{APIKey: testAPIKey}, logger, nil, nil, nil, nil, nil, metrics.New(metrics.Options{}))
	srv.SetGuidance(set)
	mux := http.NewServeMux()
	srv.SetupRoutes(mux)
	return srv, mux
}

// guidanceCall sends a request with the params, given as JSON members, in
// one of the two generations.
func guidanceCall(t *testing.T, mux *http.ServeMux, stateless bool, method, name, params string) (result, rpcErr map[string]any) {
	t.Helper()
	var headers map[string]string
	if stateless {
		headers = statelessHeaders(method, name)
		if params != "" {
			params += ","
		}
		params += testStatelessMeta
	}
	return decodeRPC(t, mcpPost(t, mux, fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":{%s}}`, method, params), headers))
}

func TestGuidance_BothGenerations(t *testing.T) {
	digest := func(text string) string {
		sum := sha256.Sum256([]byte(text))
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	wantSkill := map[string]any{
		jsonKeyURI:    guideSkillURI,
		"frontmatter": map[string]any{"name": "wiki-pages", "description": "How to write a wiki page.", "metadata": map[string]any{"version": "1.0"}},
		"resources": []any{
			map[string]any{jsonKeyURI: guideSkillURI, "digest": digest(guideSkillText), "size": float64(len(guideSkillText))},
			map[string]any{jsonKeyURI: guideNamingURI, "digest": digest(guideNamingText), "size": float64(len(guideNamingText))},
		},
	}
	for _, stateless := range []bool{true, false} {
		t.Run(fmt.Sprintf("stateless=%v", stateless), func(t *testing.T) {
			_, mux := newGuidanceServer(t)

			opening := methodInitialize
			if stateless {
				opening = methodDiscover
			}
			result, _ := guidanceCall(t, mux, stateless, opening, "", "")
			if result["instructions"] != guideInstructions {
				t.Errorf("instructions = %v", result["instructions"])
			}
			wantCapabilities := map[string]any{
				"tools":      map[string]any{"listChanged": false},
				"resources":  map[string]any{},
				"extensions": map[string]any{"io.modelcontextprotocol/skills": map[string]any{}},
			}
			if !reflect.DeepEqual(result["capabilities"], wantCapabilities) {
				t.Errorf("capabilities = %v", result["capabilities"])
			}

			list, _ := guidanceCall(t, mux, stateless, methodSkillsList, "", "")
			if !reflect.DeepEqual(list["skills"], []any{wantSkill}) {
				t.Errorf("skills = %v, want %v", list["skills"], wantSkill)
			}
			get, _ := guidanceCall(t, mux, stateless, methodSkillsGet, "", `"uri":"`+guideSkillURI+`"`)
			if !reflect.DeepEqual(get["skill"], wantSkill) {
				t.Errorf("skill = %v, want %v", get["skill"], wantSkill)
			}
			read, _ := guidanceCall(t, mux, stateless, methodResourcesRead, guideNamingURI, `"uri":"`+guideNamingURI+`"`)
			wantContents := []any{map[string]any{jsonKeyURI: guideNamingURI, "mimeType": "text/markdown", "text": guideNamingText}}
			if !reflect.DeepEqual(read["contents"], wantContents) {
				t.Errorf("contents = %v", read["contents"])
			}
			resources, _ := guidanceCall(t, mux, stateless, methodResourcesList, "", "")
			if entries, _ := resources["resources"].([]any); len(entries) != 1 || entries[0].(map[string]any)[jsonKeyURI] != guideSkillURI {
				t.Errorf("resources = %v", resources["resources"])
			}
			templates, _ := guidanceCall(t, mux, stateless, methodResourceTemplatesList, "", "")
			if entries, ok := templates["resourceTemplates"].([]any); !ok || len(entries) != 0 {
				t.Errorf("templates = %v", templates)
			}

			// The two methods of the extension have the type and the cache
			// hints in every revision, the others in the stateless one.
			for name, result := range map[string]map[string]any{methodSkillsList: list, methodSkillsGet: get, methodResourcesRead: read, methodResourcesList: resources} {
				want := stateless || strings.HasPrefix(name, "skills/")
				_, hasTTL := result[resultKeyTTL].(float64)
				if got := result[resultKeyResultType] == resultTypeComplete && result[resultKeyCacheScope] == cacheScopePrivate && hasTTL; got != want {
					t.Errorf("%s: cache hints = %v, want %v: %v", name, got, want, result)
				}
			}
		})
	}
}

func TestGuidance_Unknown(t *testing.T) {
	_, mux := newGuidanceServer(t)
	tests := []struct {
		method, params string
		echoed         any
	}{
		{methodSkillsGet, `"uri":"skill://other/SKILL.md"`, "skill://other/SKILL.md"},
		{methodSkillsGet, `"uri":"` + guideNamingURI + `"`, guideNamingURI},
		{methodSkillsGet, `"uri":7`, ""},
		{methodSkillsGet, ``, ""},
		{methodResourcesRead, `"uri":"skill://wiki-pages/../../instructions.md"`, "skill://wiki-pages/../../instructions.md"},
		{methodResourcesRead, `"uri":"file:///etc/passwd"`, "file:///etc/passwd"},
		{methodResourcesRead, `"uri":["` + guideSkillURI + `"]`, ""},
		{methodResourcesRead, ``, ""},
		{methodResourcesRead, `"uri":"` + strings.Repeat("x", 100) + `"`, strings.Repeat("x", 100)},
		{methodResourcesRead, `"uri":"` + strings.Repeat("x", maxEchoedURILen+1) + `"`, nil},
	}
	for _, tt := range tests {
		_, rpcErr := guidanceCall(t, mux, false, tt.method, "", tt.params)
		if code, _ := rpcErr["code"].(float64); int(code) != codeInvalidParams {
			t.Errorf("%s {%s}: error = %v, want code %d", tt.method, tt.params, rpcErr, codeInvalidParams)
		}
		if data, _ := rpcErr["data"].(map[string]any); data[jsonKeyURI] != tt.echoed {
			t.Errorf("%s {%s}: data = %v, want the uri %v", tt.method, tt.params, data, tt.echoed)
		}
	}
}

// A proxy may admit a resources/read by its Mcp-Name header, as it may a
// tools/call.
func TestGuidance_NameHeader(t *testing.T) {
	_, mux := newGuidanceServer(t)
	params := `"uri":"` + guideSkillURI + `"`
	for name, want := range map[string]int{guideSkillURI: 0, "": codeHeaderMismatch, guideNamingURI: codeHeaderMismatch} {
		_, rpcErr := guidanceCall(t, mux, true, methodResourcesRead, name, params)
		if code, _ := rpcErr["code"].(float64); int(code) != want {
			t.Errorf("Mcp-Name %q: error = %v, want code %d", name, rpcErr, want)
		}
	}
}

// Without skills the endpoint is what it was before there could be any.
func TestGuidance_None(t *testing.T) {
	srv, mux := newGuidanceServer(t)
	srv.SetGuidance(nil)
	for _, method := range []string{methodInitialize, methodDiscover} {
		result, _ := guidanceCall(t, mux, method == methodDiscover, method, "", "")
		if _, ok := result["instructions"]; ok {
			t.Errorf("%s has instructions: %v", method, result)
		}
		if want := (map[string]any{"tools": map[string]any{"listChanged": false}}); !reflect.DeepEqual(result["capabilities"], want) {
			t.Errorf("%s: capabilities = %v", method, result["capabilities"])
		}
	}
	for _, method := range []string{methodSkillsList, methodSkillsGet, methodResourcesList, methodResourceTemplatesList, methodResourcesRead} {
		for _, stateless := range []bool{true, false} {
			_, rpcErr := guidanceCall(t, mux, stateless, method, "", "")
			if code, _ := rpcErr["code"].(float64); int(code) != codeMethodNotFound {
				t.Errorf("%s, stateless=%v: error = %v, want method not found", method, stateless, rpcErr)
			}
		}
	}
}

// Skills need the credentials of the endpoint like everything else on it.
func TestGuidance_NeedsLogin(t *testing.T) {
	_, mux := newGuidanceServer(t)
	for _, method := range []string{methodInitialize, methodSkillsList, methodResourcesRead} {
		body := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":%q,"params":{"uri":%q}}`, method, guideSkillURI)
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), "wiki") || strings.Contains(w.Body.String(), "ticket") {
			t.Errorf("%s without a credential: %d %s", method, w.Code, w.Body.String())
		}
	}
}

// The resources half with a client this repository does not implement.
func TestGuidance_SDKClient(t *testing.T) {
	_, mux := newGuidanceServer(t)
	ts := httptest.NewServer(mux)
	defer ts.Close()
	for _, opts := range []*mcpsdk.ClientSessionOptions{nil, {ProtocolVersion: protocolVersion20251125}} {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		client := mcpsdk.NewClient(&mcpsdk.Implementation{Name: testSDKClient, Version: "1"}, &mcpsdk.ClientOptions{Capabilities: &mcpsdk.ClientCapabilities{}})
		session, err := client.Connect(ctx, &mcpsdk.StreamableClientTransport{
			Endpoint:   ts.URL + "/mcp",
			HTTPClient: &http.Client{Transport: bearerRoundTripper{base: http.DefaultTransport}},
		}, opts)
		if err != nil {
			t.Fatalf("connect: %v", err)
		}
		defer func() { _ = session.Close() }()
		if got := session.InitializeResult().Instructions; got != guideInstructions {
			t.Errorf("instructions = %q", got)
		}
		read, err := session.ReadResource(ctx, &mcpsdk.ReadResourceParams{URI: guideSkillURI})
		if err != nil || len(read.Contents) != 1 || read.Contents[0].Text != guideSkillText {
			t.Errorf("read = %+v, %v", read, err)
		}
		if _, err := session.ListResources(ctx, nil); err != nil {
			t.Errorf("list resources: %v", err)
		}
	}
}
