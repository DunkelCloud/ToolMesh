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
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// testCredStore is a simple in-memory credential store for testing.
type testCredStore struct {
	creds map[string]string
}

func (s *testCredStore) Get(_ context.Context, name string, _ credentials.TenantInfo) (string, error) {
	if v, ok := s.creds[name]; ok {
		return v, nil
	}
	return "", fmt.Errorf("credential %q not found", name)
}

func (s *testCredStore) Healthy(_ context.Context) error { return nil }

func TestRESTAdapter_ListTools(t *testing.T) {
	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools: map[string]dadl.ToolDef{
				testToolGetItem: {
					Method:      testMethodGET,
					Path:        testPathItemsByID,
					Description: testDescGetItem,
					Params: map[string]dadl.ParamDef{
						"id": {Type: schemaTypeInteger, In: paramInPath, Required: true},
					},
				},
				testToolListItems: {
					Method:      testMethodGET,
					Path:        testPathItems,
					Description: testDescListItems,
					Params: map[string]dadl.ParamDef{
						testParamPage: {Type: schemaTypeInteger, In: paramInQuery},
					},
				},
			},
		},
	}

	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tools, err := adapter.ListTools(context.Background())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(tools) != 2 {
		t.Fatalf("got %d tools, want 2", len(tools))
	}

	// Tools should be sorted
	if tools[0].Name != testToolGetItem {
		t.Errorf("first tool = %q, want get_item", tools[0].Name)
	}
	if tools[1].Name != testToolListItems {
		t.Errorf("second tool = %q, want list_items", tools[1].Name)
	}

	// Check schema
	schema := tools[0].InputSchema
	if schema[schemaKeyType] != schemaTypeObject {
		t.Errorf("schema type = %v, want object", schema[schemaKeyType])
	}
	props, ok := schema[schemaKeyProperties].(map[string]any)
	if !ok {
		t.Fatal("properties is not a map")
	}
	idProp, ok := props["id"].(map[string]any)
	if !ok {
		t.Fatal("id property not found")
	}
	if idProp[schemaKeyType] != schemaTypeInteger {
		t.Errorf("id type = %v, want integer", idProp[schemaKeyType])
	}

	// Check required
	required, ok := schema["required"].([]string)
	if !ok {
		t.Fatal("required is not a string slice")
	}
	if len(required) != 1 || required[0] != "id" {
		t.Errorf("required = %v, want [id]", required)
	}

	// Check backend label
	if tools[0].Backend != "rest:testapi" {
		t.Errorf("backend = %q, want rest:testapi", tools[0].Backend)
	}
}

func TestRESTAdapter_Execute(t *testing.T) {
	// Mock API server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == testMethodGET && r.URL.Path == "/api/items/42":
			w.Header().Set(testHeaderContentType, testContentTypeJSON)
			_, _ = w.Write([]byte(`{"id": 42, testParamName: "test item"}`))
		case r.Method == testMethodPOST && r.URL.Path == "/api/items":
			w.Header().Set(testHeaderContentType, testContentTypeJSON)
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id": 99, testParamName: "new item"}`))
		case r.Method == testMethodGET && r.URL.Path == "/api/items":
			w.Header().Set(testHeaderContentType, testContentTypeJSON)
			_, _ = w.Write([]byte(`[{"id": 1}, {"id": 2}]`))
		default:
			w.WriteHeader(404)
			_, _ = w.Write([]byte(`{"message": "not found"}`))
		}
	}))
	defer server.Close()

	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: server.URL + "/api",
			Defaults: dadl.DefaultsConfig{
				Headers: map[string]string{
					testHeaderContentType: testContentTypeJSON,
					testHeaderAccept:      testContentTypeJSON,
				},
			},
			Tools: map[string]dadl.ToolDef{
				testToolGetItem: {
					Method: testMethodGET,
					Path:   testPathItemsByID,
					Params: map[string]dadl.ParamDef{
						"id": {Type: schemaTypeInteger, In: paramInPath, Required: true},
					},
				},
				"create_item": {
					Method: testMethodPOST,
					Path:   testPathItems,
					Params: map[string]dadl.ParamDef{
						testParamName: {Type: schemaTypeString, In: paramInBody, Required: true},
					},
				},
				testToolListItems: {
					Method: testMethodGET,
					Path:   testPathItems,
				},
			},
		},
	}

	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	t.Run("GET with path param", func(t *testing.T) {
		result, err := adapter.Execute(context.Background(), testToolGetItem, map[string]any{"id": 42})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.IsError {
			t.Fatal("unexpected error result")
		}
		text := extractText(t, result)
		if !strings.Contains(text, `testParamName: "test item"`) && !strings.Contains(text, `testParamName:"test item"`) {
			t.Errorf("response = %s", text)
		}
	})

	t.Run("POST with body", func(t *testing.T) {
		result, err := adapter.Execute(context.Background(), "create_item", map[string]any{testParamName: "new item"})
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if result.IsError {
			t.Fatal("unexpected error result")
		}
		text := extractText(t, result)
		if !strings.Contains(text, "99") {
			t.Errorf("expected id 99 in response: %s", text)
		}
	})

	t.Run("tool not found", func(t *testing.T) {
		_, err := adapter.Execute(context.Background(), "nonexistent", nil)
		if err == nil {
			t.Fatal("expected error")
		}
	})
}

const contentTypeFormEncoded = "application/x-www-form-urlencoded"

func TestRESTAdapter_FormEncodedBody(t *testing.T) {
	var receivedContentType string
	var receivedBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedContentType = r.Header.Get(testHeaderContentType)
		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		_, _ = w.Write([]byte(`{"id": "cus_123", "email": "jane@example.com", testParamName: "Jane"}`))
	}))
	defer srv.Close()

	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: srv.URL,
			Auth:    dadl.AuthConfig{Type: testTokenBearer, Credential: testTokenValue},
			Tools: map[string]dadl.ToolDef{
				"create_customer": {
					Method:      testMethodPOST,
					Path:        "/customers",
					ContentType: contentTypeFormEncoded,
					Params: map[string]dadl.ParamDef{
						"email":       {Type: schemaTypeString, In: paramInBody},
						testParamName: {Type: schemaTypeString, In: paramInBody},
					},
				},
			},
		},
	}

	adapter, err := NewRESTAdapter(spec, &testCredStore{creds: map[string]string{testTokenValue: "sk_test_123"}}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	result, err := adapter.Execute(context.Background(), "create_customer", map[string]any{
		"email":       "jane@example.com",
		testParamName: "Jane",
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.IsError {
		t.Fatalf("unexpected error result: %s", extractText(t, result))
	}

	if receivedContentType != contentTypeFormEncoded {
		t.Errorf("Content-Type = %q, want application/x-www-form-urlencoded", receivedContentType)
	}

	parsed, err := url.ParseQuery(receivedBody)
	if err != nil {
		t.Fatalf("parse form body: %v", err)
	}
	if parsed.Get("email") != "jane@example.com" {
		t.Errorf("email = %q, want jane@example.com", parsed.Get("email"))
	}
	if parsed.Get(testParamName) != "Jane" {
		t.Errorf("name = %q, want Jane", parsed.Get(testParamName))
	}
}

func TestRESTAdapter_FormEncodedNestedObject(t *testing.T) {
	var receivedBody string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		receivedBody = string(body)
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		_, _ = w.Write([]byte(`{"id": "price_123"}`))
	}))
	defer srv.Close()

	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: srv.URL,
			Auth:    dadl.AuthConfig{Type: testTokenBearer, Credential: testTokenValue},
			Tools: map[string]dadl.ToolDef{
				"create_price": {
					Method:      testMethodPOST,
					Path:        "/prices",
					ContentType: contentTypeFormEncoded,
					Params: map[string]dadl.ParamDef{
						"unit_amount": {Type: schemaTypeInteger, In: paramInBody},
						"currency":    {Type: schemaTypeString, In: paramInBody},
						"recurring":   {Type: schemaTypeObject, In: paramInBody},
					},
				},
			},
		},
	}

	adapter, _ := NewRESTAdapter(spec, &testCredStore{creds: map[string]string{testTokenValue: "sk_test_123"}}, slog.Default(), testRESTOpts)

	_, err := adapter.Execute(context.Background(), "create_price", map[string]any{
		"unit_amount": 1999,
		"currency":    "eur",
		"recurring":   map[string]any{"interval": "month", "interval_count": float64(1)},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	parsed, _ := url.ParseQuery(receivedBody)

	// Nested object must use bracket notation
	if parsed.Get("recurring[interval]") != "month" {
		t.Errorf("recurring[interval] = %q, want month (body: %s)", parsed.Get("recurring[interval]"), receivedBody)
	}
	if parsed.Get("recurring[interval_count]") != "1" {
		t.Errorf("recurring[interval_count] = %q, want 1", parsed.Get("recurring[interval_count]"))
	}
	if parsed.Get("currency") != "eur" {
		t.Errorf("currency = %q, want eur", parsed.Get("currency"))
	}
}

func TestRESTAdapter_PromotedTools_HappyPath(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools: map[string]dadl.ToolDef{
				testToolGetItem:   {Method: testMethodGET, Path: testPathItemsByID, Description: "Get an item"},
				testToolListItems: {Method: testMethodGET, Path: testPathItems, Description: testDescListItems},
			},
		},
	}
	opts := testRESTOpts
	opts.ExposeTools = []string{testToolListItems}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), opts)
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}

	promoted := adapter.PromotedTools()
	if len(promoted) != 1 {
		t.Fatalf("got %d promoted tools, want 1", len(promoted))
	}
	if promoted[0].Descriptor.Name != testToolListItems {
		t.Errorf("public name = %q, want bare %q", promoted[0].Descriptor.Name, testToolListItems)
	}
	wantCanonical := testBackendNameTestAPI + "_" + testToolListItems
	if promoted[0].Canonical != wantCanonical {
		t.Errorf("canonical = %q, want %q", promoted[0].Canonical, wantCanonical)
	}
	if promoted[0].Descriptor.Description != testDescListItems {
		t.Errorf("description = %q", promoted[0].Descriptor.Description)
	}
	if promoted[0].Descriptor.InputSchema == nil {
		t.Error("promoted descriptor has nil InputSchema")
	}
}

func TestRESTAdapter_PromotedTools_DropsUnknownNames(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools: map[string]dadl.ToolDef{
				testToolGetItem: {Method: testMethodGET, Path: testPathItemsByID, Description: "Get an item"},
			},
		},
	}
	opts := testRESTOpts
	opts.ExposeTools = []string{testToolGetItem, "does_not_exist"}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), opts)
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}

	promoted := adapter.PromotedTools()
	if len(promoted) != 1 {
		t.Fatalf("got %d promoted tools, want 1 (unknown name should be dropped)", len(promoted))
	}
	if promoted[0].Descriptor.Name != testToolGetItem {
		t.Errorf("public name = %q, want bare %q", promoted[0].Descriptor.Name, testToolGetItem)
	}
}

// TestRESTAdapter_PromotedTools_BareNameWhenBackendEqualsTool covers the
// "single-purpose backend" case (e.g. a backend named after its sole tool):
// the public surface stays bare ("web_search"), and Canonical carries the
// "<backend>_<tool>" form ("web_search_web_search") for the composite to
// dispatch on.
func TestRESTAdapter_PromotedTools_BareNameWhenBackendEqualsTool(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testToolWebSearch,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools: map[string]dadl.ToolDef{
				testToolWebSearch: {Method: testMethodGET, Path: "/search", Description: "Search the web"},
			},
		},
	}
	opts := testRESTOpts
	opts.ExposeTools = []string{testToolWebSearch}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), opts)
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}

	promoted := adapter.PromotedTools()
	if len(promoted) != 1 {
		t.Fatalf("got %d promoted tools, want 1", len(promoted))
	}
	if promoted[0].Descriptor.Name != testToolWebSearch {
		t.Errorf("public name = %q, want bare %q", promoted[0].Descriptor.Name, testToolWebSearch)
	}
	wantCanonical := testToolWebSearch + "_" + testToolWebSearch
	if promoted[0].Canonical != wantCanonical {
		t.Errorf("canonical = %q, want %q", promoted[0].Canonical, wantCanonical)
	}
}

func TestRESTAdapter_PromotedTools_Empty(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools: map[string]dadl.ToolDef{
				testToolGetItem: {Method: testMethodGET, Path: testPathItemsByID},
			},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}
	if got := adapter.PromotedTools(); len(got) != 0 {
		t.Errorf("expected no promoted tools by default, got %d", len(got))
	}
}

// A backend's own description and an operator's hint are different things and
// must not be conflated: the description says what the API is, the hint is what
// this deployment's admin wants callers to know. Reporting the description as a
// hint makes every backend look like it carries operator guidance.
func TestRESTAdapter_BackendSummaries(t *testing.T) {
	newSpec := func() *dadl.Spec {
		return &dadl.Spec{
			Backend: dadl.BackendDef{
				Name:        "myapi",
				Description: testDescMyAPI,
				Type:        transportTypeREST,
				BaseURL:     "https://example.com",
				Tools:       map[string]dadl.ToolDef{"t": {Method: testMethodGET, Path: "/"}},
			},
		}
	}

	t.Run("no hint configured", func(t *testing.T) {
		adapter, _ := NewRESTAdapter(newSpec(), &testCredStore{}, slog.Default(), testRESTOpts)
		summaries := adapter.BackendSummaries()
		if len(summaries) != 1 {
			t.Fatalf("got %d summaries, want 1", len(summaries))
		}
		got := summaries[0]
		if got.Name != "myapi" || got.Description != testDescMyAPI {
			t.Errorf("summary = %+v, want the DADL description reported as Description", got)
		}
		if got.Hint != "" {
			t.Errorf("Hint = %q, want empty — no operator hint was configured", got.Hint)
		}
	})

	t.Run("hint configured in backends.yaml", func(t *testing.T) {
		opts := testRESTOpts
		opts.Hint = "read the wiki_rules page before writing"
		adapter, _ := NewRESTAdapter(newSpec(), &testCredStore{}, slog.Default(), opts)
		got := adapter.BackendSummaries()[0]
		if got.Hint != "read the wiki_rules page before writing" {
			t.Errorf("Hint = %q, want the configured hint", got.Hint)
		}
		if got.Description != testDescMyAPI {
			t.Errorf("Description = %q, want the DADL description alongside the hint", got.Description)
		}
	})
}

func extractText(t *testing.T, result *ToolResult) string {
	t.Helper()
	if len(result.Content) == 0 {
		t.Fatal("empty content")
	}
	m, ok := result.Content[0].(map[string]any)
	if !ok {
		t.Fatalf("content[0] is %T, want map", result.Content[0])
	}
	text, _ := m[contentTypeText].(string)
	return text
}

func TestBuildInputSchema(t *testing.T) {
	tool := dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			"id":          {Type: schemaTypeInteger, In: paramInPath, Required: true},
			testParamName: {Type: schemaTypeString, In: paramInBody, Required: true},
			"active":      {Type: schemaTypeBoolean, In: paramInBody},
			testParamTags: {Type: "array", In: paramInBody},
		},
	}

	schema := buildInputSchema(tool)

	props := schema[schemaKeyProperties].(map[string]any)
	if len(props) != 4 {
		t.Errorf("got %d properties, want 4", len(props))
	}

	required := schema["required"].([]string)
	if len(required) != 2 {
		t.Errorf("got %d required, want 2", len(required))
	}

	// Check JSON marshal roundtrip
	_, err := json.Marshal(schema)
	if err != nil {
		t.Fatalf("marshal schema: %v", err)
	}
}

func TestRESTAdapter_MultipartFileUpload(t *testing.T) {
	// Track what the server receives
	var receivedContentType string
	var receivedFileName string
	var receivedFileContent string
	var receivedFormField string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedContentType = r.Header.Get(testHeaderContentType)

		err := r.ParseMultipartForm(32 << 20) //nolint:gosec // test server with controlled input
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}

		// Check form field
		receivedFormField = r.FormValue("description") //nolint:gosec // test server

		// Check file
		file, header, err := r.FormFile(paramTypeFile)
		if err != nil {
			http.Error(w, err.Error(), 500)
			return
		}
		defer func() { _ = file.Close() }()
		receivedFileName = header.Filename
		content, _ := io.ReadAll(file)
		receivedFileContent = string(content)

		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"status":"ok","markdown":"# Test"}`))
	}))
	defer srv.Close()

	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name:    "testupload",
			Type:    transportTypeREST,
			BaseURL: srv.URL,
			Auth:    dadl.AuthConfig{Type: ""},
			Tools: map[string]dadl.ToolDef{
				"upload_file": {
					Method:      testMethodPOST,
					Path:        "/upload",
					Description: "Upload a file",
					ContentType: "multipart/form-data",
					Params: map[string]dadl.ParamDef{
						paramTypeFile: {Type: paramTypeFile, In: paramInBody, Required: true},
						"description": {Type: schemaTypeString, In: paramInBody},
					},
				},
			},
		},
	}

	adapter, err := NewRESTAdapter(spec, &testCredStore{creds: map[string]string{}}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	// Create a temp file inside the allowed upload directory
	uploadDir := filepath.Join(os.TempDir(), "toolmesh-uploads-test")
	if err := os.MkdirAll(uploadDir, 0o750); err != nil {
		t.Fatalf("create upload dir: %v", err)
	}
	defer func() { _ = os.RemoveAll(uploadDir) }()
	adapter.allowedUploadDir = uploadDir
	tmpFile, err := os.CreateTemp(uploadDir, "test-upload-*.txt")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer func() { _ = os.Remove(tmpFile.Name()) }()

	testContent := "Hello from file upload test!"
	if _, err := tmpFile.WriteString(testContent); err != nil {
		t.Fatalf("write temp file: %v", err)
	}
	_ = tmpFile.Close()

	result, err := adapter.Execute(context.Background(), "upload_file", map[string]any{
		paramTypeFile: tmpFile.Name(),
		"description": "test document",
	})
	if err != nil {
		t.Fatalf("execute: %v", err)
	}

	if result.IsError {
		t.Fatalf("unexpected error result: %v", result.Content)
	}

	// Verify multipart content type with boundary
	if !strings.HasPrefix(receivedContentType, "multipart/form-data; boundary=") {
		t.Errorf("content type = %q, want multipart/form-data with boundary", receivedContentType)
	}

	// Verify file was received
	if receivedFileContent != testContent {
		t.Errorf("file content = %q, want %q", receivedFileContent, testContent)
	}

	// Verify filename is just the base name
	if receivedFileName != filepath.Base(tmpFile.Name()) {
		t.Errorf("filename = %q, want %q", receivedFileName, filepath.Base(tmpFile.Name()))
	}

	// Verify form field was received
	if receivedFormField != "test document" {
		t.Errorf("description = %q, want %q", receivedFormField, "test document")
	}
}

func TestBuildQuery_URLEncoding(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodGET, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			"q": {Type: schemaTypeString, In: paramInQuery},
		},
	}

	query, err := adapter.buildQuery(tool, map[string]any{"q": "foo&bar=baz"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(query, "foo%26bar%3Dbaz") {
		t.Errorf("query not properly encoded: %s", query)
	}
	if strings.Contains(query, "foo&bar=baz") {
		t.Errorf("query contains unencoded special chars: %s", query)
	}
}

// TestBuildQuery_NilValues verifies that nil parameter values (from JS undefined)
// are skipped instead of being serialized as "<nil>". Fixes #46.
func TestBuildQuery_NilValues(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodGET, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			"q":             {Type: schemaTypeString, In: paramInQuery},
			testParamFilter: {Type: schemaTypeString, In: paramInQuery},
		},
	}

	// filter is explicitly nil (JS undefined → Go nil)
	query, err := adapter.buildQuery(tool, map[string]any{"q": testBackendNameTest, testParamFilter: nil})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(query, "nil") {
		t.Errorf("query contains nil value: %s", query)
	}
	if !strings.Contains(query, "q=test") {
		t.Errorf("query missing valid param: %s", query)
	}
	if strings.Contains(query, testParamFilter) {
		t.Errorf("query should not contain nil param 'filter': %s", query)
	}
}

// TestBuildQuery_NilWithDefault verifies that nil values fall back to the default.
func TestBuildQuery_NilWithDefault(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodGET, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			testParamTags: {Type: schemaTypeString, In: paramInQuery, Default: "story"},
		},
	}

	query, err := adapter.buildQuery(tool, map[string]any{testParamTags: nil})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(query, "tags=story") {
		t.Errorf("nil value should fall back to default, got: %s", query)
	}
}

// TestBuildBody_NilValuePreserved verifies that an explicit nil value is kept
// in the body so json.Marshal emits "field":null. This is required for PATCH
// against APIs (NetBox, GitLab, ...) where JSON null means "clear this nullable
// field" while a missing key means "leave unchanged". Stripping nil here would
// silently turn a clear request into a no-op.
func TestBuildBody_NilValuePreserved(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodPOST, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			testParamName:   {Type: schemaTypeString, In: paramInBody},
			testParamFilter: {Type: schemaTypeString, In: paramInBody},
		},
	}

	body := adapter.buildBody(tool, map[string]any{testParamName: testBackendNameTest, testParamFilter: nil})

	val, exists := body[testParamFilter]
	if !exists {
		t.Errorf("body should contain nil param 'filter' (explicit null must be preserved): %v", body)
	}
	if val != nil {
		t.Errorf("body[filter] = %v, want nil", val)
	}
	if body[testParamName] != testBackendNameTest {
		t.Errorf("body missing valid param 'name': %v", body)
	}

	gotJSON, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(gotJSON), `"filter":null`) {
		t.Errorf("marshaled body should contain \"filter\":null, got %s", gotJSON)
	}
}

// TestBuildBody_MissingKeyOmitted verifies that a key that is not in params
// is not written to the body. The "missing key" path is what callers use to
// say "leave this field unchanged" on PATCH — it must remain distinguishable
// from an explicit nil (which means "clear").
func TestBuildBody_MissingKeyOmitted(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodPOST, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			testParamName:   {Type: schemaTypeString, In: paramInBody},
			testParamFilter: {Type: schemaTypeString, In: paramInBody},
		},
	}

	body := adapter.buildBody(tool, map[string]any{testParamName: testBackendNameTest})
	if _, exists := body[testParamFilter]; exists {
		t.Errorf("body should not contain missing param 'filter': %v", body)
	}
	if body[testParamName] != testBackendNameTest {
		t.Errorf("body missing valid param 'name': %v", body)
	}

	gotJSON, err := json.Marshal(body)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if strings.Contains(string(gotJSON), "filter") {
		t.Errorf("marshaled body should not contain 'filter' key, got %s", gotJSON)
	}
}

// TestBuildBody_DefaultApplied verifies that a body param omitted by the caller
// falls back to its declared `default` (matching path/header param behavior),
// while a param without a default stays omitted and an explicitly provided value
// still wins. This is what lets a JSON-RPC envelope ("jsonrpc"/"method"/"id") be
// declared once via `default:` instead of repeated on every call.
func TestBuildBody_DefaultApplied(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodPOST, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			testParamName:   {Type: schemaTypeString, In: paramInBody, Default: "getEndpointsList"},
			testParamFilter: {Type: schemaTypeString, In: paramInBody},
		},
	}

	// Caller omits both params: the one with a default is emitted, the other not.
	body := adapter.buildBody(tool, map[string]any{})
	if body[testParamName] != "getEndpointsList" {
		t.Errorf("body[name] = %v, want default %q", body[testParamName], "getEndpointsList")
	}
	if _, exists := body[testParamFilter]; exists {
		t.Errorf("body should omit param 'filter' (no default, not provided): %v", body)
	}

	// An explicitly provided value overrides the default.
	body = adapter.buildBody(tool, map[string]any{testParamName: testBackendNameTest})
	if body[testParamName] != testBackendNameTest {
		t.Errorf("body[name] = %v, want provided value (default must not override)", body[testParamName])
	}
}

// newNestAdapter builds an adapter whose backend default nest_body_keys is set
// to the given value, for exercising buildBody's dotted-key handling directly.
func newNestAdapter(t *testing.T, backendDefault bool) *RESTAdapter {
	t.Helper()
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:     testBackendNameTestAPI,
			Type:     transportTypeREST,
			BaseURL:  testBaseURLExample,
			Defaults: dadl.DefaultsConfig{NestBodyKeys: backendDefault},
			Tools:    map[string]dadl.ToolDef{"t": {Method: testMethodPOST, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}
	return adapter
}

// TestBuildBody_DottedKeysLiteralByDefault is the regression guard for backends
// like RouterOS/MikroTik whose REST property names legitimately contain dots
// (remote.address, local.role). With nesting off (the default), a dotted body
// param MUST be marshaled as a literal flat key, never nested.
func TestBuildBody_DottedKeysLiteralByDefault(t *testing.T) {
	adapter := newNestAdapter(t, false)
	tool := &dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			"remote.address": {Type: schemaTypeString, In: paramInBody},
			"local.role":     {Type: schemaTypeString, In: paramInBody},
		},
	}

	body := adapter.buildBody(tool, map[string]any{"remote.address": testIPHost1, "local.role": "ibgp"})
	if body["remote.address"] != testIPHost1 {
		t.Errorf("literal dotted key not preserved: %v", body)
	}
	if _, nested := body["remote"]; nested {
		t.Errorf("dotted key must NOT nest when nest_body_keys is off: %v", body)
	}
	gotJSON, _ := json.Marshal(body)
	if !strings.Contains(string(gotJSON), `"remote.address":"10.0.0.1"`) {
		t.Errorf("want literal dotted JSON key, got %s", gotJSON)
	}
}

// TestBuildBody_NestDottedKeys verifies that with nesting enabled, dotted body
// param names are folded into nested objects (the OPNsense node.field case).
func TestBuildBody_NestDottedKeys(t *testing.T) {
	adapter := newNestAdapter(t, true)
	tool := &dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			testParamAliasName:    {Type: schemaTypeString, In: paramInBody},
			testParamAliasEnabled: {Type: schemaTypeString, In: paramInBody},
		},
	}

	body := adapter.buildBody(tool, map[string]any{testParamAliasName: testValWeb, testParamAliasEnabled: "1"})
	alias, ok := body["alias"].(map[string]any)
	if !ok {
		t.Fatalf("expected nested 'alias' object, got %T: %v", body["alias"], body)
	}
	if alias["name"] != testValWeb || alias["enabled"] != "1" {
		t.Errorf("nested values wrong: %v", alias)
	}
	if _, flat := body[testParamAliasName]; flat {
		t.Errorf("literal dotted key should be gone after nesting: %v", body)
	}
}

// TestBuildBody_NestPerToolOverride verifies the per-tool nest_body_keys flag
// overrides the backend default in both directions.
func TestBuildBody_NestPerToolOverride(t *testing.T) {
	off := false
	on := true

	// Backend default ON, tool forces OFF → literal key.
	adapterOn := newNestAdapter(t, true)
	toolOff := &dadl.ToolDef{
		NestBodyKeys: &off,
		Params:       map[string]dadl.ParamDef{testParamDotted: {Type: schemaTypeString, In: paramInBody}},
	}
	if body := adapterOn.buildBody(toolOff, map[string]any{testParamDotted: "x"}); body[testParamDotted] != "x" {
		t.Errorf("tool override off should keep literal key: %v", body)
	}

	// Backend default OFF, tool forces ON → nested.
	adapterOff := newNestAdapter(t, false)
	toolOn := &dadl.ToolDef{
		NestBodyKeys: &on,
		Params:       map[string]dadl.ParamDef{testParamDotted: {Type: schemaTypeString, In: paramInBody}},
	}
	body := adapterOff.buildBody(toolOn, map[string]any{testParamDotted: "x"})
	if a, ok := body["a"].(map[string]any); !ok || a["b"] != "x" {
		t.Errorf("tool override on should nest: %v", body)
	}
}

// TestBuildBody_NestCollisionSafe verifies that a dotted key which cannot nest
// without overwriting an existing value keeps its literal form rather than
// silently dropping data.
func TestBuildBody_NestCollisionSafe(t *testing.T) {
	adapter := newNestAdapter(t, true)
	// "gateway" is provided as a scalar AND "gateway.monitor" as a dotted key:
	// the dotted key cannot nest under a scalar, so it must stay literal.
	tool := &dadl.ToolDef{
		Params: map[string]dadl.ParamDef{
			"gateway":         {Type: schemaTypeString, In: paramInBody},
			"gateway.monitor": {Type: schemaTypeString, In: paramInBody},
		},
	}
	body := adapter.buildBody(tool, map[string]any{"gateway": "GW1", "gateway.monitor": testIPGoogleDNS})
	if body["gateway"] != "GW1" {
		t.Errorf("scalar sibling lost: %v", body)
	}
	if body["gateway.monitor"] != testIPGoogleDNS {
		t.Errorf("colliding dotted key must be preserved literally, not dropped: %v", body)
	}
}

// TestRESTAdapter_JSONBodyContentType verifies that a JSON request body gets a
// default Content-Type: application/json when none is otherwise set, that an
// explicit backend defaults.headers Content-Type is not clobbered, and that a
// bodyless GET sends no Content-Type.
func TestRESTAdapter_JSONBodyContentType(t *testing.T) {
	var gotContentType string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotContentType = r.Header.Get(testHeaderContentType)
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	newAdapter := func(defaults dadl.DefaultsConfig, tool dadl.ToolDef) *RESTAdapter {
		spec := &dadl.Spec{
			Backend: dadl.BackendDef{
				Name:     testBackendNameTestAPI,
				Type:     transportTypeREST,
				BaseURL:  srv.URL,
				Defaults: defaults,
				Tools:    map[string]dadl.ToolDef{"t": tool},
			},
		}
		adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
		if err != nil {
			t.Fatalf("create adapter: %v", err)
		}
		return adapter
	}

	// JSON body, no content type anywhere → defaulted to application/json.
	a := newAdapter(dadl.DefaultsConfig{}, dadl.ToolDef{
		Method: testMethodPOST, Path: "/",
		Params: map[string]dadl.ParamDef{testParamName: {Type: schemaTypeString, In: paramInBody}},
	})
	if _, err := a.Execute(context.Background(), "t", map[string]any{testParamName: "x"}); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if gotContentType != testContentTypeJSON {
		t.Errorf("JSON body Content-Type = %q, want %s", gotContentType, testContentTypeJSON)
	}

	// Explicit defaults.headers Content-Type must NOT be overridden.
	gotContentType = ""
	a = newAdapter(
		dadl.DefaultsConfig{Headers: map[string]string{testHeaderContentType: "application/vnd.api+json"}},
		dadl.ToolDef{
			Method: testMethodPOST, Path: "/",
			Params: map[string]dadl.ParamDef{testParamName: {Type: schemaTypeString, In: paramInBody}},
		})
	if _, err := a.Execute(context.Background(), "t", map[string]any{testParamName: "x"}); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if gotContentType != "application/vnd.api+json" {
		t.Errorf("explicit defaults Content-Type clobbered: got %q", gotContentType)
	}

	// Bodyless GET → no Content-Type.
	gotContentType = "sentinel"
	a = newAdapter(dadl.DefaultsConfig{}, dadl.ToolDef{Method: testMethodGET, Path: "/"})
	if _, err := a.Execute(context.Background(), "t", map[string]any{}); err != nil {
		t.Fatalf("execute: %v", err)
	}
	if gotContentType != "" {
		t.Errorf("bodyless GET should send no Content-Type, got %q", gotContentType)
	}
}

// TestRESTAdapter_NestedFormEncoded verifies the OPNsense end-to-end shape:
// nest_body_keys + content_type form-urlencoded turns alias.enabled into the
// PHP bracket field alias[enabled] that $_POST parses into a nested node.
func TestRESTAdapter_NestedFormEncoded(t *testing.T) {
	var receivedBody, receivedCT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		receivedCT = r.Header.Get(testHeaderContentType)
		b, _ := io.ReadAll(r.Body)
		receivedBody = string(b)
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		_, _ = w.Write([]byte(`{"result":"saved"}`))
	}))
	defer srv.Close()

	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:     testBackendNameTestAPI,
			Type:     transportTypeREST,
			BaseURL:  srv.URL,
			Defaults: dadl.DefaultsConfig{NestBodyKeys: true},
			Tools: map[string]dadl.ToolDef{
				"add_alias": {
					Method:      testMethodPOST,
					Path:        "/firewall/alias/addItem",
					ContentType: contentTypeFormEncoded,
					Params: map[string]dadl.ParamDef{
						testParamAliasName:    {Type: schemaTypeString, In: paramInBody},
						testParamAliasEnabled: {Type: schemaTypeString, In: paramInBody},
					},
				},
			},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	if _, err := adapter.Execute(context.Background(), "add_alias", map[string]any{
		testParamAliasName: testValWeb, testParamAliasEnabled: "1",
	}); err != nil {
		t.Fatalf("execute: %v", err)
	}

	if receivedCT != contentTypeFormEncoded {
		t.Errorf("Content-Type = %q, want %s", receivedCT, contentTypeFormEncoded)
	}
	parsed, err := url.ParseQuery(receivedBody)
	if err != nil {
		t.Fatalf("parse form body %q: %v", receivedBody, err)
	}
	if parsed.Get("alias[name]") != testValWeb {
		t.Errorf("alias[name] = %q, want web (body: %s)", parsed.Get("alias[name]"), receivedBody)
	}
	if parsed.Get("alias[enabled]") != "1" {
		t.Errorf("alias[enabled] = %q, want 1 (body: %s)", parsed.Get("alias[enabled]"), receivedBody)
	}
}

// TestRESTAdapter_DefaultContentType verifies that backend defaults.content_type
// drives both the body encoding and the Content-Type header for tools that do
// not set their own content_type, that a per-tool content_type overrides it, and
// that a bodyless GET is left untagged. This is the OPNsense activation path:
// one defaults.content_type instead of repeating it on every tool.
func TestRESTAdapter_DefaultContentType(t *testing.T) {
	var gotCT, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotCT = r.Header.Get(testHeaderContentType)
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	adapter, err := NewRESTAdapter(&dadl.Spec{
		Backend: dadl.BackendDef{
			Name:     testBackendNameTestAPI,
			Type:     transportTypeREST,
			BaseURL:  srv.URL,
			Defaults: dadl.DefaultsConfig{ContentType: contentTypeFormEncoded, NestBodyKeys: true},
			Tools: map[string]dadl.ToolDef{
				// Inherits defaults.content_type (form) + nest_body_keys.
				"add_alias": {
					Method: testMethodPOST, Path: "/alias",
					Params: map[string]dadl.ParamDef{
						testParamAliasName:    {Type: schemaTypeString, In: paramInBody},
						testParamAliasEnabled: {Type: schemaTypeString, In: paramInBody},
					},
				},
				// Per-tool content_type overrides the default back to JSON.
				"raw_json": {
					Method: testMethodPOST, Path: "/raw", ContentType: testContentTypeJSON,
					Params: map[string]dadl.ParamDef{testParamName: {Type: schemaTypeString, In: paramInBody}},
				},
				// Bodyless GET must not be tagged with the default content type.
				"ping": {Method: testMethodGET, Path: "/ping"},
			},
		},
	}, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	// 1. Inherited default → form-urlencoded body with nested bracket keys.
	if _, err := adapter.Execute(context.Background(), "add_alias", map[string]any{
		testParamAliasName: testValWeb, testParamAliasEnabled: "1",
	}); err != nil {
		t.Fatalf("add_alias: %v", err)
	}
	if gotCT != contentTypeFormEncoded {
		t.Errorf("inherited Content-Type = %q, want %s", gotCT, contentTypeFormEncoded)
	}
	if parsed, _ := url.ParseQuery(gotBody); parsed.Get("alias[name]") != testValWeb {
		t.Errorf("default form encoding wrong: body=%s", gotBody)
	}

	// 2. Per-tool content_type wins → JSON.
	if _, err := adapter.Execute(context.Background(), "raw_json", map[string]any{testParamName: testValWeb}); err != nil {
		t.Fatalf("raw_json: %v", err)
	}
	if gotCT != testContentTypeJSON {
		t.Errorf("override Content-Type = %q, want %s", gotCT, testContentTypeJSON)
	}
	if !strings.Contains(gotBody, `"name":"web"`) {
		t.Errorf("override should send JSON body, got %s", gotBody)
	}

	// 3. Bodyless GET → no Content-Type from the default.
	gotCT = "sentinel"
	if _, err := adapter.Execute(context.Background(), "ping", map[string]any{}); err != nil {
		t.Fatalf("ping: %v", err)
	}
	if gotCT != "" {
		t.Errorf("bodyless GET should not be tagged, got Content-Type %q", gotCT)
	}
}

// TestBuildFormEncoded_NilStillSkipped verifies that on the form-encoded path
// nil values are still dropped (not serialized as "<nil>" or the literal
// string "null"), because form encoding has no representation for null.
// The JSON-body change must not regress form encoding.
func TestBuildFormEncoded_NilStillSkipped(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodPOST, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	encoded := adapter.buildFormEncoded(map[string]any{
		testParamName:   testBackendNameTest,
		testParamFilter: nil,
	})
	if strings.Contains(encoded, "nil") {
		t.Errorf("form body should not contain literal 'nil': %s", encoded)
	}
	if strings.Contains(encoded, "filter=") {
		t.Errorf("form body should not contain nil param 'filter': %s", encoded)
	}
	if !strings.Contains(encoded, "name=test") {
		t.Errorf("form body missing valid param 'name': %s", encoded)
	}
}

func TestBuildPath_URLEncoding(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodGET, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Path: "/users/{id}/items",
		Params: map[string]dadl.ParamDef{
			"id": {Type: schemaTypeString, In: paramInPath},
		},
	}

	path, err := adapter.buildPath(tool, map[string]any{"id": "team/admin"})
	if err != nil {
		t.Fatalf("buildPath: %v", err)
	}
	if path != "/users/team%2Fadmin/items" {
		t.Errorf("path not properly encoded: %s", path)
	}

	// A "/" goes out encoded, but a proxy that decodes "%2F" would still
	// read "..%2Fadmin" as a traversal: such a value is refused.
	if path, err := adapter.buildPath(tool, map[string]any{"id": ppDotDotAdmin}); err == nil {
		t.Errorf("buildPath with id \"../admin\" = %q, want a refusal", path)
	}
}

// TestBuildPath_MissingRequiredParam verifies that a missing path parameter
// is rejected up front with a clear error instead of leaving the literal
// {name} placeholder in the URL. Sending a request with an unsubstituted
// placeholder produces confusing backend-specific errors (400 "could not
// route", 401 auth errors, etc.) that look unrelated to the real cause.
func TestBuildPath_MissingRequiredParam(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodGET, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Path: "/accounts/{account_id}/d1/database",
		Params: map[string]dadl.ParamDef{
			testParamAccountID: {Type: schemaTypeString, In: paramInPath, Required: true},
		},
	}

	// No account_id supplied.
	_, err = adapter.buildPath(tool, map[string]any{})
	if err == nil {
		t.Fatal("expected error for missing path parameter, got nil")
	}
	if !strings.Contains(err.Error(), testParamAccountID) {
		t.Errorf("error does not mention the missing parameter name: %v", err)
	}

	// Explicitly nil value.
	_, err = adapter.buildPath(tool, map[string]any{testParamAccountID: nil})
	if err == nil {
		t.Fatal("expected error for nil path parameter, got nil")
	}

	// Empty string.
	_, err = adapter.buildPath(tool, map[string]any{testParamAccountID: ""})
	if err == nil {
		t.Fatal("expected error for empty path parameter, got nil")
	}
}

// TestBuildPath_SubstitutesAllRequiredParams verifies the happy path with
// multiple path parameters.
func TestBuildPath_SubstitutesAllRequiredParams(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodGET, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Path: "/accounts/{account_id}/d1/database/{database_id}/query",
		Params: map[string]dadl.ParamDef{
			testParamAccountID: {Type: schemaTypeString, In: paramInPath, Required: true},
			"database_id":      {Type: schemaTypeString, In: paramInPath, Required: true},
		},
	}

	path, err := adapter.buildPath(tool, map[string]any{
		testParamAccountID: "acct-123",
		"database_id":      "db-456",
	})
	if err != nil {
		t.Fatalf("buildPath: %v", err)
	}
	want := "/accounts/acct-123/d1/database/db-456/query"
	if path != want {
		t.Errorf("path = %q, want %q", path, want)
	}
}

// TestBuildPath_IntegerIDsViaJSON ensures that integer IDs arriving as
// json-decoded float64 are substituted into the URL as plain decimal digits.
// Without explicit type handling, fmt.Sprintf("%v", float64(1234567)) emits
// "1.234567e+06", which would put /networking/firewalls/1.234567e+06 into
// the URL — a path the backend cannot route, producing confusing 404s. Linode firewall and
// instance IDs routinely exceed 1e6, so this path is hot.
func TestBuildPath_IntegerIDsViaJSON(t *testing.T) {
	spec := &dadl.Spec{
		Backend: dadl.BackendDef{
			Name:    testBackendNameTestAPI,
			Type:    transportTypeREST,
			BaseURL: testBaseURLExample,
			Tools:   map[string]dadl.ToolDef{"t": {Method: testMethodGET, Path: "/"}},
		},
	}
	adapter, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("create adapter: %v", err)
	}

	tool := &dadl.ToolDef{
		Path: "/networking/firewalls/{firewallId}/devices/{deviceId}",
		Params: map[string]dadl.ParamDef{
			"firewallId": {Type: schemaTypeInteger, In: paramInPath, Required: true},
			"deviceId":   {Type: schemaTypeInteger, In: paramInPath, Required: true},
		},
	}

	cases := []struct {
		name      string
		decodeAs  string
		want      string
		wantBuild string
	}{
		{
			name:      "small ID via json",
			decodeAs:  `{"firewallId": 12345, "deviceId": 42}`,
			wantBuild: "/networking/firewalls/12345/devices/42",
		},
		{
			name:      "mid-six-digit ID via json",
			decodeAs:  `{"firewallId": 999999, "deviceId": 1}`,
			wantBuild: "/networking/firewalls/999999/devices/1",
		},
		{
			name:      "seven-digit ID via json (triggers %v scientific notation)",
			decodeAs:  `{"firewallId": 1234567, "deviceId": 7654321}`,
			wantBuild: "/networking/firewalls/1234567/devices/7654321",
		},
		{
			name:      "billion-scale ID via json",
			decodeAs:  `{"firewallId": 1234567890, "deviceId": 9876543210}`,
			wantBuild: "/networking/firewalls/1234567890/devices/9876543210",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var params map[string]any
			if err := json.Unmarshal([]byte(tc.decodeAs), &params); err != nil {
				t.Fatalf("json.Unmarshal: %v", err)
			}
			got, err := adapter.buildPath(tool, params)
			if err != nil {
				t.Fatalf("buildPath: %v", err)
			}
			if got != tc.wantBuild {
				t.Errorf("path = %q, want %q (params=%v)", got, tc.wantBuild, params)
			}
		})
	}
}

// TestFormatScalarParam exercises the scalar-formatting helper directly across
// the value shapes that arrive from JSON decoding, sandbox calls, and YAML
// defaults. The float64 cases are the load-bearing ones — see the helper's
// godoc for the underlying %v / %g pitfall.
func TestFormatScalarParam(t *testing.T) {
	cases := []struct {
		name string
		in   any
		want string
	}{
		{"string", "linode-fw-12345", "linode-fw-12345"},
		{"empty string", "", ""},
		{"bool true", true, boolTrue},
		{"bool false", false, boolFalse},
		{"int", 42, "42"},
		{"int64 large", int64(1234567890123), "1234567890123"},
		{"float64 small integer", float64(12345), "12345"},
		{"float64 large integer", float64(1234567), "1234567"},
		{"float64 billion integer", float64(1234567890), "1234567890"},
		{"float64 fractional", float64(1.5), "1.5"},
		{"json.Number integer", json.Number("1234567890"), "1234567890"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := formatScalarParam(tc.in)
			if got != tc.want {
				t.Errorf("formatScalarParam(%v) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}
