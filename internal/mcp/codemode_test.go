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
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
)

func TestGenerateToolDefinitions(t *testing.T) {
	tools := []backend.ToolDescriptor{
		{
			Name:        "search",
			Description: "Search for things",
			Access:      testAccessRead,
			InputSchema: map[string]any{
				contentKeyType: jsonTypeObject,
				schemaKeyProperties: map[string]any{
					paramInQuery:   map[string]any{contentKeyType: jsonTypeString},
					testParamLimit: map[string]any{contentKeyType: jsonTypeInteger},
				},
				schemaKeyRequired: []any{paramInQuery},
			},
		},
		{
			Name:        "memorizer:store",
			Description: "Store data",
		},
	}

	result := GenerateToolDefinitions(tools, nil, OnErrorThrow)

	if !strings.Contains(result, "declare namespace toolmesh") {
		t.Error("expected namespace declaration")
	}
	if !strings.Contains(result, "function search") {
		t.Error("expected search function")
	}
	if !strings.Contains(result, "function memorizer_store") {
		t.Error("expected sanitized memorizer_store function")
	}
	if !strings.Contains(result, "Search for things") {
		t.Error("expected description in JSDoc comment")
	}
	if !strings.Contains(result, "Promise<any>") {
		t.Error("expected Promise<any> return type")
	}
	// The access classification is printed once, for the classified tool
	// only; the unclassified memorizer tool gets no access line.
	if got := strings.Count(result, "  // access: "); got != 1 {
		t.Errorf("expected exactly one access line, got %d in:\n%s", got, result)
	}
	if !strings.Contains(result, "  // access: "+testAccessRead+"\n") {
		t.Errorf("expected the search tool's access line, got:\n%s", result)
	}
}

func TestSchemaToTypeScript_RequiredStringSlice(t *testing.T) {
	// Regression: buildInputSchema produces []string for the required array,
	// but schemaToTypeScript only handled []any. This caused all params to
	// appear optional in discover_tools output.
	schema := map[string]any{
		contentKeyType: jsonTypeObject,
		schemaKeyProperties: map[string]any{
			paramInQuery:   map[string]any{contentKeyType: jsonTypeString},
			testParamLimit: map[string]any{contentKeyType: jsonTypeInteger},
		},
		schemaKeyRequired: []string{paramInQuery},
	}

	got := schemaToTypeScript(schema)

	if !strings.Contains(got, "query: string") {
		t.Errorf("query should be required (no ?), got:\n%s", got)
	}
	if strings.Contains(got, "query?") {
		t.Errorf("query must not be optional, got:\n%s", got)
	}
	if !strings.Contains(got, "limit?: number") {
		t.Errorf("limit should be optional, got:\n%s", got)
	}
}

func TestSchemaToTypeScript_RequiredAnySlice(t *testing.T) {
	schema := map[string]any{
		contentKeyType: jsonTypeObject,
		schemaKeyProperties: map[string]any{
			"page":         map[string]any{contentKeyType: jsonTypeString},
			contentKeyText: map[string]any{contentKeyType: jsonTypeString},
			"minor":        map[string]any{contentKeyType: jsonTypeBoolean},
		},
		schemaKeyRequired: []any{"page", contentKeyText},
	}

	got := schemaToTypeScript(schema)

	if strings.Contains(got, "page?") {
		t.Errorf("page must not be optional, got:\n%s", got)
	}
	if strings.Contains(got, "text?") {
		t.Errorf("text must not be optional, got:\n%s", got)
	}
	if !strings.Contains(got, "minor?: boolean") {
		t.Errorf("minor should be optional, got:\n%s", got)
	}
}

// TestSchemaToTypeScript_ArrayParam pins that an array parameter, such as
// an `in: query` list declared under a bracketed name, is typed as an array
// in the Code Mode signature, so a caller passes a list, not a string.
func TestSchemaToTypeScript_ArrayParam(t *testing.T) {
	schema := map[string]any{
		contentKeyType: jsonTypeObject,
		schemaKeyProperties: map[string]any{
			"codes[]": map[string]any{contentKeyType: jsonTypeArray},
		},
	}

	got := schemaToTypeScript(schema)

	if !strings.Contains(got, "codes[]?: any[]") {
		t.Errorf("codes[] should be an optional array, got:\n%s", got)
	}
}

func TestSchemaToTypeScript_NoRequired(t *testing.T) {
	schema := map[string]any{
		contentKeyType: jsonTypeObject,
		schemaKeyProperties: map[string]any{
			testParamLimit: map[string]any{contentKeyType: jsonTypeInteger},
		},
	}

	got := schemaToTypeScript(schema)

	if !strings.Contains(got, "limit?: number") {
		t.Errorf("limit should be optional when no required field, got:\n%s", got)
	}
}

func TestSanitizeName(t *testing.T) {
	tests := []struct {
		input string
		want  string
	}{
		{"simple", "simple"},
		{"camelCase", "camelCase"},
		{"with:colon", "with_colon"},
		{"with-dash", "with_dash"},
		{"with.dot", "with_dot"},
		{"under_score", "under_score"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := sanitizeName(tt.input)
			if got != tt.want {
				t.Errorf("sanitizeName(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
