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
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
)

func TestResultValue(t *testing.T) {
	// Nil result → undefined.
	if v := resultValue(nil); v != nil {
		t.Errorf("nil: got %v", v)
	}

	// Empty content → undefined.
	if v := resultValue(&backend.ToolResult{}); v != nil {
		t.Errorf("empty: got %v", v)
	}

	// JSON text → parsed object.
	r := &backend.ToolResult{
		Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: `{"x": 1}`}},
	}
	m, ok := resultValue(r).(map[string]any)
	if !ok || m["x"] != float64(1) {
		t.Errorf("parsed: got %T %v", resultValue(r), resultValue(r))
	}

	// Non-JSON text → raw string.
	r2 := &backend.ToolResult{
		Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: "plain text"}},
	}
	if v := resultValue(r2); v != "plain text" {
		t.Errorf("non-json: got %v", v)
	}

	// Non-text content type → the raw result, under the names of its
	// fields.
	r3 := &backend.ToolResult{
		Content: []any{map[string]any{contentKeyType: "image", "data": "abc"}},
	}
	raw, ok := resultValue(r3).(map[string]any)
	if !ok {
		t.Fatalf("image-only content: got %T", resultValue(r3))
	}
	content, _ := raw["Content"].([]any)
	if len(content) != 1 || content[0].(map[string]any)["data"] != "abc" {
		t.Errorf("image-only content: Content = %v, want [{data: abc ...}]", raw["Content"])
	}
}
