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

package unit

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
)

// TestMCPSubBackend_ResolvesBlobHandles pins that a tm-blob handle does not
// reach an MCP server as text, which it could not read: the call is resolved
// here, and fails here when the file is gone. The adapter is not reached.
func TestMCPSubBackend_ResolvesBlobHandles(t *testing.T) {
	store, err := blob.NewStore(t.TempDir(), "http://broker.local", slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	s := &mcpSubBackend{subName: "notes", blobs: store}
	res, err := s.Execute(t.Context(), "add", map[string]any{"text": blob.Handle("0011") + "#base64"})
	if err != nil || !res.IsError || !strings.Contains(fmt.Sprint(res.Content), "not found or expired") {
		t.Errorf("result = %+v, %v, want the refusal of the handle", res, err)
	}
}
