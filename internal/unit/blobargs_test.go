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

package unit_test

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/blob"
	"github.com/DunkelCloud/ToolMesh/internal/credentials"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/unit"
)

// TestUnit_BlobArgsShownBeforeGate pins that the value a tm-blob handle in
// the arguments of a unit tool stands for is there before the pre-execution
// gate runs, since the calls the unit's script makes pass no gate of their
// own. A bare handle, which a file_url parameter takes, stays.
func TestUnit_BlobArgsShownBeforeGate(t *testing.T) {
	var gotBody string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody = string(b)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(server.Close)

	dir := t.TempDir()
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("notes.dadl", `spec: "https://dadl.ai/spec/dadl-spec-v0.1.md"
backend:
  name: notesapi
  type: rest
  base_url: "http://placeholder.invalid"
  tools:
    add_note:
      method: POST
      path: /notes
      params:
        text: { type: string, in: body }
`)
	write("unit.yaml", "unit: notes\nimplementation: ./notes.js\nbackends:\n  - name: notesapi\n    transport: rest\n"+
		"    dadl: ./notes.dadl\n    url: \""+server.URL+"\"\n    allow_private_url: true\n")
	write("notes.js", `function describe() { return { tools: [{ name: "add", params: { text: { type: "string" } } }] }; }
async function add(args) { return await api.notesapi.add_note({ text: args.text.trim() }); }
`)
	logger := slog.New(slog.DiscardHandler)
	store, err := blob.NewStore(t.TempDir(), "http://broker.local", logger)
	if err != nil {
		t.Fatal(err)
	}
	res, err := unit.LoadUnit(t.Context(), dir, "", credentials.NewEmbeddedStore(), dadl.NewCredentialOwners(unit.EntryNames(dir)...), store, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Adapter.Close()

	// "main" is the base64 text of these three bytes.
	id, _, err := store.Put(strings.NewReader("\x99\xa8\xa7"), "application/octet-stream", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	args := map[string]any{"text": blob.Handle(id) + "#base64", "file": blob.Handle(id)}
	seen, err := res.Backend.ValidateToolParams(t.Context(), "add", args)
	if err != nil {
		t.Fatal(err)
	}
	if seen["text"] != "main" || seen["file"] != blob.Handle(id) {
		t.Errorf("arguments before the gate = %v, want the value and the bare handle", seen)
	}
	if _, err := res.Backend.Execute(t.Context(), "add", seen); err != nil {
		t.Fatal(err)
	}
	if gotBody != `{"text":"main"}` {
		t.Errorf("the API got %q", gotBody)
	}

	// A handle that the script makes from a part of a text was not seen as
	// one before the gate, and is not taken.
	gotBody = ""
	time.Sleep(20 * time.Millisecond) // the clock of Windows is coarse
	hidden, err := res.Backend.Execute(t.Context(), "add", map[string]any{"text": " " + blob.Handle(id) + "#base64"})
	if err != nil {
		t.Fatal(err)
	}
	if text := fmt.Sprint(hidden.Content); !strings.Contains(text, "not among the arguments") {
		t.Errorf("a handle within a text: result = %s, want a refusal", text)
	}
	if gotBody != "" {
		t.Errorf("the API got %q", gotBody)
	}
}
