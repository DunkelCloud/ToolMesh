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
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
)

// The hints of config.AccessHintsAdditive as tools/list carries them.
const anHintsAdds = `{"readOnlyHint":false,"destructiveHint":false}`

// newClassHandler returns a handler whose backend promotes the tool
// anToolLookup with the given access class and server hints.
func newClassHandler(t *testing.T, access string, upstream *backend.ToolAnnotations, logger *slog.Logger) *Handler {
	t.Helper()
	mb := &promotingBackend{promoted: []backend.Promotion{{
		Descriptor: backend.ToolDescriptor{
			Name:        anToolLookup,
			InputSchema: map[string]any{contentKeyType: jsonTypeObject},
			Access:      access,
			Annotations: upstream,
		},
		Canonical: anBackend + "_" + anToolLookup,
	}}}
	return NewHandler(nil, mb, nil, "", nil, logger, false)
}

// listedHints returns the hints tools/list gives anToolLookup, "" for none.
func listedHints(t *testing.T, h *Handler) string {
	t.Helper()
	tools, err := h.BuildToolList(context.Background())
	if err != nil {
		t.Fatalf("BuildToolList: %v", err)
	}
	for _, d := range tools {
		if d.Name == anToolLookup {
			return hintsJSON(t, d.Annotations)
		}
	}
	t.Fatalf("%s is not listed", anToolLookup)
	return ""
}

// The hints an operator sets for an access class replace the default ones
// of the class, for that class only.
func TestBuildToolList_AccessAnnotationsOverride(t *testing.T) {
	tests := []struct {
		name      string
		overrides map[string]string
		access    string
		upstream  *backend.ToolAnnotations
		want      string
	}{
		{name: "no overrides keep the defaults", access: accessClassWrite, want: anHintsWrite},
		{name: "write as dangerous", overrides: map[string]string{accessClassWrite: config.AccessHintsDangerous}, access: accessClassWrite, want: anHintsDestroys},
		{name: "write as additive", overrides: map[string]string{accessClassWrite: config.AccessHintsAdditive}, access: accessClassWrite, want: anHintsAdds},
		{name: "write as admin", overrides: map[string]string{accessClassWrite: config.AccessHintsAdmin}, access: accessClassWrite, want: anHintsDestroys},
		{name: "a class of the DADL's own gets hints", overrides: map[string]string{anClassOwn: config.AccessHintsWrite}, access: anClassOwn, want: anHintsWrite},
		{name: "a class of the DADL's own as read", overrides: map[string]string{anClassOwn: config.AccessHintsRead}, access: anClassOwn, want: anHintsRead},
		{name: "read without hints", overrides: map[string]string{accessClassRead: config.AccessHintsNone}, access: accessClassRead},
		{name: "another class keeps its defaults", overrides: map[string]string{accessClassWrite: config.AccessHintsDangerous}, access: accessClassRead, want: anHintsRead},
		// Classes are matched as written.
		{name: "a class in other case is another class", overrides: map[string]string{"Write": config.AccessHintsRead}, access: accessClassWrite, want: anHintsWrite},
		// A class still wins over server hints, also where it states none.
		{
			name:      "none keeps server hints out",
			overrides: map[string]string{anClassOwn: config.AccessHintsNone},
			access:    anClassOwn,
			upstream:  &backend.ToolAnnotations{ReadOnlyHint: new(true)},
		},
		{
			name:      "an override replaces server hints",
			overrides: map[string]string{anClassOwn: config.AccessHintsDangerous},
			access:    anClassOwn,
			upstream:  &backend.ToolAnnotations{ReadOnlyHint: new(true)},
			want:      anHintsDestroys,
		},
		// A tool without a class is not touched by any override.
		{
			name:      "unclassified keeps trusted server hints",
			overrides: map[string]string{accessClassRead: config.AccessHintsNone, accessClassWrite: config.AccessHintsDangerous},
			upstream:  &backend.ToolAnnotations{ReadOnlyHint: new(true)},
			want:      anHintsRead,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newClassHandler(t, tt.access, tt.upstream, newQuietMCPLogger())
			if err := h.SetAccessAnnotations(tt.overrides); err != nil {
				t.Fatalf("SetAccessAnnotations: %v", err)
			}
			if got := listedHints(t, h); got != tt.want {
				t.Errorf("annotations %q, want %q", got, tt.want)
			}
		})
	}
}

// Every value config accepts stands for hints here, so a value config lets
// through never leaves a class without the hints the operator chose.
func TestHintsAnnotations_KnowsEveryConfigValue(t *testing.T) {
	for _, v := range config.AccessHintsValues() {
		if _, ok := hintsAnnotations(v); !ok {
			t.Errorf("config accepts %q, but it stands for no hints", v)
		}
	}
	if _, ok := hintsAnnotations("readonly"); ok {
		t.Error("an unknown value stands for hints")
	}
}

// An unknown value is refused, and the defaults stay in force.
func TestSetAccessAnnotations_RejectsUnknownHints(t *testing.T) {
	h := newClassHandler(t, accessClassWrite, nil, newQuietMCPLogger())
	err := h.SetAccessAnnotations(map[string]string{accessClassWrite: "readonly", anClassOwn: config.AccessHintsRead})
	if err == nil {
		t.Fatal("an unknown hints value was accepted")
	}
	if got := listedHints(t, h); got != anHintsWrite {
		t.Errorf("after the refused call: annotations %q, want the default %q", got, anHintsWrite)
	}
}

// The handler keeps its own copy: a later change to the caller's map does
// not reach tools/list.
func TestSetAccessAnnotations_CopiesTheMap(t *testing.T) {
	h := newClassHandler(t, accessClassWrite, nil, newQuietMCPLogger())
	overrides := map[string]string{accessClassWrite: config.AccessHintsDangerous}
	if err := h.SetAccessAnnotations(overrides); err != nil {
		t.Fatalf("SetAccessAnnotations: %v", err)
	}
	overrides[accessClassWrite] = config.AccessHintsRead
	if got := listedHints(t, h); got != anHintsDestroys {
		t.Errorf("annotations %q, want %q", got, anHintsDestroys)
	}
}

// The log names the promoted tools an entry marks read-only or only
// adding, so the operator sees what a class name covers across backends.
func TestSetAccessAnnotations_LogsTheToolsItRelaxes(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	object := map[string]any{contentKeyType: jsonTypeObject}
	mb := &promotingBackend{promoted: []backend.Promotion{
		{Descriptor: backend.ToolDescriptor{Name: anToolLookup, InputSchema: object, Access: anClassOwn}, Canonical: anBackend + "_" + anToolLookup},
		{Descriptor: backend.ToolDescriptor{Name: anToolPlain, InputSchema: object, Access: accessClassWrite}, Canonical: anBackend + "_" + anToolPlain},
		{Descriptor: backend.ToolDescriptor{Name: "remove", InputSchema: object, Access: accessClassDangerous}, Canonical: anBackend + "_remove"},
	}}
	h := NewHandler(nil, mb, nil, "", nil, logger, false)
	if err := h.SetAccessAnnotations(map[string]string{
		anClassOwn:           config.AccessHintsRead,
		accessClassWrite:     config.AccessHintsAdditive,
		accessClassDangerous: config.AccessHintsWrite,
	}); err != nil {
		t.Fatalf("SetAccessAnnotations: %v", err)
	}
	logs := buf.String()
	for _, want := range []string{
		"read-only; a client may call them without asking its user\" class=billing tools=[notes_find_note]",
		"only adding, never deleting or overwriting\" class=write tools=[notes_plain]",
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("the log lacks %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, "notes_remove") {
		t.Errorf("a tool whose hints are not relaxed is named:\n%s", logs)
	}
}

// A class no promoted tool carries, most often a misspelled one, is named
// in the log; a class that is carried is not.
func TestSetAccessAnnotations_WarnsForClassWithoutTools(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, nil))
	h := newClassHandler(t, accessClassWrite, nil, logger)
	if err := h.SetAccessAnnotations(map[string]string{
		accessClassWrite: config.AccessHintsDangerous,
		"wrte":           config.AccessHintsDangerous,
	}); err != nil {
		t.Fatalf("SetAccessAnnotations: %v", err)
	}
	logs := buf.String()
	if !strings.Contains(logs, "class=wrte") {
		t.Errorf("no warning for the class without tools:\n%s", logs)
	}
	if strings.Contains(logs, "class=write") {
		t.Errorf("a warning for a class that a promoted tool carries:\n%s", logs)
	}
}
