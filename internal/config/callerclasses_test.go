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

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCallerClasses_Resolve(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "caller-classes.yaml")
	content := `classes:
  trusted:
    - claude-code
    - claude-desktop
    - local-llm
  standard:
    - partner-*
`
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}

	cc, err := LoadCallerClasses(path)
	if err != nil {
		t.Fatalf("LoadCallerClasses: %v", err)
	}
	if cc == nil {
		t.Fatal("expected non-nil CallerClasses")
	}

	tests := []struct {
		callerID string
		want     string
	}{
		{"claude-code", testCallerTrusted},
		{"claude-desktop", testCallerTrusted},
		{"local-llm", testCallerTrusted},
		{"partner-acme", testCallerStandard},
		{"partner-xyz", testCallerStandard},
		{"unknown-bot", CallerClassUntrusted},
		{"", CallerClassUntrusted},
		{"random", CallerClassUntrusted},
	}

	for _, tt := range tests {
		t.Run(tt.callerID, func(t *testing.T) {
			got := cc.Resolve(tt.callerID)
			if got != tt.want {
				t.Errorf("Resolve(%q) = %q, want %q", tt.callerID, got, tt.want)
			}
		})
	}
}

func TestCallerClasses_NilResolve(t *testing.T) {
	var cc *CallerClasses
	if got := cc.Resolve("anything"); got != CallerClassUntrusted {
		t.Errorf("nil Resolve = %q, want untrusted", got)
	}
}

func TestCallerClasses_NonExistentFile(t *testing.T) {
	cc, err := LoadCallerClasses("/nonexistent/path.yaml")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cc != nil {
		t.Error("expected nil for nonexistent file")
	}
}

// TestCallerClasses_Overlap pins that a caller that patterns of two classes
// match has one class, by the most exact pattern, and that a file that leaves
// the class open is refused.
func TestCallerClasses_Overlap(t *testing.T) {
	load := func(content string) (*CallerClasses, error) {
		path := filepath.Join(t.TempDir(), "caller-classes.yaml")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadCallerClasses(path)
	}
	cc, err := load("classes: {trusted: ['ci-*', 'ci-external-7'], restricted: ['ci-external-*', 'ci-external-*'], standard: ['*']}")
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"ci-1": testCallerTrusted, "ci-external-1": "restricted", "ci-external-7": testCallerTrusted, "ci-external-": "restricted", "x": testCallerStandard} {
		for range 50 {
			if got := cc.Resolve(id); got != want {
				t.Fatalf("Resolve(%q) = %q, want %q", id, got, want)
			}
		}
	}
	if _, err := load("classes: {trusted: ['ci-*'], restricted: ['ci-*']}"); err == nil || !strings.Contains(err.Error(), `"ci-*" is listed under two classes, restricted and trusted`) {
		t.Errorf("a pattern under two classes: err = %v", err)
	}
}
