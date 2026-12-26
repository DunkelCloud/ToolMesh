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

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/guidance"
)

// fakeGuidanceHolder holds the texts in force, as the MCP server does.
type fakeGuidanceHolder struct {
	set  *guidance.Set
	sets int
	// asked, when set, runs when the texts in force are asked for, which the
	// reloader does between looking at the files and reading them.
	asked func()
}

func (h *fakeGuidanceHolder) Guidance() *guidance.Set {
	if h.asked != nil {
		h.asked()
	}
	return h.set
}
func (h *fakeGuidanceHolder) SetGuidance(set *guidance.Set) {
	h.set = set
	h.sets++
}

// guidanceFixture is an installation with its reloader and what it logged.
type guidanceFixture struct {
	dir    string
	holder *fakeGuidanceHolder
	log    bytes.Buffer
	*guidanceReloader
}

func newGuidanceFixture(t *testing.T, files map[string]string) *guidanceFixture {
	t.Helper()
	f := &guidanceFixture{dir: t.TempDir(), holder: &fakeGuidanceHolder{}}
	for name, text := range files {
		f.write(t, name, text)
	}
	f.guidanceReloader = startGuidance(guidance.Source{
		InstructionsPath: filepath.Join(f.dir, "instructions.md"), SkillsDir: filepath.Join(f.dir, "skills"),
	}, f.holder, captureLogger(&f.log))
	return f
}

func (f *guidanceFixture) write(t *testing.T, name, text string) {
	t.Helper()
	path := filepath.Join(f.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// skillNames returns the names of the skills in force.
func (f *guidanceFixture) skillNames() string {
	names := make([]string, 0, len(f.holder.set.Skills()))
	for _, skill := range f.holder.set.Skills() {
		names = append(names, skill.Name())
	}
	return strings.Join(names, " ")
}

const (
	guideSkillA  = "skills/a/SKILL.md"
	guideTextA   = "---\nname: a\ndescription: For a.\n---\nText\n"
	guideSkillB  = "skills/b/SKILL.md"
	guideTextOne = "One."
	guideTextB   = "---\nname: b\ndescription: For b.\n---\nText\n"
)

func TestGuidanceReload(t *testing.T) {
	f := newGuidanceFixture(t, map[string]string{"instructions.md": guideTextOne, guideSkillA: guideTextA})
	if f.holder.set.Instructions() != guideTextOne || f.skillNames() != "a" {
		t.Fatalf("at the start: %q, skills %q", f.holder.set.Instructions(), f.skillNames())
	}
	f.poll()
	f.poll()
	if f.holder.sets != 1 {
		t.Errorf("set %d times without a change", f.holder.sets)
	}

	// A change is taken when two looks agree on it.
	f.write(t, "instructions.md", "Two and more.")
	f.write(t, guideSkillB, guideTextB)
	f.poll()
	if f.holder.set.Instructions() != guideTextOne {
		t.Error("a change is in force after a single look")
	}
	f.write(t, "instructions.md", "Two and more than that.")
	f.poll()
	if f.holder.set.Instructions() != guideTextOne {
		t.Error("a file that is still being written is in force")
	}
	f.poll()
	if got := f.holder.set.Instructions(); got != "Two and more than that." || f.skillNames() != "a b" {
		t.Errorf("after the change: %q, skills %q", got, f.skillNames())
	}

	// A skill that breaks stays as it was, and the log says so once.
	f.log.Reset()
	f.write(t, guideSkillA, "broken")
	for range 4 {
		f.poll()
	}
	if f.skillNames() != "a b" {
		t.Errorf("skills = %q, want the broken one as it was", f.skillNames())
	}
	if got := strings.Count(f.log.String(), "cannot be used; the version loaded before stays in force"); got != 1 || !strings.Contains(f.log.String(), "level=ERROR") {
		t.Errorf("logged %d times:\n%s", got, f.log.String())
	}

	// What is removed is gone.
	if err := os.Remove(filepath.Join(f.dir, "instructions.md")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(filepath.Join(f.dir, "skills")); err != nil {
		t.Fatal(err)
	}
	f.poll()
	f.poll()
	if f.holder.set.Instructions() != "" || f.skillNames() != "" {
		t.Errorf("after the removal: %q, skills %q", f.holder.set.Instructions(), f.skillNames())
	}
}

// ToolMesh starts with a broken skill and without any of the files.
func TestGuidanceStart(t *testing.T) {
	f := newGuidanceFixture(t, map[string]string{guideSkillA: "broken", guideSkillB: guideTextB})
	if f.skillNames() != "b" || !strings.Contains(f.log.String(), "SKILL.md") || strings.Contains(f.log.String(), "stays in force") {
		t.Errorf("skills = %q, log:\n%s", f.skillNames(), f.log.String())
	}
	none := newGuidanceFixture(t, nil)
	if none.holder.sets != 0 || none.log.Len() != 0 {
		t.Errorf("without files: set %d times, log:\n%s", none.holder.sets, none.log.String())
	}
}

// A file that is written while the reloader reads it is not taken.
func TestGuidanceReload_ChangedWhileRead(t *testing.T) {
	f := newGuidanceFixture(t, map[string]string{"instructions.md": guideTextOne})
	f.write(t, "instructions.md", "Two and more.")
	f.poll()
	f.holder.asked = func() {
		f.holder.asked = nil
		f.write(t, "instructions.md", "")
	}
	f.poll()
	if got := f.holder.set.Instructions(); got != guideTextOne {
		t.Errorf("instructions = %q, want those from before", got)
	}
}

// A file the system does not let ToolMesh read is tried again: what is
// changed about it, such as its owner, does not have to show in the look.
func TestGuidanceReload_TriesUnreadAgain(t *testing.T) {
	f := newGuidanceFixture(t, map[string]string{guideSkillA: guideTextA})
	f.problems = []guidance.Problem{{Path: "x", Unread: true}}
	f.holder.set = nil
	f.poll()
	if f.holder.set == nil {
		t.Fatal("not loaded again")
	}
	f.holder.set = nil
	f.poll()
	if f.holder.set != nil {
		t.Error("loaded again although nothing is unread any more")
	}

	// Trying again does not fill the log.
	f.log.Reset()
	for range 3 {
		f.apply(f.holder.set, []guidance.Problem{{Path: "x", Text: "permission denied", Unread: true}}, "same")
	}
	if got := strings.Count(f.log.String(), "permission denied"); got != 1 {
		t.Errorf("logged %d times:\n%s", got, f.log.String())
	}
}
