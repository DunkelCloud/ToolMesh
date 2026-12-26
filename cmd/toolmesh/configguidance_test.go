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
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const fileInstructions = "instructions.md"

func TestCheck_Guidance(t *testing.T) {
	d := newCheckInstallation(t)
	t.Setenv("TOOLMESH_INSTRUCTIONS_FILE", filepath.Join(d.dir, fileInstructions))
	t.Setenv("TOOLMESH_SKILLS_DIR", filepath.Join(d.dir, "skills"))
	rep, code := check(t)
	checkFindings(t, d, rep, []want{
		{severityWarning, fileInstructions, 0, codeFileMissing, "TOOLMESH_INSTRUCTIONS_FILE names it"},
		{severityWarning, "skills", 0, codeFileMissing, "TOOLMESH_SKILLS_DIR names it"},
	})
	if code != checkOK {
		t.Errorf("exit code %d, want %d", code, checkOK)
	}

	// The example of the repository is right.
	example, err := os.ReadFile(filepath.Join("..", "..", "config", "instructions.md.example"))
	if err != nil {
		t.Fatal(err)
	}
	d.write(t, fileInstructions, string(example))
	d.write(t, guideSkillB, guideTextB)
	rep, _ = check(t)
	checkFindings(t, d, rep, nil)
	for _, name := range []string{fileInstructions, guideSkillB} {
		if !slices.Contains(rep.Files, filepath.Join(d.dir, filepath.FromSlash(name))) {
			t.Errorf("%s is not among the files read: %q", name, rep.Files)
		}
	}

	d.write(t, fileInstructions, "\xff")
	d.write(t, guideSkillA, "---\nname: a\ndescription: yes\n---\n")
	d.write(t, "skills/notes/x.md", "x")
	rep, code = check(t)
	checkFindings(t, d, rep, []want{
		{severityError, fileInstructions, 0, codeEntryInvalid, "no UTF-8 text"},
		{severityError, guideSkillA, 3, codeEntryInvalid, "put it in quotes"},
		{severityWarning, "skills/notes", 0, codeEntryDoubtful, "has no SKILL.md"},
	})
	if code != checkFailed {
		t.Errorf("exit code %d, want %d", code, checkFailed)
	}
}

// What the YAML parser quotes of a skill is hidden as in the other files.
func TestCheck_GuidanceHidesWhatItQuotes(t *testing.T) {
	const pasted, configured = "tok_8sK2xq7V", "correct-horse"
	d := newCheckInstallation(t)
	t.Setenv("CREDENTIAL_NOTES", configured)
	t.Setenv("TOOLMESH_SKILLS_DIR", filepath.Join(d.dir, "skills"))
	for _, tc := range []struct{ name, frontmatter, want string }{
		{"anchor", "name: a\ndescription: *" + pasted, "unknown anchor '(hidden)' referenced"},
		{"duplicate key", "name: a\n" + pasted + ": 1\n" + pasted + ": 2", `mapping key "(hidden)" already defined`},
		{"credential", "name: a\ndescription: *" + configured, "unknown anchor '(hidden)' referenced"},
		{"name", "name: a\ndescription: *notes_page", "unknown anchor 'notes_page' referenced"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d.write(t, guideSkillA, "---\n"+tc.frontmatter+"\n---\n")
			rep, _ := check(t)
			if len(rep.Findings) != 1 || !strings.Contains(rep.Findings[0].Message, tc.want) {
				t.Errorf("findings %+v, want one with %q", rep.Findings, tc.want)
			}
		})
	}
}
