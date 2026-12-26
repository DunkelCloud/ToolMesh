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

package guidance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

const (
	testWiki    = "wiki-pages"
	testTickets = "tickets"
	testWikiMD  = testWiki + "/" + SkillFile
	testBadMD   = "bad/" + SkillFile
	// testBroken is a SKILL.md without a frontmatter.
	testBroken       = "broken"
	testInstructions = "instructions.md"
	noDescription    = "needs a description"
)

// skillText returns a SKILL.md with the name and a body.
func skillText(name, body string) string {
	return "---\nname: " + name + "\ndescription: What " + name + " is for.\n---\n\n" + body + "\n"
}

// writeFiles writes files below dir, by slash-separated path.
func writeFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, text := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// newSource returns a source in a new directory with the skills given.
func newSource(t *testing.T, instructions string, skills map[string]string) Source {
	t.Helper()
	dir := t.TempDir()
	src := Source{InstructionsPath: filepath.Join(dir, testInstructions), SkillsDir: filepath.Join(dir, "skills")}
	if instructions != "" {
		writeFiles(t, dir, map[string]string{testInstructions: instructions})
	}
	writeFiles(t, src.SkillsDir, skills)
	return src
}

func skillNames(s *Set) []string {
	names := make([]string, 0, len(s.Skills()))
	for _, skill := range s.Skills() {
		names = append(names, skill.Name())
	}
	return names
}

func TestLoad(t *testing.T) {
	src := newSource(t, byteOrderMark+"\nTasks are in the ticket system.\n\n", map[string]string{
		testWikiMD:                         skillText(testWiki, "See references/naming.md."),
		testWiki + "/references/naming.md": "Lowercase.\r\n",
		testWiki + "/.DS_Store":            "\x00",
		testWiki + "/SKILL.md~":            "an old copy",
		testWiki + "/#SKILL.md#":           "an unsaved copy",
		testTickets + "/" + SkillFile:      skillText(testTickets, "Answer politely."),
		"README.md":                        "about this directory",
	})
	set, problems := src.Look().Load(nil)
	if len(problems) != 0 {
		t.Fatalf("problems = %+v, want none", problems)
	}
	if got := set.Instructions(); got != "Tasks are in the ticket system." {
		t.Errorf("instructions = %q", got)
	}
	if got := skillNames(set); !reflect.DeepEqual(got, []string{testTickets, testWiki}) {
		t.Fatalf("skills = %v", got)
	}

	skill, ok := set.Skill("skill://wiki-pages/SKILL.md")
	if !ok || skill.Description() != "What wiki-pages is for." {
		t.Fatalf("skill = %+v, %v", skill, ok)
	}
	if len(skill.Resources) != 2 {
		t.Fatalf("resources = %+v, want SKILL.md and references/naming.md", skill.Resources)
	}
	for _, r := range skill.Resources {
		f, ok := set.File(r.URI)
		if !ok {
			t.Fatalf("%s is listed and cannot be read", r.URI)
		}
		sum := sha256.Sum256([]byte(f.Text))
		if r.Digest != "sha256:"+hex.EncodeToString(sum[:]) || r.Size != len(f.Text) || f.MIMEType != "text/markdown" {
			t.Errorf("%+v does not fit the file %+v", r, f)
		}
	}
	if f, _ := set.File("skill://wiki-pages/references/naming.md"); f.Text != "Lowercase.\r\n" {
		t.Errorf("text = %q, want the bytes of the file", f.Text)
	}

	for _, uri := range []string{
		"", testWikiMD, "skill://wiki-pages", "skill://wiki-pages/", "skill://wiki-pages/.DS_Store",
		"skill://wiki-pages/../../instructions.md", "skill://wiki-pages/references/../SKILL.md",
		"skill://WIKI-PAGES/SKILL.md", "file://" + src.InstructionsPath, src.InstructionsPath,
	} {
		if _, ok := set.File(uri); ok {
			t.Errorf("File(%q) found something", uri)
		}
	}
	if _, ok := set.Skill("skill://wiki-pages/references/naming.md"); ok {
		t.Error("a supporting file is served as a skill")
	}
}

func TestLoad_Nothing(t *testing.T) {
	for name, src := range map[string]Source{
		"no settings": {},
		"no files":    {InstructionsPath: filepath.Join(t.TempDir(), "x.md"), SkillsDir: filepath.Join(t.TempDir(), "x")},
		"empty":       newSource(t, " \n", map[string]string{"README.md": "x"}),
	} {
		set, problems := src.Look().Load(nil)
		if len(problems) != 0 || set.Instructions() != "" || len(set.Skills()) != 0 {
			t.Errorf("%s: %+v, %+v", name, set, problems)
		}
	}
	var none *Set
	if _, ok := none.File("x"); ok || none.Instructions() != "" || none.Skills() != nil {
		t.Error("a nil set has something")
	}
}

// A skill that cannot be used is left out, with the reason and the place.
func TestLoad_Refused(t *testing.T) {
	front := func(fields string) string { return "---\n" + fields + "\n---\nText\n" }
	named := "name: bad\ndescription: d"
	many := map[string]string{}
	for i := range maxFiles {
		many[fmt.Sprintf("bad/f%d.md", i)] = "x"
	}
	many[testBadMD] = front(named)

	tests := []struct {
		name  string
		files map[string]string
		want  string
		line  int
	}{
		{"script", map[string]string{testBadMD: front(named), "bad/scripts/run.py": "print()"}, "text files only", 0},
		{"no extension", map[string]string{testBadMD: front(named), "bad/LICENSE": "x"}, "text files only", 0},
		{"binary", map[string]string{testBadMD: front(named), "bad/x.txt": "a\x00b"}, "no UTF-8 text", 0},
		{"latin-1", map[string]string{testBadMD: front(named), "bad/x.txt": "\xe4"}, "no UTF-8 text", 0},
		{"large file", map[string]string{testBadMD: front(named) + strings.Repeat("x", maxFileSize)}, "more than 1000000 bytes", 0},
		{"many files", many, "more than 512 files", 0},
		{"deep", map[string]string{testBadMD: front(named), "bad/a/b/c/d/e/f/g/h/i/x.md": "x"}, "too long", 0},
		{"space in a name", map[string]string{testBadMD: front(named), "bad/a b.md": "x"}, "other characters", 0},
		{"name of the directory", map[string]string{"Bad_Name/SKILL.md": front("name: Bad_Name\ndescription: d")}, "lowercase letters", 0},
		{"reserved name", map[string]string{"anthropic-skills/SKILL.md": front("name: anthropic-skills\ndescription: d")}, "reserved", 0},
		{"another name", map[string]string{testBadMD: front("description: d\nname: good")}, `the name of the directory, as a text: name: "bad"`, 3},
		{"name is a number", map[string]string{"12/SKILL.md": front("name: 12\ndescription: d")}, `as a text: name: "12"`, 2},
		{"no description", map[string]string{testBadMD: front("name: bad")}, noDescription, 1},
		{"blank description", map[string]string{testBadMD: front("name: bad\ndescription: ' '")}, noDescription, 3},
		{"long description", map[string]string{testBadMD: front("name: bad\ndescription: " + strings.Repeat("x", maxDescription+1))}, "more than 1024 characters", 3},
		{"no frontmatter", map[string]string{testBadMD: "# Bad\n"}, "has to begin with its frontmatter", 1},
		{"end of the document", map[string]string{testBadMD: front(named + "\n...\n%: [")}, `a line "..."`, 4},
		{"open frontmatter", map[string]string{testBadMD: "---\n" + named + "\n"}, "has to begin with its frontmatter", 1},
		{"byte order mark", map[string]string{testBadMD: byteOrderMark + front(named)}, "byte order mark", 1},
		{"empty frontmatter", map[string]string{testBadMD: "---\n---\n"}, "no fields", 1},
		{"invalid YAML", map[string]string{testBadMD: front("name: bad\ndescription: a: b")}, "not valid YAML", 3},
		{"field twice", map[string]string{testBadMD: front(named + "\nname: bad")}, "not valid YAML", 4},
		{"fence in a value", map[string]string{testBadMD: front("name: bad\ndescription: a --- b")}, `"---" inside a line`, 3},
		{"large frontmatter", map[string]string{testBadMD: front(named + "\nx: " + strings.Repeat("y ", maxFrontmatter))}, "more than 32 KiB", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.files["good/SKILL.md"] = skillText("good", "x")
			set, problems := newSource(t, "", tt.files).Look().Load(nil)
			if got := skillNames(set); !reflect.DeepEqual(got, []string{"good"}) {
				t.Errorf("skills = %v, want the good one only", got)
			}
			if len(problems) != 1 || problems[0].Warning || !strings.Contains(problems[0].Text, tt.want) || problems[0].Line != tt.line {
				t.Errorf("problems = %+v, want one in line %d with %q", problems, tt.line, tt.want)
			}
		})
	}
}

// The frontmatter goes to clients as JSON, and they compare it with what
// their own parser makes of the file.
func TestParseFrontmatter_Values(t *testing.T) {
	tests := []struct {
		value string
		want  any // nil: refused
	}{
		{`text`, "text"},
		{`1.2.3`, "1.2.3"},
		{`"yes"`, "yes"},
		{`'0755'`, "0755"},
		{`"2026-01-31"`, "2026-01-31"},
		{`Research R&D & more`, "Research R&D & more"},
		{`true`, true},
		{`12`, 12.0},
		{`-1.50`, -1.5},
		{`[a, 2]`, []any{"a", 2.0}},
		{`{version: "1.0", tags: [a]}`, map[string]any{"version": "1.0", "tags": []any{"a"}}},
		{">-\n  one\n  two", "one two"},
		{"|\n  one\n  two\n", "one\ntwo\n"},
		{">\n  one\n  two", "one two\n"},
		{`"don't"`, "don't"},
		{`"don\'t"`, nil},
		{"a\tb", nil},
		{"\"a\u2028b\"", nil},
		{`[a:]`, nil},
		{`[-]`, nil},
		{`yes`, nil},
		{`Off`, nil},
		{`TRUE`, nil},
		{`~`, nil},
		{`0755`, nil},
		{`0899`, nil},
		{`0x1F`, nil},
		{`0o17`, nil},
		{`1_000`, nil},
		{`1e3`, nil},
		{`+1`, nil},
		{`.5`, nil},
		{`.inf`, nil},
		{`12:30`, nil},
		{`12345678901234567890`, nil},
		{`2026-01-31`, nil},
		{`2026-01-31T10:00:00Z`, nil},
		{`2026-02-30`, nil},
		{`2026-01-31 10:00:00 +01:00`, nil},
		{`2026-01-31 release`, "2026-01-31 release"},
		{`[a, no]`, nil},
		{`{on: a}`, nil},
		{`{1: a}`, nil},
		{`&x text`, nil},
		{`"see &x"`, nil},
		{`!!str 12`, nil},
	}
	check := func(value string, want any, eol string) {
		t.Helper()
		doc := strings.ReplaceAll("---\nname: s\ndescription: d\nx: "+value+"\n---\n", "\n", eol)
		front, line, err := parseFrontmatter([]byte(doc), "s")
		if want == nil {
			if err == nil {
				t.Errorf("%q: got %#v, want an error", doc, front["x"])
			} else if line != 4 {
				t.Errorf("%q: line = %d, want 4 (%v)", doc, line, err)
			}
			return
		}
		if err != nil {
			t.Errorf("%q: %v", doc, err)
			return
		}
		data, err := json.Marshal(front)
		if err != nil {
			t.Fatal(err)
		}
		var decoded map[string]any
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(decoded["x"], want) {
			t.Errorf("%q: got %#v, want %#v", doc, decoded["x"], want)
		}
	}
	for _, tt := range tests {
		check(tt.value, tt.want, "\n")
		check(tt.value, tt.want, "\r\n")
	}
}

func TestLoad_Warnings(t *testing.T) {
	src := newSource(t, strings.Repeat("ä", instructionsShown+1), map[string]string{
		"drafts/notes.md": "x",
		SkillFile:         skillText("x", "x"),
	})
	set, problems := src.Look().Load(nil)
	if set.Instructions() == "" {
		t.Error("long instructions are not used")
	}
	texts := make([]string, 0, len(problems))
	for _, p := range problems {
		if !p.Warning {
			t.Errorf("%+v is no warning", p)
		}
		texts = append(texts, filepath.Base(p.Path)+": "+p.Text)
	}
	all := strings.Join(texts, "\n")
	for _, want := range []string{"4097 characters", "drafts: the directory has no SKILL.md", "SKILL.md: the file is left out"} {
		if !strings.Contains(all, want) {
			t.Errorf("no warning with %q in:\n%s", want, all)
		}
	}

	writeFiles(t, filepath.Dir(src.InstructionsPath), map[string]string{testInstructions: strings.Repeat("x", maxInstructions+1)})
	if set, problems := src.Look().Load(nil); set.Instructions() != "" || len(problems) != 3 || problems[0].Warning {
		t.Errorf("instructions over the limit are used: %+v", problems)
	}
}

func TestLoad_LimitsOfAllSkills(t *testing.T) {
	t.Run("number", func(t *testing.T) {
		files := map[string]string{}
		for i := range maxSkills + 2 {
			name := fmt.Sprintf("s%03d", i)
			files[name+"/"+SkillFile] = skillText(name, "x")
		}
		set, problems := newSource(t, "", files).Look().Load(nil)
		if len(set.Skills()) != maxSkills || len(problems) != 2 || !strings.Contains(problems[0].Text, "more than 100 skills") {
			t.Errorf("%d skills, %+v", len(set.Skills()), problems)
		}
	})
	t.Run("size", func(t *testing.T) {
		files := map[string]string{"small/" + SkillFile: skillText("small", "x")}
		for _, name := range []string{"a", "b"} {
			files[name+"/"+SkillFile] = skillText(name, "x")
			for i := range 9 {
				files[fmt.Sprintf("%s/f%d.txt", name, i)] = strings.Repeat("x", maxFileSize)
			}
		}
		set, problems := newSource(t, "", files).Look().Load(nil)
		if got := skillNames(set); !reflect.DeepEqual(got, []string{"a", "small"}) || len(problems) != 1 || !strings.Contains(problems[0].Text, "16 MiB") {
			t.Errorf("skills = %v, %+v", got, problems)
		}
	})
	t.Run("list", func(t *testing.T) {
		files := map[string]string{}
		for i := range 20 {
			name := fmt.Sprintf("s%02d", i)
			files[name+"/"+SkillFile] = "---\nname: " + name + "\ndescription: d\nx: " + strings.Repeat("x", 30000) + "\n---\n"
		}
		set, problems := newSource(t, "", files).Look().Load(nil)
		if len(set.Skills()) != 17 || len(problems) != 3 || !strings.Contains(problems[0].Text, "512 KiB") {
			t.Errorf("%d skills, %+v", len(set.Skills()), problems)
		}
	})
	t.Run("a kept skill counts", func(t *testing.T) {
		// Nine of these files fit once and not twice.
		large := func(name, front string) map[string]string {
			files := map[string]string{name + "/" + SkillFile: front}
			for i := range 9 {
				files[fmt.Sprintf("%s/f%d.txt", name, i)] = strings.Repeat("x", maxFileSize)
			}
			return files
		}
		src := newSource(t, "", large("z", skillText("z", "x")))
		before, _ := src.Look().Load(nil)
		writeFiles(t, src.SkillsDir, map[string]string{"z/" + SkillFile: testBroken})
		writeFiles(t, src.SkillsDir, large("a", skillText("a", "x")))
		set, problems := src.Look().Load(before)
		if got := skillNames(set); !reflect.DeepEqual(got, []string{"a"}) {
			t.Errorf("skills = %v, want the one that fits", got)
		}
		if len(problems) != 2 || problems[0].Kept || !strings.Contains(problems[1].Text, "16 MiB") {
			t.Errorf("problems = %+v", problems)
		}
	})
}

// Only what the system refuses is tried again without a change of the files.
func TestUnread(t *testing.T) {
	for err, want := range map[error]bool{syscall.EACCES: true, syscall.ENOENT: false, errNoText: false} {
		p := unread("x", &fs.PathError{Op: "open", Path: "secret/x", Err: err})
		if p.Unread != want || p.Text != err.Error() {
			t.Errorf("%v: %+v, want Unread %v and no path in the text", err, p, want)
		}
	}
}

// A link out of the directory of the skills is refused: what it points to
// would be sent to every caller.
func TestLoad_Links(t *testing.T) {
	src := newSource(t, "", map[string]string{
		"file-link/" + SkillFile: skillText("file-link", "x"),
		"dir-link/" + SkillFile:  skillText("dir-link", "x"),
		"dir-link/real/x.md":     "x",
		"inside/" + SkillFile:    skillText("inside", "x"),
		"..data/shared.md":       "shared",
		"dangling/x.md":          "x",
	})
	outside := filepath.Join(filepath.Dir(src.SkillsDir), "secret.md")
	writeFiles(t, filepath.Dir(src.SkillsDir), map[string]string{"secret.md": "secret", "other/SKILL.md": skillText("other", "x")})
	for link, target := range map[string]string{
		"file-link/x.md":  outside,
		"dir-link/linked": filepath.Join("real"),
		"inside/x.md":     filepath.Join("..", "..data", "shared.md"),
		"other":           filepath.Join("..", "other"),

		"dangling/" + SkillFile: "nowhere.md",
	} {
		if err := os.Symlink(target, filepath.Join(src.SkillsDir, filepath.FromSlash(link))); err != nil {
			t.Skipf("symbolic links are not available: %v", err)
		}
	}
	set, problems := src.Look().Load(nil)
	if got := skillNames(set); !reflect.DeepEqual(got, []string{"inside"}) {
		t.Errorf("skills = %v, want the one with a link inside only (%+v)", got, problems)
	}
	if len(problems) != 4 {
		t.Errorf("problems = %+v, want four", problems)
	}
	for _, p := range problems {
		if p.Warning || p.Unread {
			t.Errorf("%+v, want an error that stays until the files change", p)
		}
	}
	if f, ok := set.File("skill://inside/x.md"); !ok || f.Text != "shared" {
		t.Errorf("file = %+v, %v", f, ok)
	}
}

func TestFingerprint(t *testing.T) {
	src := newSource(t, "one", map[string]string{testWikiMD: skillText(testWiki, "x")})
	last := src.Look().Fingerprint()
	if again := src.Look().Fingerprint(); again != last {
		t.Fatal("the fingerprint changes without a change")
	}
	later := time.Now().Add(time.Hour)
	for _, step := range []struct {
		name string
		do   func() error
	}{
		{"new file", func() error {
			writeFiles(t, src.SkillsDir, map[string]string{testWiki + "/a.md": "a"})
			return nil
		}},
		{"same size, other time", func() error {
			return os.Chtimes(filepath.Join(src.SkillsDir, testWiki, "a.md"), later, later)
		}},
		{"instructions", func() error {
			writeFiles(t, filepath.Dir(src.InstructionsPath), map[string]string{testInstructions: "three"})
			return nil
		}},
		{"file with a bad name", func() error {
			writeFiles(t, src.SkillsDir, map[string]string{testWiki + "/run.py": "a"})
			return nil
		}},
		{"the first of two files with a bad name gone", func() error {
			writeFiles(t, src.SkillsDir, map[string]string{testWiki + "/run.sh": "a"})
			last = src.Look().Fingerprint()
			return os.Remove(filepath.Join(src.SkillsDir, testWiki, "run.py"))
		}},
		{"skill removed", func() error { return os.RemoveAll(filepath.Join(src.SkillsDir, testWiki)) }},
		{"instructions removed", func() error { return os.Remove(src.InstructionsPath) }},
	} {
		if err := step.do(); err != nil {
			t.Fatal(err)
		}
		next := src.Look().Fingerprint()
		if next == last {
			t.Errorf("%s: the fingerprint stays", step.name)
		}
		last = next
	}
}

// A text that breaks stays as it is in the set in force, one whose file was
// removed does not.
func TestLoad_KeepsWhatIsInForce(t *testing.T) {
	src := newSource(t, "one", map[string]string{
		testWikiMD:                    skillText(testWiki, "x"),
		testTickets + "/" + SkillFile: skillText(testTickets, "x"),
		"gone/" + SkillFile:           skillText("gone", "x"),
	})
	before, _ := src.Look().Load(nil)
	if c := (*Set)(nil).Diff(before); !c.Instructions || len(c.Added) != 3 {
		t.Errorf("diff with nothing = %+v", c)
	}
	if c := before.Diff(before); !c.None() {
		t.Errorf("diff with itself = %+v", c)
	}

	if err := os.RemoveAll(filepath.Join(src.SkillsDir, "gone")); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, src.SkillsDir, map[string]string{
		testWikiMD:                    testBroken,
		testTickets + "/" + SkillFile: skillText(testTickets, "changed"),
		"new/" + SkillFile:            skillText("new", "x"),
		"new-broken/" + SkillFile:     testBroken,
	})
	writeFiles(t, filepath.Dir(src.InstructionsPath), map[string]string{testInstructions: "\xff"})
	next, problems := src.Look().Load(before)
	if got := skillNames(next); !reflect.DeepEqual(got, []string{"new", testTickets, testWiki}) {
		t.Errorf("skills = %v", got)
	}
	want := Changes{Added: []string{"new"}, Removed: []string{"gone"}, Changed: []string{testTickets}}
	if c := before.Diff(next); !reflect.DeepEqual(c, want) {
		t.Errorf("diff = %+v, want %+v", c, want)
	}
	if f, ok := next.File("skill://" + testWikiMD); !ok || !strings.HasPrefix(f.Text, "---") {
		t.Errorf("the broken skill is not the one from before: %+v", f)
	}
	kept := map[string]bool{}
	for _, p := range problems {
		kept[filepath.Base(filepath.Dir(p.Path))] = p.Kept
	}
	if len(problems) != 3 || !kept[testWiki] || kept["new-broken"] || !kept[filepath.Base(filepath.Dir(src.InstructionsPath))] {
		t.Errorf("problems = %+v", problems)
	}

	// Something else in the place of the directory keeps all of them.
	if err := os.RemoveAll(src.SkillsDir); err != nil {
		t.Fatal(err)
	}
	writeFiles(t, filepath.Dir(src.SkillsDir), map[string]string{"skills": "a file"})
	if next, problems := src.Look().Load(before); len(next.Skills()) != 3 || len(problems) != 2 || !problems[1].Kept {
		t.Errorf("skills = %v, problems = %+v", skillNames(next), problems)
	}
}
