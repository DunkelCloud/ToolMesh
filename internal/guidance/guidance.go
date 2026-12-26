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

// Package guidance loads the texts an operator gives the models that use a
// ToolMesh: the instructions a client reads when it connects, and skills,
// longer texts it loads when a task calls for one (SEP-2640, "Skills over
// MCP").
//
// Everything is read into memory at once. A request is answered from there
// and never reaches the file system, so no request can name a file that is
// not one of these texts.
package guidance

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	// SkillFile is the file every skill has. Its frontmatter says what the
	// skill is for, the rest is the skill.
	SkillFile = "SKILL.md"

	// uriScheme opens the address of every file of a skill.
	uriScheme = "skill://"

	// reservedName is a name clients keep for themselves. Claude can hide
	// all skills of a server that has one of this name.
	reservedName = "anthropic-skills"
)

// Limits. Those of a skill and of the list are what the specification lets a
// server expect of every client and what Claude accepts of one server; the
// others bound what ToolMesh keeps in memory and sends in one answer.
const (
	// instructionsShown is how much of the instructions Claude Code shows a
	// model, in characters. It cuts off the rest.
	instructionsShown = 4096
	maxInstructions   = 32 << 10

	maxSkills      = 100
	maxFiles       = 512
	maxFileSize    = 1_000_000
	maxTotalSize   = 16 << 20
	maxListSize    = 512 << 10
	maxFrontmatter = 32 << 10
	maxDescription = 1024
	maxNameLen     = 64
	maxPathLen     = 400
	maxPathDepth   = 10

	// maxEntries bounds how many entries of one directory are looked at.
	maxEntries = 2000
)

// mimeTypes are the files a skill can have, by extension: texts only.
// Scripts are left out on purpose. A client that got one could run it on the
// machine of the user.
var mimeTypes = map[string]string{
	".md":   "text/markdown",
	".txt":  "text/plain",
	".csv":  "text/csv",
	".json": "application/json",
	".yaml": "application/yaml",
	".yml":  "application/yaml",
}

var (
	skillName = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)
	fileName  = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
)

// Source names where the texts are.
type Source struct {
	// InstructionsPath is the file with the instructions.
	InstructionsPath string
	// SkillsDir holds one directory per skill, named like the skill.
	SkillsDir string
}

// Skill describes one skill, in the form skills/list and skills/get return
// it.
type Skill struct {
	URI string `json:"uri"`
	// Frontmatter is the frontmatter of SKILL.md. Clients compare it with
	// the file and do not load a skill where the two differ.
	Frontmatter map[string]any `json:"frontmatter"`
	// Resources are all files of the skill.
	Resources []Resource `json:"resources"`

	name  string
	files []File
}

// Name returns the name of the skill.
func (s *Skill) Name() string { return s.name }

// Description returns what SKILL.md says the skill is for.
func (s *Skill) Description() string {
	text, _ := s.Frontmatter[keyDescription].(string)
	return text
}

// Resource is one file of a skill with what a client checks it by.
type Resource struct {
	URI    string `json:"uri"`
	Digest string `json:"digest"`
	Size   int    `json:"size"`
}

// File is the content of one file of a skill.
type File struct {
	URI      string
	MIMEType string
	Text     string
}

// Set is what was loaded. It does not change; a reload makes a new one.
type Set struct {
	instructions string
	skills       []*Skill
	files        map[string]File
}

func newSet(instructions string, skills []*Skill) *Set {
	s := &Set{instructions: instructions, skills: skills, files: map[string]File{}}
	for _, skill := range skills {
		for _, f := range skill.files {
			s.files[f.URI] = f
		}
	}
	return s
}

// Instructions returns the instructions, empty when there are none. A nil
// Set has none.
func (s *Set) Instructions() string {
	if s == nil {
		return ""
	}
	return s.instructions
}

// Skills returns the skills, ordered by name. A nil Set has none.
func (s *Set) Skills() []*Skill {
	if s == nil {
		return nil
	}
	return s.skills
}

// Skill returns the skill whose SKILL.md has the address uri.
func (s *Set) Skill(uri string) (*Skill, bool) {
	for _, skill := range s.Skills() {
		if skill.URI == uri {
			return skill, true
		}
	}
	return nil, false
}

// named returns the skill with the name, nil without one.
func (s *Set) named(name string) *Skill {
	skill, _ := s.Skill(uriScheme + name + "/" + SkillFile)
	return skill
}

// File returns the file with the address uri.
func (s *Set) File(uri string) (File, bool) {
	if s == nil {
		return File{}, false
	}
	f, ok := s.files[uri]
	return f, ok
}

// Changes says how two sets differ, with the names of the skills.
type Changes struct {
	Instructions            bool
	Added, Removed, Changed []string
}

// None reports whether the two sets are the same.
func (c Changes) None() bool {
	return !c.Instructions && len(c.Added)+len(c.Removed)+len(c.Changed) == 0
}

// Diff returns how next differs from s.
func (s *Set) Diff(next *Set) Changes {
	c := Changes{Instructions: s.Instructions() != next.Instructions()}
	before := map[string]*Skill{}
	for _, skill := range s.Skills() {
		before[skill.name] = skill
	}
	for _, skill := range next.Skills() {
		old, ok := before[skill.name]
		delete(before, skill.name)
		switch {
		case !ok:
			c.Added = append(c.Added, skill.name)
		case !slices.Equal(old.Resources, skill.Resources):
			c.Changed = append(c.Changed, skill.name)
		}
	}
	c.Removed = slices.Sorted(maps.Keys(before))
	return c
}

// Problem is something in the files that keeps a text from being used, or a
// warning about one that is used.
type Problem struct {
	// Path is the file or directory, Line the line in it or 0.
	Path string
	Line int
	// Text says what is wrong, without the path.
	Text string
	// Warning is set when the text is used all the same.
	Warning bool
	// Unread is set when the system did not let ToolMesh read a file. That
	// can change without a trace in Fingerprint, for example with the owner
	// of the file.
	Unread bool

	// Kept is set when the version from before stays in force.
	Kept bool
}

// Snapshot is what a look at the files found, without their content.
type Snapshot struct {
	source       Source
	instructions fileState
	// skillsErr is why the directory cannot be read.
	skillsErr error
	skills    []skillState
	problems  []Problem
}

// fileState is what the file system says about a file.
type fileState struct {
	rel   string
	size  int64
	mtime time.Time
	mode  fs.FileMode
	err   error
}

// skillState is a directory with a SKILL.md.
type skillState struct {
	name  string
	files []fileState
	// problem is why the skill cannot be used, empty when nothing is known
	// against it yet.
	problem Problem
}

// Look looks at the files without reading them. It is cheap enough to be
// done every few seconds.
func (s Source) Look() *Snapshot {
	snap := &Snapshot{source: s}
	snap.instructions = stateOf("", os.Stat, s.InstructionsPath)
	if s.SkillsDir == "" {
		return snap
	}
	root, err := os.OpenRoot(s.SkillsDir)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			snap.skillsErr = err
		}
		return snap
	}
	defer func() { _ = root.Close() }()

	entries, more, err := readDir(root, ".")
	if err != nil {
		snap.skillsErr = err
		return snap
	}
	if more {
		snap.skillsErr = errors.New(tooManyEntries)
		return snap
	}
	for _, entry := range entries {
		name := entry.Name()
		if ignored(name) {
			continue
		}
		at := filepath.Join(s.SkillsDir, name)
		info, err := root.Stat(name)
		switch {
		case err != nil:
			snap.skills = append(snap.skills, skillState{name: name, problem: unread(at, err)})
		case info.IsDir():
			if state, ok := s.lookAtSkill(root, name); ok {
				snap.skills = append(snap.skills, state)
			} else {
				snap.problems = append(snap.problems, Problem{Path: at, Warning: true,
					Text: "the directory has no " + SkillFile + " and is left out"})
			}
		case name == SkillFile:
			snap.problems = append(snap.problems, Problem{Path: at, Warning: true,
				Text: "the file is left out: a skill has a directory of its own, named like the skill"})
		}
	}
	return snap
}

// Fingerprint returns a text that changes when a file is added, removed or
// written.
func (snap *Snapshot) Fingerprint() string {
	h := sha256.New()
	put := func(f fileState) {
		_, _ = fmt.Fprintf(h, "%q %d %d %v %v\n", f.rel, f.size, f.mtime.UnixNano(), f.mode, f.err)
	}
	put(snap.instructions)
	_, _ = fmt.Fprintf(h, "%v\n", snap.skillsErr)
	for _, skill := range snap.skills {
		_, _ = fmt.Fprintf(h, "%q %q %q\n", skill.name, skill.problem.Path, skill.problem.Text)
		for _, f := range skill.files {
			put(f)
		}
	}
	for _, p := range snap.problems {
		_, _ = fmt.Fprintf(h, "%q %q\n", p.Path, p.Text)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Files returns the paths of the files Load reads.
func (snap *Snapshot) Files() []string {
	var out []string
	if snap.instructions.err == nil && snap.instructions.mode.IsRegular() {
		out = append(out, snap.source.InstructionsPath)
	}
	for _, skill := range snap.skills {
		if skill.problem.Text != "" {
			continue
		}
		for _, f := range skill.files {
			out = append(out, filepath.Join(snap.source.SkillsDir, filepath.FromSlash(f.rel)))
		}
	}
	return out
}

// lookAtSkill lists the files of the directory name. It reports false when
// the directory is no skill: it has no SKILL.md.
func (s Source) lookAtSkill(root *os.Root, name string) (state skillState, ok bool) {
	state.name = name
	if _, err := root.Lstat(filepath.Join(name, SkillFile)); errors.Is(err, fs.ErrNotExist) {
		return state, false
	}
	if text := checkName(name); text != "" {
		state.problem = Problem{Path: filepath.Join(s.SkillsDir, name), Text: text}
		return state, true
	}
	state.problem = s.walk(root, name, &state.files)
	return state, true
}

// walk adds the files below dir to files. It returns the first thing that
// keeps the skill from being used.
func (s Source) walk(root *os.Root, dir string, files *[]fileState) Problem {
	at := func(rel string) string { return filepath.Join(s.SkillsDir, filepath.FromSlash(rel)) }
	problem := func(rel, text string) Problem { return Problem{Path: at(rel), Text: text} }
	entries, more, err := readDir(root, dir)
	if err != nil {
		return unread(at(dir), err)
	}
	if more {
		return problem(dir, tooManyEntries)
	}
	for _, entry := range entries {
		if ignored(entry.Name()) {
			continue
		}
		rel := path.Join(dir, entry.Name())
		if !fileName.MatchString(entry.Name()) {
			return problem(dir, fmt.Sprintf("the name %q has other characters than letters, digits, '.', '-' and '_'", entry.Name()))
		}
		if len(rel) > maxPathLen || strings.Count(rel, "/") >= maxPathDepth {
			return problem(rel, fmt.Sprintf("the path is too long: at most %d characters and %d levels, the directory of the skill included", maxPathLen, maxPathDepth))
		}
		f := stateOf(rel, root.Stat, filepath.FromSlash(rel))
		switch {
		case f.err != nil:
			return unread(at(rel), f.err)
		case f.mode.IsDir() && entry.Type()&fs.ModeSymlink != 0:
			return problem(rel, "a link to a directory inside a skill is not followed; put the files there")
		case f.mode.IsDir():
			if p := s.walk(root, rel, files); p.Text != "" {
				return p
			}
			continue
		case !f.mode.IsRegular():
			return problem(rel, "it is no regular file")
		case mimeTypes[path.Ext(rel)] == "":
			return problem(rel, "a skill can have text files only ("+strings.Join(slices.Sorted(maps.Keys(mimeTypes)), ", ")+"), no scripts and no binary files")
		case f.size > maxFileSize:
			return problem(rel, tooLarge)
		case len(*files) == maxFiles:
			return problem(dir, fmt.Sprintf("the skill has more than %d files", maxFiles))
		}
		*files = append(*files, f)
	}
	return Problem{}
}

var (
	tooLarge       = fmt.Sprintf("the file has more than %d bytes", maxFileSize)
	tooManyEntries = fmt.Sprintf("the directory has more than %d entries", maxEntries)
)

// Load reads the files snap found. What cannot be used is left out, or stays
// as it is in prev, the texts in force; nil when there are none. So a mistake
// in a file does not take a text away while ToolMesh runs. A text whose file
// was removed is gone.
func (snap *Snapshot) Load(prev *Set) (*Set, []Problem) {
	instructions, problems := snap.loadInstructions(prev)
	skills, more := snap.loadSkills(prev)
	return newSet(instructions, skills), slices.Concat(problems, snap.problems, more)
}

func (snap *Snapshot) loadSkills(prev *Set) (skills []*Skill, problems []Problem) {
	if snap.skillsErr == nil && len(snap.skills) == 0 {
		return nil, nil
	}
	var root *os.Root
	err := snap.skillsErr
	if err == nil {
		root, err = os.OpenRoot(snap.source.SkillsDir)
	}
	if err != nil {
		p := unread(snap.source.SkillsDir, err)
		p.Text = "the skills cannot be read: " + p.Text
		p.Kept = len(prev.Skills()) > 0
		return prev.Skills(), []Problem{p}
	}
	defer func() { _ = root.Close() }()

	total, list := 0, 0
	for _, state := range snap.skills {
		skill, problem := snap.loadSkill(root, state)
		if problem.Text != "" {
			skill = prev.named(state.name)
			problem.Kept = skill != nil
			problems = append(problems, problem)
		}
		if skill == nil {
			continue
		}
		size := 0
		for _, r := range skill.Resources {
			size += r.Size
		}
		entry, _ := json.Marshal(skill) // parseFrontmatter has done it before
		over := ""
		switch {
		case len(skills) == maxSkills:
			over = fmt.Sprintf("there are more than %d skills", maxSkills)
		case total+size > maxTotalSize:
			over = fmt.Sprintf("the files of all skills have more than %d MiB together", maxTotalSize>>20)
		case list+len(entry) > maxListSize:
			over = fmt.Sprintf("the list of all skills with their files has more than %d KiB", maxListSize>>10)
		}
		if over != "" {
			if problem.Text != "" {
				problems[len(problems)-1].Kept = false
			}
			problems = append(problems, Problem{Path: filepath.Join(snap.source.SkillsDir, state.name), Text: "the skill is left out: " + over})
			continue
		}
		total += size
		list += len(entry)
		skills = append(skills, skill)
	}
	return skills, problems
}

// loadInstructions reads the instructions. A file that is not there or empty
// means that there are none.
func (snap *Snapshot) loadInstructions(prev *Set) (string, []Problem) {
	file, state := snap.source.InstructionsPath, snap.instructions
	keep := func(p Problem) (string, []Problem) {
		p.Kept = prev.Instructions() != ""
		return prev.Instructions(), []Problem{p}
	}
	switch {
	case errors.Is(state.err, fs.ErrNotExist):
		return "", nil
	case state.err != nil:
		return keep(unread(file, state.err))
	case !state.mode.IsRegular():
		return keep(Problem{Path: file, Text: "it is no regular file"})
	}
	f, err := os.Open(file) //nolint:gosec // operator-configured path
	if err != nil {
		return keep(unread(file, err))
	}
	defer func() { _ = f.Close() }()
	data, err := readText(f, maxInstructions)
	switch {
	case errors.Is(err, errTooLarge):
		return keep(Problem{Path: file, Text: fmt.Sprintf("the file has more than %d KiB; what belongs to a single task fits better into a skill", maxInstructions>>10)})
	case err != nil:
		return keep(unread(file, err))
	}
	text := strings.TrimSpace(strings.TrimPrefix(string(data), byteOrderMark))
	var problems []Problem
	if n := utf8.RuneCountInString(text); n > instructionsShown {
		problems = append(problems, Problem{Path: file, Warning: true,
			Text: fmt.Sprintf("the instructions have %d characters, and Claude Code shows a model the first %d; put what matters most first or move the rest into a skill", n, instructionsShown)})
	}
	return text, problems
}

// byteOrderMark opens files some editors write.
const byteOrderMark = "\xEF\xBB\xBF"

// loadSkill reads the files of a skill.
func (snap *Snapshot) loadSkill(root *os.Root, state skillState) (*Skill, Problem) {
	if state.problem.Text != "" {
		return nil, state.problem
	}
	base := uriScheme + state.name + "/"
	skill := &Skill{URI: base + SkillFile, name: state.name}
	for _, f := range state.files {
		at := filepath.Join(snap.source.SkillsDir, filepath.FromSlash(f.rel))
		data, err := readRooted(root, f.rel)
		if err != nil {
			return nil, unread(at, err)
		}
		uri := uriScheme + f.rel
		if uri == skill.URI {
			front, line, err := parseFrontmatter(data, state.name)
			if err != nil {
				return nil, Problem{Path: at, Line: line, Text: err.Error()}
			}
			skill.Frontmatter = front
		}
		sum := sha256.Sum256(data)
		skill.Resources = append(skill.Resources, Resource{URI: uri, Digest: "sha256:" + hex.EncodeToString(sum[:]), Size: len(data)})
		skill.files = append(skill.files, File{URI: uri, MIMEType: mimeTypes[path.Ext(f.rel)], Text: string(data)})
	}
	if skill.Frontmatter == nil { // removed since the look
		return nil, Problem{Path: filepath.Join(snap.source.SkillsDir, state.name), Text: "the skill has no " + SkillFile}
	}
	return skill, Problem{}
}

var (
	errTooLarge = errors.New(tooLarge)
	errNoText   = errors.New("the file is no UTF-8 text")
)

func readRooted(root *os.Root, rel string) ([]byte, error) {
	f, err := root.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return readText(f, maxFileSize)
}

// readText reads at most limit bytes of UTF-8 text.
func readText(r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	switch {
	case err != nil:
		return nil, err
	case int64(len(data)) > limit:
		return nil, errTooLarge
	case !utf8.Valid(data) || slices.Contains(data, 0):
		return nil, errNoText
	}
	return data, nil
}

// checkName returns what is wrong with the name of a skill, or "".
func checkName(name string) string {
	switch {
	case len(name) > maxNameLen || !skillName.MatchString(name):
		return fmt.Sprintf("the name of a skill, which is the name of its directory, has 1 to %d lowercase letters, digits and single hyphens between them", maxNameLen)
	case name == reservedName:
		return "the name " + reservedName + " is reserved by clients"
	}
	return ""
}

// ignored reports whether a file is none of the operator's: hidden files,
// which also covers the bookkeeping of git and of Kubernetes volumes, and
// what editors save on the side (SKILL.md~, #SKILL.md#).
func ignored(name string) bool {
	return strings.HasPrefix(name, ".") || strings.HasPrefix(name, "#") || strings.HasSuffix(name, "~")
}

// readDir returns the entries of a directory ordered by name, and whether it
// has more than are looked at.
func readDir(root *os.Root, name string) (entries []fs.DirEntry, more bool, err error) {
	dir, err := root.Open(filepath.FromSlash(name))
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = dir.Close() }()
	entries, err = dir.ReadDir(maxEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, false, err
	}
	slices.SortFunc(entries, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return entries, len(entries) > maxEntries, nil
}

func stateOf(rel string, stat func(string) (fs.FileInfo, error), name string) fileState {
	info, err := stat(name)
	if err != nil {
		return fileState{rel: rel, err: err}
	}
	return fileState{rel: rel, size: info.Size(), mtime: info.ModTime(), mode: info.Mode()}
}

// unread is the problem of an error on the way to the content of a file.
func unread(at string, err error) Problem {
	// Any other error, such as that of a link that leads out of the
	// directory, stays until the files change.
	var errno syscall.Errno
	return Problem{Path: at, Text: reason(err), Unread: errors.As(err, &errno) && !errors.Is(err, fs.ErrNotExist)}
}

// reason returns an error of the file system without the path, which a
// Problem has.
func reason(err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		err = pathErr.Err
	}
	return err.Error()
}
