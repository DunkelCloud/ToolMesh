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

package openapi2dadl

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
)

// reservedAccountParam is the parameter name ToolMesh adds to every tool
// of a backend with user_credentials, to pick the user's stored account.
const reservedAccountParam = "account"

// Stats are the numbers of one conversion.
type Stats struct {
	SourceName    string
	SourceSHA256  string
	SourceTitle   string
	SourceVersion string

	// Total is the number of operations in the document.
	Total int
	// Filtered counts operations the profile's filters dropped, by reason.
	Filtered map[string]int
	// OutOfScope counts operations converted but outside the scope.
	OutOfScope int
	// Unsupported lists operations the converter cannot express, by
	// reason; InScope marks those the scope would have kept.
	Unsupported []unsupportedOp
	// Generated is the number of tools written.
	Generated int
	// AllConverted is the number of tools a run without scope would write.
	AllConverted int

	// The following count generated (in-scope) tools only.
	NameSource     map[string]int
	Access         map[string]int
	Pagination     map[string]int
	Response       map[string]int
	FlattenedBody  []string
	AmbiguousTypes []string
	DroppedParams  []string
	AddedPath      []string
	ExplodeFalse   []string
	AccountParams  []string
	ReadOnly       int
	LongestName    string
	Groups         map[string]int
	// Extensions counts, per extension the profile's filters or
	// report_extensions name, the generated tools that carry it and those
	// that lack it.
	Extensions map[string][2]int

	// Collisions lists every name that more than one operation wanted,
	// with the names they got; AllCollisions counts them for a run
	// without scope, Collisions only those touching a generated tool.
	Collisions    []collision
	AllCollisions int
}

type unsupportedOp struct {
	Key     string
	Reason  string
	InScope bool
}

type collision struct {
	Name string
	Ops  []string // "METHOD /path → final_name"
}

func newStats(doc *Document, prof *Profile, opts Options) *Stats {
	exts := map[string][2]int{}
	for _, e := range prof.Filters.extensionNames() {
		exts[e] = [2]int{}
	}
	for _, e := range prof.ReportExtensions {
		exts[e] = [2]int{}
	}
	return &Stats{
		Extensions:    exts,
		SourceName:    oneLine(opts.SourceName),
		SourceSHA256:  oneLine(opts.SourceSHA256),
		SourceTitle:   oneLine(string(doc.Info.Title)),
		SourceVersion: oneLine(string(doc.Info.Version)),
		Filtered:      map[string]int{},
		NameSource:    map[string]int{},
		Access:        map[string]int{},
		Pagination:    map[string]int{},
		Response:      map[string]int{},
		Groups:        map[string]int{},
	}
}

func (s *Stats) addUnsupported(key, reason string, inScope bool) {
	s.Unsupported = append(s.Unsupported, unsupportedOp{Key: key, Reason: reason, InScope: inScope})
}

func (s *Stats) addConverted(t *tool, op *Operation, inScope bool) {
	s.AllConverted++
	if !inScope {
		return
	}
	s.Generated++
	for e, c := range s.Extensions {
		if _, ok := op.Extensions[e]; ok {
			c[0]++
		} else {
			c[1]++
		}
		s.Extensions[e] = c
	}
	s.ReadOnly += t.notes.ReadOnlyDropped
	for _, p := range t.notes.ExplodeFalse {
		s.ExplodeFalse = append(s.ExplodeFalse, t.Name+"."+p)
	}
	for _, p := range t.Params {
		if p.Name == reservedAccountParam {
			s.AccountParams = append(s.AccountParams, t.Name+" ("+p.In+")")
		}
	}
	s.NameSource[t.op.Source]++
	s.Access[t.Access]++
	s.Pagination[t.notes.Pagination]++
	s.Response[t.notes.Response]++
	if t.notes.FlattenedBody {
		s.FlattenedBody = append(s.FlattenedBody, t.Name)
	}
	for _, p := range t.notes.AmbiguousTypes {
		s.AmbiguousTypes = append(s.AmbiguousTypes, t.Name+"."+p)
	}
	for _, p := range t.notes.DroppedParams {
		s.DroppedParams = append(s.DroppedParams, t.Name+": "+p)
	}
	for _, p := range t.notes.AddedPathParams {
		s.AddedPath = append(s.AddedPath, t.Name+": "+p)
	}
	if len(t.Name) > len(s.LongestName) || (len(t.Name) == len(s.LongestName) && t.Name < s.LongestName) {
		s.LongestName = t.Name
	}
	group := "(no SDK group)"
	if t.op.Group != "" {
		group = strings.SplitN(t.op.Group, ".", 2)[0]
	}
	s.Groups[group]++
}

// finish collects the collisions once all tools are known.
func (s *Stats) finish(tools []*tool, named []*namedOp) {
	generated := map[string]bool{}
	for _, t := range tools {
		generated[t.op.Key] = true
	}
	byOriginal := map[string][]*namedOp{}
	for _, n := range named {
		byOriginal[n.Original] = append(byOriginal[n.Original], n)
	}
	for _, name := range sortedKeys(byOriginal) {
		g := byOriginal[name]
		if len(g) < 2 {
			continue
		}
		s.AllCollisions++
		touches := false
		var ops []string
		for _, n := range g {
			touches = touches || generated[n.Key]
			line := n.Key + " → " + n.Name
			if n.Filtered {
				line += " (filtered)"
			}
			ops = append(ops, line)
		}
		if touches {
			sort.Strings(ops)
			s.Collisions = append(s.Collisions, collision{Name: name, Ops: ops})
		}
	}
	sort.Strings(s.FlattenedBody)
	sort.Strings(s.AmbiguousTypes)
	sort.Strings(s.DroppedParams)
	sort.Strings(s.AddedPath)
	sort.Strings(s.ExplodeFalse)
	sort.Strings(s.AccountParams)
	sort.Slice(s.Unsupported, func(i, j int) bool { return s.Unsupported[i].Key < s.Unsupported[j].Key })
}

// mdText makes text from the document safe for one Markdown line or table
// cell: one line, and the characters that start Markdown or HTML syntax or
// end a table cell escaped.
func mdText(s string) string {
	var b strings.Builder
	for _, r := range oneLine(s) {
		if strings.ContainsRune("\\`*[]<>|#", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// focus lists the top-level SDK groups of the generated tools, as the
// coverage block's focus.
func (s *Stats) focus() string {
	var gs []string
	for _, g := range sortedKeys(s.Groups) {
		if !strings.HasPrefix(g, "(") {
			gs = append(gs, oneLine(g))
		}
	}
	return strings.Join(gs, ", ")
}

// markdown renders the coverage report.
func (s *Stats) markdown() []byte {
	var b bytes.Buffer
	p := func(format string, args ...any) { fmt.Fprintf(&b, format+"\n", args...) }

	p("# Coverage report")
	p("")
	src := mdText(strings.TrimSpace(s.SourceTitle + " " + s.SourceVersion))
	if s.SourceName != "" {
		src += " (" + mdText(s.SourceName) + ")"
	}
	p("Source: %s", src)
	if s.SourceSHA256 != "" {
		p("")
		p("SHA-256: %s", mdText(s.SourceSHA256))
	}
	p("")
	p("## Operations")
	p("")
	p("| | Operations |")
	p("| --- | ---: |")
	p("| In the document | %d |", s.Total)
	filtered := 0
	for _, n := range s.Filtered {
		filtered += n
	}
	p("| Dropped by filters | %d |", filtered)
	for _, r := range sortedKeys(s.Filtered) {
		p("| &nbsp;&nbsp;%s | %d |", mdText(r), s.Filtered[r])
	}
	inScopeUnsupported := 0
	for _, u := range s.Unsupported {
		if u.InScope {
			inScopeUnsupported++
		}
	}
	p("| Not expressible as a tool | %d |", len(s.Unsupported))
	p("| Outside the scope | %d |", s.OutOfScope)
	p("| **Generated tools** | **%d** |", s.Generated)
	p("")
	p("Without the scope, %d tools would be generated. Names wanted by more than one operation of the document: %d.", s.AllConverted, s.AllCollisions)
	p("Inside the scope, %d operations could not be expressed as a tool.", inScopeUnsupported)
	p("")

	p("## Generated tools")
	p("")
	table := func(title string, m map[string]int) {
		p("| %s | Tools |", title)
		p("| --- | ---: |")
		for _, k := range sortedKeys(m) {
			p("| %s | %d |", mdText(k), m[k])
		}
		p("")
	}
	table("SDK group", s.Groups)
	table("Name source", s.NameSource)
	table("Access (from the HTTP method)", s.Access)
	table("Pagination", s.Pagination)
	table("Success response", s.Response)
	p("Longest name: `%s` (%d characters).", s.LongestName, len(s.LongestName))
	p("")
	if len(s.Extensions) > 0 {
		p("| Extension | Tools with it | Tools without it |")
		p("| --- | ---: | ---: |")
		for _, e := range sortedKeys(s.Extensions) {
			p("| %s | %d | %d |", mdText(e), s.Extensions[e][0], s.Extensions[e][1])
		}
		p("")
	}
	p("Read-only body properties left out (the API reports them, a caller does not set them): %d.", s.ReadOnly)
	p("")

	p("## Name collisions")
	p("")
	if len(s.Collisions) == 0 {
		p("None among the generated tools.")
	}
	for _, c := range s.Collisions {
		p("- %s", mdText(c.Name))
		for _, o := range c.Ops {
			p("  - %s", mdText(o))
		}
	}
	p("")

	list := func(title string, items []string) {
		p("## %s", title)
		p("")
		if len(items) == 0 {
			p("None.")
		}
		for _, it := range items {
			p("- %s", mdText(it))
		}
		p("")
	}
	var unsup []string
	for _, u := range s.Unsupported {
		if u.InScope {
			unsup = append(unsup, u.Key+": "+u.Reason)
		}
	}
	list("Operations in scope that are not expressible", unsup)
	list("Request bodies flattened from oneOf/anyOf", s.FlattenedBody)
	list("Parameters with more than one type (narrowed to the type in brackets; other forms cannot be sent)", s.AmbiguousTypes)
	list("Query arrays sent as one comma-separated string (explode: false)", s.ExplodeFalse)
	list("Parameters left out", s.DroppedParams)
	list("Parameters named account (a backend with user_credentials reserves the name and refuses such a tool)", s.AccountParams)
	list("Path parameters added from the path template", s.AddedPath)

	reasons := map[string]int{}
	for _, u := range s.Unsupported {
		r := u.Reason
		if i := strings.IndexAny(r, "(\""); i > 0 {
			r = strings.TrimSpace(r[:i])
		}
		reasons[r]++
	}
	p("## Not expressible, all operations")
	p("")
	if len(reasons) == 0 {
		p("None.")
		p("")
	} else {
		table("Reason", reasons)
	}
	return b.Bytes()
}
