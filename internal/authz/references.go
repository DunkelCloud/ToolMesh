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

package authz

import (
	"fmt"
	"maps"
	"slices"
	"strconv"

	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
)

// ReferenceKind says what a name in the authz config file stands for.
type ReferenceKind string

// The kinds of names the file refers to.
const (
	ReferenceUser    ReferenceKind = "user"
	ReferenceRole    ReferenceKind = "role"
	ReferencePlan    ReferenceKind = "plan"
	ReferenceCompany ReferenceKind = "company"
	ReferenceBackend ReferenceKind = "backend"
	ReferenceTool    ReferenceKind = "tool"
	ReferenceAccess  ReferenceKind = "access"
)

// Reference is a name in the authz config file that something outside the
// file has to have: a rule about a name nothing has does nothing, and nothing
// else says so.
type Reference struct {
	Kind ReferenceKind
	Name string
	// Backend limits an access classification to the tools of one backend;
	// empty when it stands for those of every backend.
	Backend string
	// Rule names the rule the reference is in, such as "grant 2".
	Rule string
	Line int
}

// References returns the names f refers to, in the order grants, denies,
// kits. f is what CheckFile returned for data. The kits an approver is
// limited to are not among them: CheckFile compares those itself.
func (f *File) References(data []byte) []Reference {
	index := yamlfile.NewIndex(data)
	var refs []Reference
	grants := func(list []Grant, key, rule string) {
		for i, g := range list {
			add := func(kind ReferenceKind, name string, path ...any) {
				if name == "" {
					return
				}
				refs = append(refs, Reference{
					Kind: kind,
					Name: name,
					Rule: rule + " " + strconv.Itoa(i+1),
					Line: index.Line(append([]any{key, i}, path...)...),
				})
			}
			add(ReferenceUser, g.User, "user")
			add(ReferenceRole, g.Role, "role")
			add(ReferencePlan, g.Plan, "plan")
			add(ReferenceCompany, g.Company, "company")
			for j, name := range g.Backends {
				add(ReferenceBackend, name, "backends", yamlfile.Text(j))
			}
			for j, name := range g.Tools {
				add(ReferenceTool, name, "tools", yamlfile.Text(j))
			}
			for j, name := range g.Access {
				add(ReferenceAccess, name, "access", yamlfile.Text(j))
			}
		}
	}
	grants(f.Grants, keyGrants, "grant")
	grants(f.Denies, keyDenies, "deny")

	for _, name := range slices.Sorted(maps.Keys(f.Kits)) {
		rule := "kit " + strconv.Quote(name)
		for i, scope := range f.Kits[name].Grants {
			s, err := parseKitScope(scope)
			if err != nil {
				continue // among the problems of CheckFile
			}
			line := index.Line(keyKits, name, keyGrants, yamlfile.Text(i))
			if s.backend != "" {
				refs = append(refs, Reference{Kind: ReferenceBackend, Name: s.backend, Rule: rule, Line: line})
			}
			if s.access != "" {
				refs = append(refs, Reference{Kind: ReferenceAccess, Name: s.access, Backend: s.backend, Rule: rule, Line: line})
			}
		}
		for i, tool := range f.Kits[name].Tools {
			refs = append(refs, Reference{Kind: ReferenceTool, Name: tool, Rule: rule, Line: index.Line(keyKits, name, "tools", yamlfile.Text(i))})
		}
	}
	return refs
}

// CheckNames returns the rules of f with a name that OpenFGA does not take,
// because it is too long: the server does not start with such a file. f is
// what CheckFile returned for data.
func (f *File) CheckNames(data []byte) []yamlfile.Problem {
	index := yamlfile.NewIndex(data)
	var problems []yamlfile.Problem
	check := func(rule string, tuples []tupleKey, path ...any) {
		for _, t := range tuples {
			if err := t.proto().Validate(); err != nil {
				problems = append(problems, yamlfile.Problem{
					Line: index.Line(path...),
					Err:  fmt.Errorf("%s: a name in it is too long for the authorization engine: %w", rule, err),
				})
				return
			}
		}
	}
	for i, g := range f.Grants {
		check("grant "+strconv.Itoa(i+1), g.tuples(relExecutor), keyGrants, i)
	}
	for i, g := range f.Denies {
		check("deny "+strconv.Itoa(i+1), g.tuples(relBlocked), keyDenies, i)
	}
	for _, k := range kitsFromFile(f.Kits) {
		check("kit "+strconv.Quote(k.Name), k.tuples(), keyKits, k.Name)
	}
	return problems
}
