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
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Name sources, as the coverage report counts them.
const (
	nameFromSDK  = "sdk"
	nameFromPath = inPath
)

// nameLevel is how far an operation's name had to move away from its first
// choice to be unique.
type nameLevel int

const (
	levelPrimary nameLevel = iota // SDK name, or path name when there is none
	levelPath                     // path name, because the SDK name collided
	levelHashed                   // path name plus a hash of method and path
)

// namedOp carries what naming needs to know about one operation.
type namedOp struct {
	Key     string // "METHOD /path"
	Method  string
	Path    string
	Group   string // SDK group, "" when the operation has none
	SDKVerb string // SDK method, "" when the operation has none
	// Filtered is set for an operation the profile's filters drop. It is
	// named all the same, so that a tool's name does not depend on the
	// scope, and it yields to every kept operation. Which operations are
	// filtered does therefore decide some names.
	Filtered bool
	// Returns says what a GET answers with, for the verb of a path name:
	// returnsList, returnsOne or returnsUnknown.
	Returns int

	Name     string
	Source   string
	Level    nameLevel
	Original string // the name before collisions moved it
}

// What a GET operation answers with.
const (
	returnsUnknown = iota
	returnsList
	returnsOne
)

// sdkNames returns the SDK group and method of an operation, or empty
// strings when the profile names no extensions or the operation lacks one
// of them.
func (p *Profile) sdkNames(op *Operation) (group, method string) {
	if p.Naming.GroupExtension == "" {
		return "", ""
	}
	g, _ := op.Extensions[p.Naming.GroupExtension].(string)
	m, _ := op.Extensions[p.Naming.MethodExtension].(string)
	if normalizeName(g) == "" || normalizeName(m) == "" {
		return "", ""
	}
	return g, m
}

// normalizeName lowers a name and turns every run of characters outside
// [a-z0-9] into one underscore.
func normalizeName(s string) string {
	var b strings.Builder
	pendingSep := false
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			if pendingSep && b.Len() > 0 {
				b.WriteByte('_')
			}
			pendingSep = false
			b.WriteRune(r)
			continue
		}
		pendingSep = true
	}
	return b.String()
}

// sdkName builds verb_object from an SDK method and group:
// ("list", "dns.records") → "list_dns_records".
func sdkName(group, method string) string {
	return normalizeName(method) + "_" + normalizeName(group)
}

// pathName builds a name from the HTTP method and the path's literal
// segments: GET /zones/{zone_id}/rulesets → list_zone_rulesets,
// GET /zones/{zone_id}/rulesets/{ruleset_id} → get_zone_rulesets. A GET is
// "list" when it answers with an array and "get" when it answers with one
// object; when the schema does not say, a path ending in a parameter is
// "get" and any other "list".
func pathName(method, path string, returns int) string {
	segs := strings.FieldsFunc(path, func(r rune) bool { return r == '/' })
	isParam := func(s string) bool { return strings.HasPrefix(s, "{") && strings.HasSuffix(s, "}") }

	verb := strings.ToLower(method)
	switch method {
	case methodGet:
		switch {
		case returns == returnsList:
			verb = verbList
		case returns == returnsOne:
			verb = verbGet
		case len(segs) > 0 && isParam(segs[len(segs)-1]):
			verb = verbGet
		default:
			verb = verbList
		}
	case methodPost:
		verb = "create"
	case methodPut:
		verb = "update"
	case methodPatch:
		verb = "edit"
	}

	parts := []string{verb}
	rest := segs
	// A leading /<collection>/{id} names the scope the operation works in
	// ("accounts" → "account").
	if len(segs) >= 2 && !isParam(segs[0]) && isParam(segs[1]) {
		parts = append(parts, singular(normalizeName(segs[0])))
		rest = segs[2:]
	}
	for _, s := range rest {
		if isParam(s) {
			continue
		}
		if n := normalizeName(s); n != "" {
			parts = append(parts, n)
		}
	}
	if len(parts) == 1 {
		parts = append(parts, "root")
	}
	return strings.Join(parts, "_")
}

// singular drops a plural "s" from a scope word.
func singular(s string) string {
	if len(s) > 3 && strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss") {
		return s[:len(s)-1]
	}
	return s
}

// hashedName appends a short hash of method and path to a path name. The
// hash depends only on the operation itself; placeholder names are left
// out of it, so that renaming {id} to {record_id} upstream keeps the name.
func hashedName(method, path string, returns int) string {
	sum := sha256.Sum256([]byte(method + " " + placeholderRe.ReplaceAllString(path, "{}")))
	return pathName(method, path, returns) + "_" + hex.EncodeToString(sum[:])[:6]
}

var placeholderRe = regexp.MustCompile(`\{[^}]*\}`)

func (o *namedOp) nameAt(level nameLevel) (name, source string) {
	switch level {
	case levelPrimary:
		if o.Group != "" {
			return sdkName(o.Group, o.SDKVerb), nameFromSDK
		}
		return pathName(o.Method, o.Path, o.Returns), nameFromPath
	case levelPath:
		return pathName(o.Method, o.Path, o.Returns), nameFromPath
	default:
		return hashedName(o.Method, o.Path, o.Returns), nameFromPath
	}
}

// priority orders the claims on one name: a lower value is stronger. An
// operation that kept its name so far beats one that already had to move;
// a kept operation beats a filtered one; an SDK name beats a path name.
func (o *namedOp) priority() [3]int {
	f, p := 0, 0
	if o.Filtered {
		f = 1
	}
	if o.Source == nameFromPath {
		p = 1
	}
	return [3]int{int(o.Level), f, p}
}

// assignNames gives every operation a unique tool name. The rule depends
// only on the set of operations, never on their order in the document:
//
//  1. Every operation takes its SDK name (verb_group), or its path name
//     when it has none.
//  2. Where several operations claim one name, the single strongest claim
//     keeps it (see priority); when no claim is strongest, none keeps it.
//     Every other claimant moves one step: from its SDK name to its path
//     name, from its path name to the path name plus a hash of method and
//     path.
//  3. Step 2 repeats until every name is unique.
//
// An operation that is kept therefore never loses its name to a filtered
// one, and a name changes only when a new claim at least as strong appears.
func assignNames(ops []*namedOp) error {
	for _, o := range ops {
		o.Level = levelPrimary
		o.Name, o.Source = o.nameAt(levelPrimary)
		o.Original = o.Name
	}
	for round := 0; round < 8; round++ {
		groups := map[string][]*namedOp{}
		for _, o := range ops {
			groups[o.Name] = append(groups[o.Name], o)
		}
		var moving []*namedOp
		for _, name := range sortedKeys(groups) {
			g := groups[name]
			if len(g) < 2 {
				continue
			}
			best, count := g[0].priority(), 0
			for _, o := range g {
				if pr := o.priority(); less(pr, best) {
					best = pr
				}
			}
			for _, o := range g {
				if o.priority() == best {
					count++
				}
			}
			for _, o := range g {
				if count == 1 && o.priority() == best {
					continue
				}
				if o.Level == levelHashed {
					keys := make([]string, 0, len(g))
					for _, c := range g {
						keys = append(keys, c.Key)
					}
					sort.Strings(keys)
					return fmt.Errorf("tool name %q is still shared after hashing: %s", name, strings.Join(keys, ", "))
				}
				moving = append(moving, o)
			}
		}
		if len(moving) == 0 {
			return nil
		}
		for _, o := range moving {
			o.Level++
			o.Name, o.Source = o.nameAt(o.Level)
		}
	}
	return fmt.Errorf("tool names did not settle")
}

func less(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// matchGlob reports whether s matches pattern, in which `*` stands for any
// run of characters, separators included.
func matchGlob(pattern, s string) bool {
	px, sx := 0, 0
	starP, starS := -1, 0
	for sx < len(s) {
		switch {
		case px < len(pattern) && pattern[px] == '*':
			starP, starS = px, sx
			px++
		case px < len(pattern) && pattern[px] == s[sx]:
			px++
			sx++
		case starP >= 0:
			px = starP + 1
			starS++
			sx = starS
		default:
			return false
		}
	}
	for px < len(pattern) && pattern[px] == '*' {
		px++
	}
	return px == len(pattern)
}
