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
	"errors"
	"fmt"
	"sort"
)

// maxSchemaDepth bounds how deep allOf/oneOf/anyOf nesting is followed
// when a schema is flattened or typed.
const maxSchemaDepth = 16

// maxSchemaVisits bounds the schema nodes one flattening or typing may
// visit. The cycle guard only covers the current branch, so a schema that
// names the same part several times on every level would otherwise be
// walked once per path through it: exponential work from a small document.
const maxSchemaVisits = 20000

// maxDocumentVisits bounds the schema nodes a whole conversion may visit.
// Results are cached per schema, so a real document stays far below it
// (Cloudflare's 4,000 operations need well under a million); a document
// built to make every operation walk a large schema ends the run instead
// of keeping it busy for hours.
const maxDocumentVisits = 20_000_000

// documentVisitLimit is maxDocumentVisits; tests lower it.
var documentVisitLimit = maxDocumentVisits

// errDocumentTooComplex ends a conversion whose document needs more than
// documentVisitLimit schema visits.
var errDocumentTooComplex = errors.New("document too complex: too many schema nodes to visit")

// schemaCache holds what the schema walks found, per resolved schema, and
// the visits of the whole conversion.
type schemaCache struct {
	// types maps a schema to the JSON types it allows, for schemas whose
	// walk was not cut short by a cycle.
	types map[*Schema]map[string]bool
	// views maps a schema to its flattened object view.
	views map[*Schema]objectView
	// visits counts the schema nodes visited so far.
	visits int
	// exhausted is set once visits passed maxDocumentVisits.
	exhausted bool
}

func (d *Document) memo() *schemaCache {
	if d.cache == nil {
		d.cache = &schemaCache{types: map[*Schema]map[string]bool{}, views: map[*Schema]objectView{}}
	}
	return d.cache
}

// walk counts the schema nodes one top-level call visits.
type walk struct {
	visits int
	cache  *schemaCache
}

func (d *Document) newWalk() *walk { return &walk{cache: d.memo()} }

func (w *walk) step() error {
	w.visits++
	w.cache.visits++
	if w.cache.visits > documentVisitLimit {
		w.cache.exhausted = true
		return errDocumentTooComplex
	}
	if w.visits > maxSchemaVisits {
		return fmt.Errorf("schema too complex: more than %d nodes to visit", maxSchemaVisits)
	}
	return nil
}

// objectView is an object schema flattened for parameter generation: the
// properties of the schema and of all its allOf parts, and, for a schema
// that is one of several variants, the union of the variants' properties.
// A view is shared through the cache: callers must not change it.
type objectView struct {
	// Props maps each property to its schemas: one, or one per variant
	// that declares it.
	Props    map[string][]*Schema
	Required map[string]bool
	// Variants is set when properties came from oneOf/anyOf: no single
	// variant applies, so what a variant requires is not required. What
	// the schema requires outside its variants stays required.
	Variants bool
	// Free is set when the schema allows arbitrary keys and declares no
	// properties, so no parameter list can describe it.
	Free bool
	// NotObject is set when the schema is something other than an object
	// (an array, a string).
	NotObject bool
}

// objectView flattens s. Parts that appear more than once along one
// branch end the descent there, so recursive schemas terminate. The view
// depends only on s, so it is computed once per schema.
func (d *Document) objectView(s *Schema) (objectView, error) {
	root, err := d.resolveSchema(s)
	if err != nil {
		return objectView{}, err
	}
	if root != nil {
		if v, ok := d.memo().views[root]; ok {
			return v, nil
		}
	}
	v := objectView{Props: map[string][]*Schema{}, Required: map[string]bool{}}
	if err := d.collectObject(root, &v, false, map[*Schema]bool{}, 0, d.newWalk()); err != nil {
		return objectView{}, err
	}
	if len(v.Props) == 0 && !v.NotObject {
		v.Free = true
	}
	if root != nil {
		d.memo().views[root] = v
	}
	return v, nil
}

func (d *Document) collectObject(s *Schema, v *objectView, inVariant bool, seen map[*Schema]bool, depth int, w *walk) error {
	if depth > maxSchemaDepth {
		return fmt.Errorf("schema nesting deeper than %d", maxSchemaDepth)
	}
	if err := w.step(); err != nil {
		return err
	}
	s, err := d.resolveSchema(s)
	if err != nil {
		return err
	}
	if s == nil || seen[s] {
		return nil
	}
	seen[s] = true
	defer delete(seen, s)

	if types := s.Types(); len(types) > 0 && !contains(types, typeObject) {
		v.NotObject = true
		return nil
	}
	for _, name := range sortedKeys(s.Properties) {
		ps := s.Properties[name]
		if !containsSchema(v.Props[name], ps) {
			v.Props[name] = append(v.Props[name], ps)
		}
	}
	if !inVariant {
		for _, r := range s.Required {
			v.Required[r] = true
		}
	}
	for _, part := range s.AllOf {
		if err := d.collectObject(part, v, inVariant, seen, depth+1, w); err != nil {
			return err
		}
	}
	for _, group := range [][]*Schema{s.OneOf, s.AnyOf} {
		if len(group) == 0 {
			continue
		}
		v.Variants = true
		for _, part := range group {
			if err := d.collectObject(part, v, true, seen, depth+1, w); err != nil {
				return err
			}
		}
	}
	return nil
}

// typeInfo is the DADL type chosen for a schema and why.
type typeInfo struct {
	Type string
	// Ambiguous is set when the schema allows values of several JSON types
	// or none is declared; Type is then a best guess.
	Ambiguous bool
}

// dadlType chooses the DADL parameter type for a value that may take any
// of the given schemas.
func (d *Document) dadlType(schemas ...*Schema) (typeInfo, error) {
	set := map[string]bool{}
	w := d.newWalk()
	for _, s := range schemas {
		got, _, err := d.collectTypes(s, map[*Schema]bool{}, 0, w)
		if err != nil {
			return typeInfo{}, err
		}
		for t := range got {
			set[t] = true
		}
	}
	if set[typeInteger] && set[typeNumber] {
		delete(set, typeInteger)
	}
	switch len(set) {
	case 0:
		return typeInfo{Type: typeString, Ambiguous: true}, nil
	case 1:
		for t := range set {
			return typeInfo{Type: t}, nil
		}
	}
	// ToolMesh checks a value against one declared type before it sends
	// it, so only one form of a mixed value can be called. The preference
	// keeps the form most calls use: a string ("on", "a@example.com"), else
	// an object, else a list. A string parameter also takes numbers and
	// booleans, sent as text.
	for _, t := range []string{typeString, typeObject, typeArray, typeNumber, typeInteger, typeBoolean} {
		if set[t] {
			return typeInfo{Type: t, Ambiguous: true}, nil
		}
	}
	return typeInfo{Type: typeString, Ambiguous: true}, nil
}

// collectTypes returns the JSON types a schema allows and whether a cycle
// cut the walk short. A result that no cycle cut is cached for the schema,
// so every schema is walked once per conversion however often it is used.
// The returned set is shared: callers must not change it.
//
// Two limits of the cache, both accepted for now: a schema on a cycle is
// never cached and costs a walk per use (the document-wide budget bounds
// that), and a cached result is served at any depth, while a schema first
// met deeper than maxSchemaDepth fails there. Operations are processed in
// a fixed order, so the output stays deterministic either way.
func (d *Document) collectTypes(s *Schema, seen map[*Schema]bool, depth int, w *walk) (found map[string]bool, wasCut bool, err error) {
	if depth > maxSchemaDepth {
		return nil, false, fmt.Errorf("schema nesting deeper than %d", maxSchemaDepth)
	}
	if stepErr := w.step(); stepErr != nil {
		return nil, false, stepErr
	}
	s, err = d.resolveSchema(s)
	if err != nil {
		return nil, false, err
	}
	if s == nil {
		return nil, false, nil
	}
	if got, ok := d.memo().types[s]; ok {
		return got, false, nil
	}
	if seen[s] {
		return nil, true, nil
	}
	seen[s] = true
	defer delete(seen, s)

	own := map[string]bool{}
	cut := false
	collect := func() error {
		if types := s.Types(); len(types) > 0 {
			for _, t := range types {
				if dt, ok := openAPITypes[t]; ok {
					own[dt] = true
				}
			}
			return nil
		}
		// allOf parts all apply: the first part that says something decides.
		for _, part := range s.AllOf {
			sub, c, err := d.collectTypes(part, seen, depth+1, w)
			if err != nil {
				return err
			}
			cut = cut || c
			if len(sub) > 0 {
				for t := range sub {
					own[t] = true
				}
				return nil
			}
		}
		for _, group := range [][]*Schema{s.OneOf, s.AnyOf} {
			for _, part := range group {
				sub, c, err := d.collectTypes(part, seen, depth+1, w)
				if err != nil {
					return err
				}
				cut = cut || c
				for t := range sub {
					own[t] = true
				}
			}
		}
		if len(own) > 0 {
			return nil
		}
		switch {
		case len(s.Properties) > 0 || len(bytes.TrimSpace(s.AdditionalProperties)) > 0:
			own[typeObject] = true
		case s.Items != nil:
			own[typeArray] = true
		case len(s.Enum) > 0:
			for _, e := range s.Enum {
				switch e.(type) {
				case string:
					own[typeString] = true
				case bool:
					own[typeBoolean] = true
				case float64:
					own[typeNumber] = true
				}
			}
		}
		return nil
	}
	if err := collect(); err != nil {
		return nil, false, err
	}
	if !cut {
		d.memo().types[s] = own
	}
	return own, cut, nil
}

// openAPITypes maps the JSON Schema types to DADL parameter types.
var openAPITypes = map[string]string{
	typeString:  typeString,
	typeInteger: typeInteger,
	typeNumber:  typeNumber,
	typeBoolean: typeBoolean,
	typeArray:   typeArray,
	typeObject:  typeObject,
}

func containsSchema(list []*Schema, s *Schema) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, e := range list {
		if e == s {
			return true
		}
	}
	return false
}

// sortedKeys returns the keys of a map in sorted order.
func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
