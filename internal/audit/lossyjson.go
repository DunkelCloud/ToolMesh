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

package audit

import (
	"cmp"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strconv"
)

// maxLossyValues bounds the values lossyJSON copies of one field's parts
// that it meets once more, a map, slice or pointer the field holds in
// several places, so that a value whose parts are shared many times over
// stays a bounded copy. Everything met for the first time is copied in
// full.
const maxLossyValues = 10000

// Texts that take the place of a part of a value that lossyJSON cannot
// encode as it is.
const (
	lossyCycle     = "[contains itself]"
	lossyTruncated = "[truncated]"
)

// lossyJSON returns the JSON encoding of v, a field of an audit entry
// (Params, ChildEvents, Metadata or Modifications). A value that has no JSON
// encoding as it stands is encoded lossy rather than refused, so that the
// entry is written all the same: a NaN or infinite number becomes the text
// "NaN", "+Inf" or "-Inf", an invalid raw JSON text (a modification's before
// or after) a JSON string holding it, a part that contains itself the text
// "[contains itself]", and any other value without a JSON form a text that
// names its type. Everything else is kept as it is, except that copies of a
// shared part beyond maxLossyValues values become the text "[truncated]".
// Members of a map are copied in the order of their keys, so which ones
// those are does not depend on the order Go walks a map in.
func lossyJSON(v any) []byte {
	if b, err := json.Marshal(v); err == nil {
		return b
	}
	l := &lossyEncoder{budget: maxLossyValues, onPath: map[uintptr]struct{}{}, seen: map[uintptr]struct{}{}}
	var safe any
	switch x := v.(type) {
	case map[string]any:
		safe = l.params(x)
	case []AuditEntry:
		safe = l.entries(x)
	case []PolicyModification:
		safe = lossyModifications(x)
	default:
		safe = l.value(reflect.ValueOf(v))
	}
	if b, err := json.Marshal(safe); err == nil {
		return b
	}
	// Not reached with the copies above; a JSON string always encodes.
	b, _ := json.Marshal(fmt.Sprintf("[%T without a JSON form]", v))
	return b
}

// lossyEncoder builds the encodable copy of one field. onPath holds the
// maps, slices and pointers that contain the part being copied, seen those
// copied so far; shared is above zero while a part is copied once more,
// which spends budget.
type lossyEncoder struct {
	budget int
	onPath map[uintptr]struct{}
	seen   map[uintptr]struct{}
	shared int
}

// params copies the arguments of a call.
func (l *lossyEncoder) params(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out, _ := l.value(reflect.ValueOf(m)).(map[string]any)
	return out
}

// entries copies the child events of a composite, with their arguments,
// children and modifications.
func (l *lossyEncoder) entries(es []AuditEntry) []AuditEntry {
	if len(es) == 0 {
		return es
	}
	leave, ok := l.enter(reflect.ValueOf(es))
	if !ok {
		return nil
	}
	defer leave()
	out := make([]AuditEntry, len(es))
	for i, e := range es {
		e.Params = l.params(e.Params)
		e.ChildEvents = l.entries(e.ChildEvents)
		e.Modifications = lossyModifications(e.Modifications)
		out[i] = e
	}
	return out
}

// lossyModifications copies policy modifications, a before or after that is
// no valid JSON text as a JSON string of that text.
func lossyModifications(mods []PolicyModification) []PolicyModification {
	if len(mods) == 0 {
		return mods
	}
	out := make([]PolicyModification, len(mods))
	for i, m := range mods {
		m.Before = validRaw(m.Before)
		m.After = validRaw(m.After)
		out[i] = m
	}
	return out
}

// validRaw returns raw when it is a valid JSON text or empty, and otherwise
// the JSON string of its text.
func validRaw(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 {
		return nil
	}
	if json.Valid(raw) {
		return raw
	}
	b, _ := json.Marshal(string(raw))
	return b
}

// value returns a copy of rv that json.Marshal encodes: a number that JSON
// has no form for as text, a map as a map with string keys, a slice or an
// array as a list, an interface or a pointer as what it holds.
func (l *lossyEncoder) value(rv reflect.Value) any {
	if !rv.IsValid() {
		return nil
	}
	if l.shared > 0 {
		if l.budget <= 0 {
			return lossyTruncated
		}
		l.budget--
	}

	switch rv.Kind() {
	case reflect.Float32, reflect.Float64:
		f := rv.Float()
		if math.IsNaN(f) || math.IsInf(f, 0) {
			return strconv.FormatFloat(f, 'g', -1, 64)
		}
		return f
	case reflect.Interface:
		if rv.IsNil() {
			return nil
		}
		return l.value(rv.Elem())
	case reflect.Map:
		if rv.IsNil() {
			return nil
		}
		leave, ok := l.enter(rv)
		if !ok {
			return lossyCycle
		}
		defer leave()
		type member struct {
			name string
			key  reflect.Value
		}
		members := make([]member, 0, rv.Len())
		for _, k := range rv.MapKeys() {
			members = append(members, member{fmt.Sprint(k.Interface()), k})
		}
		slices.SortFunc(members, func(a, b member) int { return cmp.Compare(a.name, b.name) })
		out := make(map[string]any, len(members))
		for _, m := range members {
			out[m.name] = l.value(rv.MapIndex(m.key))
		}
		return out
	case reflect.Slice:
		if rv.IsNil() {
			return nil
		}
		if rv.Type().Elem().Kind() == reflect.Uint8 {
			if raw, ok := rv.Interface().(json.RawMessage); ok {
				return validRaw(raw)
			}
			return rv.Bytes() // base64 text, as json.Marshal writes bytes
		}
		leave, ok := l.enter(rv)
		if !ok {
			return lossyCycle
		}
		defer leave()
		return l.list(rv)
	case reflect.Array:
		return l.list(rv)
	case reflect.Pointer:
		if rv.IsNil() {
			return nil
		}
		if b, err := json.Marshal(rv.Interface()); err == nil {
			return json.RawMessage(b)
		}
		leave, ok := l.enter(rv)
		if !ok {
			return lossyCycle
		}
		defer leave()
		return l.value(rv.Elem())
	default:
		v := rv.Interface()
		if _, err := json.Marshal(v); err != nil {
			return fmt.Sprintf("[%s without a JSON form]", rv.Type())
		}
		return v
	}
}

// list copies the elements of a slice or array.
func (l *lossyEncoder) list(rv reflect.Value) []any {
	out := make([]any, rv.Len())
	for i := range out {
		out[i] = l.value(rv.Index(i))
	}
	return out
}

// enter notes that the map, slice or pointer rv is being copied and returns
// the function that ends that; false when it is being copied already, which
// means it contains itself. Copying it once more spends budget on what it
// holds.
func (l *lossyEncoder) enter(rv reflect.Value) (func(), bool) {
	p := rv.Pointer()
	if _, ok := l.onPath[p]; ok {
		return nil, false
	}
	l.onPath[p] = struct{}{}
	_, again := l.seen[p]
	if again {
		l.shared++
	}
	l.seen[p] = struct{}{}
	return func() {
		delete(l.onPath, p)
		if again {
			l.shared--
		}
	}, true
}
