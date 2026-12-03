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

package mcp

import (
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"reflect"
	"strconv"
	"strings"
	"time"

	"github.com/dop251/goja"
)

// Kinds of values without a JSON form, as a script reads them.
const (
	problemNoJSON  = "which JSON cannot carry"
	problemBigInts = "whose BigInt values JSON cannot carry; convert it with Array.from(value, Number) or Array.from(value, String)"
)

// scriptValueError reports a value of a script that has no JSON form, with
// the path to it: "ids[1]" or "filter.since" below the value given to
// scriptJSON, empty for that value itself.
type scriptValueError struct {
	path    string
	problem string
}

// Error names the path to the value, quoted, and what is wrong with it.
func (e *scriptValueError) Error() string {
	if e.path == "" {
		return e.problem
	}
	return `"` + e.path + `" ` + e.problem
}

// argumentRefused is the error a script gets for a toolmesh.<name> call
// whose arguments hold a value without a JSON form.
func argumentRefused(name string, err error) error {
	return fmt.Errorf("toolmesh.%s: argument %w; the call was not made", name, err)
}

// scriptArgs returns the arguments of a toolmesh.* call as JSON values: the
// first argument when it is an object, otherwise no arguments. A value in it
// that has no JSON form is refused (see scriptJSON); the error names the
// path to it.
func scriptArgs(call goja.FunctionCall) (map[string]any, error) {
	params := map[string]any{}
	if len(call.Arguments) == 0 {
		return params, nil
	}
	exported, ok := call.Arguments[0].Export().(map[string]any)
	if !ok {
		return params, nil
	}
	v, err := scriptJSON(exported)
	if err != nil {
		return nil, err
	}
	return v.(map[string]any), nil
}

// scriptJSON brings a value exported from the sandbox to the JSON value it
// stands for, the form in which the gate, the backend and the audit trail
// see a tool call's arguments, and the caller a script's return value.
//
// Objects, arrays, strings, booleans, null and finite numbers stay what
// they are. A Date becomes the text Date.prototype.toJSON gives it. A typed
// array of 8, 16 or 32 bit elements becomes the list of numbers the script
// reads from it; goja would hand it over as a Go slice, which JSON encodes
// as base64 text for Uint8Array. Refused, with the path to the value: NaN
// and ±Infinity, which JSON has no form for (JSON.stringify would write
// null); a BigInt and the 64-bit typed arrays of BigInts, since JSON.stringify
// refuses them too and a JSON number does not hold every 64-bit integer
// exactly; an ArrayBuffer, which holds bytes without saying how to read them
// (a DataView has no own properties and becomes {}, as with JSON.stringify);
// a Promise, a Proxy, a function and an object that contains itself.
func scriptJSON(v any) (any, error) {
	c := &scriptConverter{onPath: map[uintptr]struct{}{}}
	return c.convert(v, "")
}

// scriptConverter converts one value; onPath holds the maps and slices that
// contain the value being converted, to find one that contains itself.
type scriptConverter struct {
	onPath map[uintptr]struct{}
}

// convert returns the JSON value of v, found at path.
func (c *scriptConverter) convert(v any, path string) (any, error) {
	switch x := v.(type) {
	case nil, bool, string, int64:
		return x, nil
	case float64:
		if err := finite(x, path); err != nil {
			return nil, err
		}
		return x, nil
	case map[string]any:
		return c.object(x, path)
	case []any:
		return c.array(x, path)
	case time.Time:
		return isoDate(x), nil
	case []uint8:
		return intList(x), nil
	case []int8:
		return intList(x), nil
	case []uint16:
		return intList(x), nil
	case []int16:
		return intList(x), nil
	case []uint32:
		return intList(x), nil
	case []int32:
		return intList(x), nil
	case []float32:
		return floatList(x, path)
	case []float64:
		return floatList(x, path)
	case []int64:
		return nil, &scriptValueError{path, "is a BigInt64Array, " + problemBigInts}
	case []uint64:
		return nil, &scriptValueError{path, "is a BigUint64Array, " + problemBigInts}
	case *big.Int:
		return nil, &scriptValueError{path, "is a BigInt, " + problemNoJSON + "; convert it with Number() or String()"}
	case goja.ArrayBuffer:
		return nil, &scriptValueError{path, "is an ArrayBuffer, " + problemNoJSON + "; pass new Uint8Array(buffer) for its bytes as a list of numbers"}
	case *goja.Promise:
		return nil, &scriptValueError{path, "is a Promise; await it to pass its value"}
	case goja.Proxy:
		return nil, &scriptValueError{path, "is a Proxy, " + problemNoJSON + "; pass a plain object or array"}
	}
	return c.goValue(v, path)
}

// object converts the values of an object.
func (c *scriptConverter) object(m map[string]any, path string) (any, error) {
	leave, err := c.enter(reflect.ValueOf(m), path)
	if err != nil {
		return nil, err
	}
	defer leave()
	out := make(map[string]any, len(m))
	for k, e := range m {
		v, err := c.convert(e, keyPath(path, k))
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

// array converts the elements of an array.
func (c *scriptConverter) array(s []any, path string) (any, error) {
	leave, err := c.enter(reflect.ValueOf(s), path)
	if err != nil {
		return nil, err
	}
	defer leave()
	out := make([]any, len(s))
	for i, e := range s {
		v, err := c.convert(e, indexPath(path, i))
		if err != nil {
			return nil, err
		}
		out[i] = v
	}
	return out, nil
}

// goValue converts a Go value the sandbox was given and the script passes
// on, such as the list toolmesh.discover returns: a slice or a map with
// string keys element by element, anything else through its JSON encoding,
// which is the form the gate saw it in so far.
func (c *scriptConverter) goValue(v any, path string) (any, error) {
	rv := reflect.ValueOf(v)
	if _, marshals := v.(json.Marshaler); !marshals {
		switch {
		case rv.Kind() == reflect.Func:
			return nil, &scriptValueError{path, "is a function, " + problemNoJSON}
		case rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array:
			leave, err := c.enter(rv, path)
			if err != nil {
				return nil, err
			}
			defer leave()
			out := make([]any, rv.Len())
			for i := range out {
				e, err := c.convert(rv.Index(i).Interface(), indexPath(path, i))
				if err != nil {
					return nil, err
				}
				out[i] = e
			}
			return out, nil
		case rv.Kind() == reflect.Map && rv.Type().Key().Kind() == reflect.String:
			leave, err := c.enter(rv, path)
			if err != nil {
				return nil, err
			}
			defer leave()
			out := make(map[string]any, rv.Len())
			iter := rv.MapRange()
			for iter.Next() {
				k := iter.Key().String()
				e, err := c.convert(iter.Value().Interface(), keyPath(path, k))
				if err != nil {
					return nil, err
				}
				out[k] = e
			}
			return out, nil
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, &scriptValueError{path, fmt.Sprintf("has no JSON form (%T)", v)}
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, &scriptValueError{path, fmt.Sprintf("has no JSON form (%T)", v)}
	}
	return out, nil
}

// enter notes that the map or slice rv is being converted and returns the
// function that ends that. A value that is already being converted contains
// itself and is refused. An empty map or slice contains nothing.
func (c *scriptConverter) enter(rv reflect.Value, path string) (func(), error) {
	if rv.Kind() == reflect.Array || rv.Len() == 0 {
		return func() {}, nil
	}
	p := rv.Pointer()
	if _, ok := c.onPath[p]; ok {
		return nil, &scriptValueError{path, "contains itself, " + problemNoJSON}
	}
	c.onPath[p] = struct{}{}
	return func() { delete(c.onPath, p) }, nil
}

// finite refuses NaN and ±Infinity.
func finite(f float64, path string) error {
	switch {
	case math.IsNaN(f):
		return &scriptValueError{path, "is NaN, " + problemNoJSON}
	case math.IsInf(f, 1):
		return &scriptValueError{path, "is Infinity, " + problemNoJSON}
	case math.IsInf(f, -1):
		return &scriptValueError{path, "is -Infinity, " + problemNoJSON}
	}
	return nil
}

// intList is the list of numbers of a typed array with integer elements.
func intList[T int8 | uint8 | int16 | uint16 | int32 | uint32](s []T) []any {
	out := make([]any, len(s))
	for i, n := range s {
		out[i] = int64(n)
	}
	return out
}

// floatList is the list of numbers of a Float32Array or Float64Array, each
// the number the script reads from it. NaN and ±Infinity are refused.
func floatList[T float32 | float64](s []T, path string) (any, error) {
	out := make([]any, len(s))
	for i, n := range s {
		f := float64(n)
		if err := finite(f, indexPath(path, i)); err != nil {
			return nil, err
		}
		out[i] = f
	}
	return out, nil
}

// isoDate is the text Date.prototype.toJSON gives a date: ISO 8601 in UTC
// with milliseconds, and a signed six-digit year outside 0000 to 9999.
func isoDate(t time.Time) string {
	t = t.UTC()
	if y := t.Year(); y < 0 || y > 9999 {
		return fmt.Sprintf("%+07d", y) + t.Format("-01-02T15:04:05.000Z")
	}
	return t.Format("2006-01-02T15:04:05.000Z")
}

// keyPath is the path to the member key of the value at path, in the
// notation of JavaScript: a.b, or a['content-type'] for a key that is no
// identifier.
func keyPath(path, key string) string {
	if key != "" && (key[0] < '0' || key[0] > '9') && sanitizeName(key) == key {
		if path == "" {
			return key
		}
		return path + "." + key
	}
	return path + "['" + pathKeyEscaper.Replace(key) + "']"
}

// pathKeyEscaper escapes a key for a single-quoted JavaScript string.
var pathKeyEscaper = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

// indexPath is the path to element i of the array at path.
func indexPath(path string, i int) string {
	return path + "[" + strconv.Itoa(i) + "]"
}
