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
	"context"
	"encoding/json"
	"errors"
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

// Limits of one value scriptJSON converts: the arguments of a tool call or
// a script's return value.
const (
	// maxScriptValues bounds the values in it, counted as JSON writes them
	// out: a part the script passes twice counts twice, each element of a
	// typed array once.
	maxScriptValues = 1_000_000
	// maxScriptDepth bounds how deeply objects and arrays nest in it.
	maxScriptDepth = 1000
	// scriptCheckEvery is how many values pass between two looks at
	// whether the run is over.
	scriptCheckEvery = 4096
)

// Classes of script objects, as goja names them.
const (
	classArray     = "Array"
	classArguments = "Arguments"
	classString    = "String"
)

// Go types of the exports of script objects that scriptJSON reads itself:
// a goja export of them holds the script objects they hold.
var (
	exportedObject = reflect.TypeFor[map[string]any]()
	exportedList   = reflect.TypeFor[[]any]()
	exportedMap    = reflect.TypeFor[[][2]any]()
	exportedProxy  = reflect.TypeFor[goja.Proxy]()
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
// whose arguments were refused (see scriptArgs). When their conversion
// stopped because the run is over, it is that error.
func argumentRefused(name string, err error) error {
	var refusal *scriptValueError
	if !errors.As(err, &refusal) {
		return fmt.Errorf("execute_code: %w", err)
	}
	return fmt.Errorf("toolmesh.%s: argument %w; the call was not made", name, err)
}

// scriptArgs returns the arguments of a toolmesh.* call as JSON values. The
// first argument is an object with the parameters; none, undefined or null
// means no arguments. Anything else is refused, and so is a value in the
// object that has no JSON form (see scriptJSON); the error names the path
// to it.
func scriptArgs(ctx context.Context, rt *goja.Runtime, call goja.FunctionCall) (map[string]any, error) {
	arg := call.Argument(0)
	if goja.IsUndefined(arg) || goja.IsNull(arg) {
		return map[string]any{}, nil
	}
	if obj, ok := arg.(*goja.Object); !ok || kindOf(obj) != kindObject {
		return nil, &scriptValueError{problem: "is not a plain object; pass the parameters as one object, such as {id: 1}"}
	}
	v, err := scriptJSON(ctx, rt, arg)
	if err != nil {
		return nil, err
	}
	return v.(map[string]any), nil
}

// scriptReturn returns a script's return value v as JSON (see scriptJSON),
// nil for none. A getter that throws while the value is read ends the run
// with what it threw.
func scriptReturn(ctx context.Context, rt *goja.Runtime, v goja.Value) (any, error) {
	if v == nil {
		return nil, nil
	}
	var out any
	var err error
	if ex := rt.Try(func() { out, err = scriptJSON(ctx, rt, v) }); ex != nil {
		return nil, fmt.Errorf("execute_code: return value: %w", ex)
	}
	var refusal *scriptValueError
	switch {
	case errors.As(err, &refusal):
		return nil, fmt.Errorf("execute_code: return value %w", err)
	case err != nil:
		return nil, fmt.Errorf("execute_code: %w", err)
	}
	return out, nil
}

// scriptJSON brings a value of the sandbox to the JSON value it stands for,
// the form in which the gate, the backend and the audit trail see a tool
// call's arguments, and the caller a script's return value. It reads
// objects, arrays, Maps and Sets itself, member by member: goja's export of
// a Map or Set that contains itself does not end.
//
// Objects, arrays, strings, booleans, null and finite numbers stay what
// they are: of an object its own enumerable members with string keys, a
// member or element that is undefined as null. A String, Number or Boolean
// object becomes the value it wraps, a Date the text Date.prototype.toJSON
// gives it, a Map the list of its [key, value] pairs and a Set the list of
// its values. A typed array of 8, 16 or 32 bit elements becomes the list of
// numbers the script reads from it; goja would hand it over as a Go slice,
// which JSON encodes as base64 text for Uint8Array. Refused, with the path
// to the value: NaN and ±Infinity, which JSON has no form for
// (JSON.stringify would write null); a BigInt and the 64-bit typed arrays of
// BigInts, since JSON.stringify refuses them too and a JSON number does not
// hold every 64-bit integer exactly; an ArrayBuffer, which holds bytes
// without saying how to read them (a DataView has no own properties and
// becomes {}, as with JSON.stringify); a Symbol, a Promise, a Proxy, a
// function and an object that contains itself. A value of more than
// maxScriptValues values, or nested deeper than maxScriptDepth, is refused
// as well; the conversion ends with ctx's error once ctx is done.
func scriptJSON(ctx context.Context, rt *goja.Runtime, v goja.Value) (any, error) {
	c := &scriptConverter{ctx: ctx, rt: rt, onPath: map[any]struct{}{}}
	return c.value(v)
}

// scriptConverter converts one value. path leads to the part being
// converted; onPath holds the script objects, and the addresses of the Go
// maps and slices, that contain it, to find one that contains itself.
type scriptConverter struct {
	ctx       context.Context
	rt        *goja.Runtime
	values    int // values converted so far
	unchecked int // values converted since ctx was last looked at
	path      []pathStep
	onPath    map[any]struct{}
}

// pathStep is a step on the path to a value: the key of an object member,
// or the index of an array element.
type pathStep struct {
	key   string
	index int // -1 for a member key
}

// keyStep is the step to the member key of an object.
func keyStep(key string) pathStep { return pathStep{key: key, index: -1} }

// indexStep is the step to element i of an array.
func indexStep(i int) pathStep { return pathStep{index: i} }

// scriptKind is how scriptJSON reads a script object.
type scriptKind int

const (
	kindExported scriptKind = iota // through goja's export, which holds no script object
	kindObject                     // its own enumerable members
	kindArray                      // its elements, from 0 to length-1
	kindIterable                   // a Map or a Set: what iterating over it gives
	kindString                     // a String object: the text it wraps
)

// kindOf tells how scriptJSON reads the script object obj.
func kindOf(obj *goja.Object) scriptKind {
	t := obj.ExportType()
	if t == exportedProxy {
		return kindExported
	}
	switch obj.ClassName() {
	case classArray, classArguments:
		return kindArray
	case classString:
		return kindString
	}
	switch t {
	case exportedObject:
		return kindObject
	case exportedList, exportedMap:
		return kindIterable
	}
	return kindExported
}

// value converts the script value v.
func (c *scriptConverter) value(v goja.Value) (any, error) {
	obj, ok := v.(*goja.Object)
	if !ok {
		switch v.(type) {
		case nil: // a hole of an array
			return c.convert(nil)
		case *goja.Symbol:
			return nil, c.refuse("is a Symbol, " + problemNoJSON)
		}
		return c.convert(v.Export())
	}
	switch kindOf(obj) {
	case kindObject:
		return c.object(obj)
	case kindArray:
		return c.array(obj)
	case kindIterable:
		return c.iterable(obj)
	case kindString:
		return c.convert(obj.String())
	default:
		return c.convert(obj.Export())
	}
}

// object converts the own enumerable members of a script object.
func (c *scriptConverter) object(obj *goja.Object) (any, error) {
	leave, err := c.enter(obj)
	if err != nil {
		return nil, err
	}
	defer leave()
	keys := obj.Keys()
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		c.path = append(c.path, keyStep(k))
		v, err := c.value(obj.Get(k))
		if err != nil {
			return nil, err
		}
		c.path = c.path[:len(c.path)-1]
		out[k] = v
	}
	return out, nil
}

// array converts the elements of a script array or arguments object.
func (c *scriptConverter) array(obj *goja.Object) (any, error) {
	leave, err := c.enter(obj)
	if err != nil {
		return nil, err
	}
	defer leave()
	var n int64
	if l := obj.Get("length"); l != nil {
		n = max(l.ToInteger(), 0)
	}
	if n > int64(maxScriptValues-c.values) {
		return nil, tooLarge()
	}
	out := make([]any, n)
	for i := range out {
		c.path = append(c.path, indexStep(i))
		v, err := c.value(obj.Get(strconv.Itoa(i)))
		if err != nil {
			return nil, err
		}
		c.path = c.path[:len(c.path)-1]
		out[i] = v
	}
	return out, nil
}

// iterable converts a Map to the list of its [key, value] pairs and a Set
// to the list of its values, in the order iterating over it gives them.
func (c *scriptConverter) iterable(obj *goja.Object) (any, error) {
	leave, err := c.enter(obj)
	if err != nil {
		return nil, err
	}
	defer leave()
	var items []goja.Value
	if err := c.rt.ExportTo(obj, &items); err != nil {
		return nil, c.refuse("is a Map or Set that cannot be iterated over, " + problemNoJSON)
	}
	if len(items) > maxScriptValues-c.values {
		return nil, tooLarge()
	}
	out := make([]any, len(items))
	for i, item := range items {
		c.path = append(c.path, indexStep(i))
		v, err := c.value(item)
		if err != nil {
			return nil, err
		}
		c.path = c.path[:len(c.path)-1]
		out[i] = v
	}
	return out, nil
}

// convert converts a Go value: the export of a script value that holds no
// script object, or a value of the server the sandbox was given and the
// script passes on.
func (c *scriptConverter) convert(v any) (any, error) {
	if err := c.spend(1); err != nil {
		return nil, err
	}
	switch x := v.(type) {
	case nil, bool, string, int64:
		return x, nil
	case float64:
		if problem := nonFinite(x); problem != "" {
			return nil, c.refuse(problem)
		}
		return x, nil
	case time.Time:
		return isoDate(x), nil
	case []uint8:
		return intList(c, x)
	case []int8:
		return intList(c, x)
	case []uint16:
		return intList(c, x)
	case []int16:
		return intList(c, x)
	case []uint32:
		return intList(c, x)
	case []int32:
		return intList(c, x)
	case []float32:
		return floatList(c, x)
	case []float64:
		return floatList(c, x)
	case []int64:
		return nil, c.refuse("is a BigInt64Array, " + problemBigInts)
	case []uint64:
		return nil, c.refuse("is a BigUint64Array, " + problemBigInts)
	case *big.Int:
		return nil, c.refuse("is a BigInt, " + problemNoJSON + "; convert it with Number() or String()")
	case goja.ArrayBuffer:
		return nil, c.refuse("is an ArrayBuffer, " + problemNoJSON + "; pass new Uint8Array(buffer) for its bytes as a list of numbers")
	case *goja.Promise:
		return nil, c.refuse("is a Promise; await it to pass its value")
	case goja.Proxy:
		return nil, c.refuse("is a Proxy, " + problemNoJSON + "; pass a plain object or array")
	}
	return c.goValue(v)
}

// goValue converts a Go value the sandbox was given and the script passes
// on, such as a tool result without text: a slice or a map with string
// keys element by element, anything else through its JSON encoding, which
// is the form the gate saw it in so far.
func (c *scriptConverter) goValue(v any) (any, error) {
	rv := reflect.ValueOf(v)
	if _, marshals := v.(json.Marshaler); !marshals {
		switch {
		case rv.Kind() == reflect.Func:
			return nil, c.refuse("is a function, " + problemNoJSON)
		case rv.Kind() == reflect.Slice || rv.Kind() == reflect.Array:
			leave, err := c.enter(goAddress(rv))
			if err != nil {
				return nil, err
			}
			defer leave()
			out := make([]any, rv.Len())
			for i := range out {
				c.path = append(c.path, indexStep(i))
				e, err := c.convert(rv.Index(i).Interface())
				if err != nil {
					return nil, err
				}
				c.path = c.path[:len(c.path)-1]
				out[i] = e
			}
			return out, nil
		case rv.Kind() == reflect.Map && rv.Type().Key().Kind() == reflect.String:
			leave, err := c.enter(goAddress(rv))
			if err != nil {
				return nil, err
			}
			defer leave()
			out := make(map[string]any, rv.Len())
			iter := rv.MapRange()
			for iter.Next() {
				k := iter.Key().String()
				c.path = append(c.path, keyStep(k))
				e, err := c.convert(iter.Value().Interface())
				if err != nil {
					return nil, err
				}
				c.path = c.path[:len(c.path)-1]
				out[k] = e
			}
			return out, nil
		}
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, c.refuse("has no JSON form")
	}
	var out any
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, c.refuse("has no JSON form")
	}
	return out, nil
}

// goAddress is the address of the Go map or slice rv, to find one that
// contains itself; nil for an array or an empty one, which contain nothing.
func goAddress(rv reflect.Value) any {
	if rv.Kind() == reflect.Array || rv.Len() == 0 {
		return nil
	}
	return rv.Pointer()
}

// enter notes that the container key, a script object or the address of a
// Go map or slice, is being converted and returns the function that ends
// that. A container that is already being converted contains itself and is
// refused, and so is one nested deeper than maxScriptDepth. A nil key is a
// container without parts.
func (c *scriptConverter) enter(key any) (func(), error) {
	if len(c.path) >= maxScriptDepth {
		return nil, &scriptValueError{pathText(c.path[:1]), fmt.Sprintf("is nested more than %d levels deep", maxScriptDepth)}
	}
	if key == nil {
		return func() {}, nil
	}
	if _, ok := c.onPath[key]; ok {
		return nil, c.refuse("contains itself, " + problemNoJSON)
	}
	if _, ok := key.(*goja.Object); ok {
		// A Go container counts as a value in convert.
		if err := c.spend(1); err != nil {
			return nil, err
		}
	}
	c.onPath[key] = struct{}{}
	return func() { delete(c.onPath, key) }, nil
}

// spend counts n more values against maxScriptValues, and looks at ctx
// every scriptCheckEvery values.
func (c *scriptConverter) spend(n int) error {
	if n > maxScriptValues-c.values {
		return tooLarge()
	}
	c.values += n
	c.unchecked += n
	if c.unchecked >= scriptCheckEvery {
		c.unchecked = 0
		return c.ctx.Err()
	}
	return nil
}

// tooLarge refuses a value of more than maxScriptValues values.
func tooLarge() error {
	return &scriptValueError{problem: fmt.Sprintf("is too large: more than %d values", maxScriptValues)}
}

// refuse is the error for the part being converted, which has problem.
func (c *scriptConverter) refuse(problem string) error {
	return &scriptValueError{pathText(c.path), problem}
}

// nonFinite names NaN and ±Infinity as a problem, and is empty for any other
// number.
func nonFinite(f float64) string {
	switch {
	case math.IsNaN(f):
		return "is NaN, " + problemNoJSON
	case math.IsInf(f, 1):
		return "is Infinity, " + problemNoJSON
	case math.IsInf(f, -1):
		return "is -Infinity, " + problemNoJSON
	}
	return ""
}

// intList is the list of numbers of a typed array with integer elements.
func intList[T int8 | uint8 | int16 | uint16 | int32 | uint32](c *scriptConverter, s []T) (any, error) {
	if err := c.spend(len(s)); err != nil {
		return nil, err
	}
	out := make([]any, len(s))
	for i, n := range s {
		out[i] = int64(n)
	}
	return out, nil
}

// floatList is the list of numbers of a Float32Array or Float64Array, each
// the number the script reads from it. NaN and ±Infinity are refused.
func floatList[T float32 | float64](c *scriptConverter, s []T) (any, error) {
	if err := c.spend(len(s)); err != nil {
		return nil, err
	}
	out := make([]any, len(s))
	for i, n := range s {
		f := float64(n)
		if problem := nonFinite(f); problem != "" {
			return nil, &scriptValueError{indexPath(pathText(c.path), i), problem}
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

// pathText is the path of steps, in the notation of JavaScript.
func pathText(steps []pathStep) string {
	path := ""
	for _, s := range steps {
		if s.index < 0 {
			path = keyPath(path, s.key)
		} else {
			path = indexPath(path, s.index)
		}
	}
	return path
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
