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
	"maps"
	"math"
	"math/big"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/DunkelCloud/ToolMesh/internal/composite"
	"github.com/dop251/goja"
)

// Kinds of values without a JSON form, as a script reads them.
const (
	problemNoJSON  = "which JSON cannot carry"
	problemBigInts = "whose BigInt values JSON cannot carry; convert it with Array.from(value, Number) or Array.from(value, String)"
	problemSymbol  = "is a Symbol, " + problemNoJSON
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

// Limits of the path an error names: a longer member key, or a longer path,
// is cut short with an ellipsis.
const (
	maxPathKey  = 64  // characters of a member key
	maxPathText = 256 // characters of the whole path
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
	// exportedText is the export of a Symbol object, which goja exports as
	// its description; a String object exports as an object.
	exportedText = reflect.TypeFor[string]()
)

// scriptSandbox is the sandbox of one run as scriptJSON reads values of it:
// the runtime, and Map.prototype.forEach as the runtime had it before the
// script ran. A Map is read with that forEach, so that no code the script
// gave it, such as an iterator of its own, runs. forEach is the Go function
// goja implements it with, called directly: called through goja, with no
// frame of the script open, as when the return value is read, it would run
// the promise reactions the script has left pending.
type scriptSandbox struct {
	rt         *goja.Runtime
	mapForEach func(goja.FunctionCall) goja.Value
}

// newScriptSandbox notes what scriptJSON needs of rt. It is called before
// the script runs: the script can change Map.prototype.
func newScriptSandbox(rt *goja.Runtime) *scriptSandbox {
	sb := &scriptSandbox{rt: rt}
	if ctor, ok := rt.Get("Map").(*goja.Object); ok {
		if proto, ok := ctor.Get("prototype").(*goja.Object); ok {
			if forEach, ok := proto.Get("forEach").(*goja.Object); ok {
				sb.mapForEach, _ = forEach.Export().(func(goja.FunctionCall) goja.Value)
			}
		}
	}
	return sb
}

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
func scriptArgs(ctx context.Context, sb *scriptSandbox, call goja.FunctionCall) (map[string]any, error) {
	arg := call.Argument(0)
	if goja.IsUndefined(arg) || goja.IsNull(arg) {
		return map[string]any{}, nil
	}
	if obj, ok := arg.(*goja.Object); !ok || kindOf(obj) != kindObject {
		return nil, &scriptValueError{problem: "is not a plain object; pass the parameters as one object, such as {id: 1}"}
	}
	v, err := scriptJSON(ctx, sb, arg)
	if err != nil {
		return nil, err
	}
	return v.(map[string]any), nil
}

// scriptReturn returns a script's return value v as JSON (see scriptJSON),
// nil for none. A getter that throws while the value is read ends the run
// with what it threw. One that still runs when the run is interrupted, at
// the end of its time or for a hint stop, ends it as the interrupt ends any
// run (see interruptedRun); one that calls too deeply ends it with that.
// When the interrupt comes while the text of what a getter threw is taken,
// the error is "return value: interrupted" with the reason instead (see
// composite.ThrownError); for a hint stop, the run ends with the stop all
// the same.
func scriptReturn(ctx context.Context, sb *scriptSandbox, v goja.Value) (out any, err error) {
	if v == nil {
		return nil, nil
	}
	// goja's Try hands over what a script throws, but panics with an
	// interrupt or a call stack grown too deep, which no script can catch.
	defer func() {
		switch stop := recover().(type) {
		case nil:
		case *goja.InterruptedError:
			out, err = nil, interruptedRun(stop)
		case *goja.StackOverflowError:
			out, err = nil, fmt.Errorf("execute_code: return value: %w", composite.ThrownError(stop))
		default:
			panic(stop)
		}
	}()
	if ex := sb.rt.Try(func() { out, err = scriptJSON(ctx, sb, v) }); ex != nil {
		return nil, fmt.Errorf("execute_code: return value: %w", composite.ThrownError(ex))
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

// sandboxValue brings v, a value of the server such as a tool result, into
// the sandbox as values of the script's own: objects and arrays made in the
// sandbox, the members of an object in the order of their keys. goja would
// wrap a Go map or slice instead, and export every value the script stores
// into such a wrapper; that export does not end for a Map or Set that
// contains itself. A Go value that is no JSON value comes in as its JSON
// encoding, as null if it has none.
func sandboxValue(rt *goja.Runtime, v any) goja.Value {
	switch x := v.(type) {
	case nil:
		return goja.Null()
	case string, bool, float64, int, int64:
		return rt.ToValue(x)
	case map[string]any:
		if x == nil {
			return goja.Null()
		}
		obj := rt.NewObject()
		for _, k := range slices.Sorted(maps.Keys(x)) {
			_ = obj.DefineDataProperty(k, sandboxValue(rt, x[k]), goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_TRUE)
		}
		return obj
	case []any:
		if x == nil {
			return goja.Null()
		}
		items := make([]any, len(x))
		for i, item := range x {
			items[i] = sandboxValue(rt, item)
		}
		return rt.NewArray(items...)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return goja.Null()
	}
	var generic any
	if err := json.Unmarshal(b, &generic); err != nil {
		return goja.Null()
	}
	return sandboxValue(rt, generic)
}

// scriptJSON brings a value of the sandbox to the JSON value it stands for,
// the form in which the gate, the backend and the audit trail see a tool
// call's arguments, and the caller a script's return value. It reads
// objects, arrays, Maps and Sets itself, member by member: goja's export of
// a Map or Set that contains itself does not end.
//
// Objects, arrays, strings, booleans, null and finite numbers stay what
// they are: of an object its own enumerable members with string keys, a
// member or element that is undefined as null. A Number or Boolean object
// becomes the value it wraps, a String object its text as String() reads
// it, through its toString as with JSON.stringify, a Date the text
// Date.prototype.toJSON gives it, a Map the list of its [key, value] pairs
// and a Set the list of its values, in the order they were added. A typed
// array of 8, 16 or 32 bit elements becomes the list of numbers the script
// reads from it; goja would hand it over as a Go slice, which JSON encodes
// as base64 text for Uint8Array. Refused, with the path to the value: NaN
// and ±Infinity, which JSON has no form for (JSON.stringify would write
// null); a BigInt and the 64-bit typed arrays of BigInts, since
// JSON.stringify refuses them too and a JSON number does not hold every
// 64-bit integer exactly; an ArrayBuffer, which holds bytes without saying
// how to read them (a DataView has no own properties and becomes {}, as
// with JSON.stringify); a Symbol, also as an object, a Promise, a Proxy, a
// function, an object that contains itself, and an object with a member
// key that is not valid text, a lone surrogate. A value of more than
// maxScriptValues values, or nested deeper than maxScriptDepth, is refused
// as well; the conversion ends with ctx's error once ctx is done.
func scriptJSON(ctx context.Context, sb *scriptSandbox, v goja.Value) (any, error) {
	c := &scriptConverter{ctx: ctx, sb: sb, onPath: map[*goja.Object]struct{}{}}
	return c.value(v)
}

// scriptConverter converts one value. path leads to the part being
// converted; onPath holds the script objects that contain it, to find one
// that contains itself.
type scriptConverter struct {
	ctx       context.Context
	sb        *scriptSandbox
	values    int // values converted so far
	unchecked int // values converted since ctx was last looked at
	path      []pathStep
	onPath    map[*goja.Object]struct{}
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
	kindIterable                   // a Map or a Set: its entries or values
	kindString                     // a String object: its text, as String() reads it
	kindSymbol                     // a Symbol object: refused like a Symbol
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
	case exportedText:
		return kindSymbol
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
			return nil, c.refuse(problemSymbol)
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
	case kindSymbol:
		return nil, c.refuse(problemSymbol)
	default:
		return c.convert(obj.Export())
	}
}

// object converts the own enumerable members of a script object. goja reads
// a member key with a lone surrogate as text with U+FFFD in its place,
// under which the member is not found, or two members fall together; such
// a key is refused.
func (c *scriptConverter) object(obj *goja.Object) (any, error) {
	leave, err := c.enter(obj)
	if err != nil {
		return nil, err
	}
	defer leave()
	keys := obj.Keys()
	out := make(map[string]any, len(keys))
	for _, k := range keys {
		member := obj.Get(k)
		if _, twice := out[k]; twice || member == nil && strings.ContainsRune(k, utf8.RuneError) {
			return nil, c.refuse("has a member key with a lone surrogate, which is not valid text")
		}
		c.path = append(c.path, keyStep(k))
		v, err := c.value(member)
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
// to the list of its values, in the order they were added. It runs no code
// of the script: goja reads a Set from its own table, and a Map is read
// with the sandbox's own forEach (see mapEntries), not with an iterator the
// script may have given it.
func (c *scriptConverter) iterable(obj *goja.Object) (any, error) {
	leave, err := c.enter(obj)
	if err != nil {
		return nil, err
	}
	defer leave()
	var items []goja.Value
	if obj.ExportType() == exportedMap {
		items, err = c.mapEntries(obj)
	} else if c.sb.rt.ExportTo(obj, &items) != nil {
		err = c.refuse("is a Set that cannot be read, " + problemNoJSON)
	}
	if err != nil {
		return nil, err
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

// mapEntries returns the entries of the Map obj as [key, value] arrays,
// read with the sandbox's own Map.prototype.forEach. It takes no more of
// them than maxScriptValues leaves room for: an entry is at least three
// values, its array, its key and its value.
func (c *scriptConverter) mapEntries(obj *goja.Object) ([]goja.Value, error) {
	if c.sb.mapForEach == nil {
		return nil, c.refuse("is a Map that cannot be read, " + problemNoJSON)
	}
	var entries []goja.Value
	full := false
	collect := func(call goja.FunctionCall) goja.Value {
		if 3*(len(entries)+1) > maxScriptValues-c.values {
			full = true
		} else {
			entries = append(entries, c.sb.rt.NewArray(call.Argument(1), call.Argument(0)))
		}
		return goja.Undefined()
	}
	read := goja.FunctionCall{This: obj, Arguments: []goja.Value{c.sb.rt.ToValue(collect)}}
	if ex := c.sb.rt.Try(func() { c.sb.mapForEach(read) }); ex != nil {
		return nil, c.refuse("is a Map that cannot be read, " + problemNoJSON)
	}
	if full {
		return nil, tooLarge()
	}
	return entries, nil
}

// convert converts a Go value: the export of a script value that holds no
// script object.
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

// goValue converts any other Go value an export gives: a function is
// refused, anything else is taken in its JSON encoding.
func (c *scriptConverter) goValue(v any) (any, error) {
	if _, marshals := v.(json.Marshaler); !marshals && reflect.ValueOf(v).Kind() == reflect.Func {
		return nil, c.refuse("is a function, " + problemNoJSON)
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

// enter notes that the script object obj is being converted and returns
// the function that ends that. An object that is already being converted
// contains itself and is refused, and so is one nested deeper than
// maxScriptDepth.
func (c *scriptConverter) enter(obj *goja.Object) (func(), error) {
	if len(c.path) >= maxScriptDepth {
		return nil, &scriptValueError{pathText(c.path[:1]), fmt.Sprintf("is nested more than %d levels deep", maxScriptDepth)}
	}
	if _, ok := c.onPath[obj]; ok {
		return nil, c.refuse("contains itself, " + problemNoJSON)
	}
	if err := c.spend(1); err != nil {
		return nil, err
	}
	c.onPath[obj] = struct{}{}
	return func() { delete(c.onPath, obj) }, nil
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

// pathText is the path of steps, in the notation of JavaScript, cut short
// after maxPathText characters.
func pathText(steps []pathStep) string {
	path := ""
	for _, s := range steps {
		if len(path) > maxPathText*utf8.UTFMax {
			break // more than maxPathText characters, cut below
		}
		if s.index < 0 {
			path = keyPath(path, s.key)
		} else {
			path = indexPath(path, s.index)
		}
	}
	return clipText(path, maxPathText)
}

// keyPath is the path to the member key of the value at path, in the
// notation of JavaScript: a.b, or a['content-type'] for a key that is no
// identifier. A key is cut short after maxPathKey characters.
func keyPath(path, key string) string {
	key = clipText(key, maxPathKey)
	if key != "" && (key[0] < '0' || key[0] > '9') && sanitizeName(key) == key {
		if path == "" {
			return key
		}
		return path + "." + key
	}
	return path + "['" + pathKeyEscaper.Replace(key) + "']"
}

// clipText is s cut to its first n characters and an ellipsis, or s itself
// if it is no longer.
func clipText(s string, n int) string {
	count := 0
	for i := range s {
		if count == n {
			return s[:i] + "…"
		}
		count++
	}
	return s
}

// pathKeyEscaper escapes a key for a single-quoted JavaScript string.
var pathKeyEscaper = strings.NewReplacer(`\`, `\\`, `'`, `\'`)

// indexPath is the path to element i of the array at path.
func indexPath(path string, i int) string {
	return path + "[" + strconv.Itoa(i) + "]"
}
