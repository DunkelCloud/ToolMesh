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

package composite

import (
	"errors"
	"fmt"
	"reflect"
	"runtime"

	"github.com/dop251/goja"
)

// This file holds what the sandboxes share for dealing with a script from
// the outside: running it, and reading the errors and values it leaves.
// Both can run code of the script where goja has no guard around it. goja
// then raises what that code throws, and the interrupt that ends it, as a
// Go panic; the functions here return it as an error.

// RunString runs code in rt like rt.RunString and returns what goja raises
// with a panic while it does as an error. goja catches what a script
// throws, but not all it calls for a script is inside that guard: the
// functions a promise is settled with can be the script's own (a
// constructor it names through Symbol.species), and goja calls them while
// it works off the jobs of the run. An interrupt raised there is returned
// as the *goja.InterruptedError itself, as rt.RunString returns it.
func RunString(rt *goja.Runtime, code string) (val goja.Value, err error) {
	defer func() {
		if p := recover(); p != nil {
			val, err = nil, raised(p)
		}
	}()
	return rt.RunString(code)
}

// Call calls fn like the goja.Callable it is and returns what goja raises
// with a panic while it does as an error (see RunString).
func Call(fn goja.Callable, this goja.Value, args ...goja.Value) (val goja.Value, err error) {
	defer func() {
		if p := recover(); p != nil {
			val, err = nil, raised(p)
		}
	}()
	return fn(this, args...)
}

// raised is what goja raised with a panic, as an error: the interrupt
// itself, or an error with the text of what was thrown. A fault of the Go
// runtime is not the script's doing and goes on as the panic it is.
func raised(p any) error {
	var (
		text      string
		interrupt *goja.InterruptedError
	)
	switch v := p.(type) {
	case runtime.Error:
		panic(v)
	case *goja.InterruptedError:
		return v
	case error:
		text, interrupt = guardedText(errorText(v))
	case goja.Value:
		text, interrupt = guardedText(v.String)
	default:
		return fmt.Errorf("%v", p)
	}
	if interrupt != nil {
		return interrupt
	}
	return errors.New(text)
}

// unreadableText stands for the text of a thrown value that has none.
const unreadableText = "an exception whose text could not be read"

// Detached returns an error goja returned for a script in a form that is
// safe to keep, to wrap and to read later: a new error with the text of
// err, or, when err holds an interrupt, err as it is.
//
// The error goja returns for an exception is tied to the script. Its text
// is made by the toString of the thrown value, and its place in an error
// chain is answered by reading a property of that value. Both are code of
// the script, which can throw, never return, or call tools, and whoever
// reads the error later would run it where nothing bounds it. Detached
// takes the text once, with care: when that code throws, the text says
// that there is none, and when it is interrupted, Detached returns the
// interrupt.
func Detached(err error) error {
	if err == nil || InterruptOf(err) != nil {
		return err
	}
	text, interrupt := guardedText(errorText(err))
	if interrupt != nil {
		return interrupt
	}
	return errors.New(text)
}

// errorText returns the function that makes the text of err. goja's error
// for a call stack that grew too deep has a place but no text of its own.
func errorText(err error) func() string {
	if overflow, ok := err.(*goja.StackOverflowError); ok { //nolint:errorlint // goja returns and raises it unwrapped
		return func() string { return "stack overflow" + overflow.Error() }
	}
	return err.Error
}

// guardedText calls read, which makes a text by running code of a script.
// It returns the interrupt and no text when that code is interrupted.
func guardedText(read func() string) (text string, interrupt *goja.InterruptedError) {
	defer func() {
		switch p := recover().(type) {
		case nil:
		case runtime.Error:
			panic(p)
		case *goja.InterruptedError:
			text, interrupt = "", p
		default:
			text, interrupt = unreadableText, nil
		}
	}()
	return read(), nil
}

// InterruptOf returns the interrupt that ended a run, when err holds one.
//
// It does not use errors.As. That asks every error in the chain for the
// next one, and a *goja.Exception answers by reading a property of the
// thrown value, which runs code of the script.
func InterruptOf(err error) *goja.InterruptedError {
	for err != nil {
		switch v := err.(type) { //nolint:errorlint // the chain is walked by hand, see above
		case *goja.InterruptedError:
			return v
		case *goja.Exception, *goja.StackOverflowError:
			return nil
		}
		wrapped, ok := err.(interface{ Unwrap() error })
		if !ok {
			return nil
		}
		err = wrapped.Unwrap()
	}
	return nil
}

// typePromise is what goja exports a promise as.
var typePromise = reflect.TypeOf((*goja.Promise)(nil))

// PromiseOf returns val as a promise when it is one. Unlike a type
// assertion on val.Export() it runs no code of the script: exporting an
// object that is no promise calls its getters.
func PromiseOf(val goja.Value) (*goja.Promise, bool) {
	if val == nil || val.ExportType() != typePromise {
		return nil, false
	}
	promise, ok := val.Export().(*goja.Promise)
	return promise, ok
}
