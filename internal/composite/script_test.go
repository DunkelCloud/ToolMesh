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
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dop251/goja"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// speciesScript settles a promise through a function of the script: goja
// calls it while it works off the jobs of a run, outside of the guard that
// catches what a script throws. %s is the body of that function.
const speciesScript = `class P extends Promise { static get [Symbol.species]() {
	return function(executor) { executor(() => { %s }, () => {}) } } }
	P.resolve(1).then(x => x);`

func species(body string) string {
	return strings.Replace(speciesScript, "%s", body, 1)
}

// TestRunString_PanicOfTheEngine: what a function goja calls outside of its
// guard throws comes back as an error. goja raises it as a panic, which
// left RunString and ended the process when the text of the thrown value
// could not be taken either.
func TestRunString_PanicOfTheEngine(t *testing.T) {
	for body, want := range map[string]string{
		`throw new Error("settled")`:                            "Error: settled",
		`throw Object.create(null)`:                             noTextForm,
		`throw {toString() { throw {toString() { throw 1 }} }}`: noTextForm,
	} {
		_, err := RunString(goja.New(), species(body))
		if err == nil || !strings.HasPrefix(err.Error(), want) {
			t.Errorf("%s: error = %v, want %q", body, err, want)
		}
		if _, ok := Interrupted(err); ok {
			t.Errorf("%s: the error is an interrupt", body)
		}
	}

	// A function that does not return is ended by the interrupt, which
	// comes back as rt.RunString returns it.
	rt := goja.New()
	timer := time.AfterFunc(50*time.Millisecond, func() { rt.Interrupt(context.DeadlineExceeded) })
	defer timer.Stop()
	_, err := RunString(rt, species(`for (;;) {}`))
	if _, ok := Interrupted(err); !ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("function that does not return: error = %v, want the interrupt", err)
	}

	val, err := RunString(goja.New(), `1 + 1`)
	if err != nil || val.ToInteger() != 2 {
		t.Errorf("plain code: %v, %v", val, err)
	}
}

// TestRunString_PanicOfGoCode: a panic of Go code a script called is a bug
// and goes on as the panic it is.
func TestRunString_PanicOfGoCode(t *testing.T) {
	errGoBug := errors.New("a bug in Go code")
	rt := goja.New()
	_ = rt.Set("goBug", func(goja.FunctionCall) goja.Value { panic(errGoBug) })
	defer func() {
		if stop, _ := recover().(error); !errors.Is(stop, errGoBug) {
			t.Errorf("panic = %v, want the panic of the Go code", stop)
		}
	}()
	_, err := RunString(rt, species(`goBug()`))
	t.Errorf("error = %v, want the panic of the Go code", err)
}

// TestExecute_PanicOfTheEngine: a composite whose promise is settled by a
// function of its own that throws ends with an error.
func TestExecute_PanicOfTheEngine(t *testing.T) {
	comp := dadl.CompositeDef{Code: species(`throw new Error("settled")`) + ` return 1;`, Timeout: shortTimeout}
	_, err := Execute(context.Background(), &comp, "settle", nil, mockExecutor(nil), map[string]any{})
	if err == nil || !strings.HasPrefix(err.Error(), "composite settle: Error: settled") {
		t.Errorf("error = %v, want the error of the function", err)
	}
}

// TestExecute_DeadlineStaysInTheChain: a composite that runs into the end
// of its time fails with an error that holds the deadline, wherever its
// code was running: in the script, in a getter of the value it returned,
// in the toString of the value it threw or in a function goja settles a
// promise with. A caller tells the timeout from any other failure by it.
func TestExecute_DeadlineStaysInTheChain(t *testing.T) {
	for _, code := range []string{
		`for (;;) {}`,
		`return {get endless() { for (;;) {} }};`,
		`throw {toString() { for (;;) {} }};`,
		species(`for (;;) {}`) + ` return 1;`,
		species(`throw {toString() { for (;;) {} }}`) + ` return 1;`,
	} {
		comp := dadl.CompositeDef{Code: code, Timeout: shortTimeout}
		_, err := Execute(context.Background(), &comp, "late", nil, mockExecutor(nil), map[string]any{})
		if err == nil || !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: error = %v, want the deadline in its chain", code, err)
		}
		if err != nil && !strings.Contains(err.Error(), "interrupted: composite late: ") {
			t.Errorf("%s: error = %q, want it to say that the composite was interrupted", code, err)
		}
	}
}

// TestThrownError_StackOverflow: goja's error for a call stack that grew
// too deep has the place of the call and no text; the error names it.
func TestThrownError_StackOverflow(t *testing.T) {
	// Without a limit the script would run until the memory is used up.
	rt := goja.New()
	rt.SetMaxCallStackSize(64)
	_, err := rt.RunString(`function f() { return f() } f()`)
	if got := ThrownError(err); !strings.HasPrefix(got.Error(), "stack overflow at f ") {
		t.Errorf("ThrownError = %v, want it to name the stack overflow", got)
	}
}

// TestPromiseOf: a value is a Promise or not without any of its code
// running; exporting an object that is none runs its getters.
func TestPromiseOf(t *testing.T) {
	rt := goja.New()
	reads := 0
	_ = rt.Set("read", func() { reads++ })
	for code, want := range map[string]bool{
		`Promise.resolve(1)`:               true,
		`(async () => { throw 1 })()`:      true,
		`({get x() { read(); return 1 }})`: false,
		`({then() { read() }})`:            false,
		`1`:                                false,
		`undefined`:                        false,
	} {
		val, err := rt.RunString(code)
		if err != nil {
			t.Fatalf("%s: %v", code, err)
		}
		if _, ok := PromiseOf(val); ok != want {
			t.Errorf("%s: PromiseOf = %v, want %v", code, ok, want)
		}
	}
	if _, ok := PromiseOf(nil); ok {
		t.Error("PromiseOf(nil) is a Promise")
	}
	if reads != 0 {
		t.Errorf("code of the values ran %d times", reads)
	}
}
