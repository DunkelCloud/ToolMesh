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

// Parts of the errors for a value that cannot be read.
const (
	rvNotReadable = "the script ended with a value that could not be read"
	rvRejected    = "promise rejected: "
)

// TestResolvePromise_ValueThatCannotBeRead: reading what a script ended
// with runs its getters and its toString. What they throw comes back as an
// error; goja raises it as a panic, which would end the process when it
// passes a goroutine without a recover.
func TestResolvePromise_ValueThatCannotBeRead(t *testing.T) {
	cases := []struct {
		name string
		code string
		want string
	}{
		{
			name: "getter of the fulfilled value throws",
			code: `(async () => ({get x() { throw new Error("boom") }}))()`,
			want: rvNotReadable + ": Error: boom",
		},
		{
			name: "getter in a nested value throws",
			code: `(async () => ({a: [{get x() { throw new Error("deep") }}]}))()`,
			want: rvNotReadable + ": Error: deep",
		},
		{
			name: "rejected with an object without prototype",
			code: `(async () => { throw Object.create(null) })()`,
			want: rvNotReadable + ": TypeError",
		},
		{
			name: "rejected with a value whose toString throws",
			code: `(async () => { throw {toString() { throw new Error("nested") }} })()`,
			want: rvNotReadable + ": Error: nested",
		},
		{
			name: "value that is no promise, with a getter that throws",
			code: `({get x() { throw new Error("top") }})`,
			want: rvNotReadable + ": Error: top",
		},
		{
			name: "rejected with an Error",
			code: `(async () => { throw new Error("plain") })()`,
			want: rvRejected + "Error: plain",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rt := goja.New()
			val, err := rt.RunString(tc.code)
			if err != nil {
				t.Fatalf("RunString: %v", err)
			}
			result, err := ResolvePromise(val)
			if err == nil {
				t.Fatalf("no error, result = %v", result)
			}
			if result != nil {
				t.Errorf("result = %v, want nil", result)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

// TestResolvePromise_InterruptStaysInTheChain: a getter that does not
// return is ended by the interrupt of the caller. The caller must be able
// to tell that from a failure of the script.
func TestResolvePromise_InterruptStaysInTheChain(t *testing.T) {
	rt := goja.New()
	val, err := rt.RunString(`(async () => ({get x() { for (;;) {} }}))()`)
	if err != nil {
		t.Fatalf("RunString: %v", err)
	}
	timer := time.AfterFunc(50*time.Millisecond, func() { rt.Interrupt(context.DeadlineExceeded) })
	defer timer.Stop()

	_, err = ResolvePromise(val)
	if err == nil {
		t.Fatal("no error for a getter that does not return")
	}
	var interrupt *goja.InterruptedError
	if !errors.As(err, &interrupt) {
		t.Errorf("error %q does not hold the interrupt", err)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error %q does not hold the cause of the interrupt", err)
	}
}

// TestResolvePromise_ReadsTheValueOnce: a value that is no promise was
// exported twice, and its getters ran twice.
func TestResolvePromise_ReadsTheValueOnce(t *testing.T) {
	rt := goja.New()
	reads := 0
	if err := rt.Set("read", func() int { reads++; return reads }); err != nil {
		t.Fatalf("Set: %v", err)
	}
	val, err := rt.RunString(`({get x() { return read() }})`)
	if err != nil {
		t.Fatalf("RunString: %v", err)
	}
	if _, err := ResolvePromise(val); err != nil {
		t.Fatalf("ResolvePromise: %v", err)
	}
	if reads != 1 {
		t.Errorf("the getter ran %d times, want once", reads)
	}
}

// TestDetached: the error goja returns for an exception is tied to the
// script. Its text is made by the toString of the thrown value, and its
// place in a chain by reading a property of that value. Detached takes the
// text once and returns an error that runs no code of the script.
func TestDetached(t *testing.T) {
	t.Run("text of an exception", func(t *testing.T) {
		_, err := goja.New().RunString(`throw new Error("plain")`)
		if got := Detached(err); got == nil || !strings.HasPrefix(got.Error(), "Error: plain") {
			t.Errorf("Detached = %v, want the text of the exception", got)
		}
	})

	t.Run("thrown value whose toString throws", func(t *testing.T) {
		_, err := goja.New().RunString(`throw {toString() { throw new Error("nested") }}`)
		if got := Detached(err); got == nil || got.Error() != unreadableText {
			t.Errorf("Detached = %v, want %q", got, unreadableText)
		}
	})

	t.Run("thrown value whose toString does not return", func(t *testing.T) {
		rt := goja.New()
		_, err := rt.RunString(`throw {toString() { for (;;) {} }}`)
		timer := time.AfterFunc(50*time.Millisecond, func() { rt.Interrupt(context.DeadlineExceeded) })
		defer timer.Stop()
		got := Detached(err)
		if InterruptOf(got) == nil || !errors.Is(got, context.DeadlineExceeded) {
			t.Errorf("Detached = %v, want the interrupt", got)
		}
	})

	t.Run("no code of the script runs for the chain", func(t *testing.T) {
		rt := goja.New()
		reads := 0
		if err := rt.Set("read", func() { reads++ }); err != nil {
			t.Fatalf("Set: %v", err)
		}
		if err := rt.Set("goError", rt.NewGoError(errors.New("from Go"))); err != nil {
			t.Fatalf("Set: %v", err)
		}
		// goja answers Unwrap of an exception by reading the property
		// value of a thrown error of its own kind.
		_, err := rt.RunString(`Object.defineProperty(goError, "value", {get() { read(); throw new Error("ran") }}); throw goError`)
		if err == nil {
			t.Fatal("RunString returned no error")
		}
		if InterruptOf(err) != nil {
			t.Error("InterruptOf found an interrupt in an exception")
		}
		got := Detached(err)
		if got == nil || !strings.Contains(got.Error(), "from Go") {
			t.Errorf("Detached = %v, want the text of the thrown error", got)
		}
		if errors.Is(got, context.DeadlineExceeded) {
			t.Error("the detached error matches a deadline")
		}
		if reads != 0 {
			t.Errorf("the getter of the thrown error ran %d times", reads)
		}
	})

	t.Run("call stack that grew too deep", func(t *testing.T) {
		// The sandboxes limit the depth of calls; without a limit this
		// script would run until the memory is used up.
		rt := goja.New()
		rt.SetMaxCallStackSize(64)
		_, err := rt.RunString(`function f() { return f() } f()`)
		if got := Detached(err); got == nil || !strings.HasPrefix(got.Error(), "stack overflow at f ") {
			t.Errorf("Detached = %v, want it to name the stack overflow", got)
		}
	})

	t.Run("an interrupt stays what it is", func(t *testing.T) {
		rt := goja.New()
		rt.Interrupt(context.DeadlineExceeded)
		_, err := rt.RunString(`for (;;) {}`)
		if got := Detached(err); got != err { //nolint:errorlint // identity is the point
			t.Errorf("Detached = %v, want the interrupt itself", got)
		}
		if nil != Detached(nil) {
			t.Error("Detached(nil) is not nil")
		}
	})
}

// TestRunString_PanicOfTheEngine: goja settles a promise through functions
// a script can supply, and calls them while it works off the jobs of a
// run, outside of the guard that catches what a script throws. What they
// throw comes back as an error.
func TestRunString_PanicOfTheEngine(t *testing.T) {
	const species = `class P extends Promise { static get [Symbol.species]() {
		return function(executor) { executor(%s, () => {}) } } }
		P.resolve(1).then(x => x); 1`

	_, err := RunString(goja.New(), strings.Replace(species, "%s", `() => { throw new Error("settled") }`, 1))
	if err == nil || !strings.HasPrefix(err.Error(), "Error: settled") {
		t.Errorf("function that throws: error = %v", err)
	}

	rt := goja.New()
	timer := time.AfterFunc(50*time.Millisecond, func() { rt.Interrupt(context.DeadlineExceeded) })
	defer timer.Stop()
	_, err = RunString(rt, strings.Replace(species, "%s", `() => { for (;;) {} }`, 1))
	if InterruptOf(err) == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("function that does not return: error = %v, want the interrupt", err)
	}

	val, err := RunString(goja.New(), `1 + 1`)
	if err != nil || val.ToInteger() != 2 {
		t.Errorf("plain code: %v, %v", val, err)
	}

	// The same for a function called from Go.
	rt = goja.New()
	if _, err := rt.RunString(strings.Replace("function settle() { "+species+" }", "%s", `() => { throw new Error("settled") }`, 1)); err != nil {
		t.Fatalf("RunString: %v", err)
	}
	settle, ok := goja.AssertFunction(rt.Get("settle"))
	if !ok {
		t.Fatal("settle is not a function")
	}
	if _, err := Call(settle, goja.Undefined()); err == nil || !strings.HasPrefix(err.Error(), "Error: settled") {
		t.Errorf("Call: error = %v", err)
	}
}

// TestExecute_ErrorTextThatDoesNotReturn: a composite that leaves its
// wrapper and throws a value whose toString does not return ends at its
// timeout, and the error says that it was interrupted.
func TestExecute_ErrorTextThatDoesNotReturn(t *testing.T) {
	noCalls := func(context.Context, string, map[string]any) (any, error) { return nil, nil }
	_, err := Execute(context.Background(), &dadl.CompositeDef{
		Code:    `})(); throw {toString() { for (;;) {} }}; (function(){`,
		Timeout: "200ms",
	}, "probe", nil, noCalls, nil)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want the deadline", err)
	}
	if !strings.HasPrefix(err.Error(), "composite probe: interrupted: ") {
		t.Errorf("error = %q, want it to say that the composite was interrupted", err)
	}
}

// TestExecute_ValueThatCannotBeRead: a composite that ends with a value
// whose getter throws fails with an error, and one whose getter does not
// return ends at its timeout.
func TestExecute_ValueThatCannotBeRead(t *testing.T) {
	noCalls := func(context.Context, string, map[string]any) (any, error) { return nil, nil }

	_, err := Execute(context.Background(), &dadl.CompositeDef{
		Code:    `return {get x() { throw new Error("boom") }};`,
		Timeout: "5s",
	}, "probe", nil, noCalls, nil)
	if err == nil || !strings.Contains(err.Error(), "composite probe: "+rvNotReadable+": Error: boom") {
		t.Errorf("getter that throws: error = %v", err)
	}

	_, err = Execute(context.Background(), &dadl.CompositeDef{
		Code:    `return {get x() { for (;;) {} }};`,
		Timeout: "200ms",
	}, "probe", nil, noCalls, nil)
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("getter that does not return: error = %v, want the deadline", err)
	}
}
