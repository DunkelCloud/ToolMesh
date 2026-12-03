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

// TestErrorText_ThrownValueWithoutText: the text of an exception is made by
// the toString of the thrown value, which can throw in turn.
func TestErrorText_ThrownValueWithoutText(t *testing.T) {
	rt := goja.New()
	_, err := rt.RunString(`throw {toString() { throw new Error("nested") }}`)
	if err == nil {
		t.Fatal("RunString returned no error")
	}
	if got := ErrorText(err); got != unreadableText {
		t.Errorf("ErrorText = %q, want %q", got, unreadableText)
	}

	_, err = rt.RunString(`throw new Error("plain")`)
	if err == nil {
		t.Fatal("RunString returned no error")
	}
	if got := ErrorText(err); !strings.HasPrefix(got, "Error: plain") {
		t.Errorf("ErrorText = %q, want the text of the exception", got)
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
