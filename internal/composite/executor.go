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
	"fmt"
	"runtime"
	"sync"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/dop251/goja"
)

// MaxAPICalls is the maximum number of api.* calls allowed in a single composite execution.
const MaxAPICalls = 50

// Result holds the output of a composite execution.
type Result struct {
	Value         any          `json:"value"`
	ConsoleOutput []string     `json:"console_output,omitempty"`
	AuditEvents   []AuditEvent `json:"audit_events,omitempty"`
}

// timeNow and timeSince are variables to allow test overrides.
var (
	timeNow   = time.Now
	timeSince = time.Since
)

// Execute runs a composite tool in a sandboxed goja runtime.
// A fresh runtime is created per call (no reuse for isolation).
// The executor function is used for api.* calls to primitive tools.
func Execute(
	ctx context.Context,
	comp *dadl.CompositeDef,
	compositeName string,
	toolNames []string,
	executor ToolExecutor,
	params map[string]any,
) (*Result, error) {
	if comp == nil {
		return nil, fmt.Errorf("composite %s: definition is nil", compositeName)
	}

	// Apply timeout
	timeout := comp.CompositeTimeout()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var (
		callCount     int
		mu            sync.Mutex
		auditEvents   []AuditEvent
		consoleOutput []string
	)

	rt, err := newRuntime(
		ctx, compositeName, toolNames, executor, params,
		&callCount, MaxAPICalls, &mu, &auditEvents, &consoleOutput,
	)
	if err != nil {
		return nil, err
	}

	// Set up context cancellation → interrupt the goja runtime
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			rt.Interrupt(fmt.Errorf("composite %s: %w", compositeName, ctx.Err()))
		case <-done:
		}
	}()

	// Wrap code in an async IIFE so `await` works on api.* calls.
	// goja processes the microtask queue (Promises) in leave() when RunString returns,
	// so the Promise will be resolved by the time we inspect it.
	wrappedCode := fmt.Sprintf("(async function() {\n\"use strict\";\n%s\n})()", comp.Code)

	val, err := rt.RunString(wrappedCode)
	if err != nil {
		var interrupt *goja.InterruptedError
		if errors.As(err, &interrupt) {
			// The run is interrupted with the error of its context. Keep
			// it in the chain: a caller tells a deadline that passed from
			// any other failure by it.
			if cause, ok := interrupt.Value().(error); ok {
				return &Result{
					ConsoleOutput: consoleOutput,
					AuditEvents:   auditEvents,
				}, fmt.Errorf("composite %s: interrupted: %w", compositeName, cause)
			}
			return &Result{
				ConsoleOutput: consoleOutput,
				AuditEvents:   auditEvents,
			}, fmt.Errorf("composite %s: interrupted: %s", compositeName, interrupt.Value())
		}
		return &Result{
			ConsoleOutput: consoleOutput,
			AuditEvents:   auditEvents,
		}, fmt.Errorf("composite %s: %w", compositeName, err)
	}

	// Resolve promise — goja's leave() already drained the microtask queue
	result, err := ResolvePromise(val)
	if err != nil {
		return &Result{
			ConsoleOutput: consoleOutput,
			AuditEvents:   auditEvents,
		}, fmt.Errorf("composite %s: %w", compositeName, err)
	}

	return &Result{
		Value:         result,
		ConsoleOutput: consoleOutput,
		AuditEvents:   auditEvents,
	}, nil
}

// ResolvePromise extracts the resolved value from a goja Promise.
// goja processes its microtask queue before returning from RunString,
// so the Promise should already be fulfilled or rejected.
//
// Reading the value runs code of the script once more: exporting an object
// calls its getters, and the text of a rejection is made by the toString of
// the rejected value. No script is running then that could catch what that
// code throws, so goja raises it as a Go panic, and so it does with the
// interrupt that ends a getter which does not return. ResolvePromise
// returns both as an error. An interrupt stays in the chain as a
// *goja.InterruptedError, so that a caller tells a deadline or a stop of
// its own from a failure of the script.
func ResolvePromise(val goja.Value) (result any, err error) {
	defer func() {
		if p := recover(); p != nil {
			result, err = nil, unreadable(p)
		}
	}()

	if val == nil || goja.IsUndefined(val) || goja.IsNull(val) {
		return nil, nil
	}

	promise, ok := val.Export().(*goja.Promise)
	if !ok {
		return val.Export(), nil
	}

	switch promise.State() {
	case goja.PromiseStateFulfilled:
		result := promise.Result()
		if result == nil || goja.IsUndefined(result) || goja.IsNull(result) {
			return nil, nil
		}
		return result.Export(), nil
	case goja.PromiseStateRejected:
		result := promise.Result()
		if result == nil {
			return nil, fmt.Errorf("promise rejected with nil")
		}
		return nil, fmt.Errorf("promise rejected: %s", result.String())
	default:
		return nil, fmt.Errorf("promise still pending after execution")
	}
}

// unreadable is the error for what goja raised while the value a script
// ended with was read. A fault of the Go runtime is not the script's doing
// and goes on as the panic it is.
func unreadable(p any) error {
	switch v := p.(type) {
	case runtime.Error:
		panic(v)
	case *goja.InterruptedError:
		return fmt.Errorf("interrupted: %w", v)
	case error:
		return fmt.Errorf("the script ended with a value that could not be read: %s", ErrorText(v))
	case goja.Value:
		return fmt.Errorf("the script ended with a value that could not be read: %s", valueText(v))
	}
	return fmt.Errorf("the script ended with a value that could not be read: %v", p)
}

// unreadableText stands for the text of a thrown value that has none.
const unreadableText = "an exception whose text could not be read"

// ErrorText is err.Error() for an error goja returned or raised for a
// script. The text of a *goja.Exception is made by the toString of the
// thrown value: code of the script, which can throw in turn or be
// interrupted. ErrorText then says so instead of panicking.
func ErrorText(err error) (text string) {
	defer func() {
		if recover() != nil {
			text = unreadableText
		}
	}()
	return err.Error()
}

// valueText is the text of a value goja raised, with the care of ErrorText.
func valueText(v goja.Value) (text string) {
	defer func() {
		if recover() != nil {
			text = unreadableText
		}
	}()
	return v.String()
}
