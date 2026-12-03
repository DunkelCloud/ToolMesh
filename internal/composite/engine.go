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

// Package composite implements a sandboxed JavaScript execution engine for
// DADL composite tools. Each execution creates a fresh goja runtime with
// only api.* calls, params, and console.log available.
package composite

import (
	"context"
	"fmt"

	"github.com/dop251/goja"
)

// ToolExecutor is the function signature for executing a primitive tool.
// Returns the parsed result (any JSON-compatible value) and an error.
// The backend package wraps ToolBackend.Execute to match this signature.
type ToolExecutor func(ctx context.Context, toolName string, params map[string]any) (any, error)

// AuditEvent records a single api.* call within a composite execution.
type AuditEvent struct {
	ParentTool string `json:"parent_tool"`
	ChildTool  string `json:"child_tool"`
	LatencyMs  int64  `json:"latency_ms"`
	Error      string `json:"error,omitempty"`
}

// apiCaller makes the api.<tool> call of a composite with params. It returns
// the call's result; or the failure the call throws as a ToolError, as its
// fields (see toolerr.Error.Fields); or an error the call throws as it is,
// such as more calls than a composite may make.
type apiCaller func(tool string, params map[string]any) (result any, failure map[string]any, err error)

// newRuntime creates a fresh goja runtime configured for composite execution:
// params, console.log, which hands each line to log, and one api.<tool> per
// primitive tool, whose calls go to call.
func newRuntime(
	compositeName string,
	toolNames []string,
	params map[string]any,
	call apiCaller,
	log func(line string),
) (*goja.Runtime, error) {
	rt := goja.New()
	// Cap JS call-stack depth so unbounded recursion throws a catchable
	// RangeError instead of growing the runtime stack.
	rt.SetMaxCallStackSize(maxJSCallStackDepth)

	// Lock down the sandbox first, then add the standard text codecs.
	LockdownRuntime(rt)
	InstallTextCodecs(rt)

	// Set up params object
	if params == nil {
		params = make(map[string]any)
	}
	if err := rt.Set("params", params); err != nil {
		return nil, fmt.Errorf("composite %s: set params: %w", compositeName, err)
	}

	// Set up console.log
	consoleObj := rt.NewObject()
	_ = consoleObj.Set("log", func(call goja.FunctionCall) goja.Value {
		parts := make([]string, 0, len(call.Arguments))
		for _, arg := range call.Arguments {
			parts = append(parts, arg.String())
		}
		log(fmt.Sprint(parts))
		return goja.Undefined()
	})
	if err := rt.Set("console", consoleObj); err != nil {
		return nil, fmt.Errorf("composite %s: set console: %w", compositeName, err)
	}

	// Set up api object with one method per primitive tool. A failed call
	// rejects with a ToolError the code can branch on (DADL spec 8.2): the
	// semantic fields are properties next to the (fuller) message text.
	// execute_code throws the same.
	newToolError := ToolErrorsFromFields(rt)
	apiObj := rt.NewObject()
	for _, toolName := range toolNames {
		tn := toolName // capture for closure
		_ = apiObj.Set(tn, func(fc goja.FunctionCall) goja.Value {
			var toolParams map[string]any
			if len(fc.Arguments) > 0 {
				if m, ok := fc.Arguments[0].Export().(map[string]any); ok {
					toolParams = m
				}
			}
			if toolParams == nil {
				toolParams = make(map[string]any)
			}
			result, failure, err := call(tn, toolParams)
			if err != nil {
				panic(rt.NewGoError(err))
			}
			if failure != nil {
				panic(newToolError(failure, nil))
			}
			return rt.ToValue(result)
		})
	}
	if err := rt.Set("api", apiObj); err != nil {
		return nil, fmt.Errorf("composite %s: set api: %w", compositeName, err)
	}

	return rt, nil
}
