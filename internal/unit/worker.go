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

package unit

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/DunkelCloud/ToolMesh/internal/composite"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
	"github.com/dop251/goja"
)

// jobUnit is the kind of the job that runs a unit's JavaScript in a process
// of its own (see scriptproc): its describe() or one of its tools.
const jobUnit = "unit"

func init() { scriptproc.Register(jobUnit, runUnit) }

// unitJob is what the process of a unit invocation gets: the source, and
// either Describe or the tool to call with its parameters and the
// sub-backend tools it may call.
type unitJob struct {
	Unit       string              `json:"unit"`
	Source     string              `json:"source"`
	SourcePath string              `json:"sourcePath"`
	Describe   bool                `json:"describe,omitempty"`
	Tool       string              `json:"tool,omitempty"`
	Params     json.RawMessage     `json:"params,omitempty"`
	Subs       map[string][]string `json:"subs,omitempty"`
}

// unitCallAPI is the server's function for an api.<sub>.<tool> call.
const unitCallAPI = "api"

// unitAPICall is an api.<sub>.<tool>(params) call of a unit.
type unitAPICall struct {
	Sub    string          `json:"sub"`
	Tool   string          `json:"tool"`
	Params json.RawMessage `json:"params,omitempty"`
}

// unitReply is the server's answer to an api.* call: the error the call
// throws, with Failure naming the server's record of it, or else the value
// it gives.
type unitReply struct {
	Message string `json:"message,omitempty"`
	Failure int    `json:"failure,omitempty"`
	Value   any    `json:"value,omitempty"`
}

// unitEnd is how a unit invocation ended, as its process reports it: the
// resolved value as JSON, or the error. Thrown names the failed api.* call
// whose error the function threw, 0 for none.
type unitEnd struct {
	Value  json.RawMessage `json:"value,omitempty"`
	Error  string          `json:"error,omitempty"`
	Thrown int             `json:"thrown,omitempty"`
}

// runUnit runs a unit job in its process.
func runUnit(w *scriptproc.Worker, spec json.RawMessage) (any, error) {
	var job unitJob
	if err := json.Unmarshal(spec, &job); err != nil {
		return nil, fmt.Errorf("read the job: %w", err)
	}
	rt := newBareRuntime()
	w.OnStop(func(reason string) {
		rt.Interrupt(fmt.Errorf("unit %s: %s", job.Unit, reason))
	})
	if job.Describe {
		return describeUnit(rt, &job), nil
	}
	return callUnitTool(w, rt, &job), nil
}

// describeUnit loads the source and invokes the top-level describe().
func describeUnit(rt *goja.Runtime, job *unitJob) unitEnd {
	if _, err := rt.RunString(job.Source); err != nil {
		return unitEnd{Error: fmt.Sprintf("load %s: %v", job.SourcePath, err)}
	}

	describeVal := rt.Get("describe")
	if describeVal == nil || goja.IsUndefined(describeVal) || goja.IsNull(describeVal) {
		return unitEnd{Error: fmt.Sprintf("unit %s: %s must define a top-level describe() function", job.Unit, job.SourcePath)}
	}
	describeFn, ok := goja.AssertFunction(describeVal)
	if !ok {
		return unitEnd{Error: fmt.Sprintf("unit %s: describe is not callable", job.Unit)}
	}

	result, err := describeFn(goja.Undefined())
	if err != nil {
		return unitEnd{Error: fmt.Sprintf("unit %s: describe() threw: %v", job.Unit, err)}
	}
	resolved, err := composite.ResolvePromise(result)
	if err != nil {
		return unitEnd{Error: fmt.Sprintf("unit %s: describe() promise: %v", job.Unit, err)}
	}
	return valueEnd(job, resolved)
}

// callUnitTool runs the unit's source, looks up the exported function and
// invokes it with the params object, the api.* proxy installed first.
func callUnitTool(w *scriptproc.Worker, rt *goja.Runtime, job *unitJob) unitEnd {
	// failures are the errors the api.* calls threw, by the server's record
	// of the failed call.
	failures := map[*goja.Object]int{}
	if err := installAPI(w, rt, job, failures); err != nil {
		return unitEnd{Error: fmt.Sprintf("unit %s: install api: %v", job.Unit, err)}
	}

	// Provide params via a stable global rather than as a function arg so
	// the wrapper does not have to JSON-encode the params back into JS
	// source.
	params := map[string]any{}
	if len(job.Params) > 0 && string(job.Params) != "null" {
		v, err := scriptproc.DecodeValueWithin(job.Params, scriptproc.MaxTrustedValues, scriptproc.MaxTrustedDepth)
		m, ok := v.(map[string]any)
		if err != nil || !ok {
			return unitEnd{Error: fmt.Sprintf("unit %s: read the parameters: %v", job.Unit, err)}
		}
		params = m
	}
	if err := rt.Set("__toolmesh_params", params); err != nil {
		return unitEnd{Error: fmt.Sprintf("unit %s: set params: %v", job.Unit, err)}
	}

	if _, err := rt.RunString(job.Source); err != nil {
		return unitEnd{Error: fmt.Sprintf("unit %s: load %s: %v", job.Unit, job.SourcePath, err)}
	}

	fnVal := rt.Get(job.Tool)
	if fnVal == nil || goja.IsUndefined(fnVal) || goja.IsNull(fnVal) {
		return unitEnd{Error: fmt.Sprintf("unit %s: tool %q is not exported by %s", job.Unit, job.Tool, job.SourcePath)}
	}
	if _, ok := goja.AssertFunction(fnVal); !ok {
		return unitEnd{Error: fmt.Sprintf("unit %s: %q is not callable", job.Unit, job.Tool)}
	}

	// Wrap the call in an async IIFE so await works regardless of whether
	// the exported function is async, and so the microtask queue drains
	// before RunString returns. The server checked the tool name.
	wrap := fmt.Sprintf(`(async function(){ "use strict"; return await %s(__toolmesh_params); })()`, job.Tool)
	val, err := rt.RunString(wrap)
	if err != nil {
		if interrupt, ok := composite.Interrupted(err); ok {
			return unitEnd{Error: fmt.Sprintf("unit %s: interrupted: %s", job.Unit, interrupt.Value())}
		}
		end := unitEnd{Error: fmt.Sprintf("unit %s: %s threw: %v", job.Unit, job.Tool, err)}
		// The error a failed api.* call threw, when the function let it
		// pass: the server makes that call's error the cause.
		// A type assertion, not errors.As: walking the chain of an
		// exception runs script code (see composite.Interrupted).
		if exception, ok := err.(*goja.Exception); ok { //nolint:errorlint // see above
			if obj, ok := exception.Value().(*goja.Object); ok {
				end.Thrown = failures[obj]
			}
		}
		return end
	}
	resolved, err := composite.ResolvePromise(val)
	if err != nil {
		end := unitEnd{Error: fmt.Sprintf("unit %s: %s: %v", job.Unit, job.Tool, err)}
		// An async function rejects with the error of a failed api.* call
		// it let pass.
		if promise, ok := composite.PromiseOf(val); ok && promise.State() == goja.PromiseStateRejected {
			if obj, ok := promise.Result().(*goja.Object); ok {
				end.Thrown = failures[obj]
			}
		}
		return end
	}
	return valueEnd(job, resolved)
}

// valueEnd is the end of a job that resolved to v.
func valueEnd(job *unitJob, v any) unitEnd {
	if v == nil {
		return unitEnd{}
	}
	data, err := json.Marshal(v)
	if err != nil {
		return unitEnd{Error: fmt.Sprintf("unit %s: the result has no JSON form: %v", job.Unit, err)}
	}
	return unitEnd{Value: data}
}

// newBareRuntime returns a locked-down goja runtime with a console that
// discards its output.
func newBareRuntime() *goja.Runtime {
	rt := goja.New()
	// Cap JS call-stack depth so unbounded recursion throws a catchable
	// RangeError instead of growing the runtime stack.
	rt.SetMaxCallStackSize(maxJSCallStackDepth)
	composite.LockdownRuntime(rt)
	composite.InstallTextCodecs(rt)

	// Minimal console — discards output. Units that need to log should
	// surface signals via _meta or return values instead.
	consoleObj := rt.NewObject()
	_ = consoleObj.Set("log", func(_ goja.FunctionCall) goja.Value { return goja.Undefined() })
	_ = consoleObj.Set("error", func(_ goja.FunctionCall) goja.Value { return goja.Undefined() })
	_ = consoleObj.Set("warn", func(_ goja.FunctionCall) goja.Value { return goja.Undefined() })
	_ = rt.Set("console", consoleObj)

	return rt
}

// installAPI populates api.<sub>.<tool>(args) bindings for the tools the
// server listed. Each call goes to the server, which runs it on the
// sub-backend; the error a call throws is noted in failures.
func installAPI(w *scriptproc.Worker, rt *goja.Runtime, job *unitJob, failures map[*goja.Object]int) error {
	apiObj := rt.NewObject()
	for _, subName := range slices.Sorted(maps.Keys(job.Subs)) {
		if !subBackendNameRE.MatchString(subName) {
			return fmt.Errorf("invalid sub-backend name %q", subName)
		}
		subObj := rt.NewObject()
		for _, toolName := range job.Subs[subName] {
			if !toolNameRE.MatchString(toolName) {
				continue
			}
			owner, tool := subName, toolName // capture
			_ = subObj.Set(tool, func(call goja.FunctionCall) goja.Value {
				var params map[string]any
				if len(call.Arguments) > 0 {
					if m, ok := call.Arguments[0].Export().(map[string]any); ok {
						params = m
					}
				}
				if params == nil {
					params = map[string]any{}
				}
				if err := composite.CheckJSONForm(params); err != nil {
					panic(rt.NewGoError(fmt.Errorf("unit %s: api.%s.%s: %w", job.Unit, owner, tool, err)))
				}
				args, err := json.Marshal(params)
				if err != nil {
					panic(rt.NewGoError(fmt.Errorf("unit %s: api.%s.%s: the arguments have no JSON form: %w", job.Unit, owner, tool, err)))
				}
				data, err := w.Call(unitCallAPI, unitAPICall{Sub: owner, Tool: tool, Params: args})
				if err != nil {
					panic(rt.NewGoError(fmt.Errorf("unit %s: api.%s.%s: %w", job.Unit, owner, tool, err)))
				}
				var reply unitReply
				if err := json.Unmarshal(data, &reply); err != nil {
					panic(rt.NewGoError(fmt.Errorf("unit %s: api.%s.%s: read the answer: %w", job.Unit, owner, tool, err)))
				}
				if reply.Message != "" {
					obj := rt.NewGoError(errors.New(reply.Message))
					if reply.Failure > 0 {
						failures[obj] = reply.Failure
					}
					panic(obj)
				}
				return rt.ToValue(reply.Value)
			})
		}
		if err := apiObj.Set(subName, subObj); err != nil {
			return fmt.Errorf("bind api.%s: %w", subName, err)
		}
	}
	return rt.Set("api", apiObj)
}
