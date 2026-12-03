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

	"github.com/dop251/goja"

	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

// toolErrorClass defines the global ToolError a script tests a caught
// failure against (e instanceof ToolError). It is a function with a frozen
// prototype that inherits from Error.prototype. The gateway does not call
// it to build an error (see ToolErrors); called by a script, it returns an
// Error with that prototype.
const toolErrorClass = `(function () {
  function ToolError(message) {
    const e = new Error(message);
    Object.setPrototypeOf(e, ToolError.prototype);
    return e;
  }
  ToolError.prototype = Object.create(Error.prototype, {
    constructor: {value: ToolError, writable: false, enumerable: false, configurable: false},
  });
  Object.freeze(ToolError.prototype);
  Object.freeze(ToolError);
  return ToolError;
})()`

// ToolErrors installs the global ToolError in rt and returns the function
// that builds the error a failed tool call throws. Both sandboxes,
// composites and execute_code, throw what it returns, so a script catches
// the same thing in either: an Error for which e instanceof ToolError
// holds, whose name is "ToolError", with the fields of the failure as
// enumerable properties (see toolerr.Error.Fields) and, when the sandbox
// set one (see toolerr.Error.Result), the content the backend answered
// with as the property result, which is not enumerable. Call it while the
// runtime is set up, after the lockdown and before a script runs.
//
// No code of the script runs while the error is built. It is made with the
// Error constructor and the ToolError prototype the runtime has when
// ToolErrors is called, so a script that replaces either global later does
// not change what a failed call throws; the prototype is frozen. The
// constructor is called with rt.New. The function goja.AssertConstructor
// returns would do more when no frame of the script is open, as when goja
// itself calls a tool function for a getter of the value a script returned:
// it runs the promise reactions the script left pending, and it takes an
// interrupt raised there for its own error, so that the run's deadline,
// which interrupts once, would be gone.
//
// The error is a plain JavaScript object. It does not wrap the Go error it
// stands for, so a script cannot reach the error chain behind a failure,
// which can hold more than the caller is meant to see.
func ToolErrors(rt *goja.Runtime) func(*toolerr.Error) *goja.Object {
	build := ToolErrorsFromFields(rt)
	return func(te *toolerr.Error) *goja.Object {
		// Only a value of the sandbox becomes the property result: goja
		// would wrap a Go map or slice, and a script must not get hold of
		// one.
		result, _ := te.Result.(goja.Value)
		return build(te.Fields(), result)
	}
}

// ToolErrorsFromFields is ToolErrors for a failure that comes as its fields
// (see toolerr.Error.Fields), as the server hands it to the process a script
// runs in. The function it returns builds the error from the fields and the
// result, a value of rt or nil for none.
func ToolErrorsFromFields(rt *goja.Runtime) func(fields map[string]any, result goja.Value) *goja.Object {
	errorClass := rt.GlobalObject().Get("Error")
	var proto *goja.Object
	if class, err := rt.RunString(toolErrorClass); err == nil {
		if classObj, ok := class.(*goja.Object); ok {
			proto, _ = classObj.Get("prototype").(*goja.Object)
			_ = rt.Set(toolerr.Name, classObj)
		}
	}

	return func(fields map[string]any, result goja.Value) *goja.Object {
		message, _ := fields[toolerr.FieldMessage].(string)

		var obj *goja.Object
		if errorClass != nil {
			if built, err := rt.New(errorClass, rt.ToValue(message)); err == nil {
				obj = built
			}
		}
		if obj == nil {
			obj = rt.NewGoError(errors.New(message))
		}
		if proto != nil {
			_ = obj.SetPrototype(proto)
		}
		// Every field is an own, enumerable property, the message included,
		// so that JSON.stringify(e) and a script that returns the error it
		// caught show the whole failure. The order is fixed.
		define := func(name string, value any) {
			_ = obj.DefineDataProperty(name, rt.ToValue(value), goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_TRUE)
		}
		for _, name := range toolerr.FieldOrder {
			if value, ok := fields[name]; ok {
				define(name, value)
			}
		}
		// The result is not enumerable: it can be large, and a script that
		// returns or serializes the error should not carry it along unasked.
		if result != nil {
			_ = obj.DefineDataProperty(toolerr.FieldResult, result, goja.FLAG_TRUE, goja.FLAG_TRUE, goja.FLAG_FALSE)
		}
		return obj
	}
}
