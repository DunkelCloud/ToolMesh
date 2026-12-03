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
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"

	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
)

// jobComposite is the kind of the job that runs a composite's script in a
// process of its own (see scriptproc).
const jobComposite = "composite"

func init() { scriptproc.Register(jobComposite, runCompositeJob) }

// compositeJob is what the process of a composite's script gets.
type compositeJob struct {
	Name   string          `json:"name"`
	Code   string          `json:"code"`
	Tools  []string        `json:"tools,omitempty"`
	Params json.RawMessage `json:"params,omitempty"`
}

// compositeCallAPI is the server's function for an api.<tool> call.
const compositeCallAPI = "api"

// compositeAPICall is an api.<tool>(params) call of a composite's script.
type compositeAPICall struct {
	Tool   string          `json:"tool"`
	Params json.RawMessage `json:"params,omitempty"`
}

// compositeReply is the server's answer to an api.* call: the failure the
// call throws as a ToolError, or the error it throws as it is, or else the
// value it gives.
type compositeReply struct {
	Failure map[string]any `json:"failure,omitempty"`
	Message string         `json:"message,omitempty"`
	Value   any            `json:"value,omitempty"`
}

// compositeEnd is how a composite's script ended, as its process reports it:
// its result as JSON, or as text when it has no JSON form; or the error it
// ended with, and whether that was the interrupt at the end of its time.
type compositeEnd struct {
	Value       json.RawMessage `json:"value,omitempty"`
	Text        string          `json:"text,omitempty"`
	Error       string          `json:"error,omitempty"`
	Interrupted bool            `json:"interrupted,omitempty"`
}

// serverStop is the reason a script's process was stopped by the server, as
// the interrupt of the runtime carries it.
type serverStop struct{ reason string }

// Error returns the reason, such as "context deadline exceeded".
func (s *serverStop) Error() string { return s.reason }

// runCompositeJob runs a composite's script in its process, with its api.*
// calls handed to the server.
func runCompositeJob(w *scriptproc.Worker, spec json.RawMessage) (any, error) {
	var job compositeJob
	if err := json.Unmarshal(spec, &job); err != nil {
		return nil, fmt.Errorf("read the job: %w", err)
	}
	params := map[string]any{}
	if len(job.Params) > 0 && string(job.Params) != "null" {
		v, err := scriptproc.DecodeValueWithin(job.Params, scriptproc.MaxTrustedValues, scriptproc.MaxTrustedDepth)
		if err != nil {
			return nil, fmt.Errorf("read the parameters of composite %s: %w", job.Name, err)
		}
		m, ok := v.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("the parameters of composite %s are not an object", job.Name)
		}
		params = m
	}

	call := func(tool string, toolParams map[string]any) (any, map[string]any, error) {
		if err := CheckJSONForm(toolParams); err != nil {
			return nil, nil, fmt.Errorf("composite %s: api.%s: %w", job.Name, tool, err)
		}
		args, err := json.Marshal(toolParams)
		if err != nil {
			return nil, nil, fmt.Errorf("composite %s: api.%s: the arguments have no JSON form: %w", job.Name, tool, err)
		}
		data, err := w.Call(compositeCallAPI, compositeAPICall{Tool: tool, Params: args})
		if err != nil {
			return nil, nil, fmt.Errorf("composite %s: api.%s: %w", job.Name, tool, err)
		}
		var reply compositeReply
		if err := json.Unmarshal(data, &reply); err != nil {
			return nil, nil, fmt.Errorf("composite %s: api.%s: read the answer: %w", job.Name, tool, err)
		}
		switch {
		case reply.Failure != nil:
			return nil, reply.Failure, nil
		case reply.Message != "":
			return nil, nil, errors.New(reply.Message)
		}
		return reply.Value, nil, nil
	}
	log := func(line string) {
		if len(line) > maxConsoleBytes {
			line = line[:maxConsoleBytes]
		}
		w.Log(line)
	}
	rt, err := newRuntime(job.Name, job.Tools, params, call, log)
	if err != nil {
		return nil, err
	}
	w.OnStop(func(reason string) {
		rt.Interrupt(fmt.Errorf("composite %s: %w", job.Name, &serverStop{reason: reason}))
	})

	// Wrap code in a strict async IIFE so `await` works on api.* calls; this
	// is the text ScanCode checks. goja processes the microtask queue
	// (Promises) when RunString returns, so the Promise is settled by the
	// time it is inspected.
	ended := func(err error) compositeEnd {
		var stop *serverStop
		return compositeEnd{Error: err.Error(), Interrupted: errors.As(err, &stop)}
	}
	val, err := RunString(rt, WrapScript(job.Code))
	if err != nil {
		if interrupt, ok := Interrupted(err); ok {
			return ended(interrupted(interrupt)), nil
		}
		return ended(ThrownError(err)), nil
	}
	result, err := ResolvePromise(val)
	if err != nil {
		return ended(err), nil
	}
	if result == nil {
		return compositeEnd{}, nil
	}
	data, err := json.Marshal(result)
	if err != nil {
		return compositeEnd{Text: fmt.Sprintf("%v", result)}, nil
	}
	return compositeEnd{Value: data}, nil
}

// CheckJSONForm refuses arguments, as an export of the engine gives them,
// that JSON would carry as something else or not at all: a BigInt, which
// would arrive as a plain number, NaN and the infinities. The error names
// the path to the value.
func CheckJSONForm(params map[string]any) error {
	for key, v := range params {
		if err := checkJSONForm(v, strconv.Quote(key)); err != nil {
			return err
		}
	}
	return nil
}

// checkJSONForm is CheckJSONForm for the value v at path.
func checkJSONForm(v any, path string) error {
	switch x := v.(type) {
	case *big.Int:
		return fmt.Errorf("argument %s is a BigInt, which JSON cannot carry; convert it with Number() or String()", path)
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return fmt.Errorf("argument %s is %v, which JSON cannot carry", path, x)
		}
	case map[string]any:
		for key, item := range x {
			if err := checkJSONForm(item, path+"."+key); err != nil {
				return err
			}
		}
	case []any:
		for i, item := range x {
			if err := checkJSONForm(item, path+"["+strconv.Itoa(i)+"]"); err != nil {
				return err
			}
		}
	}
	return nil
}
