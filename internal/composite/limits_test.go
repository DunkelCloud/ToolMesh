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

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/scriptproc"
)

// longTimeout is the time of a composite that is meant to end at another
// limit than its time.
const longTimeout = "20s"

// TestExecute_ScriptLimits: a composite whose code drives a built-in
// function into a deep recursion, past the memory of a run, or past the end
// of its time fails with an error, quickly, and the server goes on. A
// timeout keeps the deadline in the error's chain.
func TestExecute_ScriptLimits(t *testing.T) {
	old := scriptproc.MemoryLimit()
	if err := scriptproc.SetMemoryLimit(96 << 20); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = scriptproc.SetMemoryLimit(old) })

	cases := []struct {
		name     string
		code     string
		timeout  string
		want     string
		deadline bool
	}{
		{"toLocaleString calls itself", `const o = {toString: Object.prototype.toLocaleString}; return String(o);`, "5s", "nested too deeply inside a built-in function", false},
		{"join of a deep array", `let a = []; for (let i = 0; i < 1000000; i++) a = [a]; return a.join().length;`, longTimeout, "was stopped", false},
		{"array growing in a loop", `const a = []; for (;;) a.push({i: a.length});`, longTimeout, "MB of memory, the limit of one run", false},
		{"JSON.stringify of a deep object", `let o = {}; for (let i = 0; i < 60000; i++) o = {a: o}; return JSON.stringify(o).length;`, "1s", "interrupted: composite limits: ", true},
		{"regular expression that backtracks", `return /^(a+)+$(?!x)/.test("a".repeat(27) + "!");`, "300ms", "interrupted: composite limits: ", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			comp := dadl.CompositeDef{Code: tc.code, Timeout: tc.timeout}
			start := time.Now()
			_, err := Execute(context.Background(), &comp, "limits", nil, mockExecutor(nil), map[string]any{})
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error = %v, want it to say %q", err, tc.want)
			}
			if tc.deadline && !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("error = %v, want the deadline in its chain", err)
			}
			if timeout := comp.CompositeTimeout(); time.Since(start) > timeout+16*time.Second {
				t.Errorf("the composite ended after %s", time.Since(start))
			}
		})
	}
}

// TestExecute_ConsoleOutputIsBounded: the lines a composite logs are kept up
// to a limit, and the rest is counted.
func TestExecute_ConsoleOutputIsBounded(t *testing.T) {
	comp := dadl.CompositeDef{Code: `for (let i = 0; i < 3000; i++) console.log("line " + i); return 1;`, Timeout: longTimeout}
	res, err := Execute(context.Background(), &comp, "chatty", nil, mockExecutor(nil), map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ConsoleOutput) != maxConsoleLines+1 {
		t.Fatalf("%d console lines kept, want %d and a note", len(res.ConsoleOutput), maxConsoleLines)
	}
	if note := res.ConsoleOutput[maxConsoleLines]; !strings.Contains(note, "2000 more lines not kept") {
		t.Errorf("note = %q", note)
	}
}

// TestExecute_LargeResult: a composite may return more values than an
// execute_code script may: its code is the operator's.
func TestExecute_LargeResult(t *testing.T) {
	comp := dadl.CompositeDef{Code: `return Array(1100000).fill(0);`, Timeout: longTimeout}
	res, err := Execute(context.Background(), &comp, "large", nil, mockExecutor(nil), map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if list, ok := res.Value.([]any); !ok || len(list) != 1100000 {
		t.Errorf("result has %T of length %d, want 1100000 values", res.Value, len(res.Value.([]any)))
	}
}
