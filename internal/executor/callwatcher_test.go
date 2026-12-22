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

package executor

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/dadl"
	"github.com/DunkelCloud/ToolMesh/internal/telemetry"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

const watchNote = "see the setup help"

// callLog is a CallWatcher that keeps what it is told and has a note for
// every failure.
type callLog struct {
	ended []string
}

func (c *callLog) CallEnded(backendName string, success bool, class toolerr.Class) {
	c.ended = append(c.ended, fmt.Sprintf("%s %v %s", backendName, success, class))
}

func (c *callLog) SetupHelp(string, toolerr.Class) string { return watchNote }

// TestExecuteTool_CallWatcher follows a call through every way it can end:
// what the watcher hears, and whether the answer points to the setup help.
func TestExecuteTool_CallWatcher(t *testing.T) {
	answer := func(result *backend.ToolResult, err error) func(context.Context, string, map[string]any) (*backend.ToolResult, error) {
		return func(context.Context, string, map[string]any) (*backend.ToolResult, error) { return result, err }
	}
	failed := func(code string) *backend.ToolResult {
		return &backend.ToolResult{IsError: true, Metadata: map[string]any{backend.MetadataKeyErrorCode: code}}
	}
	tests := []struct {
		name        string
		requiredFor []string
		deny        bool
		answer      func(context.Context, string, map[string]any) (*backend.ToolResult, error)
		want        string
		wantNote    bool
	}{
		{name: "success", answer: answer(&backend.ToolResult{}, nil), want: "wiki true "},
		{name: "error result", answer: answer(failed(dadl.ErrCodeUnauthorized), nil), want: "wiki false auth", wantNote: true},
		{name: "result without a class", answer: answer(failed("made_up"), nil), want: "wiki false ", wantNote: true},
		{name: "error", answer: answer(nil, context.DeadlineExceeded), want: "wiki false timeout", wantNote: true},
		{name: "error without a class", answer: answer(nil, errors.New("boom")), want: "wiki false ", wantNote: true},
		{
			name:   "the user has to store a credential",
			answer: answer(failed(toolerr.UserCredentialCodePrefix+"missing"), nil), want: "wiki false auth",
		},
		{name: "hint not read", requiredFor: []string{testAccessWrite}, want: "wiki false policy"},
		{name: "not authorized", deny: true, want: "wiki false policy"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			be := newHintGateBackend(tc.requiredFor...)
			be.executeFunc = tc.answer
			exec := New(nil, nil, be, nil, nil, 30*time.Second, newTestLogger(), nil, nil)
			if tc.deny {
				exec = New(denyAll{}, nil, be, nil, nil, 30*time.Second, newTestLogger(), nil, nil)
			}
			var calls callLog
			exec.SetCallWatcher(&calls)

			result, err := exec.ExecuteTool(hintGateCtx(), ExecuteToolRequest{ToolName: hintGateWrite})
			if !slices.Equal(calls.ended, []string{tc.want}) {
				t.Errorf("the watcher heard %q, want %q", calls.ended, tc.want)
			}
			note := ""
			var failure *toolerr.Error
			switch {
			case errors.As(err, &failure):
				note = failure.SetupHelp
			case err != nil:
				t.Fatalf("err = %#v, want a *toolerr.Error", err)
			default:
				note = result.SetupHelp
			}
			if (note == watchNote) != tc.wantNote {
				t.Errorf("note = %q, want one: %v", note, tc.wantNote)
			}
		})
	}
}

// Without a watcher, calls end as they always did.
func TestExecuteTool_NoCallWatcher(t *testing.T) {
	be := newHintGateBackend()
	be.executeFunc = func(context.Context, string, map[string]any) (*backend.ToolResult, error) {
		return nil, errors.New("boom")
	}
	exec := New(nil, nil, be, nil, nil, 30*time.Second, newTestLogger(), nil, nil)
	if _, err := exec.ExecuteTool(hintGateCtx(), ExecuteToolRequest{ToolName: hintGateWrite}); err == nil {
		t.Error("the error of the backend got lost")
	}
}

// The class of a failure reaches the telemetry counters.
func TestExecuteTool_TelemetryErrorClass(t *testing.T) {
	be := newHintGateBackend()
	be.executeFunc = func(context.Context, string, map[string]any) (*backend.ToolResult, error) {
		return nil, context.DeadlineExceeded
	}
	dir := t.TempDir()
	tc := telemetry.New(dir, "test", slog.New(slog.DiscardHandler))
	tc.RegisterBackend(hintGateBackendName, "hash")
	exec := New(nil, nil, be, nil, nil, 30*time.Second, newTestLogger(), tc, nil)
	for range 2 {
		_, _ = exec.ExecuteTool(hintGateCtx(), ExecuteToolRequest{ToolName: hintGateWrite})
	}

	// A collector whose context has ended writes its counters down.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	tc.Run(ctx)
	files, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("state files = %v, %v, want one", files, err)
	}
	data, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	var state struct {
		Telemetry struct {
			Counters map[string]struct {
				ErrorClasses map[toolerr.Class]int `json:"error_classes"`
			} `json:"counters"`
		} `json:"telemetry"`
	}
	if err := json.Unmarshal(data, &state); err != nil {
		t.Fatal(err)
	}
	if got := state.Telemetry.Counters["hash"].ErrorClasses; !maps.Equal(got, map[toolerr.Class]int{toolerr.ClassTimeout: 2}) {
		t.Errorf("counted classes = %v, want timeout 2", got)
	}
}
