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

package mcp

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
)

const testSetupNote = "setup help: https://example.com/help"

// helpfulWatcher is a call watcher that has the note for every failure.
type helpfulWatcher struct{}

func (helpfulWatcher) CallEnded(string, bool, toolerr.Class)  {}
func (helpfulWatcher) SetupHelp(string, toolerr.Class) string { return testSetupNote }

// newSetupHelpHandler returns a handler whose backend answers every call
// with answer.
func newSetupHelpHandler(answer func(string, map[string]any) (*backend.ToolResult, error)) *Handler {
	be := newHintfulBackend("")
	be.handler = answer
	exec := executor.New(nil, nil, be, nil, nil, 5*time.Second, newQuietMCPLogger(), nil, nil)
	exec.SetCallWatcher(helpfulWatcher{})
	return NewHandler(exec, be, nil, "", nil, newQuietMCPLogger(), false)
}

func failedAnswer(string, map[string]any) (*backend.ToolResult, error) {
	return &backend.ToolResult{
		IsError: true,
		Content: []any{map[string]any{contentKeyType: contentKeyText, contentKeyText: "HTTP 401"}},
	}, nil
}

// The pointer to the setup help follows the failure as a block of its own.
func TestHandleToolCall_SetupHelp(t *testing.T) {
	result, err := newSetupHelpHandler(failedAnswer).HandleToolCall(ctxForUser("alice"), testToolFoo, map[string]any{})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Content) != 2 {
		t.Fatalf("content = %+v, want the failure and the note", result.Content)
	}
	for i, want := range []string{"HTTP 401", testSetupNote} {
		block, _ := result.Content[i].(map[string]any)
		if block[contentKeyText] != want {
			t.Errorf("block %d = %v, want %q", i, block, want)
		}
	}

	result, err = newSetupHelpHandler(nil).HandleToolCall(ctxForUser("alice"), testToolFoo, map[string]any{})
	if err != nil || len(result.Content) != 1 {
		t.Errorf("a success carries more than its result: %+v, %v", result, err)
	}
}

// In execute_code the pointer stands beside the call, for a failure with a
// result and for one without.
func TestCodeRunner_SetupHelp(t *testing.T) {
	answers := map[string]func(string, map[string]any) (*backend.ToolResult, error){
		"error result": failedAnswer,
		"error":        func(string, map[string]any) (*backend.ToolResult, error) { return nil, errors.New("boom") },
	}
	for name, answer := range answers {
		t.Run(name, func(t *testing.T) {
			result, err := newSetupHelpHandler(answer).codeRunner.Execute(ctxForUser("alice"),
				`try { await toolmesh.test_foo({}) } catch (e) { return e.message }`)
			if err != nil {
				t.Fatal(err)
			}
			entries := decodeCallLog(t, result)
			if len(entries) == 0 || entries[0][resultKeyNotice] != testSetupNote {
				t.Errorf("entries = %+v, want the note beside the call", entries)
			}
		})
	}
}

func TestToolCallErrorMessage_SetupHelp(t *testing.T) {
	failure := toolerr.From(errors.New("dial tcp 192.0.2.1:443: refused"))
	failure.SetupHelp = testSetupNote
	got := toolCallErrorMessage(failure)
	if got != msgInternalError+". "+testSetupNote || strings.Contains(got, "192.0.2.1") {
		t.Errorf("message = %q, want the generic one and the note", got)
	}

	failure = toolerr.From(context.DeadlineExceeded)
	failure.SetupHelp = testSetupNote
	if got := toolCallErrorMessage(failure); strings.Contains(got, testSetupNote) {
		t.Errorf("message of a timeout = %q", got)
	}
}

func TestAddNotice(t *testing.T) {
	entry := map[string]any{}
	addNotice(entry, "")
	if len(entry) != 0 {
		t.Errorf("an empty note made the entry %v", entry)
	}
	addNotice(entry, "first")
	addNotice(entry, "second")
	if got := entry[resultKeyNotice]; got != "first\n\nsecond" {
		t.Errorf("notice = %q, want both notes", got)
	}
}
