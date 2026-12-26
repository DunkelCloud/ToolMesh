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
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/executor"
)

// longList is a backend with many tools.
type longList struct{ codeRunnerTestBackend }

func (*longList) ListTools(context.Context) ([]backend.ToolDescriptor, error) {
	tools := make([]backend.ToolDescriptor, 2000)
	for i := range tools {
		tools[i] = backend.ToolDescriptor{Name: fmt.Sprintf("crm_tool%d", i), Description: strings.Repeat("creates a record in the zone ", 14)}
	}
	return tools, nil
}

// TestDiscoverTools_EndsInTime pins that a pattern which takes long to match
// ends the search, and does not run on after it.
func TestDiscoverTools_EndsInTime(t *testing.T) {
	logger, mb := newQuietMCPLogger(), &longList{}
	h := NewHandler(executor.New(nil, nil, mb, nil, nil, time.Minute, logger, nil, nil), mb, nil, "", nil, logger, false)
	h.matchTime = 50 * time.Millisecond
	start := time.Now()
	res, err := h.HandleToolCall(testCtx(), toolDiscoverTools, map[string]any{argNamePattern: `(.*.*){110}zqzq`})
	if err != nil {
		t.Fatal(err)
	}
	if text := fmt.Sprint(res.Content); !res.IsError || !strings.Contains(text, "takes too long") {
		t.Errorf("after %s: %.200s", time.Since(start), text)
	}
	if n := h.searches.Users(); n != 0 {
		t.Errorf("searches of %d users left", n)
	}
}

// TestSearchLimit pins that a user runs two searches at once, that a third
// waits for one of them, and that other users do not.
func TestSearchLimit(t *testing.T) {
	l := newSearchLimit()
	one, err := startSearch(testCtx(), l)
	if err != nil {
		t.Fatal(err)
	}
	two, err := startSearch(testCtx(), l)
	if err != nil {
		t.Fatal(err)
	}
	short, cancel := context.WithTimeout(testCtx(), 30*time.Millisecond)
	defer cancel()
	if _, err := startSearch(short, l); err == nil {
		t.Error("a third search of the user ran")
	}
	other, err := startSearch(otherUserCtx("someone else"), l)
	if err != nil {
		t.Errorf("another user: %v", err)
	}
	third := make(chan func(), 1)
	go func() {
		release, err := startSearch(testCtx(), l)
		if err != nil {
			t.Errorf("the third search: %v", err)
			release = func() {}
		}
		third <- release
	}()
	one()
	for _, release := range []func(){two, other, <-third} {
		release()
	}
	if n := l.Users(); n != 0 {
		t.Errorf("%d users left", n)
	}
}
