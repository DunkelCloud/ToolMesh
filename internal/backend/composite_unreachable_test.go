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

package backend

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

const (
	urGit       = "git"
	urGitHub    = "git_hub"
	urHubSearch = "hub_search"
	urClashing  = urGitHub + "_search" // git's hub_search and git_hub's search
	urPlain     = "plain"
	urSvcExtB   = "svc_ext_b" // svc's ext_b and svc_ext's b
	urSolo      = "solo"
	urSoloItem  = urSolo + "_item"
	urMsg       = "tool is not reachable: its name is routed to another backend, rename one of the two backends to expose it"
)

// urBackend lists fixed tools, promotes some of them and can be made to
// fail its listing.
type urBackend struct {
	tools  []ToolDescriptor
	promos []Promotion
	fail   bool
}

func (b *urBackend) Execute(_ context.Context, toolName string, _ map[string]any) (*ToolResult, error) {
	return &ToolResult{Content: []any{map[string]any{schemaKeyType: contentTypeText, contentTypeText: toolName}}}, nil
}

func (b *urBackend) ListTools(_ context.Context) ([]ToolDescriptor, error) {
	if b.fail {
		return nil, errors.New("listing failed")
	}
	return b.tools, nil
}

func (b *urBackend) Healthy(_ context.Context) error { return nil }

func (b *urBackend) PromotedTools() []Promotion { return b.promos }

// urSummarized is a passthrough that reports the names of its sub-backends.
type urSummarized struct {
	urBackend
	subs []BackendInfo
}

func (b *urSummarized) BackendSummaries() []BackendInfo { return b.subs }

func urTools(names ...string) []ToolDescriptor {
	out := make([]ToolDescriptor, len(names))
	for i, n := range names {
		out[i] = ToolDescriptor{Name: n, Description: "about " + n}
	}
	return out
}

func urNames(tools []ToolDescriptor) []string {
	out := make([]string, len(tools))
	for i, t := range tools {
		out[i] = t.Name
	}
	return out
}

// urLogger returns a composite logger that writes JSON into a buffer, and
// a function that counts the lines carrying a message.
func urLogger() (*slog.Logger, func(msg string) int) {
	var buf bytes.Buffer
	count := func(msg string) int { return strings.Count(buf.String(), `"msg":"`+msg+`"`) }
	return slog.New(slog.NewJSONHandler(&buf, nil)), count
}

// A tool whose name is routed to another backend than the one that lists
// it is neither listed nor promoted, for a named backend as for a
// passthrough, and the log names it once.
func TestComposite_LeavesOutToolsRoutedElsewhere(t *testing.T) {
	git := &urBackend{
		tools:  urTools(urHubSearch, urPlain),
		promos: []Promotion{{Descriptor: ToolDescriptor{Name: urHubSearch}, Canonical: urGit + "_" + urHubSearch}},
	}
	gitHub := &urBackend{tools: urTools("search")}
	svc := &urSummarized{
		urBackend: urBackend{
			tools:  urTools("svc_a", urSvcExtB),
			promos: []Promotion{{Descriptor: ToolDescriptor{Name: "ext_b"}, Canonical: urSvcExtB}},
		},
		subs: []BackendInfo{{Name: "svc"}},
	}
	svcExt := &urBackend{tools: []ToolDescriptor{{Name: "b", Description: "named svc_ext"}}}
	c := NewCompositeBackend(map[string]ToolBackend{urGit: git, urGitHub: gitHub, "svc_ext": svcExt})
	logger, count := urLogger()
	c.SetLogger(logger)
	c.AddPassthrough(svc)

	for range 3 {
		tools, err := c.ListTools(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		want := []string{urGit + "_" + urPlain, urClashing, urSvcExtB, "svc_a"}
		if got := urNames(tools); !slices.Equal(got, want) {
			t.Fatalf("listed %v, want %v", got, want)
		}
		for _, d := range tools {
			if (d.Name == urClashing && d.Description != "about search") || (d.Name == urSvcExtB && d.Description != "named svc_ext") {
				t.Errorf("%s is described as %q, not as the tool calls reach", d.Name, d.Description)
			}
		}
	}
	if n := count(urMsg); n != 2 {
		t.Errorf("logged %d unreachable tools over three listings, want 2, once each", n)
	}
	if promos := c.PromotedTools(); len(promos) != 0 {
		t.Errorf("promoted %+v, want none: both promotions name tools calls do not reach", promos)
	}
}

// A passthrough that reports no sub-backend names may list any name, so its
// tools are checked one by one even where no backend names nest.
func TestComposite_ChecksPassthroughWithoutSummaries(t *testing.T) {
	solo := &urBackend{tools: []ToolDescriptor{{Name: "item", Description: "named solo"}}}
	c := NewCompositeBackend(map[string]ToolBackend{urSolo: solo})
	c.AddPassthrough(&urBackend{tools: urTools(urSoloItem, "other_x")})

	tools, err := c.ListTools(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := urNames(tools); !slices.Equal(got, []string{urSoloItem, "other_x"}) || tools[0].Description != "named solo" {
		t.Errorf("listed %+v, want %s of the named backend once, and other_x", tools, urSoloItem)
	}
}

// A listing that misses a backend does not forget the unreachable tools
// that backend lists, so the next complete listing does not log them again.
func TestComposite_IncompleteListingKeepsLoggedTools(t *testing.T) {
	git := &urBackend{tools: urTools(urHubSearch)}
	c := NewCompositeBackend(map[string]ToolBackend{urGit: git, urGitHub: &urBackend{tools: urTools("search")}})
	logger, count := urLogger()
	c.SetLogger(logger)

	for i := range 6 {
		git.fail = i%2 == 1
		if _, err := c.ListTools(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(urMsg); n != 1 {
		t.Errorf("logged the unreachable tool %d times, want once", n)
	}
}
