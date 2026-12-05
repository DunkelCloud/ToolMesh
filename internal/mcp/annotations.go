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
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/config"
)

// The access classes besides accessClassRead that the DADL specification
// names (section 6.4).
const (
	accessClassWrite     = "write"
	accessClassAdmin     = "admin"
	accessClassDangerous = "dangerous"
)

// localReadAnnotations are the hints of a built-in tool that reads, or
// computes, inside ToolMesh: it changes nothing and reaches no backend.
func localReadAnnotations() *backend.ToolAnnotations {
	return &backend.ToolAnnotations{ReadOnlyHint: new(true), OpenWorldHint: new(false)}
}

// discoverToolsAnnotations are the hints of discover_tools. It reads
// ToolMesh's own tool catalog and calls no backend, but it answers with the
// names and descriptions the backends give their tools, text that MCP
// server backends write themselves. openWorldHint is therefore not stated
// as false, as it is for the tools of localReadAnnotations.
func discoverToolsAnnotations() *backend.ToolAnnotations {
	return &backend.ToolAnnotations{ReadOnlyHint: new(true)}
}

// hintsAnnotations returns the hints a value of TOOLMESH_ACCESS_ANNOTATIONS
// (config.AccessHints*) stands for, a new value on every call, and whether
// the value is known. none stands for no hints, nil.
func hintsAnnotations(hints string) (*backend.ToolAnnotations, bool) {
	switch hints {
	case config.AccessHintsRead:
		return &backend.ToolAnnotations{ReadOnlyHint: new(true)}, true
	case config.AccessHintsAdditive:
		return &backend.ToolAnnotations{ReadOnlyHint: new(false), DestructiveHint: new(false)}, true
	case config.AccessHintsWrite:
		return &backend.ToolAnnotations{ReadOnlyHint: new(false)}, true
	case config.AccessHintsAdmin, config.AccessHintsDangerous:
		return &backend.ToolAnnotations{ReadOnlyHint: new(false), DestructiveHint: new(true)}, true
	case config.AccessHintsNone:
		return nil, true
	}
	return nil, false
}

// accessAnnotations returns the hints that follow by default from a tool's
// DADL access class, or nil for a class that says nothing about them.
//
// destructiveHint is stated only where the class tells it. write is not
// read-only, but it does not say that a tool only adds, which is what
// destructiveHint false claims: DADLs classify updates (PUT, PATCH) and
// many deletions as write. A write tool therefore leaves destructiveHint
// at the protocol's default, destructive. admin, privileged changes to
// permissions and settings, and dangerous are destructive. A class a DADL
// defines itself (billing, pii, ...) names a domain, not an effect, and
// gets no hints; neither does a tool without a class. openWorldHint and
// idempotentHint are not stated: the class does not tell them. An operator
// who knows more about the tools of a class sets other hints for it with
// TOOLMESH_ACCESS_ANNOTATIONS (Handler.SetAccessAnnotations).
func accessAnnotations(access string) *backend.ToolAnnotations {
	switch access {
	case accessClassRead, accessClassWrite, accessClassAdmin, accessClassDangerous:
		// The four classes of the specification share their names with
		// the hints values that stand for their default hints.
		a, _ := hintsAnnotations(access)
		return a
	}
	return nil
}

// promotedAnnotations returns the hints tools/list gives a tool under
// expose_tools: those the operator set for its access class, else the
// default ones of the class, or, for a tool without a class, the hints of
// an MCP server whose hints the operator trusts (Descriptor.Annotations,
// set only under trust_annotations).
func (h *Handler) promotedAnnotations(d backend.ToolDescriptor) *backend.ToolAnnotations {
	if d.Access == "" {
		return d.Annotations
	}
	if hints, ok := h.accessHints[d.Access]; ok {
		a, _ := hintsAnnotations(hints)
		return a
	}
	return accessAnnotations(d.Access)
}

// SetAccessAnnotations gives the tools of the named access classes under
// expose_tools other hints than the default ones of their class
// (TOOLMESH_ACCESS_ANNOTATIONS): overrides maps a class to one of the
// config.AccessHints* values. It returns an error, and changes nothing,
// for an unknown value. Call it before the handler serves requests.
//
// An entry covers its class in every backend and unit, also in one added
// later by a reload. So that the operator sees what an entry covers, it
// logs, for the tools under expose_tools at the time of the call, the
// tools an entry marks read-only or only adding, and a warning for every
// class that no such tool carries, most often a misspelled class.
func (h *Handler) SetAccessAnnotations(overrides map[string]string) error {
	classes := slices.Sorted(maps.Keys(overrides))
	for _, class := range classes {
		if _, ok := hintsAnnotations(overrides[class]); !ok {
			return fmt.Errorf("access class %q: unknown hints %q (must be one of %s)", class, overrides[class], strings.Join(config.AccessHintsValues(), ", "))
		}
	}
	if len(overrides) == 0 {
		h.accessHints = nil
		return nil
	}
	h.accessHints = maps.Clone(overrides)

	carriedBy := make(map[string][]string) // access class -> canonical names of the promoted tools
	if promoter, ok := h.backend.(backend.ToolPromoter); ok {
		for _, p := range promoter.PromotedTools() {
			carriedBy[p.Descriptor.Access] = append(carriedBy[p.Descriptor.Access], p.Canonical)
		}
	}
	for _, class := range classes {
		tools := carriedBy[class]
		hints := overrides[class]
		switch {
		case len(tools) == 0:
			h.logger.Warn("TOOLMESH_ACCESS_ANNOTATIONS names an access class that no tool under expose_tools carries; access classes are matched as written",
				"class", class, "hints", hints)
		case hints == config.AccessHintsRead && class != config.AccessHintsRead:
			slices.Sort(tools)
			h.logger.Info("TOOLMESH_ACCESS_ANNOTATIONS marks these tools under expose_tools read-only; a client may call them without asking its user",
				"class", class, "tools", tools)
		case hints == config.AccessHintsAdditive:
			slices.Sort(tools)
			h.logger.Info("TOOLMESH_ACCESS_ANNOTATIONS marks these tools under expose_tools as only adding, never deleting or overwriting",
				"class", class, "tools", tools)
		}
	}
	return nil
}
