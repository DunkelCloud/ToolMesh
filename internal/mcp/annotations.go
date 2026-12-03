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

import "github.com/DunkelCloud/ToolMesh/internal/backend"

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

// accessAnnotations returns the hints that follow from a tool's DADL access
// class, or nil for a class that says nothing about them.
//
// destructiveHint is stated only where the class tells it. write is not
// read-only, but it does not say that a tool only adds, which is what
// destructiveHint false claims: DADLs classify updates (PUT, PATCH) and
// many deletions as write. A write tool therefore leaves destructiveHint
// at the protocol's default, destructive. admin, privileged changes to
// permissions and settings, and dangerous are destructive. A class a DADL
// defines itself (billing, pii, ...) names a domain, not an effect, and
// gets no hints; neither does a tool without a class. openWorldHint and
// idempotentHint are not stated: the class does not tell them.
func accessAnnotations(access string) *backend.ToolAnnotations {
	switch access {
	case accessClassRead:
		return &backend.ToolAnnotations{ReadOnlyHint: new(true)}
	case accessClassWrite:
		return &backend.ToolAnnotations{ReadOnlyHint: new(false)}
	case accessClassAdmin, accessClassDangerous:
		return &backend.ToolAnnotations{ReadOnlyHint: new(false), DestructiveHint: new(true)}
	}
	return nil
}

// promotedAnnotations returns the hints tools/list gives a tool under
// expose_tools: those of its access class, or, for a tool without one, the
// hints of an MCP server whose hints the operator trusts
// (Descriptor.Annotations, set only under trust_annotations).
func promotedAnnotations(d backend.ToolDescriptor) *backend.ToolAnnotations {
	if d.Access != "" {
		return accessAnnotations(d.Access)
	}
	return d.Annotations
}
