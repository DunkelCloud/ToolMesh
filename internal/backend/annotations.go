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

import "github.com/modelcontextprotocol/go-sdk/mcp"

// ToolAnnotations are the behavior hints the Model Context Protocol defines
// for a tool. A client may decide by them whether to ask its user before a
// call: a tool marked read-only can run without a confirmation, a
// destructive one gets a stronger one. A nil field states nothing, and the
// client applies the protocol's default: not read-only, destructive, not
// idempotent, open world.
//
// The hints are claims about a tool, not guarantees: authorization and the
// gate check every call whatever they say.
type ToolAnnotations struct {
	// ReadOnlyHint true says the tool does not change its environment.
	ReadOnlyHint *bool `json:"readOnlyHint,omitempty"`
	// DestructiveHint true says the tool may delete or overwrite, false
	// that it only adds. It means something only where ReadOnlyHint is not
	// true.
	DestructiveHint *bool `json:"destructiveHint,omitempty"`
	// IdempotentHint true says a repeated call with the same arguments has
	// no further effect. It means something only where ReadOnlyHint is not
	// true.
	IdempotentHint *bool `json:"idempotentHint,omitempty"`
	// OpenWorldHint true says the tool reaches entities outside a closed
	// domain, such as the web; false says it stays inside one.
	OpenWorldHint *bool `json:"openWorldHint,omitempty"`
}

// upstreamAnnotations returns the hints an MCP server declared for a tool,
// or nil when it declared none of them. The SDK reads readOnlyHint and
// idempotentHint as plain booleans, so a hint the server left out and false
// look the same; false is the protocol's default for both, and only true is
// passed on.
func upstreamAnnotations(a *mcp.ToolAnnotations) *ToolAnnotations {
	if a == nil {
		return nil
	}
	var out ToolAnnotations
	if a.ReadOnlyHint {
		out.ReadOnlyHint = new(true)
	}
	if a.IdempotentHint {
		out.IdempotentHint = new(true)
	}
	if a.DestructiveHint != nil {
		out.DestructiveHint = new(*a.DestructiveHint)
	}
	if a.OpenWorldHint != nil {
		out.OpenWorldHint = new(*a.OpenWorldHint)
	}
	if out == (ToolAnnotations{}) {
		return nil
	}
	return &out
}
