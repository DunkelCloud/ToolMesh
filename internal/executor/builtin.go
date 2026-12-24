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

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
)

const (
	// auditBackendBuiltin names ToolMesh itself in the audit entry of a
	// tool that belongs to no backend.
	auditBackendBuiltin = "toolmesh"
	// MetricsBackendBuiltin is the backend label of ToolMesh's own tools in
	// the metrics.
	MetricsBackendBuiltin = "builtin"
)

// BuiltinTool is a tool of ToolMesh itself that a call can do something
// with outside the caller's own data, such as upload_file, which requests a
// URL. Its calls go through the pipeline like those of a backend's tool.
type BuiltinTool struct {
	// Name is the tool's name, which grants, denies and policies refer to.
	Name string
	// Access is the access classification the tool counts under.
	Access string
	// Run does the work, with the arguments as the policies left them.
	Run func(ctx context.Context, params map[string]any) (*backend.ToolResult, error)
	// Audit returns the arguments as the audit entry shows them, and
	// metadata of the entry. nil: as for the tool of a backend.
	Audit func(params map[string]any) (shown map[string]any, metadata map[string]string)
}

// Descriptor describes the tool for the checks a caller's rights are listed
// with (AssessTools, FilterAuthorizedTools).
func (t *BuiltinTool) Descriptor() backend.ToolDescriptor {
	return backend.ToolDescriptor{Name: t.Name, Access: t.Access, Builtin: true}
}

// ExecuteBuiltin runs a call of one of ToolMesh's own tools through the
// pipeline of ExecuteTool: authorization, pre-execution gate, the tool,
// post-execution gate and audit. Grants and denies reach the tool by its
// name and its access classification; it belongs to no backend.
func (e *Executor) ExecuteBuiltin(ctx context.Context, tool *BuiltinTool, params map[string]any) (*backend.ToolResult, error) {
	return e.execute(ctx, ExecuteToolRequest{ToolName: tool.Name, Params: params}, tool)
}

// auditParams sets the arguments of the audit entry within limit, and for a
// built-in tool the metadata that describes them.
func auditParams(entry *audit.AuditEntry, builtin *BuiltinTool, params map[string]any, limit audit.ParamLimit) {
	if builtin == nil || builtin.Audit == nil {
		entry.Params = audit.ShownParams(params, limit)
		return
	}
	shown, metadata := builtin.Audit(params)
	entry.Params = audit.ShownParams(shown, limit)
	for key, value := range metadata {
		addMetadata(entry, key, value)
	}
}
