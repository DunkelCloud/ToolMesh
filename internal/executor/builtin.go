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
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/toolerr"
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
	// Run does the work, with the arguments as the policies left them. The
	// strings of a map[string]string under MetadataKeyAudit in the metadata
	// of its result go into the metadata of the audit entry.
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

// MetadataKeyAudit is the key under which the result of a built-in tool
// carries what its audit entry records about the run. The caller does not
// get it.
const MetadataKeyAudit = "audit"

// auditResult moves what a built-in tool records about its run from the
// result to the audit entry.
func auditResult(entry *audit.AuditEntry, result *backend.ToolResult) {
	if result == nil {
		return
	}
	recorded, _ := result.Metadata[MetadataKeyAudit].(map[string]string)
	delete(result.Metadata, MetadataKeyAudit)
	for key, value := range recorded {
		addMetadata(entry, key, value)
	}
}

// CheckBuiltin checks other arguments for a call of a built-in tool that
// runs: upload_file asks for the URL that a redirect leads to. As before the
// call, the caller needs the right to the tool, and the pre-execution
// policies see the arguments. A policy that would change them refuses them
// here, as the tool cannot follow.
func (e *Executor) CheckBuiltin(ctx context.Context, tool *BuiltinTool, params map[string]any) error {
	before, err := json.Marshal(params)
	if err != nil {
		return fmt.Errorf("check %s: %w", tool.Name, err)
	}
	if err := e.check(ctx, tool.Name, "", tool.Access, params); err != nil {
		return err
	}
	if after, err := json.Marshal(params); err != nil || !bytes.Equal(before, after) {
		return toolerr.New(toolerr.CodeGateRejected, "a policy changes the arguments")
	}
	return nil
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

// shownRaw returns arguments given as JSON as the audit entry shows them,
// nothing for ones that cannot be read.
func (t *BuiltinTool) shownRaw(raw json.RawMessage) json.RawMessage {
	if t.Audit == nil {
		return raw
	}
	var params map[string]any
	if err := json.Unmarshal(raw, &params); err != nil {
		return nil
	}
	shown, _ := t.Audit(params)
	out, err := json.Marshal(shown)
	if err != nil {
		return nil
	}
	return out
}
