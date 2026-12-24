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

package gate

import (
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/audit"
	"github.com/DunkelCloud/ToolMesh/internal/backend"
	"github.com/DunkelCloud/ToolMesh/internal/jsonsize"
	"github.com/DunkelCloud/ToolMesh/internal/userctx"
	"github.com/dop251/goja"
)

const gojaEvaluatorName = "goja"

func TestGate_Evaluate_Authenticated(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "auth.js", `
		if (!ctx.user.authenticated) {
			throw new Error("Unauthenticated request");
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	tests := []struct {
		name    string
		user    userctx.UserContext
		wantErr bool
	}{
		{
			name:    "authenticated user passes",
			user:    userctx.UserContext{UserID: "u1", Authenticated: true},
			wantErr: false,
		},
		{
			name:    "unauthenticated user rejected",
			user:    userctx.UserContext{UserID: "u2", Authenticated: false},
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := g.Evaluate(GateContext{
				User:     tt.user,
				Tool:     testToolName,
				Response: &backend.ToolResult{},
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result.Allowed == tt.wantErr {
				t.Errorf("Evaluate() allowed = %v, wantRejected %v", result.Allowed, tt.wantErr)
			}
		})
	}
}

func TestGate_Evaluate_NoPolicies(t *testing.T) {
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1"},
		Tool:     testToolName,
		Response: &backend.ToolResult{},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Allowed {
		t.Errorf("expected allowed with no policies, got rejected: %s", result.Reason)
	}
}

func TestGate_Evaluate_MissingDir(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))

	g, err := New("/nonexistent/path", logger)
	if err != nil {
		t.Fatalf("expected no error for missing dir, got: %v", err)
	}
	if len(g.policies) != 0 {
		t.Errorf("expected 0 policies, got %d", len(g.policies))
	}
}

func TestRateLimiter_Check(t *testing.T) {
	rl := NewRateLimiter()

	// Should not exceed with limit of 5
	for i := 0; i < 5; i++ {
		rl.Record("user1")
		if rl.Check("user1", 5) {
			t.Fatalf("should not exceed limit at request %d", i+1)
		}
	}

	// The 6th request should exceed
	rl.Record("user1")
	if !rl.Check("user1", 5) {
		t.Fatal("should exceed limit at request 6")
	}

	// Different user should not be affected
	if rl.Check("user2", 5) {
		t.Fatal("different user should not be rate limited")
	}
}

func TestGate_PIIProtection(t *testing.T) {
	dir := t.TempDir()
	// Copy the actual PII policy
	piiPolicy, _ := os.ReadFile("policies/pii_protection.js")
	writePolicy(t, dir, "pii.js", string(piiPolicy))

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	tests := []struct {
		name     string
		input    string
		contains string
	}{
		{
			name:     "masks email",
			input:    "Contact us at admin@example.com for help",
			contains: "[EMAIL]",
		},
		{
			name:     "masks credit card",
			input:    "Card: 4111-1111-1111-1111",
			contains: "[CREDIT_CARD]",
		},
		{
			name:     "masks SSN",
			input:    "SSN: 123-45-6789",
			contains: "[SSN]",
		},
		{ //nolint:gosec // G101: intentional test data for PII masking
			name:     "masks AWS key",
			input:    "Key: AKIAIOSFODNN7EXAMPLE",
			contains: "[AWS_KEY]",
		},
		{
			name:     "preserves clean text",
			input:    "Hello world, everything is fine",
			contains: "Hello world",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := &backend.ToolResult{
				Content: []any{map[string]any{
					testContentKeyType: testContentText,
					testContentText:    tt.input,
				}},
			}

			evalResult, err := g.Evaluate(GateContext{
				User:     userctx.UserContext{UserID: "u1", Authenticated: true},
				Tool:     testToolName,
				Response: result,
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !evalResult.Allowed {
				t.Fatalf("expected allowed, got rejected: %s", evalResult.Reason)
			}

			text := result.Content[0].(map[string]any)[testContentText].(string)
			if !contains(text, tt.contains) {
				t.Errorf("output %q should contain %q", text, tt.contains)
			}
		})
	}
}

func TestGate_PIIProtection_NoOriginalLeakage(t *testing.T) {
	dir := t.TempDir()
	piiPolicy, _ := os.ReadFile("policies/pii_protection.js")
	writePolicy(t, dir, "pii.js", string(piiPolicy))

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, _ := New(dir, logger)

	result := &backend.ToolResult{
		Content: []any{map[string]any{
			testContentKeyType: testContentText,
			testContentText:    "Email: secret@company.com, Card: 4111 1111 1111 1111",
		}},
	}

	g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     "test",
		Response: result,
	})

	text := result.Content[0].(map[string]any)[testContentText].(string)
	if contains(text, "secret@company.com") {
		t.Error("email should have been masked")
	}
	if contains(text, "4111") {
		t.Error("credit card should have been masked")
	}
}

func TestGate_RoleFieldFilter(t *testing.T) {
	dir := t.TempDir()
	rolePolicy, _ := os.ReadFile("policies/role_field_filter.js")
	writePolicy(t, dir, "roles.js", string(rolePolicy))

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	jsonContent := `{"name":"John","ssn":"123-45-6789","email":"john@test.com"}`

	// Non-compliance user calling a user tool — ssn should be redacted
	result := &backend.ToolResult{
		Content: []any{map[string]any{
			testContentKeyType: testContentText,
			testContentText:    jsonContent,
		}},
	}

	evalResult, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Roles: []string{"viewer"}, Authenticated: true},
		Tool:     "user:get_profile",
		Response: result,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !evalResult.Allowed {
		t.Fatalf("expected allowed, got rejected: %s", evalResult.Reason)
	}

	text := result.Content[0].(map[string]any)[testContentText].(string)
	if contains(text, "123-45-6789") {
		t.Error("SSN should have been redacted for non-compliance user")
	}
	if !contains(text, "[REDACTED]") {
		t.Error("expected [REDACTED] marker in output")
	}
	if !contains(text, "John") {
		t.Error("non-restricted fields should be preserved")
	}
}

func TestGate_RoleFieldFilter_AdminBypass(t *testing.T) {
	dir := t.TempDir()
	rolePolicy, _ := os.ReadFile("policies/role_field_filter.js")
	writePolicy(t, dir, "roles.js", string(rolePolicy))

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, _ := New(dir, logger)

	jsonContent := `{"name":"John","ssn":"123-45-6789"}`

	result := &backend.ToolResult{
		Content: []any{map[string]any{
			testContentKeyType: testContentText,
			testContentText:    jsonContent,
		}},
	}

	// Admin should see everything
	g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "admin1", Roles: []string{"admin"}, Authenticated: true},
		Tool:     "user:get_profile",
		Response: result,
	})

	text := result.Content[0].(map[string]any)[testContentText].(string)
	if contains(text, "[REDACTED]") {
		t.Error("admin should not have fields redacted")
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(substr) == 0 ||
		(len(s) > 0 && len(substr) > 0 && stringContains(s, substr)))
}

func stringContains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}

func TestGate_Evaluate_PrePhase_BlocksWriteOperation(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "block_writes.js", `
		if (ctx.phase === "pre") {
			if (/^shelly_cloud_set_switch$/.test(ctx.tool)) {
				if (ctx.params && ctx.params.on === false) {
					throw "Turning off devices is not allowed";
				}
			}
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	tests := []struct {
		name    string
		tool    string
		params  map[string]any
		phase   Phase
		wantErr bool
	}{
		{
			name:    "pre phase blocks turn-off",
			tool:    testToolShelly,
			params:  map[string]any{"on": false, "id": "abc123"},
			phase:   PhasePre,
			wantErr: true,
		},
		{
			name:    "pre phase allows turn-on",
			tool:    testToolShelly,
			params:  map[string]any{"on": true, "id": "abc123"},
			phase:   PhasePre,
			wantErr: false,
		},
		{
			name:    "post phase ignores params",
			tool:    testToolShelly,
			params:  map[string]any{"on": false},
			phase:   PhasePost,
			wantErr: false,
		},
		{
			name:    "pre phase allows unrelated tool",
			tool:    "shelly_cloud_get_devices_status",
			params:  map[string]any{},
			phase:   PhasePre,
			wantErr: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := g.Evaluate(GateContext{
				User:     userctx.UserContext{UserID: "u1", Authenticated: true},
				Tool:     tt.tool,
				Params:   tt.params,
				Phase:    tt.phase,
				Response: &backend.ToolResult{},
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result.Allowed == tt.wantErr {
				t.Errorf("Evaluate() allowed = %v, wantRejected = %v", result.Allowed, tt.wantErr)
			}
		})
	}
}

func TestGate_Evaluate_PhaseDefaultsToPost(t *testing.T) {
	dir := t.TempDir()
	// Policy that only blocks in pre phase
	writePolicy(t, dir, "pre_only.js", `
		if (ctx.phase === "pre") {
			throw "blocked in pre";
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	// Without phase set, should default to "post" and pass
	result, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Response: &backend.ToolResult{},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Allowed {
		t.Error("expected allowed when phase defaults to post")
	}
}

func TestGate_Evaluate_ParamsAvailableInContext(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "check_params.js", `
		if (ctx.phase === "pre" && ctx.params && ctx.params.channel === 2) {
			throw "channel 2 is restricted";
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	// Channel 2 should be blocked
	result, _ := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolShelly,
		Params:   map[string]any{"channel": 2, "on": true},
		Phase:    PhasePre,
		Response: &backend.ToolResult{},
	})
	if result.Allowed {
		t.Error("expected channel 2 to be blocked")
	}

	// Channel 1 should pass
	result, _ = g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolShelly,
		Params:   map[string]any{"channel": 1, "on": true},
		Phase:    PhasePre,
		Response: &backend.ToolResult{},
	})
	if !result.Allowed {
		t.Error("expected channel 1 to pass")
	}
}

func TestPipeline_EvaluatePre(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "block_pre.js", `
		if (ctx.phase === "pre" && ctx.tool === "dangerous_tool") {
			throw "dangerous tool blocked";
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	p := NewPipeline([]Evaluator{g})

	if _, err := p.EvaluatePre(GateContext{
		User:   userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:   "dangerous_tool",
		Params: map[string]any{},
	}); err == nil {
		t.Error("expected EvaluatePre to reject dangerous_tool")
	}

	if _, err := p.EvaluatePost(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     "dangerous_tool",
		Params:   map[string]any{},
		Response: &backend.ToolResult{},
	}); err != nil {
		t.Errorf("expected EvaluatePost to pass dangerous_tool, got: %v", err)
	}
}

func TestGate_CallerIDAndCallerClassAvailable(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "caller_class.js", `
		// Verify callerId and callerClass are accessible
		if (ctx.phase === "pre") {
			if (ctx.user.callerClass === "untrusted" && ctx.tool.match(/_(delete|drop|remove)/i)) {
				throw new Error("destructive op blocked for " + ctx.user.callerId + " (class: " + ctx.user.callerClass + ")");
			}
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	tests := []struct {
		name        string
		callerID    string
		callerClass string
		tool        string
		phase       Phase
		wantAllowed bool
	}{
		{
			name:        "untrusted caller blocked on destructive tool",
			callerID:    testUserAnonymous,
			callerClass: testCallerUntrust,
			tool:        testToolDeleteUser,
			phase:       PhasePre,
			wantAllowed: false,
		},
		{
			name:        "trusted caller allowed on destructive tool",
			callerID:    "claude-code",
			callerClass: "trusted",
			tool:        testToolDeleteUser,
			phase:       PhasePre,
			wantAllowed: true,
		},
		{
			name:        "untrusted caller allowed on read tool",
			callerID:    testUserAnonymous,
			callerClass: testCallerUntrust,
			tool:        "db_get_user",
			phase:       PhasePre,
			wantAllowed: true,
		},
		{
			name:        "post phase not affected",
			callerID:    testUserAnonymous,
			callerClass: testCallerUntrust,
			tool:        testToolDeleteUser,
			phase:       PhasePost,
			wantAllowed: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := g.Evaluate(GateContext{
				User: userctx.UserContext{
					UserID:        "u1",
					Authenticated: true,
					CallerID:      tt.callerID,
					CallerClass:   tt.callerClass,
				},
				Tool:     tt.tool,
				Params:   map[string]any{},
				Phase:    tt.phase,
				Response: &backend.ToolResult{},
			})
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if result.Allowed != tt.wantAllowed {
				t.Errorf("Evaluate() allowed = %v, want %v (reason: %s)", result.Allowed, tt.wantAllowed, result.Reason)
			}
		})
	}
}

func TestGate_evalPolicy_EmptyPolicy(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "empty.js", "")

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Response: &backend.ToolResult{},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Allowed {
		t.Error("empty policy should allow all requests")
	}
}

func TestGate_evalPolicy_SyntaxError(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "bad_syntax.js", `
		function( { broken syntax here !!!
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Response: &backend.ToolResult{},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Syntax errors in goja become JS exceptions, policy should reject
	if result.Allowed {
		t.Error("policy with syntax error should reject request")
	}
}

func TestGate_evalPolicy_PolicyThrowsString(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "throw_string.js", `throw "blocked by string throw";`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Response: &backend.ToolResult{},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Allowed {
		t.Error("policy throwing string should reject")
	}
	if !contains(result.Reason, "blocked by string throw") {
		t.Errorf("reason should contain thrown string, got: %s", result.Reason)
	}
}

func TestGate_evalPolicy_PolicyThrowsError(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "throw_error.js", `throw new Error("blocked by Error object");`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Response: &backend.ToolResult{},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Allowed {
		t.Error("policy throwing Error should reject")
	}
	if !contains(result.Reason, "blocked by Error object") {
		t.Errorf("reason should contain Error message, got: %s", result.Reason)
	}
}

func TestGate_evalPolicy_PolicyReturnsWithoutThrowing(t *testing.T) {
	dir := t.TempDir()
	// Policy that does something but does not throw — should allow
	writePolicy(t, dir, "no_throw.js", `
		var x = ctx.tool;
		var y = x.toUpperCase();
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     "my_tool",
		Response: &backend.ToolResult{},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Allowed {
		t.Error("policy that does not throw should allow")
	}
}

func TestGate_evalPolicy_PolicyModifiesResponseContent(t *testing.T) {
	dir := t.TempDir()
	// Policy that modifies the response content
	writePolicy(t, dir, "modify.js", `
		if (ctx.response && ctx.response.content) {
			for (var i = 0; i < ctx.response.content.length; i++) {
				if (ctx.response.content[i].type === "text") {
					ctx.response.content[i].text = "REDACTED";
				}
			}
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result := &backend.ToolResult{
		Content: []any{map[string]any{
			testContentKeyType: testContentText,
			testContentText:    "sensitive data",
		}},
	}

	evalResult, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Response: result,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !evalResult.Allowed {
		t.Error("policy that modifies content should still allow")
	}

	text := result.Content[0].(map[string]any)[testContentText].(string)
	if text != "REDACTED" {
		t.Errorf("expected modified content 'REDACTED', got %q", text)
	}
}

// TestGate_WithheldContent pins what becomes of a result whose content a
// policy takes away: the caller does not get it, whichever way the policy
// chose.
func TestGate_WithheldContent(t *testing.T) {
	for policy, wantErr := range map[string]string{
		`ctx.response.content = [];`:             "",
		`ctx.response.content = null;`:           "",
		`ctx.response.content = undefined;`:      "",
		`delete ctx.response.content;`:           "",
		`ctx.response = null;`:                   "",
		`delete ctx.response;`:                   "",
		`ctx.response.content = "withheld";`:     "ctx.response.content is no array",
		`ctx.response.content = {type: "text"};`: "ctx.response.content is no array",
		`ctx.response = "withheld";`:             "ctx.response is no object",
	} {
		dir := t.TempDir()
		writePolicy(t, dir, "withhold.js", policy)
		g, err := New(dir, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		result := &backend.ToolResult{Content: []any{map[string]any{testContentKeyType: testContentText, testContentText: "sensitive data"}}}
		out, err := g.Evaluate(GateContext{User: userctx.UserContext{UserID: "u1", Authenticated: true}, Tool: testToolName, Response: result})
		if err != nil {
			t.Fatal(err)
		}
		if out.Allowed != (wantErr == "") || !strings.Contains(out.Reason, wantErr) {
			t.Errorf("%s: allowed = %v, %q, want the reason %q", policy, out.Allowed, out.Reason, wantErr)
		}
		if wantErr != "" {
			continue
		}
		if result.Content == nil || len(result.Content) != 0 || len(out.Modifications) != 1 {
			t.Errorf("%s: content %v, modifications %v", policy, result.Content, out.Modifications)
		}
	}
}

// TestGate_ParamsTakenAway pins that a policy which leaves no parameters
// refuses the call instead of letting it pass as it was.
func TestGate_ParamsTakenAway(t *testing.T) {
	for _, policy := range []string{`ctx.params = null;`, `delete ctx.params;`, `ctx.params = [1];`, `ctx.params = "none";`} {
		dir := t.TempDir()
		writePolicy(t, dir, "params.js", policy)
		g, err := New(dir, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		gctx := GateContext{User: userctx.UserContext{UserID: "u1", Authenticated: true}, Tool: testToolName, Phase: PhasePre, Params: map[string]any{"a": "b"}}
		out, err := g.Evaluate(gctx)
		if err != nil {
			t.Fatal(err)
		}
		if out.Allowed || !strings.Contains(out.Reason, "ctx.params is no object") {
			t.Errorf("%s: allowed = %v, %q", policy, out.Allowed, out.Reason)
		}
	}
}

func TestGate_evalPolicy_NilResponse(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "check_nil.js", `
		// Policy that accesses ctx but does not require response
		if (ctx.tool === "") {
			throw "empty tool name";
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Response: nil,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !result.Allowed {
		t.Error("expected allowed with nil response and non-empty tool")
	}
}

func TestGate_evalPolicy_RateLimitFunction(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "rate_limit.js", `
		if (ctx.rateLimitExceeded(2)) {
			throw "rate limit exceeded";
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	ctx := GateContext{
		User:     userctx.UserContext{UserID: "rate-test-user", Authenticated: true},
		Tool:     testToolName,
		Response: &backend.ToolResult{},
	}

	// First two calls should pass (limit is 2)
	for i := 0; i < 2; i++ {
		result, err := g.Evaluate(ctx)
		if err != nil {
			t.Fatalf("unexpected error on call %d: %v", i+1, err)
		}
		if !result.Allowed {
			t.Errorf("call %d should be allowed", i+1)
		}
	}

	// Third call should be rate limited
	result, err := g.Evaluate(ctx)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Allowed {
		t.Error("third call should be rate limited")
	}
}

func TestGate_evalPolicy_MultiplePoliciesShortCircuit(t *testing.T) {
	dir := t.TempDir()
	// First policy allows, second policy blocks
	writePolicy(t, dir, "01_allow.js", `// allows all`)
	writePolicy(t, dir, "02_block.js", `throw "blocked by second policy";`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Response: &backend.ToolResult{},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if result.Allowed {
		t.Error("should be blocked by second policy")
	}
}

func TestGate_Name(t *testing.T) {
	dir := t.TempDir()
	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}
	if g.Name() != gojaEvaluatorName {
		t.Errorf("expected name 'goja', got %q", g.Name())
	}
}

func TestGate_New_SkipsDirectoriesAndNonJSFiles(t *testing.T) {
	dir := t.TempDir()
	// Create a subdirectory
	subDir := filepath.Join(dir, "subdir")
	if err := os.Mkdir(subDir, 0750); err != nil {
		t.Fatalf("failed to create subdir: %v", err)
	}
	// Create a non-JS file
	if err := os.WriteFile(filepath.Join(dir, "readme.txt"), []byte("not a policy"), 0600); err != nil {
		t.Fatalf("failed to write txt file: %v", err)
	}
	// Create a JS file
	writePolicy(t, dir, "valid.js", `// valid policy`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}
	if len(g.policies) != 1 {
		t.Errorf("expected 1 policy, got %d", len(g.policies))
	}
}

func TestGate_Init_RegistersGojaEvaluator(t *testing.T) {
	// The init() function in gate.go registers "goja" — verify it exists
	names := EvaluatorNames()
	found := false
	for _, n := range names {
		if n == gojaEvaluatorName {
			found = true
			break
		}
	}
	if !found {
		t.Error("init() should register 'goja' evaluator")
	}
}

func TestGate_Init_GojaFactory_DefaultDir(t *testing.T) {
	// NewEvaluator with "goja" and no policies_dir config should use default
	// The default dir "/app/policies" likely does not exist in test, but the
	// factory should still succeed (missing dir is not an error)
	eval, err := NewEvaluator(gojaEvaluatorName, map[string]string{})
	if err != nil {
		t.Fatalf("unexpected error creating goja evaluator with default dir: %v", err)
	}
	if eval == nil {
		t.Fatal("expected non-nil evaluator")
	}
	if eval.Name() != gojaEvaluatorName {
		t.Errorf("expected name 'goja', got %q", eval.Name())
	}
}

func TestGate_Init_GojaFactory_CustomDir(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "simple.js", `// passes all`)

	eval, err := NewEvaluator(gojaEvaluatorName, map[string]string{"policies_dir": dir})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if eval == nil {
		t.Fatal("expected non-nil evaluator")
	}
}

func writePolicy(t *testing.T, dir, name, content string) {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0600); err != nil { //nolint:gosec // G703: test helper with controlled path
		t.Fatalf("write policy: %v", err)
	}
}

func TestGate_Evaluate_RecordsResponseContentModification(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "redact.js", `
		if (ctx.response && ctx.response.content) {
			for (var i = 0; i < ctx.response.content.length; i++) {
				if (ctx.response.content[i].type === "text") {
					ctx.response.content[i].text = "[REDACTED]";
				}
			}
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result := &backend.ToolResult{
		Content: []any{map[string]any{
			testContentKeyType: testContentText,
			testContentText:    "user email: alice@example.com",
		}},
	}

	evalResult, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Phase:    PhasePost,
		Response: result,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !evalResult.Allowed {
		t.Fatal("policy that modifies content should still allow")
	}
	if len(evalResult.Modifications) != 1 {
		t.Fatalf("expected exactly one modification, got %d", len(evalResult.Modifications))
	}

	mod := evalResult.Modifications[0]
	if mod.Policy != "redact.js" {
		t.Errorf("expected policy 'redact.js', got %q", mod.Policy)
	}
	if mod.Phase != string(PhasePost) {
		t.Errorf("expected phase 'post', got %q", mod.Phase)
	}
	if mod.Target != audit.ModificationTargetResponseContent {
		t.Errorf("expected target %q, got %q", audit.ModificationTargetResponseContent, mod.Target)
	}
	if !strings.Contains(string(mod.Before), "alice@example.com") {
		t.Errorf("before snapshot should contain original email, got %s", string(mod.Before))
	}
	if !strings.Contains(string(mod.After), "[REDACTED]") {
		t.Errorf("after snapshot should contain redaction marker, got %s", string(mod.After))
	}
	if strings.Contains(string(mod.After), "alice@example.com") {
		t.Errorf("after snapshot should not contain the original email, got %s", string(mod.After))
	}
}

func TestGate_Evaluate_NoModificationWhenPolicyDoesNotChangeData(t *testing.T) {
	dir := t.TempDir()
	// Pure inspection policy — reads fields but writes nothing.
	writePolicy(t, dir, "inspect.js", `
		var n = (ctx.response && ctx.response.content) ? ctx.response.content.length : 0;
		// no mutation
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result := &backend.ToolResult{
		Content: []any{map[string]any{
			testContentKeyType: testContentText,
			testContentText:    "harmless data",
		}},
	}

	evalResult, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Phase:    PhasePost,
		Response: result,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !evalResult.Allowed {
		t.Fatal("inspection-only policy should allow")
	}
	if len(evalResult.Modifications) != 0 {
		t.Errorf("expected no modifications for inspection-only policy, got %d: %+v",
			len(evalResult.Modifications), evalResult.Modifications)
	}
}

func TestGate_Evaluate_RecordsParamsModification(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "lowercase_owner.js", `
		if (ctx.params && typeof ctx.params.owner === "string") {
			ctx.params.owner = ctx.params.owner.toLowerCase();
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	// Pass a real map the gate is expected to mutate in place. The test
	// asserts both that the audit records the diff AND that the caller's
	// map sees the change — that contract is what makes pre-phase params
	// mutations actually reach the backend.
	params := map[string]any{"owner": testOwnerMixedCase}
	evalResult, err := g.Evaluate(GateContext{
		User:   userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:   testToolName,
		Phase:  PhasePre,
		Params: params,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !evalResult.Allowed {
		t.Fatal("policy that rewrites params should still allow")
	}
	if got := params["owner"]; got != "dunkelcloud" {
		t.Errorf("caller's params map was not updated: owner = %v, want dunkelcloud", got)
	}
	if len(evalResult.Modifications) != 1 {
		t.Fatalf("expected exactly one modification, got %d: %+v",
			len(evalResult.Modifications), evalResult.Modifications)
	}
	mod := evalResult.Modifications[0]
	if mod.Target != audit.ModificationTargetParams {
		t.Errorf("expected target %q, got %q", audit.ModificationTargetParams, mod.Target)
	}
	if mod.Phase != string(PhasePre) {
		t.Errorf("expected phase 'pre', got %q", mod.Phase)
	}

	var before, after map[string]any
	if err := json.Unmarshal(mod.Before, &before); err != nil {
		t.Fatalf("decode before: %v", err)
	}
	if err := json.Unmarshal(mod.After, &after); err != nil {
		t.Fatalf("decode after: %v", err)
	}
	if before["owner"] != testOwnerMixedCase {
		t.Errorf("expected before.owner = DunkelCloud, got %v", before["owner"])
	}
	if after["owner"] != "dunkelcloud" {
		t.Errorf("expected after.owner = dunkelcloud, got %v", after["owner"])
	}
}

func TestGate_Evaluate_PreParams_AddAndDeleteKeys(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "rewrite_params.js", `
		if (ctx.phase === "pre") {
			// Add a new key, delete an existing one, mutate a third.
			delete ctx.params.secret;
			ctx.params.added = "from-policy";
			ctx.params.kept = ctx.params.kept + "!";
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	params := map[string]any{
		"secret": "shhh",
		"kept":   "hello",
	}
	if _, err := g.Evaluate(GateContext{
		User:   userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:   testToolName,
		Phase:  PhasePre,
		Params: params,
	}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if _, exists := params["secret"]; exists {
		t.Error("policy deletion of 'secret' did not propagate to caller's map")
	}
	if params["added"] != "from-policy" {
		t.Errorf("policy insertion of 'added' did not propagate: got %v", params["added"])
	}
	if params["kept"] != "hello!" {
		t.Errorf("policy mutation of 'kept' did not propagate: got %v", params["kept"])
	}
}

func TestGate_Evaluate_PostPhase_DoesNotMutateParams(t *testing.T) {
	dir := t.TempDir()
	// A misbehaving post-phase policy that tries to rewrite params. The
	// backend already ran with the original params, so we MUST NOT
	// propagate the change back and MUST NOT report it in the audit —
	// otherwise operators are told a change occurred that the system
	// could not act on.
	writePolicy(t, dir, "post_rewrites_params.js", `
		if (ctx.phase === "post" && ctx.params) {
			ctx.params.owner = "rewritten-too-late";
		}
	`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	params := map[string]any{"owner": testOwnerMixedCase}
	evalResult, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Phase:    PhasePost,
		Params:   params,
		Response: &backend.ToolResult{Content: []any{}},
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if params["owner"] != testOwnerMixedCase {
		t.Errorf("post-phase must not mutate caller's params: got owner = %v", params["owner"])
	}
	for _, m := range evalResult.Modifications {
		if m.Target == audit.ModificationTargetParams {
			t.Errorf("post-phase params modification leaked into audit: %+v", m)
		}
	}
}

func TestGate_Evaluate_AggregatesAcrossMultiplePolicies(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "01_first.js", `
		if (ctx.response && ctx.response.content) {
			ctx.response.content[0].text = "first";
		}
	`)
	writePolicy(t, dir, "02_second.js", `
		if (ctx.response && ctx.response.content) {
			ctx.response.content[0].text = "second";
		}
	`)
	// Third policy is a no-op — must NOT produce a modification entry.
	writePolicy(t, dir, "03_noop.js", `// read-only inspection`)

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	g, err := New(dir, logger)
	if err != nil {
		t.Fatalf("failed to create gate: %v", err)
	}

	result := &backend.ToolResult{
		Content: []any{map[string]any{
			testContentKeyType: testContentText,
			testContentText:    "original",
		}},
	}

	evalResult, err := g.Evaluate(GateContext{
		User:     userctx.UserContext{UserID: "u1", Authenticated: true},
		Tool:     testToolName,
		Phase:    PhasePost,
		Response: result,
	})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(evalResult.Modifications) != 2 {
		t.Fatalf("expected 2 modifications (one per writing policy), got %d: %+v",
			len(evalResult.Modifications), evalResult.Modifications)
	}
	if evalResult.Modifications[0].Policy != "01_first.js" {
		t.Errorf("expected first policy = 01_first.js, got %q", evalResult.Modifications[0].Policy)
	}
	if evalResult.Modifications[1].Policy != "02_second.js" {
		t.Errorf("expected second policy = 02_second.js, got %q", evalResult.Modifications[1].Policy)
	}
	// The second policy's before should reflect the first policy's after.
	if !strings.Contains(string(evalResult.Modifications[1].Before), "first") {
		t.Errorf("second policy's before should see 'first', got %s",
			string(evalResult.Modifications[1].Before))
	}
}

// A policy may change a list where it stands, also by making it longer:
// what the policy leaves there is what the caller, and the backend, get.
func TestGate_Evaluate_ListsThatGrowInPlace(t *testing.T) {
	const masked = `{"text":"masked","type":"text"}`
	const note = `{"text":"note","type":"text"}`
	for _, tc := range []struct{ policy, want string }{
		{`var c = ctx.response.content; c.push({type:"text", text:"note"}); c[0] = {type:"text", text:"masked"};`, `[` + masked + `,` + note + `]`},
		{`var c = ctx.response.content; c.unshift({type:"text", text:"note"}); c.length = 1;`, `[` + note + `]`},
		{`var c = ctx.response.content; c.unshift({type:"text", text:"note"}); c.pop();`, `[` + note + `]`},
		{`ctx.response.content.splice(0, 1, {type:"text", text:"masked"}, {type:"text", text:"note"});`, `[` + masked + `,` + note + `]`},
		{`ctx.response.content.length = 0;`, `[]`},
		{`ctx.response.content.splice(0);`, `[]`},
		{`delete ctx.response.content[0];`, `[]`},
		{`ctx.response.content[3] = {type:"text", text:"note"}; delete ctx.response.content[0];`, `[` + note + `]`},
		{`ctx.response.content[0].tags.push("b", {c: 1}); delete ctx.response.content[0].text;`, `[{"tags":["a","b",{"c":1}],"type":"text"}]`},
	} {
		dir := t.TempDir()
		writePolicy(t, dir, "list.js", tc.policy)
		g, err := New(dir, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		block := map[string]any{testContentKeyType: testContentText, testContentText: "private data"}
		if strings.Contains(tc.policy, "tags") {
			block["tags"] = []string{"a"}
		}
		result := &backend.ToolResult{Content: []any{block}}
		out, err := g.Evaluate(GateContext{User: userctx.UserContext{UserID: "u1", Authenticated: true}, Tool: testToolName, Phase: PhasePost, Params: map[string]any{}, Response: result})
		if err != nil || !out.Allowed || len(out.Modifications) != 1 {
			t.Fatalf("%s: %+v, %v", tc.policy, out, err)
		}
		if got, _ := json.Marshal(result.Content); string(got) != tc.want {
			t.Errorf("%s\n got %s\nwant %s", tc.policy, got, tc.want)
		}
		if after := string(out.Modifications[0].After); after != tc.want {
			t.Errorf("%s\nrecorded %s\nwant %s", tc.policy, after, tc.want)
		}
	}
	dir := t.TempDir()
	writePolicy(t, dir, "params.js", `ctx.params.cc.push("compliance@example.com"); ctx.params.filters.push({tenant: "own", max: 7});`)
	g, err := New(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	params := map[string]any{"cc": []any{}, "filters": []any{map[string]any{"status": "new"}}, "limit": float64(5), "__proto__": map[string]any{"a": true}}
	out, err := g.Evaluate(GateContext{User: userctx.UserContext{UserID: "u1", Authenticated: true}, Tool: testToolName, Phase: PhasePre, Params: params})
	if err != nil || !out.Allowed || len(out.Modifications) != 1 {
		t.Fatalf("%+v, %v", out, err)
	}
	want := map[string]any{"cc": []any{"compliance@example.com"}, "filters": []any{map[string]any{"status": "new"}, map[string]any{"tenant": "own", "max": float64(7)}}, "limit": float64(5), "__proto__": map[string]any{"a": true}}
	if !reflect.DeepEqual(params, want) {
		t.Errorf("got  %#v\nwant %#v", params, want)
	}
}

// TestGate_Evaluate_NumbersStayExact pins that a number a policy sets goes
// out as it is or not at all.
func TestGate_Evaluate_NumbersStayExact(t *testing.T) {
	for value, want := range map[string]any{
		`7`: float64(7), `-0.5`: -0.5, `1e21`: 1e21, `9007199254740992`: float64(1 << 53), `7n`: float64(7), `9007199254740992n`: float64(1 << 53), `2n ** 60n`: float64(1 << 60), `-(2n ** 60n)`: -float64(1 << 60),
		`9007199254740993n`: nil, `2n ** 60n + 1n`: nil, `12345678901234567890n`: nil, `10n ** 400n`: nil,
	} {
		dir := t.TempDir()
		writePolicy(t, dir, "id.js", `ctx.params.ids = [{id: `+value+`}];`)
		g, err := New(dir, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		params := map[string]any{}
		out, err := g.Evaluate(GateContext{User: userctx.UserContext{UserID: "u1", Authenticated: true}, Tool: testToolName, Phase: PhasePre, Params: params})
		if err != nil {
			t.Fatal(err)
		}
		if out.Allowed != (want != nil) {
			t.Errorf("%s: %+v", value, out)
		} else if want != nil && !reflect.DeepEqual(params["ids"], []any{map[string]any{"id": want}}) {
			t.Errorf("%s became %#v", value, params["ids"])
		}
	}
}

// TestGate_Evaluate_MemoryIsBounded pins that a call whose values would take
// a lot of memory as objects of a policy is refused, in both phases, and that
// smaller ones wait for each other, those of one user in nobody else's way.
func TestGate_Evaluate_MemoryIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		dir := t.TempDir()
		writePolicy(t, dir, "any.js", `if (ctx.phase === "post") ctx.response.content.pop();`)
		g, err := New(dir, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		lists := func(n int) []any {
			list := make([]any, n)
			for i := range list {
				list[i] = []any{}
			}
			return list
		}
		run := func(user string, phase Phase, n int) string {
			gctx := GateContext{User: userctx.UserContext{UserID: user, Authenticated: true}, Tool: testToolName, Phase: phase, Params: map[string]any{}}
			if phase == PhasePost {
				gctx.Response = &backend.ToolResult{Content: lists(n)}
			} else {
				gctx.Params["lists"] = lists(n)
			}
			out, err := g.Evaluate(gctx)
			if err != nil {
				t.Fatal(err)
			}
			return out.Reason
		}
		const many = maxCtxBytes / ctxContainerBytes
		for _, phase := range []Phase{PhasePre, PhasePost} {
			if reason := run("u1", phase, many); !strings.Contains(reason, "too many values") {
				t.Errorf("%s: %d lists: %q", phase, many, reason)
			}
		}
		if reason := run("u1", PhasePre, many/100); reason != "" {
			t.Errorf("refused: %s", reason)
		}
		ctx := userctx.WithUserContext(t.Context(), &userctx.UserContext{UserID: "u1"})
		release, err := g.room.Acquire(ctx, maxCtxBytes)
		if err != nil {
			t.Fatal(err)
		}
		if reason := run("u1", PhasePre, many/100); !strings.Contains(reason, "left no room") {
			t.Errorf("without room: %q", reason)
		}
		if reason := run("u1", PhasePre, 10); reason != "" {
			t.Errorf("a small call: %s", reason)
		}
		if reason := run("u2", PhasePre, many/100); reason != "" {
			t.Errorf("another user: %s", reason)
		}
		release()
		if n := g.room.Users(); n != 0 {
			t.Errorf("%d users still hold room", n)
		}
	})
}

// TestGate_Evaluate_MemoryEstimate compares the estimate a call counts with to
// all the memory its evaluation allocates, which is more than it has at any
// time: a shape of arguments that costs much more than the others needs
// another estimate.
func TestGate_Evaluate_MemoryEstimate(t *testing.T) {
	dir := t.TempDir()
	writePolicy(t, dir, "any.js", `var x = 1;`)
	g, err := New(dir, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	const n = 20_000
	list := func(item any) any { return slices.Repeat([]any{item}, n) }
	members := func(name string) any {
		object := make(map[string]any, n)
		for i := range n {
			object[name+strconv.Itoa(i)] = 1.5
		}
		return object
	}
	for name, arg := range map[string]any{
		"lists": list([]any{}), "objects": list(map[string]any{}), "objects with a member": list(map[string]any{"a": 1.5}), "numbers": list(1.5),
		"truth": list(true), "short texts": list("ab"), "members": members("k"), "indexes": members(""),
	} {
		params := map[string]any{"arg": arg}
		doc, err := json.Marshal(params)
		if err != nil {
			t.Fatal(err)
		}
		containers, separators := jsonsize.Count(doc)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		out, err := g.Evaluate(GateContext{User: userctx.UserContext{UserID: "u1", Authenticated: true}, Tool: testToolName, Phase: PhasePre, Params: params})
		runtime.ReadMemStats(&after)
		if err != nil || !out.Allowed {
			t.Fatalf("%s: %+v, %v", name, out, err)
		}
		estimate := float64(containers*ctxContainerBytes + separators*ctxMemberBytes)
		ratio := float64(after.TotalAlloc-before.TotalAlloc) / estimate
		t.Logf("%s: estimate %.1f MB, allocated %.1f times that", name, estimate/(1<<20), ratio)
		if ratio > 4 {
			t.Errorf("%s: allocated %.1f times the estimate", name, ratio)
		}
	}
}

// TestNativeValue_Indexes pins that an object whose names are indexes costs
// what another one does: its names are in the order the runtime wants.
func TestNativeValue_Indexes(t *testing.T) {
	vm := goja.New()
	if err := vm.Set("o", nativeValue(vm, map[string]any{"0": 1, "10": 1, "2": 1, "9": 1, "a": 1, "01": 1, "1.5": 1, "4294967294": 1, "4294967295": 1})); err != nil {
		t.Fatal(err)
	}
	names, err := vm.RunString(`Object.keys(o).join()`)
	if want := "0,2,9,10,4294967294,01,1.5,4294967295,a"; err != nil || names.String() != want {
		t.Errorf("got %v, %v, want %s", names, err, want)
	}
	cost := func(prefix string) time.Duration {
		object := map[string]any{}
		for i := range 120_000 {
			object[prefix+strconv.Itoa(i)] = 1.5
		}
		began := time.Now()
		_ = nativeValue(vm, object).Export()
		return time.Since(began)
	}
	// A busy machine can slow down any of the tries, but not all of them.
	indexes, others := time.Hour, time.Hour
	for range 10 {
		indexes, others = min(indexes, cost("")), min(others, cost("k"))
		if indexes <= 3*others {
			break
		}
	}
	t.Logf("indexes %s, other names %s", indexes, others)
	if indexes > 3*others {
		t.Errorf("indexes take %s, other names %s", indexes, others)
	}
}

// Reading what a policy left runs its code when it left a getter there. One
// that fails refuses the call and ends nothing else.
func TestGate_Evaluate_GetterThatFails(t *testing.T) {
	for _, getter := range []string{`throw new Error("no")`, `return this.x`} {
		dir := t.TempDir()
		writePolicy(t, dir, "getter.js", `Object.defineProperty(ctx.params, "x", {enumerable: true, get: function() { `+getter+` }});`)
		g, err := New(dir, slog.New(slog.DiscardHandler))
		if err != nil {
			t.Fatal(err)
		}
		out, err := g.Evaluate(GateContext{User: userctx.UserContext{UserID: "u1", Authenticated: true}, Tool: testToolName, Phase: PhasePre, Params: map[string]any{"a": "b"}})
		if err == nil && out.Allowed {
			t.Errorf("%s: allowed", getter)
		}
	}
}
