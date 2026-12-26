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

package main

import (
	"log/slog"
	"strings"

	"github.com/DunkelCloud/ToolMesh/internal/config"
)

// relaxedControl is one security control that is currently in a relaxed state,
// together with the environment variable an operator sets to harden it.
type relaxedControl struct {
	summary     string // what is relaxed, in plain language
	remediation string // how to harden it
}

// What is said about an instance nobody can sign in to.
const (
	noLoginSummary = "authentication has no credential configured — every request is rejected until one is set"
	noLoginRemedy  = "set TOOLMESH_AUTH_PASSWORD or TOOLMESH_API_KEY (or configure config/users.yaml / config/apikeys.yaml)"
)

// logSecurityPosture emits a single consolidated security-posture summary at
// startup, replacing the scattered per-feature warnings with one place to look.
//
// The reported facts are identical regardless of mode — ToolMesh is
// secure-by-default and TOOLMESH_DEV relaxes nothing on its own. The mode only
// sets the tone: in the production posture (TOOLMESH_DEV unset) every relaxed
// control is logged at WARN with a remediation hint; with TOOLMESH_DEV=true the
// same items are reported once at INFO as an expected local-development state so
// they do not become background noise on a developer's machine.
//
// authzOpen reports that the authorization in effect lets every authenticated
// caller invoke every tool. refused names the backends not loaded because
// their DADL breaks the credential or host binding; they are reported at
// ERROR in every posture.
func logSecurityPosture(cfg *config.Config, authConfigured, authzOpen bool, refused []string, logger *slog.Logger) {
	if len(refused) > 0 {
		logger.Error("security posture: backends refused at load because their DADL reaches outside the credentials or hosts allowed for them, or because their user_credentials cannot be honored; see the 'backend refused' lines for the reason and the backends.yaml lines that allow it",
			"backends", refused)
	}
	var relaxed []relaxedControl

	if !authConfigured {
		relaxed = append(relaxed, relaxedControl{
			summary:     noLoginSummary,
			remediation: noLoginRemedy,
		})
	}
	switch {
	case cfg.AuthzMode == config.AuthzModeDisabled:
		relaxed = append(relaxed, relaxedControl{
			summary:     "authorization is DISABLED (TOOLMESH_AUTHZ_MODE=disabled) — any authenticated caller may invoke every tool (authentication still applies; fine-grained access control does not)",
			remediation: "unset TOOLMESH_AUTHZ_MODE to use the built-in authorization",
		})
	case authzOpen:
		relaxed = append(relaxed, relaxedControl{
			summary:     "authorization lets every authenticated caller invoke every tool (preset \"open\", or a grant of all_tools to everyone)",
			remediation: "set TOOLMESH_AUTHZ_PRESET=single-user or team, or narrow the grants in the authz config file (TOOLMESH_AUTHZ_CONFIG)",
		})
	}
	if len(cfg.CORSAllowedOrigins) == 0 {
		relaxed = append(relaxed, relaxedControl{
			summary:     "CORS reflects any origin — any website may call this instance from a browser",
			remediation: "set TOOLMESH_CORS_ORIGINS to an explicit allowlist before exposing a browser-reachable deployment",
		})
	}
	if off := cfg.LoginThrottleDisabled(); len(off) > 0 {
		relaxed = append(relaxed, relaxedControl{
			summary:     "failed-login throttling is switched off for: " + strings.Join(off, ", ") + " — password guessing at /authorize is not bounded in that dimension",
			remediation: "unset the listed variables to restore the defaults, or set them to a positive limit",
		})
	}
	if cfg.FileBrokerEnabled && cfg.FileBrokerMaxTotalBytes == 0 {
		relaxed = append(relaxed, relaxedControl{
			summary:     "the file broker has no total quota — any authenticated caller can fill the data volume through upload_file, upload URLs and /files/upload",
			remediation: "set TOOLMESH_FILE_BROKER_MAX_TOTAL_BYTES (and TOOLMESH_FILE_BROKER_MAX_BYTES_PER_USER), or TOOLMESH_FILE_BROKER_ENABLED=false where no files are exchanged",
		})
	}
	if cfg.CIMDEnabled && len(cfg.CIMDHosts) == 0 {
		relaxed = append(relaxed, relaxedControl{
			summary:     "client ID metadata documents are fetched from any public https host — any visitor can make this instance request a URL of their choice, within the limits of that fetch",
			remediation: "set TOOLMESH_CIMD_HOSTS to the hosts of your clients' documents (the log line 'client metadata document fetched' names them), or unset TOOLMESH_CIMD_ENABLED",
		})
	}
	if lifted := cfg.AccessClassesGiven(config.AccessHintsRead); len(lifted) > 0 {
		relaxed = append(relaxed, relaxedControl{
			summary:     "tools under expose_tools of the access classes " + strings.Join(lifted, ", ") + " are marked read-only (TOOLMESH_ACCESS_ANNOTATIONS) — a client such as ChatGPT may call them without asking its user",
			remediation: "give these classes other hints in TOOLMESH_ACCESS_ANNOTATIONS (write, additive, dangerous), or drop their entries, unless none of their tools changes anything",
		})
	}
	if adding := cfg.AccessClassesGiven(config.AccessHintsAdditive); len(adding) > 0 {
		relaxed = append(relaxed, relaxedControl{
			summary:     "tools under expose_tools of the access classes " + strings.Join(adding, ", ") + " are marked as only adding, never deleting or overwriting (destructiveHint false, TOOLMESH_ACCESS_ANNOTATIONS) — a client may confirm them more lightly",
			remediation: "give these classes write or dangerous in TOOLMESH_ACCESS_ANNOTATIONS, or drop their entries, unless every one of their tools only adds",
		})
	}
	if cfg.AuditPolicySnapshots {
		relaxed = append(relaxed, relaxedControl{
			summary:     "the audit trail records the responses that policies change before and after the change (AUDIT_POLICY_SNAPSHOTS) — data a policy masks for the caller stands there unmasked",
			remediation: "unset AUDIT_POLICY_SNAPSHOTS when the comparison is done, and treat the audit trail like the data itself until its entries have expired",
		})
	}
	if cfg.DebugTools {
		relaxed = append(relaxed, relaxedControl{
			summary:     "debug tools are exposed on the MCP surface (debug_echo, debug_generate)",
			remediation: "set TOOLMESH_DEBUG_TOOLS=false outside development",
		})
	}

	if len(relaxed) == 0 {
		logger.Info("security posture: all checked controls are hardened")
		return
	}

	// Method values so the same loop reports at WARN (production) or INFO (dev).
	logAt := logger.Warn
	if cfg.DevMode {
		logAt = logger.Info
		logger.Info("security posture: TOOLMESH_DEV=true — relaxed local-development posture; do NOT expose this instance publicly",
			"relaxed_controls", len(relaxed))
	} else {
		logger.Warn("SECURITY POSTURE: relaxed controls detected — review before exposing this instance publicly (set TOOLMESH_DEV=true to silence on a local-dev machine)",
			"relaxed_controls", len(relaxed))
	}
	for _, c := range relaxed {
		logAt("security posture: relaxed control", "what", c.summary, "harden", c.remediation)
	}
}
