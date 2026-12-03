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
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/config"
)

// Log levels as they appear in slog's JSON output, named to keep the magic
// strings out of the table below.
const (
	levelWARN = "WARN"
	levelINFO = "INFO"
)

// hardenedConfig returns a Config whose every posture-checked control is in its
// secure state, so the only relaxation in a test is the one the test introduces.
func hardenedConfig() *config.Config {
	return &config.Config{
		AuthzMode:                 config.AuthzModeEmbedded,
		CORSAllowedOrigins:        []string{"https://app.example.com"},
		DebugTools:                false,
		DevMode:                   false,
		LoginMaxFailuresPerUserIP: 5,
		LoginMaxFailuresPerUser:   20,
		LoginMaxFailuresPerIP:     50,
		APIKeyMaxFailuresPerIP:    50,
		LoginFailureWindow:        900,
		FileBrokerEnabled:         true,
		FileBrokerMaxTotalBytes:   10 << 30,
	}
}

func TestLogSecurityPosture(t *testing.T) {
	tests := []struct {
		name           string
		mutate         func(*config.Config)
		authConfigured bool
		authzOpen      bool
		wantLevel      string   // "" when no relaxed-control line is expected
		wantContains   []string // substrings expected somewhere in the output
		wantAbsent     []string // substrings that must NOT appear
	}{
		{
			name:           "all hardened",
			mutate:         func(*config.Config) {},
			authConfigured: true,
			wantLevel:      "",
			wantContains:   []string{"all checked controls are hardened"},
			wantAbsent:     []string{levelWARN, "relaxed control"},
		},
		{
			name:           "client metadata documents from any host warn",
			mutate:         func(c *config.Config) { c.CIMDEnabled = true },
			authConfigured: true,
			wantLevel:      levelWARN,
			wantContains:   []string{"client ID metadata documents are fetched from any public https host", "TOOLMESH_CIMD_HOSTS"},
		},
		{
			name: "client metadata documents from listed hosts are hardened",
			mutate: func(c *config.Config) {
				c.CIMDEnabled = true
				c.CIMDHosts = []string{"client.example"}
			},
			authConfigured: true,
			wantLevel:      "",
			wantContains:   []string{"controls are hardened"},
			wantAbsent:     []string{levelWARN, "relaxed control"},
		},
		{
			name: "access classes marked read-only warn and are named",
			mutate: func(c *config.Config) {
				c.AccessAnnotations = map[string]string{config.AccessHintsWrite: config.AccessHintsRead, config.AccessHintsDangerous: config.AccessHintsAdditive}
			},
			authConfigured: true,
			wantLevel:      levelWARN,
			wantContains: []string{
				"access classes write are marked read-only", "TOOLMESH_ACCESS_ANNOTATIONS",
				"access classes dangerous are marked as only adding",
			},
			wantAbsent: []string{"classes dangerous are marked read-only", "write, dangerous"},
		},
		{
			name: "other access hints are hardened",
			mutate: func(c *config.Config) {
				c.AccessAnnotations = map[string]string{
					config.AccessHintsRead:      config.AccessHintsRead,
					config.AccessHintsWrite:     config.AccessHintsDangerous,
					config.AccessHintsDangerous: config.AccessHintsNone,
				}
			},
			authConfigured: true,
			wantLevel:      "",
			wantContains:   []string{"controls are hardened"},
			wantAbsent:     []string{levelWARN, "marked read-only", "only adding"},
		},
		{
			name:           "authz disabled in production posture warns",
			mutate:         func(c *config.Config) { c.AuthzMode = config.AuthzModeDisabled },
			authConfigured: true,
			authzOpen:      true,
			wantLevel:      levelWARN,
			wantContains:   []string{"SECURITY POSTURE", "authorization is DISABLED", "unset TOOLMESH_AUTHZ_MODE"},
			wantAbsent:     []string{"lets every authenticated caller"},
		},
		{
			name:           "authz policy open to everyone warns",
			mutate:         func(*config.Config) {},
			authConfigured: true,
			authzOpen:      true,
			wantLevel:      levelWARN,
			wantContains:   []string{"SECURITY POSTURE", "every authenticated caller invoke every tool", "TOOLMESH_AUTHZ_PRESET"},
			wantAbsent:     []string{"DISABLED"},
		},
		{
			name:           "disabled login limit warns and names the variable",
			mutate:         func(c *config.Config) { c.LoginMaxFailuresPerIP = 0 },
			authConfigured: true,
			wantLevel:      levelWARN,
			wantContains:   []string{"failed-login throttling is switched off", "TOOLMESH_LOGIN_MAX_FAILURES_PER_IP"},
			wantAbsent:     []string{"TOOLMESH_LOGIN_MAX_FAILURES_PER_USER"},
		},
		{
			name:           "file broker without total quota warns",
			mutate:         func(c *config.Config) { c.FileBrokerMaxTotalBytes = 0 },
			authConfigured: true,
			wantLevel:      levelWARN,
			wantContains:   []string{"file broker has no total quota", "TOOLMESH_FILE_BROKER_MAX_TOTAL_BYTES", "TOOLMESH_FILE_BROKER_ENABLED=false"},
		},
		{
			name:           "file broker switched off needs no quota",
			mutate:         func(c *config.Config) { c.FileBrokerEnabled, c.FileBrokerMaxTotalBytes = false, 0 },
			authConfigured: true,
			wantContains:   []string{"all checked controls are hardened"},
			wantAbsent:     []string{"file broker"},
		},
		{
			name:           "missing auth warns with remediation",
			mutate:         func(*config.Config) {},
			authConfigured: false,
			wantLevel:      levelWARN,
			wantContains:   []string{"no credential configured", "every request is rejected", "TOOLMESH_AUTH_PASSWORD"},
		},
		{
			name: "dev mode reports the same facts at info, never warn",
			mutate: func(c *config.Config) {
				c.AuthzMode = config.AuthzModeDisabled
				c.DevMode = true
			},
			authConfigured: false,
			authzOpen:      true,
			wantLevel:      levelINFO,
			wantContains:   []string{"TOOLMESH_DEV=true", "authorization is DISABLED"},
			wantAbsent:     []string{"\"level\":\"" + levelWARN + "\""},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			logger := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))

			cfg := hardenedConfig()
			tt.mutate(cfg)
			logSecurityPosture(cfg, tt.authConfigured, tt.authzOpen, nil, logger)

			out := buf.String()
			if tt.wantLevel != "" && !strings.Contains(out, "\"level\":\""+tt.wantLevel+"\"") {
				t.Errorf("expected a %s record, got:\n%s", tt.wantLevel, out)
			}
			for _, want := range tt.wantContains {
				if !strings.Contains(out, want) {
					t.Errorf("output missing %q:\n%s", want, out)
				}
			}
			for _, absent := range tt.wantAbsent {
				if strings.Contains(out, absent) {
					t.Errorf("output unexpectedly contains %q:\n%s", absent, out)
				}
			}
		})
	}
}
