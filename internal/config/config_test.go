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

package config

import (
	"strings"
	"testing"
)

func TestLoad_Defaults(t *testing.T) {
	// Clear any env vars that might interfere
	t.Setenv("TOOLMESH_TRANSPORT", "")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	tests := []struct {
		name string
		got  any
		want any
	}{
		{"Port", cfg.Port, 8080},
		{"Transport", cfg.Transport, "http"},
		{"AuthPassword", cfg.AuthPassword, ""},
		{"APIKey", cfg.APIKey, ""},
		{"Issuer", cfg.Issuer, "https://toolmesh.invalid/"},
		{"AuditStore", cfg.AuditStore, "log"},
		{"AuditRetentionDays", cfg.AuditRetentionDays, 90},
		{"ExecTimeout", cfg.ExecTimeout, 120},
		{"OpenFGAAPIURL", cfg.OpenFGAAPIURL, "http://localhost:8080"},
		{"OpenFGAStoreID", cfg.OpenFGAStoreID, ""},
		{"RedisURL", cfg.RedisURL, "redis://localhost:6379/0"},
		{"LogLevel", cfg.LogLevel, testLogLevelInfo},
		{"LogFormat", cfg.LogFormat, "json"},
		{"DebugBackends", cfg.DebugBackends, ""},
		{"DebugFile", cfg.DebugFile, ""},
		{"DevMode", cfg.DevMode, false},
		{"UpdateCheck", cfg.UpdateCheck, true},
		{"AuthzMode", cfg.AuthzMode, AuthzModeEmbedded},
		{"AuthzModeSource", cfg.AuthzModeSource, AuthzSourceDefault},
		{"AuthzPreset", cfg.AuthzPreset, ""},
		{"AuthzConfigPath", cfg.AuthzConfigPath, "/app/config/authz.yaml"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.got != tt.want {
				t.Errorf("got %v, want %v", tt.got, tt.want)
			}
		})
	}
}

func TestLoad_CustomValues(t *testing.T) {
	t.Setenv("TOOLMESH_TRANSPORT", "stdio")
	t.Setenv("TOOLMESH_AUTH_PASSWORD", "secret123")
	t.Setenv("TOOLMESH_API_KEY", "my-api-key")
	t.Setenv("AUDIT_STORE", "sqlite")
	t.Setenv("AUDIT_RETENTION_DAYS", "30")
	t.Setenv("TOOLMESH_EXEC_TIMEOUT", "180")
	t.Setenv("LOG_LEVEL", testLogLevelDebug)
	t.Setenv("LOG_FORMAT", "text")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.Port != 8080 {
		t.Errorf("Port = %d, want 8080 (fixed internal port)", cfg.Port)
	}
	if cfg.Transport != "stdio" {
		t.Errorf("Transport = %q, want \"stdio\"", cfg.Transport)
	}
	if cfg.AuthPassword != "secret123" {
		t.Errorf("AuthPassword = %q, want \"secret123\"", cfg.AuthPassword)
	}
	if cfg.APIKey != "my-api-key" {
		t.Errorf("APIKey = %q, want \"my-api-key\"", cfg.APIKey)
	}
	if cfg.AuditStore != "sqlite" {
		t.Errorf("AuditStore = %q, want \"sqlite\"", cfg.AuditStore)
	}
	if cfg.AuditRetentionDays != 30 {
		t.Errorf("AuditRetentionDays = %d, want 30", cfg.AuditRetentionDays)
	}
	if cfg.ExecTimeout != 180 {
		t.Errorf("ExecTimeout = %d, want 180", cfg.ExecTimeout)
	}
	if cfg.LogLevel != testLogLevelDebug {
		t.Errorf("LogLevel = %q, want \"debug\"", cfg.LogLevel)
	}
	if cfg.LogFormat != "text" {
		t.Errorf("LogFormat = %q, want \"text\"", cfg.LogFormat)
	}
}

// A value that is no boolean stops the server: with "no" taken for the
// default, the requests to GitHub would go on.
func TestLoad_UpdateCheck(t *testing.T) {
	const key = "TOOLMESH_UPDATE_CHECK"
	for value, want := range map[string]bool{"": true, "true": true, "false": false, "0": false} {
		t.Setenv(key, value)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("%s=%q: %v", key, value, err)
		}
		if cfg.UpdateCheck != want {
			t.Errorf("%s=%q: UpdateCheck = %t, want %t", key, value, cfg.UpdateCheck, want)
		}
	}
	t.Setenv(key, "no")
	if _, err := Load(); err == nil || !strings.Contains(err.Error(), key) {
		t.Errorf("%s=no: error = %v, want one that names the setting", key, err)
	}
}

func TestLoad_ExecTimeout_FallbackToActivityTimeout(t *testing.T) {
	// TOOLMESH_ACTIVITY_TIMEOUT should be read as fallback
	t.Setenv("TOOLMESH_EXEC_TIMEOUT", "")
	t.Setenv("TOOLMESH_ACTIVITY_TIMEOUT", "300")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if cfg.ExecTimeout != 300 {
		t.Errorf("ExecTimeout = %d, want 300 (from TOOLMESH_ACTIVITY_TIMEOUT fallback)", cfg.ExecTimeout)
	}
}

func TestConfig_DebugBackendsList(t *testing.T) {
	tests := []struct {
		input string
		want  []string
	}{
		{"", nil},
		{testCallerGitHub, []string{testCallerGitHub}},
		{"github,shellycloud", []string{testCallerGitHub, "shellycloud"}},
		{"github, shellycloud , vikunja", []string{testCallerGitHub, "shellycloud", "vikunja"}},
		{",,,", nil},
	}
	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			cfg := &Config{DebugBackends: tt.input}
			got := cfg.DebugBackendsList()
			if len(got) != len(tt.want) {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("got[%d] = %q, want %q", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestLoad_InvalidTransport(t *testing.T) {
	t.Setenv("TOOLMESH_TRANSPORT", "grpc")

	_, err := Load()
	if err == nil {
		t.Fatal("expected error for invalid transport, got nil")
	}
}

func TestLoad_InvalidAuditStore(t *testing.T) {
	for _, v := range []string{"postgres", "log,postgres", "log,log", "log,", ",sqlite"} {
		t.Setenv("AUDIT_STORE", v)
		if _, err := Load(); err == nil {
			t.Errorf("AUDIT_STORE=%q accepted", v)
		}
	}
}

// Both stores at once, written without white space whatever the input.
func TestLoad_AuditStoreList(t *testing.T) {
	for in, want := range map[string]string{"log,sqlite": "log,sqlite", " sqlite , log ": "sqlite,log", auditStoreSQLite: auditStoreSQLite} {
		t.Setenv("AUDIT_STORE", in)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("AUDIT_STORE=%q: %v", in, err)
		}
		if cfg.AuditStore != want {
			t.Errorf("AUDIT_STORE=%q gives %q, want %q", in, cfg.AuditStore, want)
		}
	}
}

func TestLoad_PortIsAlwaysFixed(t *testing.T) {
	// Port is hardcoded to 8080; TOOLMESH_PORT only controls docker host mapping
	t.Setenv("TOOLMESH_TRANSPORT", "http")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.Port != 8080 {
		t.Errorf("Port = %d, want 8080 (fixed)", cfg.Port)
	}
}

func TestConfig_RootRedirect(t *testing.T) {
	tests := []struct {
		name    string
		value   string
		wantErr bool
	}{
		{"unset keeps the landing page", "", false},
		{"https target", "https://www.toolmesh.io/en/demo/", false},
		{"http target", "http://localhost:4321/demo", false},
		{"relative path", "/demo", true},
		{"scheme only", "https://", true},
		{"not a url", "://nope", true},
		{"wrong scheme", "ftp://example.com/", true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("TOOLMESH_ROOT_REDIRECT", tt.value)

			cfg, err := Load()
			if tt.wantErr {
				if err == nil {
					t.Fatalf("Load() succeeded for %q, want an error", tt.value)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tt.value, err)
			}
			if cfg.RootRedirect != tt.value {
				t.Errorf("RootRedirect = %q, want %q", cfg.RootRedirect, tt.value)
			}
		})
	}
}
