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
	"slices"
	"strings"
	"testing"
)

const envGrantAnchor = "TOOLMESH_GRANT_ANCHOR_CALENDARS"

func TestLoad_GrantAnchorCalendars(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		want        []string
	}{
		{"unset means the public calendars", "", DefaultGrantAnchorCalendars},
		{"blank means the public calendars", "  ", DefaultGrantAnchorCalendars},
		{"none turns anchoring off", " None ", nil},
		{"own calendars, trailing slash and duplicates dropped", "https://ots.example.com/, https://ots.example.com,https://b.example.org/cal",
			[]string{"https://ots.example.com", "https://b.example.org/cal"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(envGrantAnchor, tc.value)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !slices.Equal(cfg.GrantAnchorCalendars, tc.want) {
				t.Errorf("calendars = %v, want %v", cfg.GrantAnchorCalendars, tc.want)
			}
		})
	}
	// Loading does not change the defaults another Load hands out.
	t.Setenv(envGrantAnchor, "")
	cfg, _ := Load()
	cfg.GrantAnchorCalendars[0] = "changed"
	if DefaultGrantAnchorCalendars[0] == "changed" {
		t.Error("the defaults were shared")
	}
}

// An entry ToolMesh cannot use stops the server: plain http, a user, a
// query or fragment, a character a calendar's promise cannot name, a list
// without a calendar, or more calendars than one approval should cost.
func TestLoad_GrantAnchorCalendarsRejects(t *testing.T) {
	for name, value := range map[string]string{ //nolint:gosec // G101: a URL with a made-up user, not a credential
		"plain http":     "http://ots.example.com",
		"no scheme":      "ots.example.com",
		"user":           "https://user:pw@ots.example.com",
		"query":          "https://ots.example.com/?x=1",
		"fragment":       "https://ots.example.com/#x",
		"percent":        "https://ots.example.com/a%20b",
		"ipv6 literal":   "https://[::1]",
		"only commas":    ",,",
		"none among":     "none,https://ots.example.com",
		"too many":       "https://a1.example.com,https://a2.example.com,https://a3.example.com,https://a4.example.com,https://a5.example.com,https://a6.example.com,https://a7.example.com,https://a8.example.com,https://a9.example.com",
		"one bad of two": "https://ots.example.com,ftp://ots.example.com",
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(envGrantAnchor, value)
			if _, err := Load(); err == nil || !strings.Contains(err.Error(), envGrantAnchor) {
				t.Errorf("Load accepted %q: %v", value, err)
			}
		})
	}
}
