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
	"maps"
	"slices"
	"strings"
	"testing"
)

// An access class of a DADL's own, as the tests below name it.
const testClassOwn = "billing"

func TestLoad_AccessAnnotations(t *testing.T) {
	tests := []struct {
		name string
		env  string
		want map[string]string // nil: the defaults
	}{
		{name: "unset", env: ""},
		{name: "blank", env: "  "},
		{name: "one class", env: "write=dangerous", want: map[string]string{AccessHintsWrite: AccessHintsDangerous}},
		{
			name: "several classes, spaces and case of the hints",
			env:  " write = Additive , billing=WRITE,read=none, ",
			want: map[string]string{AccessHintsWrite: AccessHintsAdditive, testClassOwn: AccessHintsWrite, AccessHintsRead: AccessHintsNone},
		},
		// The class is matched as written: a DADL may name a class in any case.
		{name: "case of the class is kept", env: "Billing=read", want: map[string]string{"Billing": AccessHintsRead}},
		{name: "a class given its own hints", env: "admin=admin", want: map[string]string{AccessHintsAdmin: AccessHintsAdmin}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv(envAccessAnnotations, tt.env)
			cfg, err := Load()
			if err != nil {
				t.Fatalf("%s=%q: Load: %v", envAccessAnnotations, tt.env, err)
			}
			if !maps.Equal(cfg.AccessAnnotations, tt.want) || (cfg.AccessAnnotations == nil) != (tt.want == nil) {
				t.Errorf("%s=%q: AccessAnnotations = %v, want %v", envAccessAnnotations, tt.env, cfg.AccessAnnotations, tt.want)
			}
		})
	}
}

// A typo stops the start: the operator would otherwise believe that a
// class has hints it does not have.
func TestLoad_AccessAnnotationsRejectsMalformedEntries(t *testing.T) {
	for _, env := range []string{
		"write",                 // no hints
		"=read",                 // no class
		"write=",                // empty hints
		"write=readonly",        // unknown hints
		"write=destructive",     // unknown hints
		"write=read=dangerous",  // a second "="
		"my class=read",         // a class with a space
		"write=read,write=read", // a class named twice
		"write=dangerous,read",  // a malformed second entry
		" , ,",                  // separators without any entry
		// A specification class in other case: the entry would match no
		// tool and leave the default hints of read in force.
		"Read=write",
		"WRITE=dangerous",
		// Characters that are not printable make a class that matches no
		// tool, however it looks in the environment.
		"write\u200b=read",
		"\ufeffwrite=read",
		"wr\u00a0ite=read",
		"wr\nite=read",
		"write=add\u0130t\u0130ve", // hints only in ASCII
		// Printable, but not ASCII: a class that prints like read or
		// write and matches no tool.
		"read\ufe0f=write",
		"wr\u0456te=dangerous",
		"b\u00fcro=read",
	} {
		t.Run(env, func(t *testing.T) {
			t.Setenv(envAccessAnnotations, env)
			_, err := Load()
			if err == nil {
				t.Fatalf("%s=%q was accepted", envAccessAnnotations, env)
			}
			if !strings.Contains(err.Error(), envAccessAnnotations) {
				t.Errorf("error %q does not name the variable", err)
			}
		})
	}
}

func TestAccessClassesGiven(t *testing.T) {
	cfg := &Config{AccessAnnotations: map[string]string{
		AccessHintsWrite:     AccessHintsRead,
		testClassOwn:         AccessHintsRead,
		AccessHintsRead:      AccessHintsRead, // read stays read: no relaxation
		AccessHintsDangerous: AccessHintsAdditive,
		AccessHintsAdmin:     AccessHintsNone,
		// A DADL's own class named additive has no hints by default, so
		// additive relaxes it.
		AccessHintsAdditive: AccessHintsAdditive,
	}}
	for hints, want := range map[string][]string{
		AccessHintsRead:      {testClassOwn, AccessHintsWrite},
		AccessHintsAdditive:  {AccessHintsAdditive, AccessHintsDangerous},
		AccessHintsDangerous: nil,
	} {
		if got := cfg.AccessClassesGiven(hints); !slices.Equal(got, want) {
			t.Errorf("AccessClassesGiven(%q) = %v, want %v", hints, got, want)
		}
	}
	if got := (&Config{}).AccessClassesGiven(AccessHintsRead); len(got) != 0 {
		t.Errorf("without overrides: %v, want none", got)
	}
}
