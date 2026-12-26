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
	"fmt"
	"slices"
	"strings"
	"testing"
)

// Check returns every setting that refuses the start and every one that is
// ignored, Load the first error.
func TestCheck_AllSettings(t *testing.T) {
	for name, value := range map[string]string{
		"TOOLMESH_TRANSPORT":           "pigeon",
		"TOOLMESH_CODE_MAX_CONCURRENT": "-1",
		"TOOLMESH_CODE_MEMORY_LIMIT":   "lots",
		"TOOLMESH_CODE_ON_ERROR":       "ignore",
		"TOOLMESH_ROOT_REDIRECT":       "somewhere",
		"TOOLMESH_EXEC_TIMEOUT":        "long",
		"TOOLMESH_DEBUG_TOOLS":         "perhaps",
	} {
		t.Setenv(name, value)
	}
	cfg, errs, warnings := Check()
	mentions := func(texts []string, name string) bool {
		return slices.ContainsFunc(texts, func(s string) bool { return strings.Contains(s, name) })
	}
	texts := make([]string, 0, len(errs))
	for _, err := range errs {
		texts = append(texts, err.Error())
	}
	refused := []string{"TOOLMESH_TRANSPORT", "TOOLMESH_CODE_MAX_CONCURRENT", "TOOLMESH_CODE_MEMORY_LIMIT", "TOOLMESH_CODE_ON_ERROR", "TOOLMESH_ROOT_REDIRECT"}
	for _, name := range refused {
		if !mentions(texts, name) {
			t.Errorf("no error about %s: %q", name, texts)
		}
	}
	ignored := []string{"TOOLMESH_EXEC_TIMEOUT", "TOOLMESH_DEBUG_TOOLS"}
	for _, name := range ignored {
		if !mentions(warnings, name) {
			t.Errorf("no warning about %s: %q", name, warnings)
		}
	}
	if len(errs) != len(refused) || len(warnings) != len(ignored) {
		t.Errorf("%d errors and %d warnings, want %d and %d", len(errs), len(warnings), len(refused), len(ignored))
	}
	if cfg == nil || cfg.ExecTimeout != 120 {
		t.Errorf("the configuration does not hold what could be read: %+v", cfg)
	}
	if got, err := Load(); got != nil || err == nil || err.Error() != texts[0] {
		t.Errorf("Load() = %v, %v, want the first error", got, err)
	}
}

func TestCheckCallerClasses_AllProblems(t *testing.T) {
	const doc = `classes:
  partner: [a, b]
  trusted:
    - b
    - c
    - a
`
	cc, problems, err := CheckCallerClasses([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	got := make([]string, 0, len(problems))
	for _, p := range problems {
		got = append(got, fmt.Sprintf("%d %.13s", p.Line, p.Err))
	}
	if want := []string{`4 the pattern "`, `6 the pattern "`}; !slices.Equal(got, want) {
		t.Errorf("problems %q, want %q", got, want)
	}
	if len(cc.Classes) != 2 {
		t.Errorf("classes = %v", cc.Classes)
	}
	if _, _, err := CheckCallerClasses([]byte("classes: [a]")); err == nil {
		t.Error("a file that does not decode is no error")
	}
}

// A memory limit is refused when the server could not set it.
func TestCheck_CodeMemoryLimit(t *testing.T) {
	for value, ok := range map[string]bool{"32": true, "8796093022207": true, "31": false, "8796093022208": false} {
		t.Setenv("TOOLMESH_CODE_MEMORY_LIMIT", value)
		if _, errs, _ := Check(); (len(errs) == 0) != ok {
			t.Errorf("%s MB: %v", value, errs)
		}
	}
}
