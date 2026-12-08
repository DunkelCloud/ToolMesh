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
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

const (
	flagProfile  = "-profile"
	flagSpec     = "-spec"
	flagOut      = "-out"
	fixtureDir   = "../../internal/openapi2dadl/testdata"
	exampleDir   = "examples/cloudflare"
	registrySize = 500 * 1024
)

func TestRunWritesAndChecks(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "mini.dadl")
	report := filepath.Join(dir, "coverage.md")
	args := []string{
		flagProfile, filepath.Join(fixtureDir, "mini.profile.yaml"),
		flagSpec, filepath.Join(fixtureDir, "mini.json"),
		flagOut, out, "-report", report,
	}
	if code := run(args); code != 0 {
		t.Fatalf("run = %d", code)
	}
	if code := run(append(args, "-check")); code != 0 {
		t.Errorf("-check on fresh output = %d, want 0", code)
	}
	if err := os.WriteFile(report, []byte("stale\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(append(args, "-check")); code != exitFailed {
		t.Errorf("-check on a stale report = %d, want %d", code, exitFailed)
	}
}

func TestRunUsage(t *testing.T) {
	dir := t.TempDir()
	cases := map[string][]string{
		"no flags":        nil,
		"missing out":     {flagProfile, "p", flagSpec, "s"},
		"extra argument":  {flagProfile, "p", flagSpec, "s", flagOut, "o", "x"},
		"unknown flag":    {"-nope"},
		"missing profile": {flagProfile, filepath.Join(dir, "none.yaml"), flagSpec, "s", flagOut, "o"},
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			if code := run(args); code != exitUsage {
				t.Errorf("run(%v) = %d, want %d", args, code, exitUsage)
			}
		})
	}
	if _, err := os.Stat(filepath.Join(dir, "o")); err == nil {
		t.Error("a failed run must not write output")
	}
}

// TestExampleMeetsRegistryRules holds the checked-in pilot to what the
// DADL registry's validator asks beyond the parser, so that the file could
// be published as it is.
func TestExampleMeetsRegistryRules(t *testing.T) {
	path := filepath.Join(exampleDir, "cloudflare.dadl")
	data, err := os.ReadFile(path) //nolint:gosec // G304: checked-in example
	if err != nil {
		t.Fatal(err)
	}
	if len(data) > registrySize {
		t.Errorf("%s has %d bytes; the registry takes at most %d", path, len(data), registrySize)
	}
	spec, err := dadl.ParseBytes(data)
	if err != nil {
		t.Fatalf("example does not load: %v", err)
	}
	for _, w := range spec.Warnings {
		if dadl.IsUnknownKeyWarning(w) {
			t.Errorf("unknown key: %s", w)
		}
	}

	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if d, _ := raw["date"].(string); !regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(d) {
		t.Errorf("top-level date %q is missing or not YYYY-MM-DD", d)
	}
	for _, k := range []string{"source_name", "source_url"} {
		if v, _ := raw[k].(string); v == "" {
			t.Errorf("top-level %s is missing", k)
		}
	}
	if c, _ := raw["credits"].([]any); len(c) == 0 {
		t.Error("credits are missing")
	}
	backend, _ := raw["backend"].(map[string]any)
	coverage, _ := backend["coverage"].(map[string]any)
	allowed := map[string]bool{"endpoints": true, "total_endpoints": true, "percentage": true, "focus": true, "missing": true, "last_reviewed": true}
	for k := range coverage {
		if !allowed[k] {
			t.Errorf("coverage key %q is not one the registry accepts", k)
		}
	}
	placeholder := regexp.MustCompile(`\{(\w+)\}`)
	for name, tool := range spec.Backend.Tools {
		if tool.Description == "" {
			t.Errorf("%s: empty description", name)
		}
		if tool.Access == "" {
			t.Errorf("%s: no access", name)
		}
		for _, m := range placeholder.FindAllStringSubmatch(tool.Path, -1) {
			if p, ok := tool.Params[m[1]]; !ok || !p.Required || p.In != "path" {
				t.Errorf("%s: path parameter %s must be declared in: path, required: true", name, m[1])
			}
		}
	}
}

// TestExampleUpToDate regenerates the pilot when the Cloudflare document
// is at hand and fails when the checked-in files differ. Set
// OPENAPI2DADL_CLOUDFLARE_SPEC to the openapi.json of the commit the
// example names in its head comment.
func TestExampleUpToDate(t *testing.T) {
	spec := os.Getenv("OPENAPI2DADL_CLOUDFLARE_SPEC")
	if spec == "" {
		t.Skip("OPENAPI2DADL_CLOUDFLARE_SPEC not set")
	}
	code := run([]string{
		"-check",
		flagProfile, filepath.Join(exampleDir, "profile.yaml"),
		flagSpec, spec,
		flagOut, filepath.Join(exampleDir, "cloudflare.dadl"),
		"-report", filepath.Join(exampleDir, "coverage.md"),
	})
	if code != 0 {
		t.Errorf("the checked-in example differs from a fresh conversion (exit %d)", code)
	}
}
