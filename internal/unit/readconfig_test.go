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

package unit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ReadConfig refuses what LoadUnit refuses without a connection and does not
// run the script.
func TestReadConfig(t *testing.T) {
	const script = "throw new Error('the script ran');"
	for _, tc := range []struct {
		name, config, want string
	}{
		{"valid", "unit: dice\nimplementation: impl.js\nbackends:\n  - name: a\n    transport: http\n    url: http://127.0.0.1:1/mcp\n", ""},
		{"no YAML", "unit: [\n", "yaml: "},
		{"no name", "implementation: impl.js\n", "unit name is required"},
		{"name with spaces", "implementation: impl.js\nunit: \"dice \"\n", "line 2"},
		{"no script named", "unit: dice\n", "implementation path is required"},
		{"script that is not there", "unit: dice\nimplementation: other.js\n", "other.js"},
		{"backends with one name", "unit: dice\nimplementation: impl.js\nbackends:\n  - name: a\n  - name: a\n", "lines 4 and 5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for name, content := range map[string]string{ConfigFile(dir): tc.config, filepath.Join(dir, "impl.js"): script} {
				if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cfg, err := ReadConfig(dir)
			if tc.want == "" {
				if err != nil || cfg.Unit != "dice" || len(cfg.Backends) != 1 {
					t.Errorf("ReadConfig = %+v, %v", cfg, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("ReadConfig = %v, want %q", err, tc.want)
			}
			if _, loadErr := LoadUnit(t.Context(), dir, "", nil, nil, nil, nil); loadErr == nil || loadErr.Error() != err.Error() {
				t.Errorf("LoadUnit = %v, ReadConfig = %v", loadErr, err)
			}
		})
	}
	if _, err := ReadConfig(t.TempDir()); err == nil {
		t.Error("a directory without a unit.yaml is no error")
	}
}
