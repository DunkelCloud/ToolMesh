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

const envCodeOnError = "TOOLMESH_CODE_ON_ERROR"

func TestLoad_CodeOnError(t *testing.T) {
	for value, want := range map[string]string{
		"":         CodeOnErrorThrow, // a failed call throws unless the operator says otherwise
		"throw":    CodeOnErrorThrow,
		"return":   CodeOnErrorReturn,
		" Return ": CodeOnErrorReturn,
		"   ":      CodeOnErrorThrow, // blank is not set
	} {
		t.Setenv(envCodeOnError, value)
		cfg, err := Load()
		if err != nil {
			t.Fatalf("%s=%q: Load: %v", envCodeOnError, value, err)
		}
		if cfg.CodeOnError != want {
			t.Errorf("%s=%q: CodeOnError = %q, want %q", envCodeOnError, value, cfg.CodeOnError, want)
		}
	}
}

// A typo must not silently become the default: the operator would believe
// that scripts still get failures as values.
func TestLoad_CodeOnErrorRejectsUnknownModes(t *testing.T) {
	for _, value := range []string{"returns", "ignore", "true", "0"} {
		t.Run(value, func(t *testing.T) {
			t.Setenv(envCodeOnError, value)
			_, err := Load()
			if err == nil {
				t.Fatalf("%s=%q was accepted", envCodeOnError, value)
			}
			if !strings.Contains(err.Error(), envCodeOnError) {
				t.Errorf("error %q does not name the variable", err)
			}
		})
	}
}
