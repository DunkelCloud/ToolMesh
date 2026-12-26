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

package backend

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/yamlfile"
)

// CheckBackendConfig returns everything that is wrong with a backends.yaml,
// with the lines, and what could be decoded.
func TestCheckBackendConfig_AllProblems(t *testing.T) {
	const doc = `backends:
  - name: one
    transport: http
    url: https://one.example.com/mcp
    argz: [a]
  - name: "two "
    transport: http
    args: yes please
  - name: one
    transport: stdio
  - name: three
    transport: rest
    hint_required_for: [all]
  - name: one
    transport: ssh
`
	var cfg BackendConfig
	problems := CheckBackendConfig([]byte(doc), &cfg)
	var got []string
	for _, p := range problems {
		if yamlfile.FromDecoder(p.Err) {
			for _, e := range yamlfile.Explain(p.Err) {
				got = append(got, fmt.Sprintf("%d: %v", e.Line, e.Err))
			}
			continue
		}
		got = append(got, fmt.Sprintf("%d: %v", p.Line, p.Err))
	}
	want := []string{
		`5: unknown key "argz"`,
		"8: the value is a text, expected is a list",
		"6: name has spaces around it",
		`14: entries share a name: "one" in lines 2, 9 and 14`,
		"13: ",
	}
	for i := range max(len(got), len(want)) {
		if i >= len(got) || i >= len(want) || !strings.Contains(got[i], want[i]) {
			t.Fatalf("problems:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	}
	if len(cfg.Backends) != 5 || cfg.Backends[0].URL == "" {
		t.Errorf("the entries that could be decoded are missing: %+v", cfg.Backends)
	}
	if !errors.Is(problems[2].Err, ErrDuplicateBackendName) {
		t.Errorf("%v is no ErrDuplicateBackendName", problems[2].Err)
	}

	var first BackendConfig
	if err := UnmarshalBackendConfig([]byte(doc), &first); err == nil || err.Error() != problems[0].Err.Error() {
		t.Errorf("UnmarshalBackendConfig = %v, want the first problem", err)
	}
	for _, doc := range []string{"", "backends: []\n"} {
		if problems := CheckBackendConfig([]byte(doc), &BackendConfig{}); len(problems) != 0 {
			t.Errorf("%q: %v", doc, problems)
		}
	}
}

func TestCheckMCPTarget(t *testing.T) {
	for _, tc := range []struct {
		entry BackendEntry
		ok    bool
	}{
		{BackendEntry{Transport: transportTypeSTDIO, Command: "server"}, true},
		{BackendEntry{Transport: transportTypeSTDIO, URL: "https://example.com"}, false},
		{BackendEntry{Transport: transportTypeHTTP, URL: "https://example.com/mcp"}, true},
		{BackendEntry{Transport: transportTypeHTTP, URL: "http://127.0.0.1:3000"}, true},
		{BackendEntry{Transport: transportTypeHTTP}, false},
		{BackendEntry{Transport: transportTypeHTTP, URL: "example.com/mcp"}, false},
		{BackendEntry{Transport: transportTypeHTTP, URL: "ftp://example.com"}, false},
		{BackendEntry{Transport: transportTypeHTTP, URL: "http://user:S3cret/@example.com"}, false},
		{BackendEntry{Transport: TransportREST}, true}, // the DADL has the address
	} {
		err := CheckMCPTarget(tc.entry)
		if (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc.entry, err)
		}
		if err != nil && strings.Contains(err.Error(), "S3cret") {
			t.Errorf("the error repeats the password: %v", err)
		}
	}
}
