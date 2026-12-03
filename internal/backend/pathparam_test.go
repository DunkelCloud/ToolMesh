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
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Fixtures of the path parameter escaping tests.
const (
	// ppRouterOSID is an ID as the RouterOS REST API hands it out.
	ppRouterOSID = "*3D"
	// ppSubDelims holds the sub-delims of RFC 3986 except ";", and ":" and
	// "@": what a path segment may carry as it is.
	ppSubDelims = "!$&'()*+,=:@"
	// ppKept is every byte escapePathSegment sends as it is.
	ppKept = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~" + ppSubDelims
	// ppUnicode is a value with characters outside ASCII.
	ppUnicode = "Grüße 日本"
	// ppDotDotAdmin steps up the path once a proxy decodes its "%2F".
	ppDotDotAdmin = "../admin"
)

// TestEscapePathSegment pins how a path parameter value goes into the URL:
// what RFC 3986 allows in a path segment stays as it is, except ";", and
// everything else is percent-encoded, a "%" of the value included, so a
// pre-encoded value reaches the API as the text it is.
func TestEscapePathSegment(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"RouterOS ID", ppRouterOSID, ppRouterOSID},
		{"sub-delims, colon and at sign", ppSubDelims, ppSubDelims},
		{"unreserved", "AZaz09-._~", "AZaz09-._~"},
		{"slash", "a/b", "a%2Fb"},
		{"percent", "%2A", "%252A"},
		{"space", "a b", "a%20b"},
		{"question mark", "a?b", "a%3Fb"},
		{"hash", "a#b", "a%23b"},
		{"semicolon", "a;b", "a%3Bb"},
		{"backslash", `a\b`, "a%5Cb"},
		{"brackets", "[x]", "%5Bx%5D"},
		{"other ASCII", "\"<>^`{|}", "%22%3C%3E%5E%60%7B%7C%7D"},
		{"control characters", "\x00\t\n\x7f", "%00%09%0A%7F"},
		{"Unicode", ppUnicode, "Gr%C3%BC%C3%9Fe%20%E6%97%A5%E6%9C%AC"},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := escapePathSegment(tt.in)
			if got != tt.want {
				t.Errorf("escapePathSegment(%q) = %q, want %q", tt.in, got, tt.want)
			}
			if back, err := url.PathUnescape(got); err != nil || back != tt.in {
				t.Errorf("url.PathUnescape(%q) = %q, %v; want %q", got, back, err, tt.in)
			}
		})
	}

	// Every byte: kept as it is, or encoded with upper-case hex digits.
	for c := byte(0); ; c++ {
		in := string([]byte{c})
		want := fmt.Sprintf("%%%02X", c)
		if strings.IndexByte(ppKept, c) >= 0 {
			want = in
		}
		if got := escapePathSegment(in); got != want {
			t.Errorf("escapePathSegment(%q) = %q, want %q", in, got, want)
		}
		if c == 0xff {
			break
		}
	}
}

// TestCheckPathParamValue pins which path parameter values are refused:
// those that are a dot segment or hold one between "/", also once trimmed,
// with "+" read as a space or percent-decoded once or several times, and
// those with ";", "\" or a control character, also once percent-decoded.
// IDs with other punctuation, with dots inside a segment or with a "%" that
// decodes to nothing of the kind pass.
func TestCheckPathParamValue(t *testing.T) {
	const (
		dot     = "cannot be"
		segment = "segment"
		semi    = `cannot contain ";"`
		bslash  = `cannot contain "\\"`
		control = "control characters"
		deep    = "rounds of decoding"
	)
	tests := []struct {
		value   string
		wantErr string // empty: the value passes
		decoded bool   // the refusal comes from a percent-decoded form
	}{
		{value: ".", wantErr: dot},
		{value: "..", wantErr: dot},
		{value: " .. ", wantErr: dot},
		{value: "+..+", wantErr: dot},
		{value: "+.", wantErr: dot},
		{value: ppDotDotAdmin, wantErr: segment},
		{value: "a/../b", wantErr: segment},
		{value: "a/./b", wantErr: segment},
		{value: "a/ .. /b", wantErr: segment},
		{value: "%2e%2e", wantErr: dot, decoded: true},
		{value: "%2E%2E", wantErr: dot, decoded: true},
		{value: ".%2e", wantErr: dot, decoded: true},
		{value: "%2e.", wantErr: dot, decoded: true},
		{value: "%2B..", wantErr: dot, decoded: true},
		{value: "%252e%252e", wantErr: dot, decoded: true},
		{value: "%2e%2e%2fadmin", wantErr: segment, decoded: true},
		{value: "a%2F..%2Fb", wantErr: segment, decoded: true},
		{value: "..;", wantErr: semi},
		{value: "..;x=1", wantErr: semi},
		{value: "42;x", wantErr: semi},
		{value: ".%2e;x", wantErr: semi},
		{value: "%2e%2e%3bx", wantErr: semi, decoded: true},
		{value: "..%253B", wantErr: semi, decoded: true},
		{value: `..\`, wantErr: bslash},
		{value: "..%5c", wantErr: bslash, decoded: true},
		{value: "a\x00b", wantErr: control},
		{value: "..%00", wantErr: control, decoded: true},
		{value: "%252525252e", wantErr: deep},

		{value: ppRouterOSID},
		{value: "%2A3D"},
		{value: ppSubDelims},
		{value: "a:b,c=d"},
		{value: "O'Brien (1)"},
		{value: "v1.2..3"},
		{value: "..."},
		{value: "..x"},
		{value: "x.."},
		{value: ".hidden"},
		{value: " padded id "},
		{value: "group/project"},
		{value: "a/.hidden/b"},
		{value: "100%"},
		{value: "50%25"},
		{value: "%zz%2"},
		{value: "%25252541"},
		{value: ppUnicode},
	}
	for _, tt := range tests {
		t.Run(tt.value, func(t *testing.T) {
			err := checkPathParamValue("id", tt.value)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("checkPathParamValue(%q) = %v, want nil", tt.value, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("checkPathParamValue(%q) = %v, want an error with %q", tt.value, err, tt.wantErr)
			}
			if got := strings.Contains(err.Error(), "after percent-decoding"); got != tt.decoded {
				t.Errorf("checkPathParamValue(%q) = %v; refusal of a decoded form: %v, want %v", tt.value, err, got, tt.decoded)
			}
		})
	}
}

// TestRESTAdapter_PathParamWireForm checks the request target an API
// receives for a path parameter: an ID with sub-delims such as the RouterOS
// "*3D" arrives as it is, not as "%2A3D", which RouterOS does not find, and
// a pre-encoded value arrives encoded once more.
func TestRESTAdapter_PathParamWireForm(t *testing.T) {
	var mu sync.Mutex
	var targets []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		targets = append(targets, r.RequestURI)
		mu.Unlock()
		w.Header().Set(testHeaderContentType, testContentTypeJSON)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	const tool = "get_interface"
	spec := &dadl.Spec{
		Spec: testDADLSpecURL,
		Backend: dadl.BackendDef{
			Name:    testBackendNameAPI,
			Type:    transportTypeREST,
			BaseURL: srv.URL + "/rest",
			Tools: map[string]dadl.ToolDef{
				tool: {Method: testMethodGET, Path: "/interface/ethernet/{id}", Params: map[string]dadl.ParamDef{
					"id": {Type: schemaTypeString, In: paramInPath, Required: true},
				}},
			},
		},
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}

	const prefix = "/rest/interface/ethernet/"
	tests := []struct{ value, want string }{
		{ppRouterOSID, prefix + ppRouterOSID},
		{"%2A3D", prefix + "%252A3D"},
		{ppSubDelims, prefix + ppSubDelims},
		{"ether 1/2", prefix + "ether%201%2F2"},
		{"a?b#c", prefix + "a%3Fb%23c"},
		{ppUnicode, prefix + "Gr%C3%BC%C3%9Fe%20%E6%97%A5%E6%9C%AC"},
	}
	for _, tt := range tests {
		mu.Lock()
		targets = nil
		mu.Unlock()
		result, err := a.Execute(context.Background(), tool, map[string]any{"id": tt.value})
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError {
			t.Errorf("id %q was refused: %v", tt.value, result.Content)
			continue
		}
		mu.Lock()
		if len(targets) != 1 || targets[0] != tt.want {
			t.Errorf("id %q: API received %q, want %q", tt.value, targets, tt.want)
		}
		mu.Unlock()
	}
}
