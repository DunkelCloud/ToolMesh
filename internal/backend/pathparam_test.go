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
	// ppQuotedKey would add a second key to an OData style key predicate
	// such as ('{id}') if its quote and comma were sent as they are.
	ppQuotedKey = "1',Tenant='other"
	// ppAuthSigV4 is the auth type of a backend that signs its requests
	// with AWS Signature Version 4.
	ppAuthSigV4 = "sigv4"
)

// TestEscapePathSegment pins how a path parameter value goes into the URL
// where it fills a whole segment: what RFC 3986 allows in a path segment
// stays as it is, except ";", and everything else is percent-encoded, a
// "%" of the value included, so a pre-encoded value reaches the API as the
// text it is. Where the value shares its segment with text of the tool
// path, it is encoded as url.PathEscape encodes it.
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
			got := escapePathSegment(tt.in, true)
			if got != tt.want {
				t.Errorf("escapePathSegment(%q, true) = %q, want %q", tt.in, got, tt.want)
			}
			if back, err := url.PathUnescape(got); err != nil || back != tt.in {
				t.Errorf("url.PathUnescape(%q) = %q, %v; want %q", got, back, err, tt.in)
			}
		})
	}

	// Inside a segment with other text, the sub-delims that could close a
	// quote or a parenthesis of the tool path, or add a key or a list
	// entry to it, stay encoded.
	embedded := []struct{ name, in, want string }{
		{"RouterOS ID", ppRouterOSID, "%2A3D"},
		{"quoted key", ppQuotedKey, "1%27%2CTenant=%27other"},
		{"parentheses and bang", "(1)!", "%281%29%21"},
		{"what url.PathEscape keeps", "$&+=:@", "$&+=:@"},
		{"slash", "x/y", "x%2Fy"},
	}
	for _, tt := range embedded {
		t.Run("embedded "+tt.name, func(t *testing.T) {
			if got := escapePathSegment(tt.in, false); got != tt.want {
				t.Errorf("escapePathSegment(%q, false) = %q, want %q", tt.in, got, tt.want)
			}
		})
	}

	// Every byte: kept as it is, or encoded with upper-case hex digits; and
	// inside a segment with other text, encoded as url.PathEscape encodes
	// it, as every value was before sub-delims were sent as they are.
	for c := byte(0); ; c++ {
		in := string([]byte{c})
		want := fmt.Sprintf("%%%02X", c)
		if strings.IndexByte(ppKept, c) >= 0 {
			want = in
		}
		if got := escapePathSegment(in, true); got != want {
			t.Errorf("escapePathSegment(%q, true) = %q, want %q", in, got, want)
		}
		if got, want := escapePathSegment(in, false), url.PathEscape(in); got != want {
			t.Errorf("escapePathSegment(%q, false) = %q, want %q as url.PathEscape", in, got, want)
		}
		if c == 0xff {
			break
		}
	}
}

// TestBuildPath_PlaceholderPosition checks that a placeholder that fills a
// whole path segment sends sub-delims as they are, and one that shares its
// segment with text of the tool path, such as "{id}.json" or an OData key
// "('{id}')", keeps them encoded, so a value cannot close a quote of the
// template and add a key of its own.
func TestBuildPath_PlaceholderPosition(t *testing.T) {
	a := &RESTAdapter{}
	idParam := map[string]dadl.ParamDef{"id": {Type: schemaTypeString, In: paramInPath, Required: true}}
	tests := []struct{ path, value, want string }{
		{"/interface/ethernet/{id}", ppRouterOSID, "/interface/ethernet/*3D"},
		{"/items/{id}/sub", "(1)", "/items/(1)/sub"},
		{"/items/{id}?x=1", ppRouterOSID, "/items/*3D?x=1"},
		{"/items/{id}.json", ppRouterOSID, "/items/%2A3D.json"},
		{"/items/v{id}", ppRouterOSID, "/items/v%2A3D"},
		{"/items/{id};v=1", ppRouterOSID, "/items/%2A3D;v=1"},
		{"/Orders(Tenant='acme',Id='{id}')", ppQuotedKey, "/Orders(Tenant='acme',Id='1%27%2CTenant=%27other')"},
		{"/a/{id}/b/{id}.json", ppRouterOSID, "/a/*3D/b/%2A3D.json"},
		// The start of a relative tool path counts as text, as for a
		// greedy label.
		{"{id}/x", ppRouterOSID, "%2A3D/x"},
	}
	for _, tt := range tests {
		got, err := a.buildPath(&dadl.ToolDef{Path: tt.path, Params: idParam}, map[string]any{"id": tt.value})
		if err != nil {
			t.Errorf("%s with %q: %v", tt.path, tt.value, err)
			continue
		}
		if got != tt.want {
			t.Errorf("%s with %q = %q, want %q", tt.path, tt.value, got, tt.want)
		}
	}

	// Two placeholders next to each other share a segment, whichever is
	// filled first (the parameters come from a map).
	two := map[string]dadl.ParamDef{
		"a": {Type: schemaTypeString, In: paramInPath, Required: true},
		"b": {Type: schemaTypeString, In: paramInPath, Required: true},
	}
	for range 20 {
		got, err := a.buildPath(&dadl.ToolDef{Path: "/{a}{b}/{a}/{b}", Params: two}, map[string]any{"a": "*", "b": "(1)"})
		if err != nil {
			t.Fatal(err)
		}
		if want := "/%2A%281%29/*/(1)"; got != want {
			t.Fatalf("buildPath = %q, want %q", got, want)
		}
	}

	// A greedy label is a whole segment by rule (dadl.CheckGreedyLabels);
	// its value is escaped segment by segment in either mode.
	if got, want := escapeGreedyPathValue("dir/(1)*.txt", false), "dir/%281%29%2A.txt"; got != want {
		t.Errorf("escapeGreedyPathValue embedded = %q, want %q", got, want)
	}
}

// TestCheckPathParamValue pins which path parameter values are refused:
// those that are a dot segment or hold one between "/", also once trimmed,
// with "+" read as a space or percent-decoded once or several times, those
// with an empty part between or around "/", also once percent-decoded, and
// those with ";", "\" or a control character, also once percent-decoded.
// IDs with other punctuation, with dots inside a segment or with a "%" that
// decodes to nothing of the kind pass. A single trailing "/" passes only
// where it is allowed, for a greedy label at the end of the tool path.
func TestCheckPathParamValue(t *testing.T) {
	const (
		dot       = "cannot be"
		segment   = "segment"
		empty     = "empty segment"
		semi      = `cannot contain ";"`
		bslash    = `cannot contain "\\"`
		control   = "control characters"
		deep      = "rounds of decoding"
		folder    = "reports/"
		folderEnc = "reports%2F"
	)
	tests := []struct {
		value    string
		wantErr  string // empty: the value passes
		decoded  bool   // the refusal comes from a percent-decoded form
		trailing bool   // a single trailing "/" is allowed
	}{
		{value: "/", wantErr: empty},
		{value: "a/", wantErr: empty},
		{value: "/a", wantErr: empty},
		{value: "a//b", wantErr: empty},
		{value: "%2F", wantErr: empty, decoded: true},
		{value: "a%2F", wantErr: empty, decoded: true},
		{value: "a%2F%2Fb", wantErr: empty, decoded: true},
		{value: "a/%2F/b", wantErr: empty, decoded: true},
		{value: "%252F", wantErr: empty, decoded: true},
		{value: folder, wantErr: empty},
		{value: folderEnc, wantErr: empty, decoded: true},
		{value: folder, trailing: true},
		{value: folderEnc, trailing: true},
		{value: "/", wantErr: empty, trailing: true},
		{value: "a//", wantErr: empty, trailing: true},
		{value: "a/%2F", wantErr: empty, decoded: true, trailing: true},
		{value: "/a/", wantErr: empty, trailing: true},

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
		t.Run(fmt.Sprintf("%s trailing=%v", tt.value, tt.trailing), func(t *testing.T) {
			err := checkPathParamValue("id", tt.value, tt.trailing)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("checkPathParamValue(%q, %v) = %v, want nil", tt.value, tt.trailing, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("checkPathParamValue(%q, %v) = %v, want an error with %q", tt.value, tt.trailing, err, tt.wantErr)
			}
			if got := strings.Contains(err.Error(), "after percent-decoding"); got != tt.decoded {
				t.Errorf("checkPathParamValue(%q, %v) = %v; refusal of a decoded form: %v, want %v", tt.value, tt.trailing, err, got, tt.decoded)
			}
		})
	}
}

// ppWireCase is a call and the request target the API should receive for
// it.
type ppWireCase struct {
	tool string
	args map[string]any
	want string
}

// ppCheckWireForms builds a REST adapter for the spec that newSpec returns
// for the URL of a test API, runs every case through Execute and checks the
// request target the API received.
func ppCheckWireForms(t *testing.T, newSpec func(baseURL string) *dadl.Spec, creds *testCredStore, cases []ppWireCase) {
	t.Helper()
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

	a, err := NewRESTAdapter(newSpec(srv.URL), creds, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range cases {
		mu.Lock()
		targets = nil
		mu.Unlock()
		result, err := a.Execute(context.Background(), tt.tool, tt.args)
		if err != nil {
			t.Fatal(err)
		}
		if result.IsError {
			t.Errorf("%s %v was refused: %v", tt.tool, tt.args, result.Content)
			continue
		}
		mu.Lock()
		if len(targets) != 1 || targets[0] != tt.want {
			t.Errorf("%s %v: API received %q, want %q", tt.tool, tt.args, targets, tt.want)
		}
		mu.Unlock()
	}
}

// TestRESTAdapter_PathParamWireForm checks the request target an API
// receives for a path parameter: an ID with sub-delims such as the RouterOS
// "*3D" arrives as it is, not as "%2A3D", which RouterOS does not find, and
// a pre-encoded value arrives encoded once more. A placeholder that shares
// its segment with text of the tool path keeps the sub-delims encoded.
func TestRESTAdapter_PathParamWireForm(t *testing.T) {
	const (
		whole    = "get_interface"
		jsonTool = "get_interface_json"
		order    = "get_order"
	)
	idParam := map[string]dadl.ParamDef{"id": {Type: schemaTypeString, In: paramInPath, Required: true}}
	newSpec := func(baseURL string) *dadl.Spec {
		return &dadl.Spec{
			Spec: testDADLSpecURL,
			Backend: dadl.BackendDef{
				Name:    testBackendNameAPI,
				Type:    transportTypeREST,
				BaseURL: baseURL + "/rest",
				Tools: map[string]dadl.ToolDef{
					whole:    {Method: testMethodGET, Path: "/interface/ethernet/{id}", Params: idParam},
					jsonTool: {Method: testMethodGET, Path: "/interface/ethernet/{id}.json", Params: idParam},
					order:    {Method: testMethodGET, Path: "/Orders(Tenant='acme',Id='{id}')", Params: idParam},
				},
			},
		}
	}

	const prefix = "/rest/interface/ethernet/"
	id := func(v string) map[string]any { return map[string]any{"id": v} }
	ppCheckWireForms(t, newSpec, &testCredStore{}, []ppWireCase{
		{whole, id(ppRouterOSID), prefix + ppRouterOSID},
		{whole, id("%2A3D"), prefix + "%252A3D"},
		{whole, id(ppSubDelims), prefix + ppSubDelims},
		{whole, id("ether 1/2"), prefix + "ether%201%2F2"},
		{whole, id("a?b#c"), prefix + "a%3Fb%23c"},
		{whole, id(ppUnicode), prefix + "Gr%C3%BC%C3%9Fe%20%E6%97%A5%E6%9C%AC"},
		{jsonTool, id(ppRouterOSID), prefix + "%2A3D.json"},
		{order, id(ppQuotedKey), "/rest/Orders(Tenant='acme',Id='1%27%2CTenant=%27other')"},
	})
}

// TestRESTAdapter_PathParamWireFormSigV4 checks that a sigv4 backend sends
// the sub-delims of a path parameter encoded, as the SigV4 canonical path
// it signs has them, for s3 and for another service: a path sent as the
// escaping writes it ("*3D") would differ from the signed path ("%2A3D").
func TestRESTAdapter_PathParamWireFormSigV4(t *testing.T) {
	const (
		object = "get_object"
		item   = "get_item"
	)
	pathParam := dadl.ParamDef{Type: schemaTypeString, In: paramInPath, Required: true}
	newSpec := func(service string) func(baseURL string) *dadl.Spec {
		return func(baseURL string) *dadl.Spec {
			return &dadl.Spec{
				Spec: testDADLSpecURL,
				Backend: dadl.BackendDef{
					Name:    "signed",
					Type:    transportTypeREST,
					BaseURL: baseURL,
					Auth: dadl.AuthConfig{
						Type:                ppAuthSigV4,
						AccessKeyCredential: glAccessKey,
						SecretKeyCredential: glSecretKey,
						Region:              "eu-central-1",
						Service:             service,
					},
					Tools: map[string]dadl.ToolDef{
						object: {Method: testMethodGET, Path: "/{bucket}/{key+}", Params: map[string]dadl.ParamDef{glBucket: pathParam, glKey: pathParam}},
						item:   {Method: testMethodGET, Path: "/items/{id}", Params: map[string]dadl.ParamDef{"id": pathParam}},
					},
				},
			}
		}
	}
	creds := &testCredStore{creds: map[string]string{glAccessKey: "AKIDPATHEXAMPLE", glSecretKey: "test-signing-key"}}

	ppCheckWireForms(t, newSpec("s3"), creds, []ppWireCase{
		{object, map[string]any{glBucket: glBkt, glKey: "dir/(1)*.txt"}, "/bkt/dir/%281%29%2A.txt"},
		{item, map[string]any{"id": ppRouterOSID}, "/items/%2A3D"},
	})
	ppCheckWireForms(t, newSpec("execute-api"), creds, []ppWireCase{
		{item, map[string]any{"id": ppRouterOSID}, "/items/%2A3D"},
		{item, map[string]any{"id": "k:v,w=x"}, "/items/k%3Av%2Cw%3Dx"},
	})
}
