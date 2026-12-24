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

package dadl

import (
	"encoding/json"
	"html"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestSentCredentials_Forms pins the forms a credential is found in.
func TestSentCredentials_Forms(t *testing.T) {
	const value = `ab/c+d"e&f<g>h ü%i\j`
	quoted, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"as sent":              value,
		"JSON":                 string(quoted),
		"JSON, slash escaped":  strings.ReplaceAll(string(quoted), "/", `\/`),
		"JSON, .NET":           `ab/c\u002Bd\u0022e\u0026f\u003Cg\u003Eh \u00FC%i\\j`,
		"JSON, Gson":           `ab/c+d\"e\u0026f\u003cg\u003eh ü%i\\j`,
		"JSON in JSON":         strings.ReplaceAll(strings.ReplaceAll(string(quoted), `\`, `\\`), `"`, `\"`),
		"HTML, numeric":        `ab&#x2F;c&#43;d&quot;e&amp;f&lt;g&gt;h &#xFC;%i&#92;j`,
		"URL in a URL":         url.QueryEscape("https://api.example/x?key=" + url.QueryEscape(value)),
		"HTML":                 html.EscapeString(value),
		"query":                "https://api.example/x?key=" + url.QueryEscape(value) + "&n=1",
		"query, lower case":    "/x?key=" + sigV4LowerPercent(url.QueryEscape(value)),
		"path":                 "/x/" + url.PathEscape(value) + "/y",
		"every byte escaped":   sigV4Escape(value),
		"inside a longer text": "the key " + value + " is not valid",
	} {
		s := &SentCredentials{}
		s.add(value)
		if got := s.RedactString(text); !strings.Contains(got, RedactedPlaceholder) || strings.Contains(got, "ab") {
			t.Errorf("%s: %q became %q", name, text, got)
		}
		if got := string(s.Redact([]byte(text))); got != s.RedactString(text) {
			t.Errorf("%s: Redact = %q, RedactString = %q", name, got, s.RedactString(text))
		}
	}
}

// testRocketID is an ID of the kind a login returns beside its token.
const testRocketID = "rbAXPnMktTFbNpwtJ"

// TestSentCredentials_Values pins what is searched for: no short value, no
// name of a user, and a value that contains another one as a whole.
func TestSentCredentials_Values(t *testing.T) {
	tests := []struct {
		name       string
		add        func(s *SentCredentials)
		text, want string
	}{
		{"short value", func(s *SentCredentials) { s.add("1234567") }, "id 1234567", "id 1234567"},
		{"8 bytes", func(s *SentCredentials) { s.add("12345678") }, "id 12345678", "id [REDACTED]"},
		{"longest first", func(s *SentCredentials) { s.add("abcdefgh", "abcdefghijkl") }, "abcdefghijkl abcdefgh", "[REDACTED] [REDACTED]"},
		{"basic", func(s *SentCredentials) { s.addBasic("administrator", "correct horse") }, "administrator / correct horse / Basic YWRtaW5pc3RyYXRvcjpjb3JyZWN0IGhvcnNl", "administrator / [REDACTED] / Basic [REDACTED]"},
		{"key as the user name", func(s *SentCredentials) { s.addBasic("key-as-the-user", "") }, "key-as-the-user", RedactedPlaceholder},
		{"named: a user name", func(s *SentCredentials) { s.addNamed("portal_username", "administrator") }, "administrator", "administrator"},
		{"named: an ID", func(s *SentCredentials) { s.addNamed("userId", testRocketID) }, testRocketID, testRocketID},
		{"named: a session ID", func(s *SentCredentials) { s.addNamed("session_id", testRocketID) }, testRocketID, RedactedPlaceholder},
		{"named: a password", func(s *SentCredentials) { s.addNamed("portal_password", "correct horse") }, "correct horse", RedactedPlaceholder},
		{"cookies", func(s *SentCredentials) {
			s.addCookies([]*http.Cookie{{Name: "theme", Value: "darkmode"}, {Name: "SESSION", Value: "0123456789abcdef"}}) //nolint:gosec // G124: only the values matter
		}, "darkmode 0123456789abcdef", "darkmode [REDACTED]"},
		{"password in the URL", func(s *SentCredentials) {
			s.addUserinfo(&url.URL{User: url.UserPassword("somebody", "correct horse")})
		}, "correct horse", RedactedPlaceholder},
		{"none", func(*SentCredentials) {}, "unchanged", "unchanged"},
	}
	for _, tt := range tests {
		s := &SentCredentials{}
		tt.add(s)
		if got := s.RedactString(tt.text); got != tt.want {
			t.Errorf("%s: %q became %q, want %q", tt.name, tt.text, got, tt.want)
		}
	}
	var none *SentCredentials
	none.add("a credential")
	if got := none.RedactString("a credential"); got != "a credential" {
		t.Errorf("nil: %q", got)
	}
}
