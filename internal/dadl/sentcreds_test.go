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
	"fmt"
	"html"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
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
		"HTML, a letter":       "&#97;" + html.EscapeString(value)[1:],
		"JSON in a query":      url.QueryEscape(string(quoted)),
		"inside a longer text": "the key " + value + " is not valid",
	} {
		s := &SentCredentials{}
		s.Add(value)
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

// Who logs in, and with what.
const (
	testAdmin  = "administrator"
	testPhrase = "correct horse"
	// testSession is the value of a session cookie.
	testSession = "0123456789abcdef"
)

// TestSentCredentials_Values pins what is searched for: no short value, no
// name of a user, and a value that contains another one as a whole.
func TestSentCredentials_Values(t *testing.T) {
	const oneMember = `{"a":"[REDACTED]"}`
	tests := []struct {
		name       string
		add        func(s *SentCredentials)
		text, want string
	}{
		{"short value", func(s *SentCredentials) { s.Add("1234567") }, "id 1234567", "id 1234567"},
		{"8 bytes", func(s *SentCredentials) { s.Add("12345678") }, "id 12345678", "id [REDACTED]"},
		{"longest first", func(s *SentCredentials) { s.Add("abcdefgh", "abcdefghijkl") }, "abcdefghijkl abcdefgh", "[REDACTED] [REDACTED]"},
		{"basic", func(s *SentCredentials) { s.addBasic(testAdmin, testPhrase) }, "administrator / correct horse / Basic YWRtaW5pc3RyYXRvcjpjb3JyZWN0IGhvcnNl", "administrator / [REDACTED] / Basic [REDACTED]"},
		{"key as the user name", func(s *SentCredentials) { s.addBasic("key-as-the-user", "") }, "key-as-the-user", RedactedPlaceholder},
		{"named: a user name", func(s *SentCredentials) { s.addLogin("", "portal_username", testAdmin) }, testAdmin, testAdmin},
		{"named: an ID", func(s *SentCredentials) { s.addLogin("", "userId", testRocketID) }, testRocketID, testRocketID},
		{"named: a session ID", func(s *SentCredentials) { s.addLogin("", "session_id", testRocketID) }, testRocketID, RedactedPlaceholder},
		{"named: a password", func(s *SentCredentials) { s.addLogin("", "portal_password", testPhrase) }, testPhrase, RedactedPlaceholder},
		{"cookies", func(s *SentCredentials) {
			s.addCookies([]*http.Cookie{{Name: "theme", Value: "darkmode"}, {Name: "SESSION", Value: testSession}}) //nolint:gosec // G124: only the values matter
		}, "darkmode 0123456789abcdef", "darkmode [REDACTED]"},
		{"cookies that hold a setting or a name", func(s *SentCredentials) {
			s.addCookies([]*http.Cookie{
				{Name: "timezone", Value: "America/New_York"},     //nolint:gosec // G124: only the values matter
				{Name: "last_page", Value: "/dashboard/projects"}, //nolint:gosec // G124: only the values matter
				{Name: "username", Value: "john.doe@example.com"}, //nolint:gosec // G124: only the values matter
				{Name: "user_session", Value: testSession},        //nolint:gosec // G124: only the values matter
			})
		}, "America/New_York /dashboard/projects john.doe@example.com 0123456789abcdef", "America/New_York /dashboard/projects john.doe@example.com [REDACTED]"},
		{"cookies that keep somebody logged in", func(s *SentCredentials) {
			for i, name := range []string{"autologin", "persistent_login", "remember_user", "auth_user", "ssologin", "stay_logged_in_user"} {
				s.addCookies([]*http.Cookie{{Name: name, Value: fmt.Sprintf("%s-%d", testSession, i)}}) //nolint:gosec // G124: only the values matter
			}
		}, "0123456789abcdef-0 0123456789abcdef-1 0123456789abcdef-2 0123456789abcdef-3 0123456789abcdef-4 0123456789abcdef-5", strings.TrimSpace(strings.Repeat(RedactedPlaceholder+" ", 6))},
		{"a tenant, a name and the secret after colons", func(s *SentCredentials) { s.addHeader("ApiKey ", "shop:somebody:aaaa-bbbb-cccc") }, "aaaa-bbbb-cccc of somebody", "[REDACTED] of somebody"},
		{"a padded pair quoted without its padding", func(s *SentCredentials) { s.addBasic(testAdmin, testPhrase+"s") }, "YWRtaW5pc3RyYXRvcjpjb3JyZWN0IGhvcnNlcw YWRtaW5pc3RyYXRvcjpjb3JyZWN0IGhvcnNlcw==", RedactedPlaceholder + " " + RedactedPlaceholder},
		{"a name and the secret after a colon", func(s *SentCredentials) { s.addHeader("ApiKey ", "administrator:aaaa-bbbb-cccc") }, "administrator: aaaa-bbbb-cccc", testAdmin + ": " + RedactedPlaceholder},
		{"a token name and the secret after a colon", func(s *SentCredentials) { s.addHeader("", "PBSAPIToken=root@pam!mesh:aaaa-bbbb-cccc") }, "root@pam: aaaa-bbbb-cccc", "root@pam: [REDACTED]"},
		{"a URL in a header", func(s *SentCredentials) { s.addHeader("", "https://api.example.com/x 0a1b2c3d4e") }, "https://api.example.com/x: 0a1b2c3d4e", "https://api.example.com/x: [REDACTED]"},
		{"a pair in Base64 without padding", func(s *SentCredentials) { s.addHeader("", "Basic YWRtaW5pc3RyYXRvcjpjb3JyZWN0IGhvcnNlcw") }, "administrator, correct horses", "administrator, [REDACTED]"},
		{"password in the URL", func(s *SentCredentials) {
			s.addUserinfo(&url.URL{User: url.UserPassword("somebody", testPhrase)})
		}, testPhrase, RedactedPlaceholder},
		{"key in the URL", func(s *SentCredentials) { s.addUserinfo(&url.URL{User: url.User("key-as-the-user")}) }, "key-as-the-user", RedactedPlaceholder},
		{"key as the user name, a word as the password", func(s *SentCredentials) { s.addBasic("key-as-the-user", "token") }, "key-as-the-user token", "[REDACTED] token"},
		{"key as the user name, a documented password", func(s *SentCredentials) { s.addBasic("key-as-the-user", "api_token") }, "key-as-the-user api_token", "[REDACTED] api_token"},
		{"a pair in Base64", func(s *SentCredentials) { s.addHeader("", "Basic YWRtaW5pc3RyYXRvcjpjb3JyZWN0IGhvcnNl") }, "YWRtaW5pc3RyYXRvcjpjb3JyZWN0IGhvcnNl: administrator, correct horse", "[REDACTED]: administrator, [REDACTED]"},
		{"a pair in Base64 after a prefix", func(s *SentCredentials) { s.addHeader("Basic ", "YWRtaW5pc3RyYXRvcjpjb3JyZWN0IGhvcnNl") }, "administrator, correct horse", "administrator, [REDACTED]"},
		{"a user name and a secret", func(s *SentCredentials) { s.addHeader("", "administrator 0a1b2c3d4e") }, "administrator: 0a1b2c3d4e", testAdmin + ": " + RedactedPlaceholder},
		{"named parts of a header", func(s *SentCredentials) { s.addHeader("Custom ", `user=administrator, token="0a1b2c3d4e=="`) }, "administrator: 0a1b2c3d4e==", testAdmin + ": " + RedactedPlaceholder},
		{"a name and an ID before the secret", func(s *SentCredentials) { s.addHeader("", "PVEAPIToken=root@pam!mesh=aaaa-bbbb-cccc") }, "root@pam: aaaa-bbbb-cccc", "root@pam: [REDACTED]"},
		{"login: the field is the password's", func(s *SentCredentials) { s.addLogin("password", "shop_login", testPhrase) }, testPhrase, RedactedPlaceholder},
		{"login: the field is the user's", func(s *SentCredentials) { s.addLogin("user", "shop_auth", testAdmin) }, testAdmin, testAdmin},
		{"login: a database", func(s *SentCredentials) { s.addLogin("params", "shop_db", "production") }, "production", "production"},
		{"login: a JSON object", func(s *SentCredentials) {
			s.addObject([]byte(`{"user":"administrator","keys":[{"api_key":"0a1b2c3d4e"}]}`))
		}, "administrator: 0a1b2c3d4e", testAdmin + ": " + RedactedPlaceholder},
		{"an escaped tilde", func(s *SentCredentials) { s.Add("abc~defghijkl") }, "?k=abc%7Edefghijkl", "?k=[REDACTED]"},
		{"a value that looks escaped", func(s *SentCredentials) { s.Add(`ab%2Bcd"efgh`) }, `ab%2Bcd\"efgh ab%252Bcd%22efgh`, "[REDACTED] [REDACTED]"},
		{"digits within a longer number", func(s *SentCredentials) { s.Add("12345678") }, "012345678 123456789 12345678", "012345678 123456789 [REDACTED]"},
		{"digits after an escape", func(s *SentCredentials) { s.Add("12345678") }, "?q=a%2012345678", "?q=a%20[REDACTED]"},
		{"a number in JSON", func(s *SentCredentials) { s.Add("12345678") }, `{"a\"":[12345678,-12345678.5],"b":"\"12345678"}`, `{"a\"":["[REDACTED]","[REDACTED]"],"b":"\"[REDACTED]"}`},
		{"an object in JSON", func(s *SentCredentials) { s.Add(`{"key":"abc"}`) }, `{"a":{"key":"abc"}}`, oneMember},
		{"the end of an escape", func(s *SentCredentials) { s.Add("nsecretvalue") }, `{"a":"\nsecretvalue"}`, oneMember},
		{"a backslash at the end", func(s *SentCredentials) { s.Add(`secretvalue\`) }, `{"a":"secretvalue\\"}`, oneMember},
		{"part of the placeholder", func(s *SentCredentials) { s.Add("REDACTED") }, "REDACTED", "REDACTED"},
		{"hex", func(s *SentCredentials) { s.addWithHex("abcdefgh") }, "6162636465666768 61 62 63 64 65 66 67 68 x61 61 62 63 64 65 66 67 68", "[REDACTED] [REDACTED] x61 [REDACTED]"},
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
	none.Add("a credential")
	if got := none.RedactString("a credential"); got != "a credential" {
		t.Errorf("nil: %q", got)
	}
}

// TestSentCredentials_ManyCookies pins that an API which sets any number of
// cookies does not make the search as long as it likes, and that the ones
// with the name of a secret are searched for first.
func TestSentCredentials_ManyCookies(t *testing.T) {
	s := &SentCredentials{}
	value := func(i int) string { return fmt.Sprintf("value-of-cookie-%04d", i) }
	for request := range 3 {
		cookies := make([]*http.Cookie, 0, 1001)
		for i := range 1000 {
			cookies = append(cookies, &http.Cookie{Name: fmt.Sprintf("c%d", i), Value: value(request*1000 + i)}) //nolint:gosec // G124: only the values matter
		}
		s.addCookies(append(cookies, &http.Cookie{Name: "PHPSESSID", Value: testSession})) //nolint:gosec // G124: only the values matter
	}
	if n := len(s.searched()); n != maxSentCookies {
		t.Errorf("%d texts searched for, want %d", n, maxSentCookies)
	}
	if got := s.RedactString(testSession + " " + value(2000) + " " + value(0)); got != "[REDACTED] [REDACTED] "+value(0) {
		t.Errorf("got %q", got)
	}
	// One that is sent again stays among the last ones.
	for i := range 2 * maxSentCookies {
		s.addCookies([]*http.Cookie{{Name: "PHPSESSID", Value: testSession}, {Name: "n", Value: value(i)}}) //nolint:gosec // G124: only the values matter
	}
	if got := s.RedactString(testSession); got != RedactedPlaceholder {
		t.Errorf("the session cookie: %q", got)
	}
}

// TestSentCredentials_AnyEscaping checks the search against random
// credentials in random surroundings, each character escaped in one way or
// another, up to three times: nothing of the credential is left, the text
// around it is, and JSON stays JSON.
func TestSentCredentials_AnyEscaping(t *testing.T) {
	rnd := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // G404: test data
	const letters = `kK1z+/=&%"'<> ~üñ😀;#`
	pick := func(n int) string {
		runes := []rune(letters)
		var b strings.Builder
		for range n {
			b.WriteRune(runes[rnd.IntN(len(runes))])
		}
		return b.String()
	}
	inJSON := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			switch {
			case r == '"' || r == '\\' || r > 126 || rnd.IntN(4) == 0:
				for _, unit := range utf16.Encode([]rune{r}) {
					fmt.Fprintf(&b, `\u%04x`, unit)
				}
			default:
				b.WriteRune(r)
			}
		}
		return b.String()
	}
	escapers := []func(string) string{
		inJSON,
		html.EscapeString,
		url.QueryEscape,
		url.PathEscape,
		func(s string) string { b, _ := json.Marshal(s); return strings.Trim(string(b), `"`) },
	}
	for range 3000 {
		value := "k" + pick(8+rnd.IntN(12)) + "z"
		text := "before:" + value + ":after"
		for range rnd.IntN(3) {
			text = escapers[rnd.IntN(len(escapers))](text)
		}
		text = `{"t":"` + inJSON(text) + `"}`
		s := &SentCredentials{}
		s.Add(value)
		got := s.RedactString(text)
		var answer struct{ T string }
		if err := json.Unmarshal([]byte(got), &answer); err != nil {
			t.Fatalf("%q: %v in %s, made of %s", value, err, got, text)
		}
		plain := answer.T
		for range maxDecodings {
			plain = decodeEscapes(plain)
		}
		if plain != "before:"+RedactedPlaceholder+":after" {
			t.Fatalf("%q: %s became %s", value, text, got)
		}
	}
}

// TestSentCredentials_HostileValues pins that a credential an API chose, such
// as the token of a login, and the answer it stands in cannot make the
// search fail or take long.
func TestSentCredentials_HostileValues(t *testing.T) {
	const size = 1 << 20
	for name, value := range map[string]string{
		"one character":     strings.Repeat("+", size/2),
		"nearly itself":     strings.Repeat("+", size/4) + "x",
		"digits":            strings.Repeat("1", 9),
		"many digits":       strings.Repeat("1", size/4),
		"escapes":           strings.Repeat("%25", size/8),
		"entities":          strings.Repeat("&amp;", size/8),
		"unfinished escape": strings.Repeat("&", size/4),
	} {
		start := time.Now()
		s := &SentCredentials{}
		s.addWithHex(value)
		for _, text := range []string{strings.Repeat(value, size/len(value)+1) + "y", strings.Repeat("+", size) + "x", strings.Repeat("1", size), strings.Repeat("2b", size/2), strings.Repeat("&", size), strings.Repeat(`\`, size)} {
			s.RedactString(text)
		}
		if d := time.Since(start); d > 20*time.Second {
			t.Errorf("%s: the searches took %v", name, d)
		} else {
			t.Logf("%s: %v", name, d)
		}
	}
}

// TestRestAuth_LongAuthAnswer pins that the answer of a login or token
// request is read up to a limit, and that such a call fails.
func TestRestAuth_LongAuthAnswer(t *testing.T) {
	size := maxAuthAnswer
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		const start, end = `{"access_token":"`, `"}`
		_, _ = io.WriteString(w, start+strings.Repeat("t", size-len(start)-len(end))+end)
	}))
	t.Cleanup(srv.Close)
	for name, cfg := range map[string]AuthConfig{
		"token request": {Type: authTypeOAuth2, Flow: oauth2FlowClientCredentials, TokenURL: srv.URL + "/token", ClientIDCredential: "id", ClientSecretCredential: "client_key"},
		"login":         {Type: authTypeSession, Login: &SessionLogin{Method: http.MethodPost, Path: "/open", Extract: map[string]string{"t": "$.access_token"}}, Inject: []InjectRule{{Header: "X-T", Value: "{{t}}"}}},
	} {
		for _, over := range []int{0, 1} {
			size = maxAuthAnswer + over
			auth := NewRestAuth(cfg, srv.URL, mapCreds{"id": "client", "client_key": "the client's secret"}, slog.New(slog.DiscardHandler))
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+"/x", http.NoBody)
			if err != nil {
				t.Fatal(err)
			}
			err = auth.InjectAuth(t.Context(), req)
			if (err != nil) != (over > 0) || err != nil && !strings.Contains(err.Error(), "longer than") {
				t.Errorf("%s, %d bytes over the limit: err = %v", name, over, err)
			}
		}
	}
}
