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
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	// minSentCredential is the length from which a credential is searched
	// for: a shorter one would match ordinary text.
	minSentCredential = 8
	// minSentCookie is the same for a cookie. Not every cookie of a login
	// is a credential, and a short value may be a setting, such as a theme.
	minSentCookie = 16
)

// SentCredentials collects the secret values ToolMesh puts into the
// requests of a call: the credential of the auth block, the token or cookie
// of a login, and what the login or token request itself sends. An API may
// quote them in its answer, in a link it builds from the request URL, in an
// error page or in an answer that echoes the request; Redact takes them out
// again before the caller sees it. A nil *SentCredentials holds none.
type SentCredentials struct {
	mu sync.Mutex
	// values are searched for, the longest first, so that a value that is
	// part of another one does not leave the rest of it behind.
	values []*sentValue
}

// sentValue is one credential and how it is found in a text.
type sentValue struct {
	value string
	// core is the longest part of the value that no escaping changes. A
	// text without it does not hold the value.
	core string
	// pattern matches the value in every form Redact replaces; built when
	// the core is found for the first time.
	pattern func() *regexp.Regexp
}

type sentCredentialsKey struct{}

// WithSentCredentials returns a context whose calls of InjectAuth,
// HandleUnauthorizedFor and the requests they need collect the credentials
// they send in the returned SentCredentials. A context that has one already
// is returned as it is.
func WithSentCredentials(ctx context.Context) (context.Context, *SentCredentials) {
	if s := sentCredentials(ctx); s != nil {
		return ctx, s
	}
	s := &SentCredentials{}
	return context.WithValue(ctx, sentCredentialsKey{}, s), s
}

// sentCredentials returns the collection of ctx, nil without one.
func sentCredentials(ctx context.Context) *SentCredentials {
	s, _ := ctx.Value(sentCredentialsKey{}).(*SentCredentials)
	return s
}

// add collects secret values. One that is too short to be told from
// ordinary text is left out.
func (s *SentCredentials) add(values ...string) {
	for _, v := range values {
		if len(v) >= minSentCredential {
			s.addValue(v, longestPlainRun(v), func() *regexp.Regexp { return escapedForms(v) })
		}
	}
}

// addWithHex is add for a value the API may also quote as hex bytes, as S3
// does with the session token in the canonical request of an error answer.
func (s *SentCredentials) addWithHex(v string) {
	if len(v) < minSentCredential {
		return
	}
	s.add(v)
	digits := hex.EncodeToString([]byte(v))
	s.addValue(digits, "", func() *regexp.Regexp {
		var b strings.Builder
		b.WriteString("(?i)")
		for i := 0; i < len(digits); i += 2 {
			if i > 0 {
				b.WriteString(" ?")
			}
			b.WriteString(digits[i : i+2])
		}
		return regexp.MustCompile(b.String())
	})
}

// addValue collects a value with its core and its pattern.
func (s *SentCredentials) addValue(value, core string, pattern func() *regexp.Regexp) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if slices.ContainsFunc(s.values, func(have *sentValue) bool { return have.value == value }) {
		return
	}
	// A new slice: a search that runs keeps the one it has.
	s.values = append(slices.Clone(s.values), &sentValue{value: value, core: core, pattern: sync.OnceValue(pattern)})
	slices.SortStableFunc(s.values, func(a, b *sentValue) int { return cmp.Compare(len(b.value), len(a.value)) })
}

// addNamed is add for a value of which only the name tells whether it is a
// secret: what a login sends or returns also holds names and IDs, which the
// answers of the API are full of.
func (s *SentCredentials) addNamed(name, value string) {
	if !namesIdentity(name) {
		s.add(value)
	}
}

// addCookies collects the values of cookies.
func (s *SentCredentials) addCookies(cookies []*http.Cookie) {
	for _, c := range cookies {
		if len(c.Value) >= minSentCookie {
			s.add(c.Value)
		}
	}
}

// addUserinfo collects the password of a request URL.
func (s *SentCredentials) addUserinfo(u *url.URL) {
	if u == nil || u.User == nil {
		return
	}
	if password, ok := u.User.Password(); ok {
		s.addBasic(u.User.Username(), password)
	}
}

// addBasic collects a user name and password sent as basic auth. APIs that
// take a key this way often take it as the user name, without a password.
func (s *SentCredentials) addBasic(username, password string) {
	s.add(password, base64.StdEncoding.EncodeToString([]byte(username+":"+password)))
	if password == "" {
		s.add(username)
	}
}

// identityNames are the endings of the names under which a login sends or
// returns who somebody is, not what proves it.
var identityNames = []string{
	"user", "username", "loginname", "email",
	"userid", "accountid", "tenantid", "orgid", "organizationid", "organisationid", "companyid",
	"customerid", "siteid", "projectid", "workspaceid", "teamid", "groupid", "clientid",
}

// namesIdentity reports whether name is the name of a user name or an ID.
func namesIdentity(name string) bool {
	plain := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(name))
	return slices.ContainsFunc(identityNames, func(end string) bool { return strings.HasSuffix(plain, end) })
}

// Redact returns text with every collected credential replaced by
// RedactedPlaceholder: as sent, and as JSON, HTML and URLs escape it.
func (s *SentCredentials) Redact(text []byte) []byte {
	for _, v := range s.searched() {
		if bytes.Contains(text, []byte(v.core)) {
			text = v.pattern().ReplaceAllLiteral(text, []byte(RedactedPlaceholder))
		}
	}
	return text
}

// RedactString is Redact for a string.
func (s *SentCredentials) RedactString(text string) string {
	for _, v := range s.searched() {
		if strings.Contains(text, v.core) {
			text = v.pattern().ReplaceAllLiteralString(text, RedactedPlaceholder)
		}
	}
	return text
}

// searched returns the values to search for, none for a nil s.
func (s *SentCredentials) searched() []*sentValue {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.values
}

// plainByte reports whether c stands for itself in JSON, HTML and URLs.
func plainByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '-' || c == '_' || c == '.' || c == '~'
}

// longestPlainRun returns the longest part of v that no escaping changes.
func longestPlainRun(v string) string {
	longest, start := "", 0
	for i := 0; i <= len(v); i++ {
		if i < len(v) && plainByte(v[i]) {
			continue
		}
		if i-start > len(longest) {
			longest = v[start:i]
		}
		start = i + 1
	}
	return longest
}

// escapedForms returns a pattern that matches v with each of its characters
// as it is, as a JSON escape, as an HTML character reference or
// percent-encoded, also when a text was escaped twice, as JSON in a JSON
// string is. Which characters are escaped, and how, differs between the
// libraries that write such texts: one escapes the slash, another the plus
// or the equals sign.
func escapedForms(v string) *regexp.Regexp {
	var b strings.Builder
	for _, r := range v {
		if r < utf8.RuneSelf && plainByte(byte(r)) { //nolint:gosec // G115: checked against RuneSelf
			b.WriteString(regexp.QuoteMeta(string(r)))
			continue
		}
		// As it is, with the backslash JSON puts before some characters.
		b.WriteString(`(?:\\*` + regexp.QuoteMeta(string(r)))
		// JSON: \u002b, also for the two halves of a surrogate pair.
		b.WriteString(`|(?i:`)
		for _, unit := range utf16.Encode([]rune{r}) {
			fmt.Fprintf(&b, `\\+u%04x`, unit)
		}
		// URL: %2B, twice encoded %252B.
		b.WriteByte('|')
		for _, c := range []byte(string(r)) {
			fmt.Fprintf(&b, `%%(?:25)*%02x`, c)
		}
		// HTML: &#43; and &#x2B;.
		fmt.Fprintf(&b, `|&(?:amp;)*#0*%d;|&(?:amp;)*#x0*%x;`, r, r)
		if named := strings.Trim(html.EscapeString(string(r)), "&;"); len(named) > 1 && named[0] != '#' {
			b.WriteString(`|&(?:amp;)*` + named + `;`)
		}
		switch r {
		case ' ':
			b.WriteString(`|\+|%(?:25)*2b`)
		case '"':
			b.WriteString(`|&(?:amp;)*quot;`)
		case '\'':
			b.WriteString(`|&(?:amp;)*apos;`)
		case '\t', '\n', '\r':
			b.WriteString(`|\\+` + strings.Trim(strconv.QuoteRune(r), `'\`))
		}
		b.WriteString(`))`)
	}
	return regexp.MustCompile(b.String())
}

// RedactEchoedCredentials replaces, in the body of an answer, the
// credentials InjectAuth put into the request, whatever the auth type and
// the status of the answer: an API may build a link from the request URL,
// quote the token it refuses, or echo the request. S3 quotes a session token
// in ExpiredToken and InvalidToken answers and, as text and as hex bytes, in
// the canonical request of a SignatureDoesNotMatch answer. A credential
// shorter than 8 bytes is not searched for.
func (a *RestAuth) RedactEchoedCredentials(resp *http.Response, body []byte) []byte {
	return a.sentWith(resp).Redact(body)
}

// sentWith returns the credentials of the request resp answers, and of the
// other requests of the same call.
func (a *RestAuth) sentWith(resp *http.Response) *SentCredentials {
	if a == nil || resp == nil || resp.Request == nil {
		return nil
	}
	return sentCredentials(resp.Request.Context())
}

// RedactEchoedCredentialsXML is RedactEchoedCredentials for an error answer
// that is read as XML (response.format or errors.format xml, with the
// settings opts). The conversion decodes character references and joins the
// text that CDATA sections, comments and child elements split, so a
// credential that the search of the answer as sent cannot see may stand in
// clear in what result_path, transform and errors.message_path read. The
// converted answer is searched too, and when a credential turns up there,
// the answer is replaced by its converted form with the credential redacted,
// and replaced is true; the response pipeline and the error paths read that
// form as they would read the converted answer. An answer that is searched
// but cannot be converted is returned as RedactEchoedCredentials returns it,
// with the error of the conversion: nothing decodes it later either, but an
// answer the caller cut short may hide the credential in a form only the
// conversion of the whole answer decodes. An answer with a status below 300
// is searched as sent only; the caller searches the result made of it.
func (a *RestAuth) RedactEchoedCredentialsXML(resp *http.Response, body []byte, opts XMLOptions) (out []byte, replaced bool, err error) {
	sent := a.sentWith(resp)
	if len(body) == 0 || len(sent.searched()) == 0 {
		return body, false, nil
	}
	body = sent.Redact(body)
	if resp.StatusCode < http.StatusMultipleChoices {
		return body, false, nil
	}
	converted, err := XMLToJSON(body, opts)
	if err != nil {
		return body, false, err
	}
	if scrubbed := sent.Redact(converted); !bytes.Equal(scrubbed, converted) {
		return scrubbed, true, nil
	}
	return body, false, nil
}
