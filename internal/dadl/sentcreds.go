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
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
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
	// have holds the values collected, needles what is searched for in
	// their place.
	have    map[string]bool
	needles []credNeedle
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

// Add collects secret values. One that is too short to be told from
// ordinary text is left out.
func (s *SentCredentials) Add(values ...string) {
	for _, v := range values {
		if len(v) >= minSentCredential {
			s.addNeedles(v, func() []credNeedle { return needlesFor(v) })
		}
	}
}

// addWithHex is Add for a value the API may also quote as hex bytes, as S3
// does with the session token in the canonical request of an error answer.
func (s *SentCredentials) addWithHex(v string) {
	if len(v) < minSentCredential {
		return
	}
	s.Add(v)
	s.addNeedles("hex:"+v, func() []credNeedle { return []credNeedle{hexNeedle(v)} })
}

// addNeedles collects what to search for in place of value, once.
func (s *SentCredentials) addNeedles(value string, needles func() []credNeedle) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.have[value] {
		return
	}
	if s.have == nil {
		s.have = make(map[string]bool)
	}
	s.have[value] = true
	// A new slice: a search that runs keeps the one it has.
	s.needles = append(slices.Clip(s.needles), needles()...)
}

// addHeader collects a credential that is sent as the value of a header,
// after prefix. The API may take the value apart and quote only the part it
// refuses, so the secrets in it count too: what follows the scheme in
// "Basic <pair>", or the name in `Token token="<secret>"`. The first word is
// the scheme or a user name.
func (s *SentCredentials) addHeader(prefix, credential string) {
	s.Add(credential)
	words := strings.FieldsFunc(prefix+credential, func(r rune) bool { return unicode.IsSpace(r) || r == ',' })
	for i, word := range words {
		if i > 0 {
			s.Add(strings.Trim(word, `"'`))
		}
		for {
			name, value, ok := strings.Cut(word, "=")
			if !ok || strings.Trim(value, "=") == "" { // the padding of Base64
				break
			}
			if !namesIdentity(name) {
				s.Add(strings.Trim(value, `"'`))
			}
			word = value
		}
	}
	if len(words) == 2 && strings.EqualFold(words[0], "basic") {
		if pair, err := base64.StdEncoding.DecodeString(words[1]); err == nil {
			username, password, _ := strings.Cut(string(pair), ":")
			s.addBasic(username, password)
		}
	}
}

// addCookies collects the values of cookies.
func (s *SentCredentials) addCookies(cookies []*http.Cookie) {
	for _, c := range cookies {
		if len(c.Value) >= minSentCookie {
			s.Add(c.Value)
		}
	}
}

// addUserinfo collects the user name and password of a request URL.
func (s *SentCredentials) addUserinfo(u *url.URL) {
	if u == nil || u.User == nil {
		return
	}
	password, _ := u.User.Password()
	s.addBasic(u.User.Username(), password)
}

// addBasic collects a user name and password sent as basic auth. APIs that
// take a key this way often take it as the user name, without a password or
// with a word of theirs in its place.
func (s *SentCredentials) addBasic(username, password string) {
	s.Add(base64.StdEncoding.EncodeToString([]byte(username + ":" + password)))
	if placeholderPassword(password) {
		s.Add(username)
		return
	}
	s.Add(password)
}

// placeholderPasswords are words that APIs document as the password beside a
// key that is sent as the user name.
var placeholderPasswords = []string{"api_token", "api-token", "apitoken", "x-oauth-basic", "anystring", "password"}

// placeholderPassword reports whether a password is no secret: none, one of
// placeholderPasswords, or a word too short to be searched for.
func placeholderPassword(password string) bool {
	word := !strings.ContainsFunc(password, func(r rune) bool { return r != '-' && r != '_' && !unicode.IsLetter(r) })
	return word && len(password) < minSentCredential || slices.Contains(placeholderPasswords, strings.ToLower(password))
}

// addLogin collects a credential that a login sends in the field of its body
// with this name, which is empty for an element of a list. A login also sends
// who logs in and where, which the answers of the API are full of: the name
// of the field tells, or else that of the credential.
func (s *SentCredentials) addLogin(field, credential, value string) {
	if secretField.MatchString(field) || !namesIdentity(field) && !namesIdentity(credential) {
		s.Add(value)
	}
}

// addObject collects the secrets among the members of a credential whose
// value is a JSON object.
func (s *SentCredentials) addObject(object json.RawMessage) {
	var v any
	if s == nil || json.Unmarshal(object, &v) != nil {
		return
	}
	var walk func(field string, v any)
	walk = func(field string, v any) {
		switch val := v.(type) {
		case string:
			s.addLogin(field, "", val)
		case map[string]any:
			for name, child := range val {
				walk(name, child)
			}
		case []any:
			for _, child := range val {
				walk(field, child)
			}
		}
	}
	walk("", v)
}

// secretField matches the names of login fields that hold a secret whatever
// the credential is called.
var secretField = regexp.MustCompile(`(?i)pass|pwd|secret|token|key|credential|(?:^|[_-])(?:pin|code|otp|auth|hash|signature)$`)

// identityNames are the endings of the names under which a login sends or
// returns who somebody is or where, not what proves it.
var identityNames = strings.Fields(`
	user login name email mail userid accountid tenantid orgid organizationid organisationid
	companyid customerid siteid projectid workspaceid teamid groupid clientid db database
	number domain tenant company customer realm region shop host language locale`)

// namesIdentity reports whether name is the name of a user name, an ID or
// the like.
func namesIdentity(name string) bool {
	plain := strings.NewReplacer("_", "", "-", "", ".", "").Replace(strings.ToLower(name))
	return slices.ContainsFunc(identityNames, func(end string) bool { return strings.HasSuffix(plain, end) })
}

// Redact returns text with every collected credential replaced by
// RedactedPlaceholder: as sent, and as JSON, HTML and URLs escape it.
func (s *SentCredentials) Redact(text []byte) []byte {
	needles := s.searched()
	if len(needles) == 0 {
		return text
	}
	plain := string(text)
	if redacted := redactNeedles(plain, needles); redacted != plain {
		return []byte(redacted)
	}
	return text
}

// RedactString is Redact for a string.
func (s *SentCredentials) RedactString(text string) string {
	return redactNeedles(text, s.searched())
}

// searched returns what to search for, nothing for a nil s.
func (s *SentCredentials) searched() []credNeedle {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.needles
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
