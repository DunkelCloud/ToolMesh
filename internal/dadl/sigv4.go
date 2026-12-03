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
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"

	"golang.org/x/net/http/httpguts"

	"github.com/DunkelCloud/ToolMesh/internal/credentials"
)

// AWS Signature Version 4 (auth.type sigv4), as S3, IAM, STS and the
// S3-compatible object stores (Wasabi, MinIO, Cloudflare R2, Hetzner and
// Linode Object Storage) take it: every request is signed with an HMAC-SHA256
// over its method, path, query, headers and payload hash, keyed with a key
// derived from the secret key, the day, the region and the service. The
// secret never leaves ToolMesh; the request carries the access key, the
// scope and the signature.
//
// A ToolMesh extension: DADL spec v0.2 does not define the type. Under the
// spec's unknown-value policy (§15.3) a runtime without it refuses such a
// file instead of calling the API unsigned.
const (
	sigV4Algorithm   = "AWS4-HMAC-SHA256"
	sigV4TimeFormat  = "20060102T150405Z"
	sigV4DateFormat  = "20060102"
	sigV4Terminator  = "aws4_request"
	sigV4ServiceS3   = "s3"
	sigV4Unsigned    = "UNSIGNED-PAYLOAD"
	sigV4EmptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

	headerAmzDate          = "X-Amz-Date"
	headerAmzContentSHA256 = "X-Amz-Content-Sha256"
	headerAmzSecurityToken = "X-Amz-Security-Token" //nolint:gosec // header name, not a credential
)

// sigV4UnsignedHeaders are headers left out of the signature: the
// Authorization header carries it, the client or a proxy may set or change
// the others on the way (hop-by-hop headers, which HTTP/2 drops), and Host
// and Content-Length are not in req.Header (Host is signed from req.Host).
var sigV4UnsignedHeaders = map[string]bool{
	"authorization":     true,
	"user-agent":        true,
	"x-amzn-trace-id":   true,
	"expect":            true,
	"transfer-encoding": true,
	"connection":        true,
	"keep-alive":        true,
	"proxy-connection":  true,
	"te":                true,
	"upgrade":           true,
	"host":              true,
	"content-length":    true,
}

// sigV4NameRe is the form of auth.region and auth.service: they become part
// of the credential scope, which "/" separates and the Authorization header
// carries.
var sigV4NameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ValidSigV4Region reports whether s can be the region of a sigv4 auth
// block: letters, digits, "-" and "_", as AWS ("eu-central-1"), Wasabi
// ("eu-central-2"), Cloudflare R2 ("auto") and Hetzner ("fsn1") name them.
func ValidSigV4Region(s string) bool { return sigV4NameRe.MatchString(s) }

// validateSigV4 checks the fields of a sigv4 auth block.
func validateSigV4(auth AuthConfig) error {
	if auth.AccessKeyCredential == "" {
		return fmt.Errorf("auth.type %s requires auth.access_key_credential", authTypeSigV4)
	}
	if auth.SecretKeyCredential == "" {
		return fmt.Errorf("auth.type %s requires auth.secret_key_credential", authTypeSigV4)
	}
	if auth.Region == "" {
		return fmt.Errorf("auth.type %s requires auth.region (the backends.yaml entry may override it with options.%s)", authTypeSigV4, OptionSigV4Region)
	}
	if !ValidSigV4Region(auth.Region) {
		return fmt.Errorf("auth.region %q is not a region: use letters, digits, - and _ only", auth.Region)
	}
	if auth.Service == "" {
		return fmt.Errorf("auth.type %s requires auth.service, the signing name of the API (s3, iam, sts, ...)", authTypeSigV4)
	}
	if !sigV4NameRe.MatchString(auth.Service) || strings.ToLower(auth.Service) != auth.Service {
		return fmt.Errorf("auth.service %q is not a service name: use lower-case letters, digits, - and _ only", auth.Service)
	}
	return nil
}

// OptionSigV4Region is the backends.yaml options key that sets the region a
// sigv4 backend signs for, in place of the DADL's auth.region. It goes with
// the entry's url when one DADL serves several regions or providers.
const OptionSigV4Region = "sigv4_region"

// SetSigV4Region replaces auth.region of a sigv4 auth block with the region
// a backends.yaml entry sets (options.sigv4_region). An empty region keeps
// the DADL's. It refuses a region for another auth type, where it would
// have no effect, and a malformed one.
func SetSigV4Region(spec *Spec, region string) error {
	if region == "" {
		return nil
	}
	if spec.Backend.Auth.Type != authTypeSigV4 {
		return fmt.Errorf("options.%s is set, but the DADL's auth.type is %q, not %s", OptionSigV4Region, spec.Backend.Auth.Type, authTypeSigV4)
	}
	if !ValidSigV4Region(region) {
		return fmt.Errorf("options.%s %q is not a region: use letters, digits, - and _ only", OptionSigV4Region, region)
	}
	spec.Backend.Auth.Region = region
	return nil
}

// SigV4KeyPair returns the credential names of the access key and the
// secret key of a sigv4 auth block, and two empty names for any other type.
func (a AuthConfig) SigV4KeyPair() (accessKey, secretKey string) {
	if a.Type != authTypeSigV4 {
		return "", ""
	}
	return a.AccessKeyCredential, a.SecretKeyCredential
}

// sigV4IsS3 reports whether service is a signing name of S3: s3 and its
// variants (s3express, s3-outposts, s3-object-lambda), which take an
// unsigned payload, sign the path without a second encoding and follow
// the s3 path rules.
func sigV4IsS3(service string) bool { return strings.HasPrefix(service, sigV4ServiceS3) }

// sigV4Keys are the credentials a request is signed with.
type sigV4Keys struct {
	accessKey    string
	secretKey    string
	sessionToken string // empty for long-term keys
}

// injectSigV4 signs req with the backend's keys. The session token is
// optional: with none in the store the request is signed without one, as
// long-term keys are.
func (a *RestAuth) injectSigV4(ctx context.Context, req *http.Request, tenant credentials.TenantInfo) error {
	// The s3 path rules hold for an unsigned request too: without keys the
	// request goes out unsigned (see credentialNotSet).
	if sigV4IsS3(a.config.Service) {
		if err := sigV4CheckS3Path(req.URL); err != nil {
			return err
		}
	}
	var keys sigV4Keys
	var err error
	keys.accessKey, err = a.creds.Get(ctx, a.config.AccessKeyCredential, tenant)
	if err != nil {
		if errors.Is(err, credentials.ErrCredentialNotFound) {
			return a.credentialNotSet(ctx, "sigv4 access key not found, request not signed", a.config.AccessKeyCredential)
		}
		return fmt.Errorf("get sigv4 access key %q: %w", a.config.AccessKeyCredential, err)
	}
	keys.secretKey, err = a.creds.Get(ctx, a.config.SecretKeyCredential, tenant)
	if err != nil {
		if errors.Is(err, credentials.ErrCredentialNotFound) {
			return a.credentialNotSet(ctx, "sigv4 secret key not found, request not signed", a.config.SecretKeyCredential)
		}
		return fmt.Errorf("get sigv4 secret key %q: %w", a.config.SecretKeyCredential, err)
	}
	if a.config.SessionTokenCredential != "" && a.sessionTokenGoesWithKeys() {
		keys.sessionToken, err = a.creds.Get(ctx, a.config.SessionTokenCredential, tenant)
		if err != nil && !errors.Is(err, credentials.ErrCredentialNotFound) {
			return fmt.Errorf("get sigv4 session token %q: %w", a.config.SessionTokenCredential, err)
		}
	}
	// The transport trims header values, and servers quote the token as
	// they received it: the keys are trimmed here, so the token that is
	// signed, sent and searched for in answers is one and the same.
	keys.accessKey = strings.TrimSpace(keys.accessKey)
	keys.secretKey = strings.TrimSpace(keys.secretKey)
	keys.sessionToken = strings.TrimSpace(keys.sessionToken)
	if strings.IndexFunc(keys.sessionToken, unicode.IsSpace) >= 0 {
		return fmt.Errorf("sigv4: the session token %q holds white space; store it as issued", a.config.SessionTokenCredential)
	}
	return signSigV4(req, keys, a.config.Region, a.config.Service, time.Now(), true)
}

// sessionTokenGoesWithKeys reports whether the session token comes from the
// same place as the key pair. With the keys of the calling user and a token
// of the instance, the instance's token would travel with every user's
// keys; it is not read then. A token of the user with the keys of the
// instance is refused when the backend is loaded.
func (a *RestAuth) sessionTokenGoesWithKeys() bool {
	if !a.perUser || a.accounts == nil {
		return true
	}
	return a.accounts.PerUser(a.config.AccessKeyCredential) == a.accounts.PerUser(a.config.SessionTokenCredential)
}

// signSigV4 signs req for region and service at time now and sets the
// headers that carry the signature: X-Amz-Date, X-Amz-Security-Token with a
// session token, X-Amz-Content-Sha256 when hashHeader is set (always for s3),
// and Authorization. Path and query of req.URL are rewritten into the
// encoding the signature covers, so the request sends exactly what was
// signed.
//
// ToolMesh sends X-Amz-Content-Sha256 for every service: S3 requires it,
// IAM implementations of S3-compatible stores (Wasabi) do as well, and AWS
// takes it as one more signed header. The AWS test vectors of other
// services are signed without it.
//
// The payload is hashed when the body can be read again (every body that
// ToolMesh builds in memory). A streamed body, such as a file_url passed
// through, is sent as UNSIGNED-PAYLOAD, which only S3 accepts; for another
// service such a request is refused.
func signSigV4(req *http.Request, keys sigV4Keys, region, service string, now time.Time, hashHeader bool) error {
	payloadHash, err := sigV4PayloadHash(req, service)
	if err != nil {
		return err
	}
	canonicalURI, err := sigV4CanonicalPath(req.URL, service)
	if err != nil {
		return err
	}
	canonicalQuery, err := sigV4CanonicalQuery(req.URL)
	if err != nil {
		return err
	}

	now = now.UTC()
	amzDate := now.Format(sigV4TimeFormat)
	req.Header.Set(headerAmzDate, amzDate)
	if keys.sessionToken != "" {
		req.Header.Set(headerAmzSecurityToken, keys.sessionToken)
	} else {
		req.Header.Del(headerAmzSecurityToken)
	}
	if hashHeader || sigV4IsS3(service) {
		req.Header.Set(headerAmzContentSHA256, payloadHash)
	}

	// An Accept-Encoding of the DADL's would make the transport pass a
	// compressed answer on as it is, and credentials the API quotes in it
	// could not be redacted. Without it the transport asks for gzip itself
	// and decompresses the answer.
	req.Header.Del("Accept-Encoding")

	canonicalHeaders, signedHeaders, err := sigV4CanonicalHeaders(req)
	if err != nil {
		return err
	}
	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders,
		signedHeaders,
		payloadHash,
	}, "\n")

	day := now.Format(sigV4DateFormat)
	scope := day + "/" + region + "/" + service + "/" + sigV4Terminator
	requestHash := sha256.Sum256([]byte(canonicalRequest))
	stringToSign := sigV4Algorithm + "\n" + amzDate + "\n" + scope + "\n" + hex.EncodeToString(requestHash[:])

	key := sigV4HMAC([]byte("AWS4"+keys.secretKey), day)
	key = sigV4HMAC(key, region)
	key = sigV4HMAC(key, service)
	key = sigV4HMAC(key, sigV4Terminator)
	signature := hex.EncodeToString(sigV4HMAC(key, stringToSign))

	req.Header.Set(headerAuthorization, sigV4Algorithm+
		" Credential="+keys.accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+
		", Signature="+signature)
	return nil
}

// RedactEchoedCredentials replaces, in the body of an answer, the
// credentials the auth block put into the request that an API may quote
// back. For sigv4 that is the session token: S3 quotes it in ExpiredToken
// and InvalidToken answers and in the canonical request of a
// SignatureDoesNotMatch answer (as text and as hex bytes), and such answers
// reach the caller as the result or error of the call. Only answers with a
// status of 300 or more are searched, as S3 quotes the token in errors
// only; an object that holds the token is returned as stored. The token is
// replaced as sent, JSON-escaped, URL-encoded and as hex. Other auth types,
// a nil response and a token shorter than 8 bytes return body unchanged.
func (a *RestAuth) RedactEchoedCredentials(resp *http.Response, body []byte) []byte {
	token := a.echoedToken(resp, body)
	if token == "" {
		return body
	}
	return redactEchoedToken(body, token)
}

// RedactEchoedCredentialsXML is RedactEchoedCredentials for an answer that
// is read as XML (response.format or errors.format xml, with the settings
// opts). The conversion decodes character references and joins the text
// that CDATA sections, comments and child elements split, so a token that
// the search of the answer as sent cannot see may stand in clear in what
// result_path, transform and errors.message_path read. The converted
// answer is searched too, and when the token turns up there, the answer is
// replaced by its converted form with the token redacted, and replaced is
// true; the response pipeline and the error paths read that form as they
// would read the converted answer. An answer that is searched but cannot be
// converted is returned as RedactEchoedCredentials returns it, with the
// error of the conversion: nothing decodes it later either, but an answer
// the caller cut short may hide the token in a form only the conversion of
// the whole answer decodes.
func (a *RestAuth) RedactEchoedCredentialsXML(resp *http.Response, body []byte, opts XMLOptions) (out []byte, replaced bool, err error) {
	token := a.echoedToken(resp, body)
	if token == "" {
		return body, false, nil
	}
	body = redactEchoedToken(body, token)
	converted, err := XMLToJSON(body, opts)
	if err != nil {
		return body, false, err
	}
	if scrubbed := redactEchoedToken(converted, token); !bytes.Equal(scrubbed, converted) {
		return scrubbed, true, nil
	}
	return body, false, nil
}

// echoedToken returns the token RedactEchoedCredentials searches the answer
// resp with body for, or "" when it searches for none.
func (a *RestAuth) echoedToken(resp *http.Response, body []byte) string {
	if a == nil || resp == nil || resp.Request == nil || resp.StatusCode < http.StatusMultipleChoices ||
		a.config.Type != authTypeSigV4 || len(body) == 0 {
		return ""
	}
	token := resp.Request.Header.Get(headerAmzSecurityToken)
	if len(token) < 8 {
		return ""
	}
	return token
}

// redactEchoedToken replaces token in body as sent, JSON-escaped,
// URL-encoded and as hex.
func redactEchoedToken(body []byte, token string) []byte {
	spaced := func(h string) string {
		var b strings.Builder
		for i := 0; i < len(h); i += 2 {
			if i > 0 {
				b.WriteByte(' ')
			}
			b.WriteString(h[i : i+2])
		}
		return b.String()
	}
	lowerHex := hex.EncodeToString([]byte(token))
	upperHex := strings.ToUpper(lowerHex)
	forms := make([]string, 0, 12)
	forms = append(forms,
		token, strings.ReplaceAll(token, "/", `\/`),
		url.QueryEscape(token), url.PathEscape(token), sigV4Escape(token),
		lowerHex, upperHex, spaced(lowerHex), spaced(upperHex),
	)
	for _, escaped := range forms[2:5] {
		forms = append(forms, sigV4LowerPercent(escaped))
	}
	placeholder := []byte(RedactedPlaceholder)
	for _, form := range forms {
		if bytes.Contains(body, []byte(form)) {
			body = bytes.ReplaceAll(body, []byte(form), placeholder)
		}
	}
	return body
}

// sigV4LowerPercent returns s with the hex digits of its percent-escapes in
// lower case (%2F as %2f).
func sigV4LowerPercent(s string) string {
	b := []byte(s)
	for i := 0; i+2 < len(b); i++ {
		if b[i] == '%' {
			b[i+1] = lowerHexDigit(b[i+1])
			b[i+2] = lowerHexDigit(b[i+2])
			i += 2
		}
	}
	return string(b)
}

// lowerHexDigit returns c in lower case when it is a hex letter.
func lowerHexDigit(c byte) byte {
	if 'A' <= c && c <= 'F' {
		return c + ('a' - 'A')
	}
	return c
}

// sigV4HMAC returns HMAC-SHA256(key, data).
func sigV4HMAC(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	_, _ = h.Write([]byte(data))
	return h.Sum(nil)
}

// sigV4PayloadHash returns the hex SHA-256 of the request body, read through
// GetBody so the body itself stays unread for the transport.
func sigV4PayloadHash(req *http.Request, service string) (string, error) {
	if req.Body == nil || req.Body == http.NoBody {
		return sigV4EmptySHA256, nil
	}
	if req.GetBody == nil {
		if sigV4IsS3(service) {
			return sigV4Unsigned, nil
		}
		return "", fmt.Errorf("sigv4: the request body is streamed and cannot be hashed; service %q needs the hash of the payload (only %s takes an unsigned payload)", service, sigV4ServiceS3)
	}
	body, err := req.GetBody()
	if err != nil {
		return "", fmt.Errorf("sigv4: read the request body to hash it: %w", err)
	}
	defer func() { _ = body.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, body); err != nil {
		return "", fmt.Errorf("sigv4: hash the request body: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// sigV4CanonicalPath rewrites the path of u into the SigV4 encoding (each
// segment percent-encoded except the unreserved characters A-Z a-z 0-9
// - _ . ~) and returns its canonical URI: the path as sent for s3, which
// signs the path without further encoding, and each segment encoded once
// more for every other service. The decoded path stays the same, and an
// encoded "/" inside a segment stays encoded.
//
// For s3 an encoded "/" is refused: S3 has no other reading for it than a
// separator, and servers that decode the path first would take a value
// "bucket/key" of a bucket parameter as an object, turning a bucket
// operation into an object operation. An object key with "/" belongs in a
// greedy label ({key+}), which sends its "/" as "/". A "." or ".." segment
// is refused for s3 as well.
func sigV4CanonicalPath(u *url.URL, service string) (string, error) {
	if u.Opaque != "" {
		return "", errors.New("sigv4: cannot sign a URL with an opaque part")
	}
	escaped := u.EscapedPath()
	if escaped == "" {
		return "/", nil
	}
	if sigV4IsS3(service) {
		if err := sigV4CheckS3Path(u); err != nil {
			return "", err
		}
	}
	segments := strings.Split(escaped, "/")
	for i, segment := range segments {
		decoded, err := url.PathUnescape(segment)
		if err != nil {
			return "", fmt.Errorf("sigv4: path segment %q: %w", segment, err)
		}
		segments[i] = sigV4Escape(decoded)
	}
	sent := strings.Join(segments, "/")
	if decoded, err := url.PathUnescape(sent); err != nil || decoded != u.Path {
		return "", errors.New("sigv4: the path cannot be encoded for signing without changing it")
	}
	u.RawPath = sent
	if sigV4IsS3(service) {
		return sent, nil
	}
	for i, segment := range segments {
		segments[i] = sigV4Escape(segment)
	}
	return strings.Join(segments, "/"), nil
}

// sigV4CheckS3Path refuses an s3 path with an encoded "/" or a "." or ".."
// segment (see sigV4CanonicalPath).
func sigV4CheckS3Path(u *url.URL) error {
	for _, segment := range strings.Split(u.EscapedPath(), "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil {
			return fmt.Errorf("sigv4: path segment %q: %w", segment, err)
		}
		if strings.Contains(decoded, "/") {
			return fmt.Errorf("sigv4: the path segment %q holds an encoded \"/\"; in an s3 path only a greedy label ({name+}) may carry \"/\"", segment)
		}
		if trimmed := strings.TrimSpace(decoded); trimmed == "." || trimmed == ".." {
			return fmt.Errorf("sigv4: the s3 path has a %q segment", decoded)
		}
	}
	return nil
}

// sigV4CanonicalQuery returns the canonical query string of u (parameters
// sorted by encoded name, then value, each encoded like a path segment) and
// sends that same string as the query.
func sigV4CanonicalQuery(u *url.URL) (string, error) {
	u.ForceQuery = false
	if u.RawQuery == "" {
		return "", nil
	}
	values, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", fmt.Errorf("sigv4: parse the query: %w", err)
	}
	type pair struct{ name, value string }
	var pairs []pair
	for name, vals := range values {
		for _, v := range vals {
			pairs = append(pairs, pair{sigV4Escape(name), sigV4Escape(v)})
		}
	}
	slices.SortFunc(pairs, func(a, b pair) int {
		if c := cmp.Compare(a.name, b.name); c != 0 {
			return c
		}
		return cmp.Compare(a.value, b.value)
	})
	parts := make([]string, len(pairs))
	for i, p := range pairs {
		parts[i] = p.name + "=" + p.value
	}
	u.RawQuery = strings.Join(parts, "&")
	return u.RawQuery, nil
}

// sigV4CanonicalHeaders returns the canonical headers block and the signed
// header list: the Host header as the transport sends it and every header
// of req except sigV4UnsignedHeaders, names in lower case and sorted, values
// trimmed with inner runs of spaces reduced to one, several values joined
// by ",".
//
// A signed header value with a tab, a control character or a byte outside
// ASCII is refused: servers normalize such white space differently (the AWS
// SDKs collapse spaces only, MinIO every kind), so the request would fail
// on some of them, and S3 takes metadata in ASCII only.
func sigV4CanonicalHeaders(req *http.Request) (canonical, signed string, err error) {
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	host, err = httpguts.PunycodeHostPort(host)
	if err != nil {
		return "", "", fmt.Errorf("sigv4: host: %w", err)
	}
	headers := map[string]string{"host": host}
	for name, values := range req.Header {
		lower := strings.ToLower(name)
		if sigV4UnsignedHeaders[lower] {
			continue
		}
		trimmed := make([]string, len(values))
		for i, v := range values {
			for j := 0; j < len(v); j++ {
				if v[j] < 0x20 || v[j] > 0x7e {
					return "", "", fmt.Errorf("sigv4: header %s has a tab, control or non-ASCII character in its value; such a value cannot be signed so that every server accepts it", name)
				}
			}
			trimmed[i] = strings.Join(strings.Fields(v), " ")
		}
		headers[lower] = strings.Join(trimmed, ",")
	}
	names := make([]string, 0, len(headers))
	for name := range headers {
		names = append(names, name)
	}
	slices.Sort(names)
	var b strings.Builder
	for _, name := range names {
		b.WriteString(name)
		b.WriteByte(':')
		b.WriteString(headers[name])
		b.WriteByte('\n')
	}
	return b.String(), strings.Join(names, ";"), nil
}

// sigV4Escape percent-encodes every byte of s except the unreserved
// characters A-Z a-z 0-9 - _ . ~, with upper-case hex digits, as SigV4
// encodes path segments and query names and values.
func sigV4Escape(s string) string {
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('A' <= c && c <= 'Z') || ('a' <= c && c <= 'z') || ('0' <= c && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
}
