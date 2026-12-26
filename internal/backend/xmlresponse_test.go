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
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DunkelCloud/ToolMesh/internal/dadl"
)

// Example answers after the AWS API references, with example values only.
const (
	testXMLSecretKey    = "EXAMPLE-secret-access-key/K7MDENG+example" //nolint:gosec // example value, not a credential
	testXMLSessionToken = "EXAMPLE-session-token/with+base64="        //nolint:gosec // example value, not a credential
	testXMLAccessKeyID  = "ASIAEXAMPLEKEYID"

	testXMLGetSessionToken = `<GetSessionTokenResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <GetSessionTokenResult>
    <Credentials>
      <SessionToken>` + testXMLSessionToken + `</SessionToken>
      <SecretAccessKey>` + testXMLSecretKey + `</SecretAccessKey>
      <Expiration>2026-07-11T19:55:29.611Z</Expiration>
      <AccessKeyId>` + testXMLAccessKeyID + `</AccessKeyId>
    </Credentials>
  </GetSessionTokenResult>
  <ResponseMetadata>
    <RequestId>00000000-0000-4000-8000-000000000002</RequestId>
  </ResponseMetadata>
</GetSessionTokenResponse>`

	testXMLS3Error = `<?xml version="1.0" encoding="UTF-8"?>
<Error>
  <Code>NoSuchBucket</Code>
  <Message>The specified bucket does not exist</Message>
  <BucketName>example-bucket</BucketName>
  <RequestId>EXAMPLE4442587FB7D0A2F9</RequestId>
</Error>`

	testXMLSTSError = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>InvalidClientTokenId</Code>
    <Message>The security token included in the request is invalid.</Message>
  </Error>
  <RequestId>00000000-0000-4000-8000-000000000003</RequestId>
</ErrorResponse>`

	testXMLListHead = `<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>example-bucket</Name>
  <Prefix></Prefix>
  <MaxKeys>1000</MaxKeys>
  <IsTruncated>false</IsTruncated>`
	testXMLListTail = `
</ListBucketResult>`
	testXMLObjectA = `
  <Contents>
    <Key>a.txt</Key>
    <LastModified>2026-01-15T10:00:00.000Z</LastModified>
    <ETag>&quot;0123456789abcdef0123456789abcdef&quot;</ETag>
    <Size>12</Size>
    <StorageClass>STANDARD</StorageClass>
  </Contents>`
	testXMLObjectB = `
  <Contents>
    <Key>reports/b &amp; c.csv</Key>
    <Size>3400</Size>
  </Contents>`

	// testXMLSTSPath is the query API path of GetSessionToken.
	testXMLSTSPath = "/?Action=GetSessionToken&Version=2011-06-15"

	// testXMLSizeKey is the size member the ListObjects transform builds.
	testXMLSizeKey = "size"

	// testXMLSTSRoot is the root element of the GetSessionToken answer.
	testXMLSTSRoot = "GetSessionTokenResponse"

	// testXMLCredsPath is where the converted answer keeps the credentials.
	testXMLCredsPath = "$.GetSessionTokenResponse.GetSessionTokenResult.Credentials"
)

// xmlTestAdapter parses doc, a DADL with %s where its base_url goes, and
// returns an adapter for it in front of a server that answers every request
// with status and body.
func xmlTestAdapter(t *testing.T, doc string, status int, body string) *RESTAdapter {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(testHeaderContentType, "text/xml")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	spec, err := dadl.ParseBytes([]byte(fmt.Sprintf(doc, srv.URL)))
	if err != nil {
		t.Fatalf("ParseBytes: %v", err)
	}
	a, err := NewRESTAdapter(spec, &testCredStore{}, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatalf("NewRESTAdapter: %v", err)
	}
	return a
}

// stsDADL returns a DADL with the tool get_session_token; defaults and
// response are the YAML of defaults (indented under backend) and of the
// tool's response block (indented under the tool).
func stsDADL(defaults, response string) string {
	return `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [xml_response]
backend:
  name: sts
  type: rest
  base_url: %s
` + defaults + `
  tools:
    get_session_token:
      method: GET
      path: "` + testXMLSTSPath + `"
` + response
}

// An STS tool with redact on SecretAccessKey and SessionToken returns
// neither, wherever the DADL puts format and redact. Without the
// conversion the tool failed: redact could not read the XML answer.
func TestRESTAdapter_XMLResponse_STSRedact(t *testing.T) {
	const creds = testXMLCredsPath + "."
	tests := []struct {
		name, defaults, response string
		wantJSONKey              string // a member of the result that must be there
	}{
		{"format and redact on the tool", "",
			`      response:
        format: xml
        redact: ["` + creds + `SecretAccessKey", "` + creds + `SessionToken"]`,
			testXMLSTSRoot},
		{"format under defaults, redact on the tool", `  defaults:
    response:
      format: xml`,
			`      response:
        redact: ["` + creds + `SecretAccessKey", "` + creds + `SessionToken"]`,
			testXMLSTSRoot},
		{"format and redact under defaults", `  defaults:
    response:
      format: xml
      redact: ["` + creds + `SecretAccessKey", "` + creds + `SessionToken"]`,
			"", testXMLSTSRoot},
		{"redact after a transform", "",
			`      response:
        format: xml
        transform: .GetSessionTokenResponse.GetSessionTokenResult.Credentials
        redact: ["$.SecretAccessKey", "$.SessionToken"]`,
			"AccessKeyId"},
		{"redact after result_path", "",
			`      response:
        format: xml
        result_path: ` + testXMLCredsPath + `
        redact: ["$.SecretAccessKey", "$.SessionToken"]`,
			"Expiration"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := xmlTestAdapter(t, stsDADL(tt.defaults, tt.response), http.StatusOK, testXMLGetSessionToken)
			result, err := a.Execute(context.Background(), "get_session_token", nil)
			if err != nil {
				t.Fatal(err)
			}
			text := resultText(t, result)
			if result.IsError {
				t.Fatalf("error result: %s", text)
			}
			for _, secret := range []string{testXMLSecretKey, testXMLSessionToken, "EXAMPLE-secret", "EXAMPLE-session"} {
				if strings.Contains(text, secret) {
					t.Errorf("%q reached the caller: %s", secret, text)
				}
			}
			if !strings.Contains(text, testXMLAccessKeyID) || !strings.Contains(text, dadl.RedactedPlaceholder) {
				t.Errorf("want the access key ID and the placeholder in the result: %s", text)
			}
			var parsed map[string]any
			if err := json.Unmarshal([]byte(text), &parsed); err != nil {
				t.Fatalf("result is not JSON: %v: %s", err, text)
			}
			if _, ok := parsed[tt.wantJSONKey]; !ok {
				t.Errorf("result lacks %q: %s", tt.wantJSONKey, text)
			}
		})
	}
}

// With redact configured, an answer that cannot be converted is never
// passed on: no path returns the XML text unredacted, and the error does
// not quote the part of the answer the decoder stopped at.
func TestRESTAdapter_XMLResponse_RedactFailsClosed(t *testing.T) {
	secret := "<SecretAccessKey>" + testXMLSecretKey + "</SecretAccessKey>"
	// The part of the secret key before "/": the decoder reads it as a name.
	name := testXMLSecretKey[:strings.Index(testXMLSecretKey, "/")]
	tests := []struct {
		name, body string
	}{
		{"a document type declaration", `<!DOCTYPE r [<!ENTITY e "x">]><r>` + secret + `</r>`},
		{"a cut-off document", `<r><Credentials>` + secret},
		{"two root elements", `<r>` + secret + `</r><r/>`},
		{"text before the document", `note ` + secret},
		{"nesting beyond the limit", strings.Repeat("<a>", dadl.MaxXMLDepth) + secret + strings.Repeat("</a>", dadl.MaxXMLDepth)},
		{"an encoding other than UTF-8", `<?xml version="1.0" encoding="ISO-8859-1"?><r>` + secret + `</r>`},
		{"an unescaped ampersand before the secret", `<r><SecretAccessKey>&` + testXMLSecretKey + `</SecretAccessKey></r>`},
		{"the secret as an element that is not closed", `<r><` + name + `></r>`},
		{"the secret as the encoding", `<?xml version="1.0" encoding="` + name + `"?><r/>`},
		{"the secret as a second root element", `<r/><` + name + `/>`},
	}
	response := `      response:
        format: xml
        redact: ["` + testXMLCredsPath + `.SecretAccessKey"]`
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := xmlTestAdapter(t, stsDADL("", response), http.StatusOK, tt.body)
			result, err := a.Execute(context.Background(), "get_session_token", nil)
			if err != nil {
				t.Fatal(err)
			}
			text := resultText(t, result)
			if !result.IsError {
				t.Errorf("want an error result, got: %s", text)
			}
			if strings.Contains(text, "EXAMPLE-secret") {
				t.Errorf("the unredacted answer reached the caller: %s", text)
			}
		})
	}
}

// keysDADL returns a DADL whose tool list_keys reads the Key elements of an
// XML listing through resultPath and redacts them with the paths redact
// (a YAML flow sequence).
func keysDADL(resultPath, redact string) string {
	return `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [xml_response]
backend:
  name: keys
  type: rest
  base_url: %s
  tools:
    list_keys:
      method: GET
      path: /keys
      response:
        format: xml
        result_path: "` + resultPath + `"
        redact: ` + redact + `
`
}

// keysListing returns a listing of n keys, each with its secret.
func keysListing(n int) string {
	var b strings.Builder
	b.WriteString("<ListKeysResponse><Keys>")
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "<Key><Id>key-%d</Id><Secret>%s-%d</Secret></Key>", i, testXMLSecretKey, i)
	}
	b.WriteString("</Keys></ListKeysResponse>")
	return b.String()
}

// A redact path that starts with a selector without a name, applied after
// result_path, hides the secrets of a listing with one key as of one with
// several, though the converter makes the only key an object and several
// keys an array. A wildcard in result_path selects the Key elements whole,
// also the only one, so that their members keep their names.
func TestRESTAdapter_XMLResponse_RedactAfterResultPathAnyCount(t *testing.T) {
	const keys = "$.ListKeysResponse.Keys.Key"
	for _, resultPath := range []string{keys, keys + "[*]", keys + ".*"} {
		for _, redact := range []string{`["$[*].Secret"]`, `["$[0].Secret", "$[1].Secret"]`, `["$.*.Secret"]`, `["$.Secret"]`} {
			for _, n := range []int{1, 2} {
				t.Run(fmt.Sprintf("%s then %s with %d keys", resultPath, redact, n), func(t *testing.T) {
					a := xmlTestAdapter(t, keysDADL(resultPath, redact), http.StatusOK, keysListing(n))
					result, err := a.Execute(context.Background(), "list_keys", nil)
					if err != nil {
						t.Fatal(err)
					}
					text := resultText(t, result)
					if result.IsError {
						t.Fatalf("error result: %s", text)
					}
					if strings.Contains(text, "EXAMPLE-secret") {
						t.Errorf("a secret reached the caller: %s", text)
					}
					if strings.Count(text, "key-") != n || strings.Count(text, dadl.RedactedPlaceholder) != n {
						t.Errorf("want %d Ids and %d placeholders: %s", n, n, text)
					}
					if resultPath != keys && !strings.HasPrefix(text, `[{"Id":`) {
						t.Errorf("want a list of Key objects: %s", text)
					}
				})
			}
		}
	}
}

// An XML tool under pagination.behavior auto: the paginator finds no list
// in the XML answer and leaves the first page as it is, and the pipeline
// converts and redacts it.
func TestRESTAdapter_XMLResponse_RedactWithAutoPagination(t *testing.T) {
	const creds = testXMLCredsPath + "."
	defaults := `  defaults:
    pagination:
      strategy: cursor
      behavior: auto
      request:
        cursor_param: marker
      response:
        next_cursor: $.next`
	response := `      response:
        format: xml
        redact: ["` + creds + `SecretAccessKey", "` + creds + `SessionToken"]`
	a := xmlTestAdapter(t, stsDADL(defaults, response), http.StatusOK, testXMLGetSessionToken)
	result, err := a.Execute(context.Background(), "get_session_token", nil)
	if err != nil {
		t.Fatal(err)
	}
	text := resultText(t, result)
	if result.IsError || !strings.HasPrefix(text, `{"`+testXMLSTSRoot+`"`) {
		t.Fatalf("want the converted answer, got %s (error %v)", text, result.IsError)
	}
	if strings.Contains(text, "EXAMPLE-secret") || strings.Contains(text, "EXAMPLE-session") {
		t.Errorf("a secret reached the caller: %s", text)
	}
}

// sigv4XMLDADL returns a DADL of an XML API signed with sigv4 and a session
// token, with extra after the format of its defaults.response: YAML
// indented under defaults (an errors block) or under defaults.response, or
// empty.
func sigv4XMLDADL(extra string) string {
	return `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [xml_response]
backend:
  name: objects
  type: rest
  base_url: %s
  auth:
    type: sigv4
    access_key_credential: objects_access_key
    secret_key_credential: objects_secret_key
    session_token_credential: objects_session_token
    region: us-east-1
    service: s3
  defaults:
    response:
      format: xml
` + extra + `
  tools:
    list_buckets:
      method: GET
      path: /
`
}

// sigv4XMLCreds returns the credential store of sigv4XMLDADL, with token
// as the session token.
func sigv4XMLCreds(token string) *testCredStore {
	return &testCredStore{creds: map[string]string{
		"objects_access_key": "AKIDXMLEXAMPLE", "objects_secret_key": "example-secret-key", "objects_session_token": token,
	}}
}

// A session token that an XML error answer quotes with character
// references, which the search of the answer as sent cannot see, reaches
// neither the error message the errors paths read nor the answer passed on
// without an errors block: the converted answer is searched too.
func TestRESTAdapter_XMLResponse_EchoedTokenDecoded(t *testing.T) {
	const token = "EXAMPLE-session-token/of+the==trial98765" //nolint:gosec // test fixture, not a credential
	hidden := strings.NewReplacer("+", "<![CDATA[+]]>", "/", "<![CDATA[/]]>").Replace(token)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Amz-Security-Token") != token {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set(testHeaderContentType, "application/xml")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`<Error><Code>InvalidToken</Code><Message>The provided token is malformed: ` + hidden +
			`</Message><Token-0>` + hidden + `</Token-0></Error>`))
	}))
	t.Cleanup(srv.Close)
	creds := sigv4XMLCreds(token)
	tests := []struct {
		name, errors string
		mapped       bool
	}{
		{"errors paths", `    errors:
      message_path: $.Error.Message
      code_path: $.Error.Code`, true},
		{"no errors block", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := dadl.ParseBytes([]byte(fmt.Sprintf(sigv4XMLDADL(tt.errors), srv.URL)))
			if err != nil {
				t.Fatalf("ParseBytes: %v", err)
			}
			a, err := NewRESTAdapter(spec, creds, slog.Default(), testRESTOpts)
			if err != nil {
				t.Fatal(err)
			}
			result, err := a.Execute(context.Background(), "list_buckets", nil)
			if err != nil {
				t.Fatal(err)
			}
			encoded, _ := json.Marshal(result)
			if !result.IsError || strings.Contains(string(encoded), "trial98765") {
				t.Fatalf("want an error result without the token, got %s", encoded)
			}
			if !strings.Contains(string(encoded), "InvalidToken") || !strings.Contains(string(encoded), dadl.RedactedPlaceholder) {
				t.Errorf("want the API's error code and the placeholder: %s", encoded)
			}
			if tt.mapped {
				apiErr := apiErrorFromMetadata(result)
				if apiErr == nil || apiErr.ProviderCode != "InvalidToken" ||
					apiErr.Message != "The provided token is malformed: "+dadl.RedactedPlaceholder {
					t.Errorf("error = %+v", apiErr)
				}
			}
		})
	}
}

// An answer with a 3xx status that the client does not follow quotes the
// session token with character references. Before anything else reads the
// body, it has been replaced by its converted form with the token redacted
// (see dadl.RestAuth.RedactEchoedCredentialsXML). How the adapter treats
// such a status decides which path the answer takes on a tool without an
// errors block:
//   - It reaches the response pipeline. The pipeline cannot convert the JSON
//     form again: a tool with redact fails, and one without passes it on.
//   - The call fails as an unexpected status that quotes the body.
//
// The test pins what must hold on both paths: neither the token nor a field
// the tool redacts reaches the caller.
func TestRESTAdapter_XMLResponse_EchoedTokenOnRedirectStatus(t *testing.T) {
	const token = "EXAMPLE-session-token/of+the==trial54321" //nolint:gosec // test fixture, not a credential
	hidden := strings.NewReplacer("+", "<![CDATA[+]]>", "/", "<![CDATA[/]]>").Replace(token)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set(testHeaderContentType, "application/xml")
		w.WriteHeader(http.StatusMultipleChoices)
		_, _ = w.Write([]byte(`<ListAllMyBucketsResult><Owner><ID>owner-id</ID></Owner><Note>` + hidden +
			`</Note></ListAllMyBucketsResult>`))
	}))
	t.Cleanup(srv.Close)
	creds := sigv4XMLCreds(token)
	tests := []struct {
		name, extra string
		redact      bool
	}{
		{"with redact", `      redact: ["$.ListAllMyBucketsResult.Owner.ID"]`, true},
		{"without redact", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			spec, err := dadl.ParseBytes([]byte(fmt.Sprintf(sigv4XMLDADL(tt.extra), srv.URL)))
			if err != nil {
				t.Fatalf("ParseBytes: %v", err)
			}
			a, err := NewRESTAdapter(spec, creds, slog.Default(), testRESTOpts)
			if err != nil {
				t.Fatal(err)
			}
			result, err := a.Execute(context.Background(), "list_buckets", nil)
			if err != nil {
				t.Fatal(err)
			}
			text := resultText(t, result)
			if strings.Contains(text, "trial54321") {
				t.Fatalf("the token reached the caller: %s", text)
			}
			if tt.redact && strings.Contains(text, "owner-id") {
				t.Fatalf("the redacted field reached the caller: %s", text)
			}
			tokenReplaced := `"Note":"` + dadl.RedactedPlaceholder + `"`
			switch {
			case result.IsError && strings.Contains(text, "["+dadl.ErrCodeUnexpectedStatus+"]"):
				// Refused for its status: the quote is the converted form.
				if !strings.Contains(text, tokenReplaced) {
					t.Errorf("want the quote with the token replaced: %s", text)
				}
			case tt.redact:
				if !result.IsError || !strings.Contains(text, "refusing unredacted output") {
					t.Errorf("want the refusal without the answer: %s", text)
				}
			default:
				if result.IsError || !strings.HasPrefix(text, `{"ListAllMyBucketsResult":`) ||
					!strings.Contains(text, tokenReplaced) {
					t.Errorf("want the converted answer with the token replaced: %s", text)
				}
			}
		})
	}
}

// An error answer that quotes the session token in a form only the
// conversion decodes is replaced by its converted form (see
// dadl.RestAuth.RedactEchoedCredentialsXML), which the error text or the
// errors paths may then quote. What the tool redacts in its results must
// not show there: not for a redact path that relies on the rules of an XML
// tool, which JSON rules would miss, and not on a tool whose paths name
// positions in the result its result_path shapes. A 200 answer with the
// same fields shows that each path does redact them in a result.
func TestRESTAdapter_XMLResponse_EchoedTokenErrorRedacted(t *testing.T) {
	const token = "EXAMPLE-session-token/of+the==trial24680" //nolint:gosec // test fixture, not a credential
	hidden := strings.NewReplacer("+", "<![CDATA[+]]>", "/", "<![CDATA[/]]>").Replace(token)
	paths := []struct {
		name string
		// path is the redact path below $.Result, inner the XML of the
		// fields inside <Result>.
		path, inner string
	}{
		{"name over a repeated element", ".Keys.Key.Secret",
			`<Keys><Key><Secret>topsecret-1</Secret></Key><Key><Secret>topsecret-2</Secret></Key></Keys>`},
		{"wildcard on a single element", ".Keys.Key[*].Secret", `<Keys><Key><Secret>topsecret-1</Secret></Key></Keys>`},
		{"#text on a plain string", ".Owner.ID.#text", `<Owner><ID>topsecret-1</ID></Owner>`},
		{"dotted name", ".Secret.Key", `<Secret.Key>topsecret-1</Secret.Key>`},
	}
	variants := []struct {
		name string
		// extra is the YAML for sigv4XMLDADL, with %s for the redact path
		// below $.Result; behind result_path $.Result the path starts at $.
		extra string
	}{
		{"without an errors block", `      redact: ["$.Result%s"]`},
		{"errors path that misses", `      redact: ["$.Result%s"]
    errors:
      message_path: $.Error.Message`},
		{"result_path", `      result_path: $.Result
      redact: ["$%s"]`},
	}
	for _, p := range paths {
		answer := func(status int) string {
			note := ""
			if status >= http.StatusMultipleChoices {
				note = `<Note>` + hidden + `</Note>`
			}
			return `<Result>` + note + p.inner + `</Result>`
		}
		// The case tests something only if JSON rules miss the field in
		// the converted answer.
		converted, err := dadl.XMLToJSON([]byte(answer(http.StatusForbidden)), dadl.XMLOptions{})
		if err != nil {
			t.Fatalf("%s: XMLToJSON: %v", p.name, err)
		}
		if plain, err := dadl.RedactResult(converted, []string{"$.Result" + p.path}); err != nil || !strings.Contains(string(plain), "topsecret") {
			t.Fatalf("%s: JSON rules redact the field too (%v), the case tests nothing: %s", p.name, err, plain)
		}
		for _, v := range variants {
			for _, status := range []int{http.StatusOK, http.StatusMultipleChoices, http.StatusForbidden} {
				t.Run(fmt.Sprintf("%s/%s/%d", p.name, v.name, status), func(t *testing.T) {
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Header.Get("X-Amz-Security-Token") != token {
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
						w.Header().Set(testHeaderContentType, "application/xml")
						w.WriteHeader(status)
						_, _ = w.Write([]byte(answer(status)))
					}))
					t.Cleanup(srv.Close)
					spec, err := dadl.ParseBytes([]byte(fmt.Sprintf(sigv4XMLDADL(fmt.Sprintf(v.extra, p.path)), srv.URL)))
					if err != nil {
						t.Fatalf("ParseBytes: %v", err)
					}
					a, err := NewRESTAdapter(spec, sigv4XMLCreds(token), slog.Default(), testRESTOpts)
					if err != nil {
						t.Fatal(err)
					}
					result, err := a.Execute(context.Background(), "list_buckets", nil)
					if err != nil {
						t.Fatal(err)
					}
					text := resultText(t, result)
					if strings.Contains(text, "topsecret") || strings.Contains(text, "trial24680") {
						t.Fatalf("a redacted field or the token reached the caller: %s", text)
					}
					if status == http.StatusOK {
						if result.IsError || !strings.Contains(text, dadl.RedactedPlaceholder) {
							t.Errorf("want the result with the field redacted: %s", text)
						}
					} else if !result.IsError {
						t.Errorf("want an error result: %s", text)
					}
				})
			}
		}
	}
}

// A streamed binary or file_url tool reads its error answers as XML like a
// buffered one, so a session token they quote in a form only the
// conversion decodes is redacted on either path. An XML error answer longer
// than the streamed path reads, or one whose read breaks off, is not read
// whole and cannot be converted, and a token hidden in it could not be
// found: its quote is left out. Without a session token nothing is searched
// for, and such an answer is quoted as before. The buffered path fails a
// call whose read breaks off and quotes nothing.
func TestRESTAdapter_XMLResponse_EchoedTokenStreamedError(t *testing.T) {
	const token = "EXAMPLE-session-token/of+the==trial13579" //nolint:gosec // test fixture, not a credential
	hidden := strings.NewReplacer("+", "<![CDATA[+]]>", "/", "<![CDATA[/]]>").Replace(token)
	short := `<Error><Code>InvalidToken</Code><Message>The provided token is malformed.</Message><Token-0>` +
		hidden + `</Token-0></Error>`
	// Longer than the 64 KiB a streamed call reads of an error answer.
	long := `<Error><Code>InvalidToken</Code><Message>The provided token is malformed.</Message><Token-0>` +
		hidden + `</Token-0><Padding>` + strings.Repeat("x", 80<<10) + `</Padding></Error>`
	// The answer up to the hidden token, of which the server announces more
	// than it sends before it closes the connection.
	broken := `<Error><Code>InvalidToken</Code><Message>The provided token is malformed.</Message><Token-0>` +
		hidden + `</Token-0>`
	const doc = `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [xml_response]
backend:
  name: objects
  type: rest
  base_url: %s
  auth:
    type: sigv4
    access_key_credential: objects_access_key
    secret_key_credential: objects_secret_key
    session_token_credential: objects_session_token
    region: us-east-1
    service: s3
  defaults:
    response:
      format: xml
%s
  tools:
    get_object:
      method: GET
      path: /bkt/obj
      response:
%s
        streaming: %t
        stream_handling: collect
`
	tools := []struct{ name, defaults, response string }{
		{"file_url with errors.format xml", `    errors:
      format: xml
      message_path: $.Error.Message
      code_path: $.Error.Code`, `        format: json
        type: file_url`},
		{"binary without errors block", "", `        binary: true
        content_type: application/octet-stream`},
	}
	for _, tool := range tools {
		for _, streaming := range []bool{false, true} {
			for _, tc := range []struct {
				name, body, token string
				// aborted makes the server announce more than body and
				// close the connection after it; withheld is whether the
				// streamed path leaves the answer out.
				aborted, withheld bool
			}{
				{"short answer", short, token, false, false},
				{"answer longer than the read limit", long, token, false, true},
				{"long answer without a session token", long, "", false, false},
				{"answer whose read breaks off", broken, token, true, true},
				{"broken off answer without a session token", broken, "", true, false},
			} {
				t.Run(fmt.Sprintf("%s/streaming=%t/%s", tool.name, streaming, tc.name), func(t *testing.T) {
					srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						if r.Header.Get("X-Amz-Security-Token") != tc.token {
							w.WriteHeader(http.StatusInternalServerError)
							return
						}
						w.Header().Set(testHeaderContentType, "application/xml")
						if tc.aborted {
							w.Header().Set("Content-Length", strconv.Itoa(len(tc.body)+512))
						}
						w.WriteHeader(http.StatusBadRequest)
						_, _ = w.Write([]byte(tc.body))
					}))
					t.Cleanup(srv.Close)
					spec, err := dadl.ParseBytes([]byte(fmt.Sprintf(doc, srv.URL, tool.defaults, tool.response, streaming)))
					if err != nil {
						t.Fatalf("ParseBytes: %v", err)
					}
					a, err := NewRESTAdapter(spec, sigv4XMLCreds(tc.token), slog.Default(), testRESTOpts)
					if err != nil {
						t.Fatal(err)
					}
					a.SetFileBroker(&FileBrokerClient{BaseURL: srv.URL, HTTPClient: srv.Client()})
					result, err := a.Execute(context.Background(), "get_object", nil)
					if err != nil {
						if !tc.aborted || streaming {
							t.Fatal(err)
						}
						if strings.Contains(err.Error(), "trial13579") {
							t.Fatalf("the session token reached the caller: %v", err)
						}
						return
					}
					text := resultText(t, result)
					if !result.IsError {
						t.Fatalf("want an error result: %.300s", text)
					}
					decoded := strings.NewReplacer("<![CDATA[", "", "]]>", "").Replace(text)
					if tc.token != "" && (strings.Contains(text, "trial13579") || strings.Contains(decoded, token)) {
						t.Fatalf("the session token reached the caller: %.300s", text)
					}
					if withheld := strings.Contains(text, streamErrorBodyCut); withheld != (streaming && tc.withheld) {
						t.Errorf("answer left out = %t, want %t: %.300s", withheld, streaming && tc.withheld, text)
					}
					if tc.token == "" && !strings.Contains(text, "InvalidToken") {
						t.Errorf("without a session token the answer is quoted as before: %.300s", text)
					}
				})
			}
		}
	}
}

// An answer that cannot be converted, on a tool without redact, is passed
// on as the API sent it, as for a JSON tool whose result_path does not fit.
func TestRESTAdapter_XMLResponse_UnconvertiblePassesWithoutRedact(t *testing.T) {
	const body = "Service temporarily unavailable"
	a := xmlTestAdapter(t, stsDADL("", "      response:\n        format: xml"), http.StatusOK, body)
	result, err := a.Execute(context.Background(), "get_session_token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, result); result.IsError || text != body {
		t.Errorf("got %q (error %v), want the body as sent", text, result.IsError)
	}
}

// A tool without the new key behaves as before: the XML text is the result,
// and a tool with redact fails on it instead of passing it on.
func TestRESTAdapter_XMLResponse_WithoutFormatUnchanged(t *testing.T) {
	a := xmlTestAdapter(t, stsDADL("", ""), http.StatusOK, testXMLGetSessionToken)
	result, err := a.Execute(context.Background(), "get_session_token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, result); result.IsError || text != testXMLGetSessionToken {
		t.Errorf("got %q (error %v), want the XML text as sent", text, result.IsError)
	}

	redactOnly := "      response:\n        redact: [\"" + testXMLCredsPath + ".SecretAccessKey\"]"
	a = xmlTestAdapter(t, stsDADL("", redactOnly), http.StatusOK, testXMLGetSessionToken)
	result, err = a.Execute(context.Background(), "get_session_token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, result); !result.IsError || strings.Contains(text, testXMLSecretKey) {
		t.Errorf("want an error result without the secret, got %q (error %v)", text, result.IsError)
	}

	// A tool that turns format: xml of the defaults off gets the text too.
	jsonTool := "      response:\n        format: json"
	a = xmlTestAdapter(t, stsDADL("  defaults:\n    response:\n      format: xml", jsonTool), http.StatusOK, testXMLGetSessionToken)
	result, err = a.Execute(context.Background(), "get_session_token", nil)
	if err != nil {
		t.Fatal(err)
	}
	if text := resultText(t, result); result.IsError || text != testXMLGetSessionToken {
		t.Errorf("format: json: got %q (error %v), want the XML text as sent", text, result.IsError)
	}
}

// S3 ListObjectsV2 with no, one and several objects through result_path and
// transform: Contents in xml_arrays keeps the shape the same in all three.
func TestRESTAdapter_XMLResponse_ListObjects(t *testing.T) {
	const doc = `
spec: "https://dadl.ai/spec/dadl-spec-v0.2.md"
requires:
  features: [xml_response]
backend:
  name: objects
  type: rest
  base_url: %s
  defaults:
    response:
      format: xml
      xml_arrays: [Contents, CommonPrefixes]
  tools:
    list_objects:
      method: GET
      path: /example-bucket?list-type=2
      response:
        transform: '[.ListBucketResult.Contents[]? | {name: .Key, size: (.Size | tonumber)}]'
    list_raw:
      method: GET
      path: /example-bucket?list-type=2
      response:
        result_path: $.ListBucketResult.Contents
`
	tests := []struct {
		name, objects string
		want          []any
		wantRaw       string // result of list_raw; empty: the path does not match
	}{
		{"no objects", "", []any{}, ""},
		{"one object", testXMLObjectA,
			[]any{map[string]any{testParamName: "a.txt", testXMLSizeKey: 12.0}},
			`[{"ETag":"\"0123456789abcdef0123456789abcdef\"","Key":"a.txt","LastModified":"2026-01-15T10:00:00.000Z","Size":"12","StorageClass":"STANDARD"}]`},
		{"several objects", testXMLObjectA + testXMLObjectB,
			[]any{map[string]any{testParamName: "a.txt", testXMLSizeKey: 12.0}, map[string]any{testParamName: "reports/b & c.csv", testXMLSizeKey: 3400.0}},
			`[{"ETag":"\"0123456789abcdef0123456789abcdef\"","Key":"a.txt","LastModified":"2026-01-15T10:00:00.000Z","Size":"12","StorageClass":"STANDARD"},{"Key":"reports/b & c.csv","Size":"3400"}]`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := xmlTestAdapter(t, doc, http.StatusOK, testXMLListHead+tt.objects+testXMLListTail)
			result, err := a.Execute(context.Background(), "list_objects", nil)
			if err != nil {
				t.Fatal(err)
			}
			text := resultText(t, result)
			var got []any
			if result.IsError || json.Unmarshal([]byte(text), &got) != nil {
				t.Fatalf("want a JSON array, got %s (error %v)", text, result.IsError)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("got %s, want %v", text, tt.want)
			}

			result, err = a.Execute(context.Background(), "list_raw", nil)
			if err != nil {
				t.Fatal(err)
			}
			text = resultText(t, result)
			if tt.wantRaw == "" {
				// No Contents: the path does not match, and the converted
				// answer passes as it is (as for any JSON answer).
				if !strings.HasPrefix(text, `{"ListBucketResult":`) {
					t.Errorf("got %s, want the converted answer", text)
				}
				return
			}
			var gotRaw, wantRaw any
			if json.Unmarshal([]byte(text), &gotRaw) != nil || json.Unmarshal([]byte(tt.wantRaw), &wantRaw) != nil ||
				!reflect.DeepEqual(gotRaw, wantRaw) {
				t.Errorf("result_path: got %s\nwant %s", text, tt.wantRaw)
			}
		})
	}
}

// An XML error answer is read with the errors keys: message_path and
// code_path apply to its JSON form, whether the tool's answers are XML or
// errors.format says so.
func TestRESTAdapter_XMLResponse_ErrorAnswer(t *testing.T) {
	tests := []struct {
		name, defaults, body string
		status               int
		wantCode, wantMsg    string
		wantProvider         string
	}{
		{"S3 error, response.format xml", `  defaults:
    response:
      format: xml
    errors:
      message_path: $.Error.Message
      code_path: $.Error.Code`, testXMLS3Error, http.StatusNotFound,
			dadl.ErrCodeNotFound, "The specified bucket does not exist", "NoSuchBucket"},
		{"STS error, errors.format xml", `  defaults:
    errors:
      format: xml
      message_path: $.ErrorResponse.Error.Message
      code_path: $.ErrorResponse.Error.Code`, testXMLSTSError, http.StatusForbidden,
			dadl.ErrCodeForbidden, "The security token included in the request is invalid.", "InvalidClientTokenId"},
		{"an error page that is not XML", `  defaults:
    response:
      format: xml
    errors:
      message_path: $.Error.Message`, "<html>Bad Gateway<br></html>", http.StatusBadGateway,
			dadl.ErrCodeUnavailable, "<html>Bad Gateway<br></html>", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := xmlTestAdapter(t, stsDADL(tt.defaults, ""), tt.status, tt.body)
			result, err := a.Execute(context.Background(), "get_session_token", nil)
			if err != nil {
				t.Fatal(err)
			}
			if !result.IsError {
				t.Fatalf("want an error result, got %s", resultText(t, result))
			}
			apiErr := apiErrorFromMetadata(result)
			if apiErr == nil {
				t.Fatalf("no error metadata: %v", result.Metadata)
			}
			if apiErr.Code != tt.wantCode || apiErr.Message != tt.wantMsg || apiErr.ProviderCode != tt.wantProvider {
				t.Errorf("got code %q message %q provider %q; want %q %q %q",
					apiErr.Code, apiErr.Message, apiErr.ProviderCode, tt.wantCode, tt.wantMsg, tt.wantProvider)
			}
		})
	}
}

// A resumable upload whose API answers in XML: the final answer goes
// through the same pipeline, converted and redacted, in the call that
// finishes the upload and in a repeated call that returns the kept answer.
func TestUpload_XMLResponseRedacted(t *testing.T) {
	const uploadSecret = "EXAMPLE-upload-secret-of-the-test" //nolint:gosec // test fixture, not a credential
	fx := newUploadFixture(t)
	doc := strings.Replace(uploadDADL, "features: [resumable_upload]", "features: [resumable_upload, xml_response]", 1)
	doc = strings.Replace(doc, "      response:\n        result_path: \"$\"\n",
		"      response:\n        format: xml\n        redact: [\"$.Video.UploadSecret\"]\n", 1)
	if !strings.Contains(doc, "format: xml") {
		t.Fatal("the fixture DADL changed; the test does not apply")
	}
	spec, err := dadl.ParseBytes([]byte(fmt.Sprintf(doc, fx.srv.srv.URL)))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	a, err := NewRESTAdapter(spec, fx.creds, slog.Default(), testRESTOpts)
	if err != nil {
		t.Fatal(err)
	}
	a.SetBlobStore(fx.store)
	fx.a = a
	fx.srv.setHook(func(kind string, _ int, _ *fakeSession, w http.ResponseWriter, r *http.Request) bool {
		if kind != upKindChunk {
			return false
		}
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set(testHeaderContentType, "application/xml")
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("<Video><Id>" + upVideoID + "</Id><UploadSecret>" + uploadSecret + "</UploadSecret></Video>"))
		return true
	})
	handle, _ := fx.file(t, upChunk)
	for _, call := range []string{"finishing", "repeated"} {
		result := fx.call(t, handle, 10*time.Second)
		wantSuccess(t, result)
		text := resultText(t, result)
		if strings.Contains(text, uploadSecret) || !strings.HasPrefix(text, `{"Video":`) || !strings.Contains(text, dadl.RedactedPlaceholder) {
			t.Errorf("%s call: got %s, want the converted answer with the secret redacted", call, text)
		}
		if call == "repeated" && result.Metadata[metadataKeyUploadRepeated] != true {
			t.Errorf("second call metadata = %v, want upload_repeated", result.Metadata)
		}
	}
}
